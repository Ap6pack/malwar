"""Extraction of skill records from skills.sh page markup.

This is a scraper, and scrapers rot. The site is a Next.js application
whose markup carries no stable contract for us, so every extractor here
is written to report *why* it returned what it returned, and the
distinction between "the page says there are no audits" and "we could no
longer find the audit block" is preserved all the way into the snapshot.

The site embeds three things we want, in three different forms:

* **schema.org JSON-LD** in a ``<script type="application/ld+json">``
  block. Clean, and the source of the install count.
* **Audit verdicts** as rendered badge markup.
* **The skill body** as an escaped ``previewHtml`` string inside the React
  Server Components payload.

Only the first is a real interface. The other two are markup shapes, and
they carry correspondingly weaker guarantees.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
from datetime import UTC, datetime

from malwar.crawl.skills_sh.models import (
    AuditVerdict,
    ParseOutcome,
    SkillsShRecord,
    SkillsShRef,
)

logger = logging.getLogger(__name__)

_LD_JSON_RE = re.compile(
    r'<script type="application/ld\+json"[^>]*>(.*?)</script>',
    re.DOTALL,
)

_AUDIT_ROW_RE = re.compile(
    r'<span class="text-sm font-medium text-foreground truncate">([^<]{1,60})</span>'
    r'\s*<span class="[^"]*rounded bg-(\w+)-500/10[^"]*">([^<]{1,30})</span>'
)

# The RSC payload escapes its JSON, so the key appears as \"previewHtml\".
_PREVIEW_RE = re.compile(r'\\"previewHtml\\":\\"(.*?)\\",\\"', re.DOTALL)
_PREVIEW_FALLBACK_RE = re.compile(r'\\"previewHtml\\":\\"(.*?)\\"\}', re.DOTALL)

_GITHUB_RE = re.compile(r"https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")

_KNOWN_SCANNER_NAMES: tuple[str, ...] = (
    "Gen Agent Trust Hub",
    "Socket",
    "Snyk",
)
"""Scanner labels observed on the directory.

Used *only* to decide whether an audit section was expected on a page
whose badge markup did not parse. Verdicts themselves are recorded under
whatever label the page carries, so a newly added scanner is collected
rather than dropped.
"""


def _decode_rsc_string(raw: str) -> str:
    """Decode a string lifted out of the escaped RSC payload.

    The payload is JSON encoded inside a JavaScript string literal, so
    escapes are doubled. Rather than guess at the nesting, wrap the value
    and let the JSON parser do it; fall back to targeted replacement when
    that fails, since a partial decode is more useful here than none.
    """
    try:
        return json.loads(f'"{raw}"')
    except (ValueError, json.JSONDecodeError):
        return (
            raw.replace("\\\\n", "\n")
            .replace("\\n", "\n")
            .replace("\\u003c", "<")
            .replace("\\u003e", ">")
            .replace("\\u0026", "&")
            .replace('\\\\"', '"')
            .replace('\\"', '"')
        )


def _parse_json_ld(html: str) -> dict[str, object] | None:
    """Return the SoftwareApplication JSON-LD block, if present and valid."""
    for block in _LD_JSON_RE.findall(html):
        try:
            data = json.loads(block)
        except (ValueError, json.JSONDecodeError):
            continue
        if isinstance(data, dict) and data.get("@type") == "SoftwareApplication":
            return data
    return None


def _extract_installs(ld: dict[str, object]) -> int | None:
    """Pull the install counter out of a SoftwareApplication block.

    The count lives in ``interactionStatistic`` as an InteractionCounter
    with an ``InstallAction`` interaction type. It is self-reported
    telemetry and the LeaderboardCoup campaign demonstrably inflated it,
    so it is collected as a claim rather than as a measurement.
    """
    stat = ld.get("interactionStatistic")
    if isinstance(stat, dict):
        stat = [stat]
    if not isinstance(stat, list):
        return None
    for entry in stat:
        if not isinstance(entry, dict):
            continue
        count = entry.get("userInteractionCount")
        if isinstance(count, int):
            return count
        if isinstance(count, str) and count.isdigit():
            return int(count)
    return None


def _extract_audits(html: str) -> tuple[list[AuditVerdict], ParseOutcome]:
    """Extract published scanner verdicts.

    Distinguishing a skill with no audits from a parser that stopped
    working is done by probing for any known scanner label as raw text. If
    a label is present but no badge row parsed, the markup changed and the
    result is PARSE_FAILED. This is a heuristic, and it is the weakest
    link in this module.
    """
    rows = _AUDIT_ROW_RE.findall(html)
    if rows:
        audits = [
            AuditVerdict(
                scanner=name.strip(),
                verdict=verdict.strip(),
                severity_hint=colour.strip() or None,
            )
            for name, colour, verdict in rows
        ]
        return audits, ParseOutcome.OK

    if any(name in html for name in _KNOWN_SCANNER_NAMES):
        logger.warning(
            "Audit section appears present but no badge row parsed; markup has probably changed"
        )
        return [], ParseOutcome.PARSE_FAILED

    return [], ParseOutcome.ABSENT


def _extract_content(html: str) -> tuple[str | None, ParseOutcome]:
    """Extract the rendered skill body preview.

    The directory renders a preview that the site may truncate. It is
    collected as a fingerprint and a triage surface, not as the
    authoritative SKILL.md.
    """
    match = _PREVIEW_RE.search(html) or _PREVIEW_FALLBACK_RE.search(html)
    if not match:
        if "previewHtml" in html:
            logger.warning("previewHtml key present but value did not parse")
            return None, ParseOutcome.PARSE_FAILED
        return None, ParseOutcome.ABSENT

    decoded = _decode_rsc_string(match.group(1))
    if not decoded.strip():
        return None, ParseOutcome.PARSE_FAILED
    return decoded, ParseOutcome.OK


def _extract_source_repo(html: str, ref: SkillsShRef) -> str | None:
    """Best-effort source repository link.

    Prefers a GitHub URL whose owner and repo match the skill's own
    coordinate, since a page carries incidental GitHub links (the site's
    own repo, documentation, badges) that are not the skill's source.
    """
    candidates = set(_GITHUB_RE.findall(html))
    if not candidates:
        return None
    preferred = f"https://github.com/{ref.owner}/{ref.repo}"
    for candidate in candidates:
        if candidate.rstrip("/").lower() == preferred.lower():
            return candidate.rstrip("/")
    return sorted(candidates)[0].rstrip("/")


def parse_skill_page(
    html: str,
    ref: SkillsShRef,
    http_status: int,
    fetched_at: datetime | None = None,
) -> SkillsShRecord:
    """Build a snapshot record from one skill page.

    Never raises on bad markup. A page that cannot be read yields a record
    whose outcome fields say so, because a collector that drops unreadable
    pages produces a snapshot that silently describes only the pages that
    happened to parse.
    """
    ld = _parse_json_ld(html)

    if ld is None:
        metadata_outcome = ParseOutcome.PARSE_FAILED
        name = description = publisher = None
        installs: int | None = None
        installs_outcome = ParseOutcome.PARSE_FAILED
    else:
        metadata_outcome = ParseOutcome.OK
        name = ld.get("name") if isinstance(ld.get("name"), str) else None
        description = ld.get("description") if isinstance(ld.get("description"), str) else None
        pub = ld.get("publisher")
        publisher = (
            pub.get("name") if isinstance(pub, dict) and isinstance(pub.get("name"), str) else None
        )
        installs = _extract_installs(ld)
        installs_outcome = ParseOutcome.OK if installs is not None else ParseOutcome.ABSENT

    audits, audits_outcome = _extract_audits(html)
    content, content_outcome = _extract_content(html)

    content_sha256 = hashlib.sha256(content.encode("utf-8")).hexdigest() if content else None

    return SkillsShRecord(
        url=ref.url,
        owner=ref.owner,
        repo=ref.repo,
        skill=ref.skill,
        fetched_at=fetched_at or datetime.now(UTC),
        http_status=http_status,
        name=name,
        description=description,
        publisher=publisher,
        metadata_outcome=metadata_outcome,
        installs=installs,
        installs_outcome=installs_outcome,
        audits=audits,
        audits_outcome=audits_outcome,
        source_repo=_extract_source_repo(html, ref),
        content_preview=content,
        content_sha256=content_sha256,
        content_outcome=content_outcome,
    )


_SITEMAP_LOC_RE = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>")


def parse_sitemap(xml: str) -> list[str]:
    """Return every ``<loc>`` URL in a sitemap or sitemap index."""
    return _SITEMAP_LOC_RE.findall(xml)


def ref_from_url(url: str) -> SkillsShRef | None:
    """Parse a skill URL into its ``owner/repo/skill`` coordinate.

    Returns ``None`` for URLs that are not three-segment skill pages, which
    is how owner pages and site chrome in the sitemap set are filtered out.
    """
    match = re.match(
        r"^https://www\.skills\.sh/"
        r"([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/?$",
        url,
    )
    if not match:
        return None
    owner, repo, skill = match.groups()
    return SkillsShRef(url=url, owner=owner, repo=repo, skill=skill)
