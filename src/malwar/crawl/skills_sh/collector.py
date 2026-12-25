"""Snapshot collection driver for skills.sh.

The point of this collector is continuity, not any single run. Campaign
disclosures in this ecosystem are followed by takedowns within days: by
the time LeaderboardCoup was published on 21 December 2026, roughly a
quarter of the implicated repositories were already gone, and four days
later every implicated host returned HTTP 451 and nothing was recoverable
from any archive. A scanner that goes looking after a disclosure finds
nothing. A collector that was already running holds the evidence.

So the design priorities here are, in order: do not get blocked, do not
lose partial progress, and never report a number that a broken run could
have produced.
"""

from __future__ import annotations

import gzip
import json
import logging
import time
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from malwar.crawl.skills_sh.client import (
    SkillsShClient,
    SkillsShError,
    SkillsShPolicyError,
)
from malwar.crawl.skills_sh.models import ParseOutcome, SkillsShRecord, SkillsShRef

logger = logging.getLogger(__name__)


@dataclass
class CollectionSummary:
    """What one run actually did.

    Separates "we looked and there was nothing" from "we could not look",
    because collapsing those two is how a scraper reports a healthy
    registry while being comprehensively broken.
    """

    discovered: int = 0
    attempted: int = 0
    collected: int = 0
    skipped_existing: int = 0
    fetch_failed: int = 0
    policy_refused: int = 0
    degraded: int = 0
    not_found: int = 0
    audit_verdicts: Counter[str] = field(default_factory=Counter)
    started_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    finished_at: datetime | None = None
    stopped_on_deadline: bool = False
    """True when a time budget cut the run short.

    A partial run is still a usable run; it is only misleading if the
    partiality is invisible. Hence the flag and the summary line.
    """

    @property
    def usable(self) -> bool:
        """Whether this run produced data worth comparing to other runs.

        A run that collected nothing, or whose records were mostly
        degraded, is reported as unusable rather than folded into a trend.
        """
        if self.collected == 0:
            return False
        return (self.degraded / self.collected) < 0.2

    def render(self) -> str:
        lines = [
            "",
            "=" * 68,
            "skills.sh collection summary",
            "=" * 68,
            f"  discovered        {self.discovered}",
            f"  attempted         {self.attempted}",
            f"  collected         {self.collected}",
            f"  skipped (already) {self.skipped_existing}",
            f"  not found (404)   {self.not_found}",
            f"  fetch failed      {self.fetch_failed}",
            f"  policy refused    {self.policy_refused}",
            f"  degraded parse    {self.degraded}",
        ]
        if self.audit_verdicts:
            lines.append("")
            lines.append("  published audit verdicts seen:")
            for key, count in sorted(self.audit_verdicts.items()):
                lines.append(f"    {key:<42} {count}")

        lines.append("")
        if self.collected == 0:
            lines.append("  NO RECORDS COLLECTED.")
            lines.append("  This says nothing about the registry. It says this run")
            lines.append("  did not work. Not a result; do not chart it.")
        elif not self.usable:
            pct = 100.0 * self.degraded / self.collected
            lines.append(f"  WARNING: {pct:.1f}% of records failed to parse cleanly.")
            lines.append("  The page markup has probably changed. Fix the parser")
            lines.append("  before comparing this snapshot with earlier ones.")
        else:
            lines.append("  Run usable.")

        if self.stopped_on_deadline:
            remaining = self.discovered - self.skipped_existing - self.collected
            lines.append(
                f"  Stopped on time budget. Roughly {max(0, remaining)} skills "
                "remain for the next run."
            )
        lines.append("=" * 68)
        return "\n".join(lines)


def _load_existing_urls(path: Path) -> set[str]:
    """URLs already present in a snapshot file, for resumption.

    A truncated final line (the usual result of an interrupted run) is
    skipped rather than treated as corruption of the whole file.
    """
    if not path.exists():
        return set()

    urls: set[str] = set()
    opener = gzip.open if path.suffix == ".gz" else open
    try:
        with opener(path, "rt", encoding="utf-8") as handle:  # type: ignore[operator]
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    urls.add(json.loads(line)["url"])
                except (ValueError, KeyError):
                    continue
    except (OSError, EOFError) as exc:
        logger.warning("Could not fully read %s for resumption: %s", path, exc)
    return urls


async def collect(
    output_path: str | Path,
    *,
    limit: int | None = None,
    min_interval: float = 1.0,
    resume: bool = True,
    progress_every: int = 100,
    max_seconds: float | None = None,
) -> CollectionSummary:
    """Collect a snapshot of the skills.sh directory.

    Parameters
    ----------
    output_path:
        Destination JSONL file. A ``.gz`` suffix enables compression.
    limit:
        Collect at most this many skills. Useful for a smoke run; omit for
        a full snapshot.
    min_interval:
        Minimum seconds between requests. The default is slow on purpose.
    resume:
        Skip URLs already present in ``output_path``.
    progress_every:
        Log a progress line every N collected records.
    max_seconds:
        Stop collecting after roughly this long and return what was
        gathered. A polite crawl of the whole directory takes longer than
        a CI job is allowed to run, so a scheduled collector needs to stop
        cleanly and resume next time rather than be killed mid-write.

    Records are appended as they are fetched, so an interrupted run leaves
    usable partial data that the next run resumes from.
    """
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    summary = CollectionSummary()
    already = _load_existing_urls(path) if resume else set()
    if already:
        logger.info("Resuming: %d records already in %s", len(already), path)

    opener = gzip.open if path.suffix == ".gz" else open

    async with SkillsShClient(min_interval=min_interval) as client:
        # Policy first. If this raises, nothing is collected, which is the
        # intended behaviour.
        await client.load_policy()

        refs: list[SkillsShRef] = await client.discover_skills()
        summary.discovered = len(refs)

        pending = [r for r in refs if r.url not in already]
        summary.skipped_existing = len(refs) - len(pending)
        if limit is not None:
            pending = pending[:limit]

        logger.info("Collecting %d skills", len(pending))

        deadline = time.monotonic() + max_seconds if max_seconds is not None else None

        with opener(path, "at", encoding="utf-8") as handle:  # type: ignore[operator]
            for ref in pending:
                if deadline is not None and time.monotonic() >= deadline:
                    summary.stopped_on_deadline = True
                    logger.info(
                        "Time budget reached after %d records; remaining %d "
                        "will be picked up by the next run",
                        summary.collected,
                        len(pending) - summary.attempted,
                    )
                    break

                summary.attempted += 1
                try:
                    record = await client.fetch_skill(ref)
                except SkillsShPolicyError as exc:
                    summary.policy_refused += 1
                    logger.warning("Policy refusal for %s: %s", ref.coordinate, exc)
                    continue
                except SkillsShError as exc:
                    summary.fetch_failed += 1
                    logger.warning("Fetch failed for %s: %s", ref.coordinate, exc)
                    continue

                if record.http_status == 404:
                    summary.not_found += 1

                if record.parse_degraded():
                    summary.degraded += 1

                for audit in record.audits:
                    summary.audit_verdicts[f"{audit.scanner}={audit.verdict}"] += 1

                handle.write(record.model_dump_json() + "\n")
                summary.collected += 1

                if progress_every and summary.collected % progress_every == 0:
                    handle.flush()
                    logger.info(
                        "Progress: %d/%d collected (%d degraded, %d failed)",
                        summary.collected,
                        len(pending),
                        summary.degraded,
                        summary.fetch_failed,
                    )

    summary.finished_at = datetime.now(UTC)
    return summary


def load_snapshot(path: str | Path) -> list[SkillsShRecord]:
    """Read a snapshot file back into records.

    Malformed lines are skipped with a warning rather than aborting the
    load, since a snapshot interrupted mid-write is still worth reading.
    """
    p = Path(path)
    opener = gzip.open if p.suffix == ".gz" else open
    records: list[SkillsShRecord] = []
    skipped = 0

    with opener(p, "rt", encoding="utf-8") as handle:  # type: ignore[operator]
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                records.append(SkillsShRecord.model_validate_json(line))
            except ValueError:
                skipped += 1

    if skipped:
        logger.warning("Skipped %d malformed lines in %s", skipped, p)
    return records


__all__ = [
    "CollectionSummary",
    "ParseOutcome",
    "collect",
    "load_snapshot",
]
