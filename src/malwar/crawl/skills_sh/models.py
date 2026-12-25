"""Data models for skills.sh collection.

The important design decision in this module is :class:`ParseOutcome`.

A scraper reads markup it does not control. When that markup changes, a
naive parser returns an empty result, and an empty result is
indistinguishable from "this skill genuinely has no audits". A collector
built that way reports the same thing whether it worked or not, which is
worse than no collector: it produces a clean-looking time series out of
nothing but its own breakage.

So every extracted field group carries an explicit outcome, and the
snapshot records it. A run where the audit block stopped parsing is
visible as ``PARSE_FAILED`` rather than as a registry where nobody audits
anything.
"""

from __future__ import annotations

import enum
from datetime import datetime

from pydantic import BaseModel, Field


class ParseOutcome(enum.StrEnum):
    """Why a field group holds the value it holds."""

    OK = "ok"
    """The markup was found and read."""

    ABSENT = "absent"
    """The markup was read and the section genuinely is not present."""

    PARSE_FAILED = "parse_failed"
    """The section was expected but could not be read. Not the same as ABSENT."""


class AuditVerdict(BaseModel):
    """One scanner's published verdict for one skill.

    ``scanner`` is whatever label the page carries, not a normalized enum.
    The set of scanners on skills.sh has changed before and will change
    again, and silently dropping an unrecognized one would hide exactly
    the thing worth noticing.
    """

    scanner: str
    verdict: str
    """The badge text, e.g. "Pass", "Fail". Recorded verbatim, not mapped."""

    severity_hint: str | None = None
    """The badge colour, when present. A weak signal, kept for triage only."""


class SkillsShRef(BaseModel):
    """A skill's identity on skills.sh, as discovered from the sitemap."""

    url: str
    owner: str
    repo: str
    skill: str

    @property
    def coordinate(self) -> str:
        """``owner/repo/skill``, the directory's own addressing scheme."""
        return f"{self.owner}/{self.repo}/{self.skill}"


class SkillsShRecord(BaseModel):
    """One skill as collected at one point in time.

    This is the snapshot row. It deliberately stores the content preview
    and its hash rather than only the hash: a hash alone cannot be
    re-examined when a campaign is disclosed months later, which is the
    situation this whole collector exists to avoid repeating.
    """

    # Identity
    url: str
    owner: str
    repo: str
    skill: str

    # Collection provenance
    fetched_at: datetime
    http_status: int

    # Descriptive metadata, from JSON-LD where available
    name: str | None = None
    description: str | None = None
    publisher: str | None = None
    metadata_outcome: ParseOutcome = ParseOutcome.OK

    # Install counts, the signal the LeaderboardCoup campaign manipulated
    installs: int | None = None
    installs_outcome: ParseOutcome = ParseOutcome.OK

    # Published scanner verdicts
    audits: list[AuditVerdict] = Field(default_factory=list)
    audits_outcome: ParseOutcome = ParseOutcome.OK

    # Where the skill claims to come from
    source_repo: str | None = None

    # Content preview as rendered by the directory. May be truncated by the
    # site; treated as a fingerprint and triage surface, not as the full
    # SKILL.md. The authoritative body lives at source_repo.
    content_preview: str | None = None
    content_sha256: str | None = None
    content_outcome: ParseOutcome = ParseOutcome.OK

    @property
    def coordinate(self) -> str:
        return f"{self.owner}/{self.repo}/{self.skill}"

    def parse_degraded(self) -> bool:
        """True when any field group failed to parse.

        Used by the collector's run summary. A run with a high degraded
        rate is a run whose numbers should not be compared against
        earlier snapshots.
        """
        return ParseOutcome.PARSE_FAILED in (
            self.metadata_outcome,
            self.installs_outcome,
            self.audits_outcome,
            self.content_outcome,
        )
