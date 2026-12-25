"""Collector for the skills.sh agent skill directory.

skills.sh is a cross-agent skill directory. Unlike ClawHub, it exposes no
documented public API for bulk reads, and its ``robots.txt`` disallows
``/api/`` and ``/search`` for every user agent. This package therefore
collects only from paths the site permits: the sitemap set for discovery
and individual skill pages for detail.

The policy constraint is enforced in :mod:`malwar.crawl.skills_sh.robots`
rather than left to the caller's discipline, because a collector that can
be pointed at a disallowed path by a stray argument will eventually be
pointed there.
"""

from malwar.crawl.skills_sh.client import (
    SkillsShClient,
    SkillsShError,
    SkillsShPageError,
    SkillsShPolicyError,
)
from malwar.crawl.skills_sh.models import (
    AuditVerdict,
    ParseOutcome,
    SkillsShRecord,
    SkillsShRef,
)

__all__ = [
    "AuditVerdict",
    "ParseOutcome",
    "SkillsShClient",
    "SkillsShError",
    "SkillsShPageError",
    "SkillsShPolicyError",
    "SkillsShRecord",
    "SkillsShRef",
]
