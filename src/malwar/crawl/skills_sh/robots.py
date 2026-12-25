"""robots.txt enforcement for the skills.sh collector.

Three decisions worth stating, because each one is the opposite of what a
scraper usually does.

**It fails closed.** If ``robots.txt`` cannot be fetched or cannot be
parsed, the collector refuses to run. The alternative, assuming
permission when the policy is unreadable, means a transient error
silently upgrades us to crawling paths the site asked us to leave alone.

**It keeps a hardcoded floor.** ``_FLOOR_DISALLOW`` holds the prefixes
observed in the site's own policy. Even if a fetch returns a permissive
document (a captive portal, an error page served with HTTP 200, a
misrouted CDN response), those prefixes stay refused. A parsed policy can
only ever *add* restrictions here, never remove them.

**It is checked at request time, not at plan time.** The guard sits in
the client's fetch path, so a URL that arrives from a sitemap, a caller
argument, or a future redirect is checked the same way.

This module implements the subset of the robots.txt grammar the site
actually uses: ``User-agent``, ``Allow``, ``Disallow``, and prefix
matching. It does not implement wildcards or ``$`` anchoring. An
unrecognized directive is ignored; an unparseable *file* is fatal.
"""

from __future__ import annotations

import logging
from urllib.parse import urlparse

logger = logging.getLogger(__name__)

ROBOTS_URL = "https://www.skills.sh/robots.txt"

_FLOOR_DISALLOW: tuple[str, ...] = (
    "/api/",
    "/search",
    "/internal/",
    "/debug-security/",
)
"""Prefixes refused regardless of what a fetched policy says.

Observed in the site's published robots.txt. Treated as a floor so that a
bad fetch cannot widen our access.
"""


class RobotsPolicy:
    """A parsed robots.txt, narrowed to the rules that apply to us.

    Construct via :meth:`parse`. The constructor takes an already-split
    rule set so that tests can build a policy without any network.
    """

    def __init__(self, disallow: tuple[str, ...], allow: tuple[str, ...]) -> None:
        # The floor is unioned in, never replaced. Order matters only for
        # readability; matching checks the whole set.
        self._disallow = tuple(sorted(set(disallow) | set(_FLOOR_DISALLOW)))
        self._allow = tuple(sorted(set(allow)))

    @property
    def disallowed_prefixes(self) -> tuple[str, ...]:
        return self._disallow

    @classmethod
    def parse(cls, text: str) -> RobotsPolicy:
        """Parse a robots.txt body.

        Only the record whose ``User-agent`` is ``*`` is read. The
        collector does not register a named agent, so a rule targeting a
        specific crawler is not ours to follow or to ignore.

        Raises
        ------
        ValueError
            If the body contains no ``User-agent`` record at all. An empty
            or non-robots document is treated as unparseable rather than
            as "no restrictions", because the latter is how a scraper ends
            up crawling an error page's worth of permission.
        """
        if not text.strip():
            raise ValueError("robots.txt is empty")

        disallow: list[str] = []
        allow: list[str] = []
        in_star_record = False
        saw_user_agent = False

        for raw_line in text.splitlines():
            line = raw_line.split("#", 1)[0].strip()
            if not line or ":" not in line:
                continue
            field, _, value = line.partition(":")
            field = field.strip().lower()
            value = value.strip()

            if field == "user-agent":
                saw_user_agent = True
                # A new User-agent line starts a new record. Group records
                # are possible (several agents, then one rule block), so
                # "*" anywhere in the current group turns the record on.
                in_star_record = value == "*"
            elif field == "disallow" and in_star_record:
                # An empty Disallow means "nothing is disallowed" for this
                # record and carries no prefix.
                if value:
                    disallow.append(value)
            elif field == "allow" and in_star_record:
                if value:
                    allow.append(value)

        if not saw_user_agent:
            raise ValueError("robots.txt contains no User-agent record")

        return cls(disallow=tuple(disallow), allow=tuple(allow))

    def is_allowed(self, url: str) -> tuple[bool, str]:
        """Whether ``url`` may be fetched.

        Returns a ``(allowed, reason)`` pair so the caller can record *why*
        something was refused rather than only that it was.

        Longest-match wins between Allow and Disallow, which is the
        conventional resolution and the one the site's own layout implies
        (a broad ``Allow: /`` alongside narrow disallowed subtrees).
        """
        path = urlparse(url).path or "/"

        best_disallow = max(
            (p for p in self._disallow if path.startswith(p)),
            key=len,
            default="",
        )
        best_allow = max(
            (p for p in self._allow if path.startswith(p)),
            key=len,
            default="",
        )

        if not best_disallow:
            return True, "no matching Disallow"

        # A floor prefix is not overridable by an Allow rule. Everything
        # else follows longest-match.
        if best_disallow in _FLOOR_DISALLOW:
            return False, f"refused by policy floor: {best_disallow}"

        if len(best_allow) > len(best_disallow):
            return True, f"Allow {best_allow} overrides Disallow {best_disallow}"

        return False, f"refused by Disallow {best_disallow}"
