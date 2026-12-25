"""HTTP client for the skills.sh directory.

Collection policy, in one place:

* Discovery comes from the sitemap set, which the site publishes for
  automated consumption.
* Detail comes from individual skill pages, which ``robots.txt`` allows.
* ``/api/`` and ``/search`` are never requested. The guard is in
  :meth:`SkillsShClient.get` so that no call path can skip it.
* Requests are serialized through a minimum interval. The default is
  deliberately slow. This collector's value comes from running every day
  for a long time, which is incompatible with being rate limited or
  blocked.
"""

from __future__ import annotations

import asyncio
import logging
import time

import httpx

from malwar import __version__
from malwar.crawl.skills_sh.models import SkillsShRecord, SkillsShRef
from malwar.crawl.skills_sh.parser import (
    parse_sitemap,
    parse_skill_page,
    ref_from_url,
)
from malwar.crawl.skills_sh.robots import ROBOTS_URL, RobotsPolicy

logger = logging.getLogger(__name__)

BASE_URL = "https://www.skills.sh"
SITEMAP_INDEX_URL = f"{BASE_URL}/sitemap.xml"

_USER_AGENT = f"malwar/{__version__} (+security research skill scanner)"
"""Identifies the client without naming a person.

Deliberately carries no email address or operator identity. If the site
asks automated clients to identify a contact, that is a decision for the
operator to make explicitly, not something a library should bake in.
"""

_DEFAULT_MIN_INTERVAL = 1.0
_DEFAULT_TIMEOUT = 20.0
_DEFAULT_MAX_RETRIES = 3


class SkillsShError(Exception):
    """Base error for skills.sh collection."""


class SkillsShPolicyError(SkillsShError):
    """A request was refused by robots policy, or policy could not be read.

    Raised rather than logged, because silently skipping a policy-refused
    URL makes a collector that quietly collects less than its summary
    claims.
    """


class SkillsShPageError(SkillsShError):
    """A page could not be fetched after retries."""

    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class SkillsShClient:
    """Reads the skills.sh directory within its published policy.

    Use as an async context manager so the underlying connection pool is
    closed::

        async with SkillsShClient() as client:
            await client.load_policy()
            refs = await client.discover_skills()
    """

    def __init__(
        self,
        *,
        min_interval: float = _DEFAULT_MIN_INTERVAL,
        timeout: float = _DEFAULT_TIMEOUT,
        max_retries: int = _DEFAULT_MAX_RETRIES,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self._min_interval = max(0.0, min_interval)
        self._timeout = timeout
        self._max_retries = max(1, max_retries)
        self._external_client = client
        self._client: httpx.AsyncClient | None = client
        self._policy: RobotsPolicy | None = None
        self._last_request_at = 0.0
        self._lock = asyncio.Lock()

    async def __aenter__(self) -> SkillsShClient:
        return self

    async def __aexit__(self, *exc_info: object) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        if self._client is not None and self._external_client is None:
            await self._client.aclose()
            self._client = None

    def _ensure_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                timeout=self._timeout,
                headers={"User-Agent": _USER_AGENT},
                follow_redirects=True,
            )
        return self._client

    async def _throttle(self) -> None:
        """Hold requests to at most one per ``min_interval`` seconds."""
        async with self._lock:
            elapsed = time.monotonic() - self._last_request_at
            wait = self._min_interval - elapsed
            if wait > 0:
                await asyncio.sleep(wait)
            self._last_request_at = time.monotonic()

    async def load_policy(self) -> RobotsPolicy:
        """Fetch and parse robots.txt. Must succeed before any collection.

        Raises
        ------
        SkillsShPolicyError
            If the policy cannot be fetched or parsed. Failing closed is
            intentional: an unreadable policy is not permission.
        """
        if self._policy is not None:
            return self._policy

        client = self._ensure_client()
        await self._throttle()
        try:
            resp = await client.get(ROBOTS_URL)
        except httpx.HTTPError as exc:
            raise SkillsShPolicyError(
                f"Could not fetch robots.txt, refusing to collect: {exc}"
            ) from exc

        if resp.status_code != 200:
            raise SkillsShPolicyError(
                f"robots.txt returned HTTP {resp.status_code}, refusing to collect"
            )

        try:
            self._policy = RobotsPolicy.parse(resp.text)
        except ValueError as exc:
            raise SkillsShPolicyError(
                f"Could not parse robots.txt, refusing to collect: {exc}"
            ) from exc

        logger.info(
            "robots.txt loaded; disallowed prefixes: %s",
            ", ".join(self._policy.disallowed_prefixes),
        )
        return self._policy

    async def get(self, url: str) -> httpx.Response:
        """Fetch a URL, enforcing policy and throttling.

        Every network read in this module goes through here.
        """
        policy = await self.load_policy()
        allowed, reason = policy.is_allowed(url)
        if not allowed:
            raise SkillsShPolicyError(f"Refusing to fetch {url}: {reason}")

        client = self._ensure_client()
        last_exc: Exception | None = None

        for attempt in range(self._max_retries):
            await self._throttle()
            try:
                resp = await client.get(url)
            except httpx.HTTPError as exc:
                last_exc = exc
                logger.debug("Fetch error for %s (attempt %d): %s", url, attempt + 1, exc)
            else:
                # 429 and 5xx are worth retrying with backoff; a 404 is an
                # answer, not a failure, and is handed back to the caller.
                if resp.status_code == 429 or resp.status_code >= 500:
                    last_exc = SkillsShPageError(
                        f"HTTP {resp.status_code} for {url}", resp.status_code
                    )
                    logger.debug(
                        "Retryable status %d for %s (attempt %d)",
                        resp.status_code,
                        url,
                        attempt + 1,
                    )
                else:
                    return resp

            if attempt < self._max_retries - 1:
                await asyncio.sleep(2.0 * (2**attempt))

        raise SkillsShPageError(
            f"Failed to fetch {url} after {self._max_retries} attempts: {last_exc}"
        )

    async def discover_skills(self) -> list[SkillsShRef]:
        """Enumerate skill coordinates from the published sitemap set.

        Returns only three-segment skill URLs. Owner pages and site chrome
        present in the sitemap set are filtered out.

        Note that the per-file sitemaps appear to be capped, so this
        reflects what the directory publishes for indexing rather than a
        guaranteed complete census.
        """
        index_resp = await self.get(SITEMAP_INDEX_URL)
        sitemap_urls = parse_sitemap(index_resp.text)
        logger.info("Sitemap index lists %d sitemaps", len(sitemap_urls))

        refs: dict[str, SkillsShRef] = {}
        for sitemap_url in sitemap_urls:
            try:
                resp = await self.get(sitemap_url)
            except SkillsShError as exc:
                logger.warning("Skipping sitemap %s: %s", sitemap_url, exc)
                continue
            locs = parse_sitemap(resp.text)
            found = 0
            for loc in locs:
                ref = ref_from_url(loc)
                if ref is not None:
                    refs[ref.url] = ref
                    found += 1
            logger.info(
                "Sitemap %s: %d urls, %d skill refs",
                sitemap_url.rsplit("/", 1)[-1],
                len(locs),
                found,
            )

        logger.info("Discovered %d distinct skill refs", len(refs))
        return sorted(refs.values(), key=lambda r: r.url)

    async def fetch_skill(self, ref: SkillsShRef) -> SkillsShRecord:
        """Fetch and parse one skill page.

        A 404 yields a record with that status rather than an exception, so
        that a skill delisted between discovery and collection is recorded
        as delisted. That transition is itself a signal: it is what
        happened to every skill in the LeaderboardCoup campaign.
        """
        resp = await self.get(ref.url)
        return parse_skill_page(resp.text, ref, http_status=resp.status_code)
