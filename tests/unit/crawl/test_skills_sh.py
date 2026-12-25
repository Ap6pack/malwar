"""Tests for the skills.sh collector.

The tests that matter most here are not the happy-path parses. They are:

* the robots policy floor, which must hold even when a fetched policy
  says otherwise, and
* the difference between ABSENT and PARSE_FAILED, which is the only thing
  standing between this collector and a snapshot series that looks clean
  because the parser quietly stopped working.
"""

from __future__ import annotations

import json

import httpx
import pytest

from malwar.crawl.skills_sh.client import (
    SkillsShClient,
    SkillsShPolicyError,
)
from malwar.crawl.skills_sh.collector import CollectionSummary
from malwar.crawl.skills_sh.models import ParseOutcome, SkillsShRef
from malwar.crawl.skills_sh.parser import (
    parse_sitemap,
    parse_skill_page,
    ref_from_url,
)
from malwar.crawl.skills_sh.robots import RobotsPolicy

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

REAL_ROBOTS = """User-Agent: *
Allow: /
Disallow: /internal/
Disallow: /debug-security/
Disallow: /search
Disallow: /api/

Sitemap: https://www.skills.sh/sitemap.xml
"""


def _ref(owner: str = "acme", repo: str = "kit", skill: str = "thing") -> SkillsShRef:
    return SkillsShRef(
        url=f"https://www.skills.sh/{owner}/{repo}/{skill}",
        owner=owner,
        repo=repo,
        skill=skill,
    )


def _page(
    *,
    ld: dict | None = None,
    audits: list[tuple[str, str, str]] | None = None,
    preview: str | None = None,
    extra: str = "",
) -> str:
    """Build page markup in the shapes the real site uses."""
    parts = ["<html><head>"]
    if ld is not None:
        parts.append('<script type="application/ld+json">' + json.dumps(ld) + "</script>")
    parts.append("</head><body>")
    for name, colour, verdict in audits or []:
        parts.append(
            '<span class="text-sm font-medium text-foreground truncate">'
            f"{name}</span>"
            f'<span class="text-xs font-mono uppercase px-2 py-1 rounded '
            f'bg-{colour}-500/10 text-{colour}-500">{verdict}</span>'
        )
    if preview is not None:
        parts.append('{\\"previewHtml\\":\\"' + preview + '\\",\\"next\\":1}')
    parts.append(extra)
    parts.append("</body></html>")
    return "".join(parts)


def _software_ld(installs: int | None = 4918550) -> dict:
    ld: dict = {
        "@context": "https://schema.org",
        "@type": "SoftwareApplication",
        "name": "thing",
        "description": "does a thing",
        "publisher": {"@type": "Organization", "name": "acme"},
    }
    if installs is not None:
        ld["interactionStatistic"] = {
            "@type": "InteractionCounter",
            "interactionType": "https://schema.org/InstallAction",
            "userInteractionCount": installs,
        }
    return ld


# ===========================================================================
# robots policy
# ===========================================================================


class TestRobotsPolicy:
    def test_parses_the_sites_real_policy(self):
        policy = RobotsPolicy.parse(REAL_ROBOTS)
        assert "/api/" in policy.disallowed_prefixes
        assert "/search" in policy.disallowed_prefixes

    def test_allows_a_skill_page(self):
        policy = RobotsPolicy.parse(REAL_ROBOTS)
        allowed, _ = policy.is_allowed("https://www.skills.sh/acme/kit/thing")
        assert allowed

    def test_allows_the_sitemap(self):
        policy = RobotsPolicy.parse(REAL_ROBOTS)
        allowed, _ = policy.is_allowed("https://www.skills.sh/sitemap-skills-1.xml")
        assert allowed

    @pytest.mark.parametrize(
        "url",
        [
            "https://www.skills.sh/api/skills",
            "https://www.skills.sh/api/v1/anything?q=1",
            "https://www.skills.sh/search?q=react",
            "https://www.skills.sh/internal/metrics",
            "https://www.skills.sh/debug-security/report",
        ],
    )
    def test_refuses_disallowed_paths(self, url):
        policy = RobotsPolicy.parse(REAL_ROBOTS)
        allowed, reason = policy.is_allowed(url)
        assert not allowed
        assert reason

    def test_floor_holds_even_when_policy_is_permissive(self):
        # A fetched policy that allows everything must not grant us /api/.
        # This is the captive-portal / error-page-served-as-200 case.
        policy = RobotsPolicy.parse("User-agent: *\nAllow: /\n")
        allowed, reason = policy.is_allowed("https://www.skills.sh/api/skills")
        assert not allowed
        assert "floor" in reason

    def test_floor_is_not_overridable_by_a_longer_allow(self):
        policy = RobotsPolicy.parse("User-agent: *\nDisallow: /api/\nAllow: /api/public/data\n")
        allowed, _ = policy.is_allowed("https://www.skills.sh/api/public/data")
        assert not allowed

    def test_longest_match_wins_for_non_floor_rules(self):
        policy = RobotsPolicy.parse("User-agent: *\nDisallow: /docs/\nAllow: /docs/public/\n")
        allowed, _ = policy.is_allowed("https://www.skills.sh/docs/public/page")
        assert allowed
        blocked, _ = policy.is_allowed("https://www.skills.sh/docs/private/page")
        assert not blocked

    def test_rules_for_other_agents_are_not_ours(self):
        policy = RobotsPolicy.parse("User-agent: GPTBot\nDisallow: /\n\nUser-agent: *\nAllow: /\n")
        allowed, _ = policy.is_allowed("https://www.skills.sh/acme/kit/thing")
        assert allowed

    def test_empty_policy_is_unparseable_not_permissive(self):
        with pytest.raises(ValueError):
            RobotsPolicy.parse("")

    def test_document_without_user_agent_is_unparseable(self):
        # An HTML error page served with HTTP 200 must not read as
        # "no restrictions".
        with pytest.raises(ValueError):
            RobotsPolicy.parse("<html><body>Not found</body></html>")


# ===========================================================================
# client policy enforcement
# ===========================================================================


class TestClientPolicyEnforcement:
    @pytest.mark.asyncio
    async def test_refuses_disallowed_url_before_requesting_it(self):
        requested: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            requested.append(str(request.url))
            if request.url.path == "/robots.txt":
                return httpx.Response(200, text=REAL_ROBOTS)
            return httpx.Response(200, text="should never be reached")

        transport = httpx.MockTransport(handler)
        async with httpx.AsyncClient(transport=transport) as http:
            client = SkillsShClient(min_interval=0.0, client=http)
            with pytest.raises(SkillsShPolicyError):
                await client.get("https://www.skills.sh/api/skills")

        assert not any("/api/" in u for u in requested)

    @pytest.mark.asyncio
    async def test_fails_closed_when_robots_cannot_be_fetched(self):
        def handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("no route", request=request)

        transport = httpx.MockTransport(handler)
        async with httpx.AsyncClient(transport=transport) as http:
            client = SkillsShClient(min_interval=0.0, client=http)
            with pytest.raises(SkillsShPolicyError):
                await client.get("https://www.skills.sh/acme/kit/thing")

    @pytest.mark.asyncio
    async def test_fails_closed_when_robots_returns_an_error_status(self):
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(503, text="unavailable")

        transport = httpx.MockTransport(handler)
        async with httpx.AsyncClient(transport=transport) as http:
            client = SkillsShClient(min_interval=0.0, client=http)
            with pytest.raises(SkillsShPolicyError):
                await client.get("https://www.skills.sh/acme/kit/thing")

    @pytest.mark.asyncio
    async def test_allowed_page_is_fetched(self):
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/robots.txt":
                return httpx.Response(200, text=REAL_ROBOTS)
            return httpx.Response(200, text=_page(ld=_software_ld()))

        transport = httpx.MockTransport(handler)
        async with httpx.AsyncClient(transport=transport) as http:
            client = SkillsShClient(min_interval=0.0, client=http)
            record = await client.fetch_skill(_ref())

        assert record.http_status == 200
        assert record.installs == 4918550

    @pytest.mark.asyncio
    async def test_404_is_recorded_not_raised(self):
        # A skill delisted between discovery and collection is a signal,
        # not an error. Every LeaderboardCoup skill ended up here.
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/robots.txt":
                return httpx.Response(200, text=REAL_ROBOTS)
            return httpx.Response(404, text="<html>Not found</html>")

        transport = httpx.MockTransport(handler)
        async with httpx.AsyncClient(transport=transport) as http:
            client = SkillsShClient(min_interval=0.0, client=http)
            record = await client.fetch_skill(_ref())

        assert record.http_status == 404


# ===========================================================================
# parsing
# ===========================================================================


class TestSkillPageParsing:
    def test_extracts_metadata_and_installs(self):
        record = parse_skill_page(_page(ld=_software_ld(1234)), _ref(), 200)
        assert record.name == "thing"
        assert record.publisher == "acme"
        assert record.installs == 1234
        assert record.installs_outcome is ParseOutcome.OK

    def test_extracts_audit_verdicts_verbatim(self):
        record = parse_skill_page(
            _page(
                ld=_software_ld(),
                audits=[
                    ("Gen Agent Trust Hub", "green", "Pass"),
                    ("Socket", "green", "Pass"),
                    ("Snyk", "red", "Fail"),
                ],
            ),
            _ref(),
            200,
        )
        assert [(a.scanner, a.verdict) for a in record.audits] == [
            ("Gen Agent Trust Hub", "Pass"),
            ("Socket", "Pass"),
            ("Snyk", "Fail"),
        ]
        assert record.audits_outcome is ParseOutcome.OK

    def test_collects_an_unrecognized_scanner_rather_than_dropping_it(self):
        # The set of scanners on the directory has changed before. A new
        # one appearing is exactly the thing worth noticing, so it must
        # not be filtered out by a hardcoded allowlist.
        record = parse_skill_page(
            _page(ld=_software_ld(), audits=[("BrandNewScanner", "amber", "Review")]),
            _ref(),
            200,
        )
        assert record.audits[0].scanner == "BrandNewScanner"
        assert record.audits[0].verdict == "Review"

    def test_missing_audit_section_is_absent_not_failed(self):
        record = parse_skill_page(_page(ld=_software_ld()), _ref(), 200)
        assert record.audits == []
        assert record.audits_outcome is ParseOutcome.ABSENT
        assert not record.parse_degraded()

    def test_changed_audit_markup_is_failed_not_absent(self):
        # The scanner name is on the page but the badge shape changed. If
        # this reported ABSENT, a parser regression would masquerade as a
        # registry where nothing is audited.
        broken = _page(ld=_software_ld()) + "<div>Snyk</div><div>Pass</div>"
        record = parse_skill_page(broken, _ref(), 200)
        assert record.audits == []
        assert record.audits_outcome is ParseOutcome.PARSE_FAILED
        assert record.parse_degraded()

    def test_missing_json_ld_marks_metadata_failed(self):
        record = parse_skill_page(_page(ld=None), _ref(), 200)
        assert record.metadata_outcome is ParseOutcome.PARSE_FAILED
        assert record.parse_degraded()

    def test_json_ld_without_install_counter_is_absent(self):
        record = parse_skill_page(_page(ld=_software_ld(installs=None)), _ref(), 200)
        assert record.installs is None
        assert record.installs_outcome is ParseOutcome.ABSENT
        assert record.metadata_outcome is ParseOutcome.OK

    def test_extracts_and_hashes_content_preview(self):
        record = parse_skill_page(
            _page(ld=_software_ld(), preview="\\u003ch1\\u003eHi\\u003c/h1\\u003e"),
            _ref(),
            200,
        )
        assert record.content_preview is not None
        assert "<h1>" in record.content_preview
        assert record.content_sha256
        assert record.content_outcome is ParseOutcome.OK

    def test_identical_content_hashes_identically(self):
        # The basis of any future near-duplicate or campaign clustering.
        page = _page(ld=_software_ld(), preview="\\u003cp\\u003esame\\u003c/p\\u003e")
        a = parse_skill_page(page, _ref(skill="one"), 200)
        b = parse_skill_page(page, _ref(skill="two"), 200)
        assert a.content_sha256 == b.content_sha256

    def test_prefers_source_repo_matching_the_coordinate(self):
        extra = (
            "https://github.com/vercel/next.js "
            "https://github.com/acme/kit "
            "https://github.com/some/other"
        )
        record = parse_skill_page(_page(ld=_software_ld(), extra=extra), _ref("acme", "kit"), 200)
        assert record.source_repo == "https://github.com/acme/kit"


class TestRefParsing:
    def test_parses_a_skill_url(self):
        ref = ref_from_url("https://www.skills.sh/acme/kit/thing")
        assert ref is not None
        assert ref.coordinate == "acme/kit/thing"

    @pytest.mark.parametrize(
        "url",
        [
            "https://www.skills.sh/acme",
            "https://www.skills.sh/acme/kit",
            "https://www.skills.sh/",
            "https://www.skills.sh/acme/kit/thing/extra",
            "https://evil.example.com/acme/kit/thing",
        ],
    )
    def test_rejects_non_skill_urls(self, url):
        assert ref_from_url(url) is None

    def test_sitemap_locs_are_extracted(self):
        xml = (
            "<urlset><url><loc>https://www.skills.sh/a/b/c</loc></url>"
            "<url><loc>https://www.skills.sh/d/e/f</loc></url></urlset>"
        )
        assert parse_sitemap(xml) == [
            "https://www.skills.sh/a/b/c",
            "https://www.skills.sh/d/e/f",
        ]


# ===========================================================================
# run summary honesty
# ===========================================================================


class TestCollectionSummary:
    def test_empty_run_is_not_usable(self):
        summary = CollectionSummary(discovered=20000, attempted=20000, collected=0)
        assert not summary.usable
        assert "NO RECORDS COLLECTED" in summary.render()

    def test_mostly_degraded_run_is_not_usable(self):
        summary = CollectionSummary(collected=100, degraded=40)
        assert not summary.usable
        assert "WARNING" in summary.render()

    def test_clean_run_is_usable(self):
        summary = CollectionSummary(collected=100, degraded=1)
        assert summary.usable
        assert "Run usable" in summary.render()

    def test_boundary_at_twenty_percent_degraded(self):
        assert not CollectionSummary(collected=100, degraded=20).usable
        assert CollectionSummary(collected=100, degraded=19).usable

    def test_deadline_stop_is_reported(self):
        summary = CollectionSummary(discovered=20000, collected=500, stopped_on_deadline=True)
        rendered = summary.render()
        assert "Stopped on time budget" in rendered
        assert "19500" in rendered


# ===========================================================================
# collection driver: resume and time budget
# ===========================================================================


class _FakeClient:
    """Stands in for SkillsShClient inside the collector.

    Records which URLs were requested so the resume test can assert that
    already-collected skills were not re-fetched.
    """

    requested: list[str] = []

    def __init__(self, *args, **kwargs):
        self._refs = [
            SkillsShRef(
                url=f"https://www.skills.sh/acme/kit/skill{i}",
                owner="acme",
                repo="kit",
                skill=f"skill{i}",
            )
            for i in range(6)
        ]

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc_info):
        return None

    async def load_policy(self):
        return RobotsPolicy.parse(REAL_ROBOTS)

    async def discover_skills(self):
        return list(self._refs)

    async def fetch_skill(self, ref):
        type(self).requested.append(ref.url)
        return parse_skill_page(_page(ld=_software_ld(7)), ref, 200)


@pytest.fixture
def fake_client(monkeypatch):
    _FakeClient.requested = []
    monkeypatch.setattr("malwar.crawl.skills_sh.collector.SkillsShClient", _FakeClient)
    return _FakeClient


class TestCollectionDriver:
    @pytest.mark.asyncio
    async def test_collects_and_writes_records(self, fake_client, tmp_path):
        from malwar.crawl.skills_sh.collector import collect, load_snapshot

        out = tmp_path / "snap.jsonl"
        summary = await collect(out, min_interval=0.0, progress_every=0)

        assert summary.discovered == 6
        assert summary.collected == 6
        assert len(load_snapshot(out)) == 6

    @pytest.mark.asyncio
    async def test_resume_skips_already_collected(self, fake_client, tmp_path):
        from malwar.crawl.skills_sh.collector import collect

        out = tmp_path / "snap.jsonl"
        await collect(out, limit=2, min_interval=0.0, progress_every=0)
        assert len(fake_client.requested) == 2

        fake_client.requested = []
        second = await collect(out, min_interval=0.0, progress_every=0)

        assert second.skipped_existing == 2
        assert second.collected == 4
        # The first two must not have been fetched again.
        assert not any(u.endswith("skill0") for u in fake_client.requested)

    @pytest.mark.asyncio
    async def test_gzip_round_trip(self, fake_client, tmp_path):
        from malwar.crawl.skills_sh.collector import collect, load_snapshot

        out = tmp_path / "snap.jsonl.gz"
        await collect(out, min_interval=0.0, progress_every=0)
        assert len(load_snapshot(out)) == 6

    @pytest.mark.asyncio
    async def test_time_budget_stops_cleanly_and_keeps_data(self, fake_client, tmp_path):
        from malwar.crawl.skills_sh.collector import collect, load_snapshot

        out = tmp_path / "snap.jsonl"
        # A zero budget expires before the first record, so the run stops
        # immediately rather than being killed part-way through a write.
        summary = await collect(out, min_interval=0.0, progress_every=0, max_seconds=0.0)

        assert summary.stopped_on_deadline
        assert summary.collected == 0
        # Nothing half-written: the file may not exist at all, but if it
        # does it must be empty rather than hold a truncated record.
        if out.exists():
            assert load_snapshot(out) == []

    @pytest.mark.asyncio
    async def test_time_budget_keeps_what_it_collected(self, fake_client, tmp_path, monkeypatch):
        from malwar.crawl.skills_sh import collector as collector_mod

        # Drive the clock so the budget expires after three records rather
        # than relying on wall-clock timing, which would be flaky.
        ticks = iter([0.0] + [float(i) for i in range(1, 40)])
        monkeypatch.setattr(collector_mod.time, "monotonic", lambda: next(ticks))

        out = tmp_path / "snap.jsonl"
        summary = await collector_mod.collect(
            out, min_interval=0.0, progress_every=0, max_seconds=3.0
        )

        assert summary.stopped_on_deadline
        assert 0 < summary.collected < 6
        assert len(collector_mod.load_snapshot(out)) == summary.collected
