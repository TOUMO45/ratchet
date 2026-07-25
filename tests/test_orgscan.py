"""Tests for org mode (CHECKLIST POINT 9).

Network-free and deterministic: the GitHub client is exercised against a
stub opener, and the per-repository pipeline against throwaway git repos in
tmp_path — never the frozen fixture, and never a real clone. The "run it
against a real organisation" requirement is verified separately (see
STATE.md), for the same reason test_extract.py keeps real repos out of the
suite: it depends on network access and on external repo state.
"""

from __future__ import annotations

import datetime as dt
import io
import json
import subprocess
import sys
import urllib.error
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from ratchet import github_api  # noqa: E402
from ratchet.findings import Cause, Finding  # noqa: E402
from ratchet.github_api import GitHubError, RepoInfo, parse_org_url  # noqa: E402
from ratchet.orgscan import (  # noqa: E402
    RepoScan,
    _skip_reason,
    build_leads,
    cause_line,
    rank_score,
    recency_weight,
    render_table,
    repo_activity,
    scan_repository,
)

NOW = dt.datetime(2026, 7, 25, tzinfo=dt.timezone.utc)


# --- URL parsing --------------------------------------------------------


@pytest.mark.parametrize(
    "raw",
    [
        "acme",
        "github.com/acme",
        "https://github.com/acme",
        "https://github.com/acme/",
        "https://www.github.com/orgs/acme/repositories",
        "https://api.github.com/orgs/acme",
        "https://github.com/acme/some-repo",
    ],
)
def test_parse_org_url_accepts_the_shapes_a_human_pastes(raw):
    assert parse_org_url(raw) == "acme"


@pytest.mark.parametrize("raw", ["", "   ", "https://github.com/", "https://github.com/orgs/"])
def test_parse_org_url_rejects_empty(raw):
    with pytest.raises(ValueError):
        parse_org_url(raw)


def test_parse_org_url_rejects_an_implausible_login():
    with pytest.raises(ValueError):
        parse_org_url("https://github.com/not a login")


# --- single-repo targets ------------------------------------------------


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("acme", ("acme", None)),
        ("https://github.com/acme", ("acme", None)),
        ("https://github.com/orgs/acme/repositories", ("acme", None)),
        ("acme/starter", ("acme", "starter")),
        ("https://github.com/acme/starter.git", ("acme", "starter")),
        ("https://api.github.com/repos/acme/starter", ("acme", "starter")),
        ("https://github.com/acme/starter/tree/main", ("acme", "starter")),
    ],
)
def test_parse_target_splits_owner_from_repo(raw, expected):
    from ratchet.github_api import parse_target

    assert parse_target(raw) == expected


def test_a_single_repo_target_is_scanned_as_a_one_repo_org(monkeypatch, tmp_path):
    import ratchet.orgscan as orgscan

    calls: list[tuple[str, str]] = []

    def fake_get_repo(owner, repo, token=None, **kwargs):
        calls.append((owner, repo))
        return RepoInfo.from_api(
            _repo_json(repo, full_name=f"{owner}/{repo}", clone_url=str(tmp_path / "missing"))
        )

    def fail_list(*a, **k):
        raise AssertionError("a single-repo target must not enumerate the whole account")

    monkeypatch.setattr(orgscan, "get_repo", fake_get_repo)
    monkeypatch.setattr(orgscan, "list_public_repos", fail_list)

    report = orgscan.scan_org(
        "someone/supabase-starter", jobs=1, clone_timeout=5, work_dir=tmp_path / "w", log=lambda m: None
    )

    assert calls == [("someone", "supabase-starter")]
    assert report["targets"] == ["someone/supabase-starter"]
    # The clone fails (that path does not exist); the point is that exactly
    # one repo was attempted and the failure was recorded, not raised.
    assert len(report["repos"]) == 1
    assert report["repos_failed"]


# --- search-derived targets ---------------------------------------------


def test_repository_search_returns_public_repos_only():
    def opener(request, timeout=None):
        assert "/search/repositories" in request.full_url
        return _FakeResponse({"items": [_repo_json("alpha"), _repo_json("secret", private=True)]}, {})

    repos = github_api.search_repositories("topic:supabase", None, opener=opener, sleep=lambda s: None)
    assert [r.name for r in repos] == ["alpha"]


def test_commit_search_returns_deduplicated_repositories():
    partial = {"full_name": "acme/app", "html_url": "https://github.com/acme/app", "name": "app"}

    def opener(request, timeout=None):
        assert "/search/commits" in request.full_url
        return _FakeResponse(
            {"items": [{"repository": partial}, {"repository": partial}, {"repository": {}}]}, {}
        )

    repos = github_api.search_commits("disable row level security", None, opener=opener, sleep=lambda s: None)
    assert [r.full_name for r in repos] == ["acme/app"]


def test_partial_commit_search_repo_is_usable_and_not_mistaken_for_empty():
    # Commit-search repo objects carry no clone_url and no size. Deriving the
    # clone URL and leaving size unknown is what keeps them scannable: a size
    # defaulted to 0 would be skipped as an empty repository.
    repo = RepoInfo.from_api(
        {"full_name": "acme/app", "html_url": "https://github.com/acme/app", "name": "app"}
    )

    assert repo.clone_url == "https://github.com/acme/app.git"
    assert repo.size_kb is None
    assert _skip_reason(repo, False, False) is None


def test_a_truncated_response_is_retried_not_raised():
    # Seen for real: a chunked commit-search page truncated mid-read. It must
    # go through the retry path rather than take down the whole scan.
    import http.client

    state = {"first": True}

    class _Truncating(_FakeResponse):
        def read(self):
            raise http.client.IncompleteRead(b"partial")

    def opener(request, timeout=None):
        if state["first"]:
            state["first"] = False
            return _Truncating({}, {})
        return _FakeResponse({"items": [_repo_json("alpha")]}, {})

    repos = github_api.search_repositories("topic:supabase", None, opener=opener, sleep=lambda s: None)
    assert [r.name for r in repos] == ["alpha"]


# --- GitHub client: pagination, backoff, filtering ----------------------


class _FakeResponse:
    def __init__(self, payload, headers):
        self._body = json.dumps(payload).encode("utf-8")
        self.headers = headers

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _repo_json(name, **overrides):
    raw = {
        "name": name,
        "full_name": f"acme/{name}",
        "html_url": f"https://github.com/acme/{name}",
        "clone_url": f"https://github.com/acme/{name}.git",
        "default_branch": "main",
        "fork": False,
        "archived": False,
        "disabled": False,
        "private": False,
        "size": 120,
        "stargazers_count": 3,
        "pushed_at": "2026-07-01T00:00:00Z",
        "description": None,
    }
    raw.update(overrides)
    return raw


def test_list_public_repos_follows_link_pagination():
    calls: list[str] = []
    page2 = "https://api.github.com/orgs/acme/repos?page=2"

    def opener(request, timeout=None):
        calls.append(request.full_url)
        if "page=2" in request.full_url:
            return _FakeResponse([_repo_json("beta")], {})
        return _FakeResponse([_repo_json("alpha")], {"Link": f'<{page2}>; rel="next"'})

    repos = github_api.list_public_repos("acme", None, opener=opener, sleep=lambda s: None)

    assert [r.name for r in repos] == ["alpha", "beta"]
    assert len(calls) == 2 and calls[1] == page2


def test_list_public_repos_drops_private_repos_defensively():
    def opener(request, timeout=None):
        return _FakeResponse([_repo_json("public-one"), _repo_json("secret", private=True)], {})

    repos = github_api.list_public_repos("acme", None, opener=opener, sleep=lambda s: None)
    assert [r.name for r in repos] == ["public-one"]


def test_list_public_repos_falls_back_to_the_user_endpoint_on_404():
    seen: list[str] = []

    def opener(request, timeout=None):
        seen.append(request.full_url)
        if "/orgs/" in request.full_url:
            raise urllib.error.HTTPError(request.full_url, 404, "Not Found", {}, io.BytesIO(b""))
        return _FakeResponse([_repo_json("solo")], {})

    repos = github_api.list_public_repos("acme", None, opener=opener, sleep=lambda s: None)

    assert [r.name for r in repos] == ["solo"]
    assert any("/orgs/" in u for u in seen) and any("/users/" in u for u in seen)


def test_rate_limited_request_waits_for_the_reset_then_succeeds():
    import time

    slept: list[float] = []
    state = {"first": True}
    reset = time.time() + 30

    def opener(request, timeout=None):
        if state["first"]:
            state["first"] = False
            raise urllib.error.HTTPError(
                request.full_url,
                403,
                "rate limited",
                {"x-ratelimit-remaining": "0", "x-ratelimit-reset": str(int(reset))},
                io.BytesIO(b""),
            )
        return _FakeResponse([_repo_json("alpha")], {})

    repos = github_api.list_public_repos("acme", None, opener=opener, sleep=slept.append)

    assert [r.name for r in repos] == ["alpha"]
    assert slept and 20 <= slept[0] <= 40, slept


def test_rate_limit_beyond_the_cap_raises_rather_than_hanging():
    import time

    reset = time.time() + github_api.MAX_RATE_LIMIT_WAIT_SECONDS + 600

    def opener(request, timeout=None):
        raise urllib.error.HTTPError(
            request.full_url,
            429,
            "rate limited",
            {"x-ratelimit-remaining": "0", "x-ratelimit-reset": str(int(reset))},
            io.BytesIO(b""),
        )

    with pytest.raises(github_api.RateLimitExceeded):
        github_api.list_public_repos("acme", None, opener=opener, sleep=lambda s: None)


def test_server_errors_are_retried_with_backoff_then_reported():
    attempts: list[int] = []

    def opener(request, timeout=None):
        attempts.append(1)
        raise urllib.error.HTTPError(request.full_url, 502, "Bad Gateway", {}, io.BytesIO(b""))

    slept: list[float] = []
    with pytest.raises(GitHubError):
        github_api.list_public_repos("acme", None, opener=opener, sleep=slept.append)

    assert len(attempts) == github_api.MAX_ATTEMPTS
    assert slept == sorted(slept) and len(slept) == github_api.MAX_ATTEMPTS - 1


def test_token_is_only_sent_when_present():
    assert "Authorization" not in github_api._headers(None)
    assert github_api._headers("t0ken")["Authorization"] == "Bearer t0ken"


def test_read_token_reads_github_token_env():
    assert github_api.read_token({"GITHUB_TOKEN": " abc "}) == "abc"
    assert github_api.read_token({"GITHUB_TOKEN": ""}) is None
    assert github_api.read_token({}) is None


# --- skip rules ---------------------------------------------------------


def _repo(**overrides) -> RepoInfo:
    name = overrides.pop("name", "r")
    return RepoInfo.from_api(_repo_json(name, **overrides))


def test_forks_and_archived_are_skipped_by_default_and_includable():
    assert _skip_reason(_repo(fork=True), False, False) == "fork"
    assert _skip_reason(_repo(archived=True), False, False) == "archived"
    assert _skip_reason(_repo(fork=True), True, False) is None
    assert _skip_reason(_repo(archived=True), False, True) is None
    assert _skip_reason(_repo(size=0), True, True) == "empty"
    assert _skip_reason(_repo(), False, False) is None


# --- ranking ------------------------------------------------------------


def _finding(rule="R1", severity="critical", timestamp="2026-07-20T00:00:00+00:00", still=True) -> Finding:
    return Finding(
        rule=rule,
        severity=severity,
        commit="a" * 40,
        timestamp=timestamp,
        file="migrations/003.sql",
        before="USING (auth.uid() = user_id)",
        after="USING (true)",
        impact="table fully readable",
        still_present=still,
    )


def test_still_present_doubles_the_score():
    live = rank_score(_finding(still=True), 50, NOW)
    gone = rank_score(_finding(still=False), 50, NOW)
    assert live == pytest.approx(gone * 2, rel=1e-3)


def test_unknown_still_present_is_never_rewarded():
    assert rank_score(_finding(still=None), 50, NOW) == rank_score(_finding(still=False), 50, NOW)


def test_severity_orders_critical_above_high():
    assert rank_score(_finding(severity="critical"), 50, NOW) > rank_score(_finding(severity="high"), 50, NOW)


def test_recency_decays_with_a_365_day_half_life():
    assert recency_weight(NOW.isoformat(), NOW) == pytest.approx(1.0)
    year_ago = (NOW - dt.timedelta(days=365)).isoformat()
    assert recency_weight(year_ago, NOW) == pytest.approx(0.5, abs=0.01)
    ancient = (NOW - dt.timedelta(days=365 * 40)).isoformat()
    assert recency_weight(ancient, NOW) == pytest.approx(0.05)


def test_activity_is_logarithmic_so_a_monorepo_cannot_bury_a_small_repo():
    busy = rank_score(_finding(), 2000, NOW)
    quiet = rank_score(_finding(), 20, NOW)
    assert busy > quiet
    assert busy < quiet * 3, "a 100x activity gap must not become a 100x score gap"


def test_a_dormant_repo_is_damped_not_annihilated():
    assert rank_score(_finding(), 0, NOW) > 0
    assert rank_score(_finding(), 0, NOW) < rank_score(_finding(), 100, NOW)


def test_repo_activity_counts_only_the_trailing_window():
    from ratchet.extract import CommitDelta

    deltas = [
        CommitDelta(sha="a", parent_sha=None, timestamp=(NOW - dt.timedelta(days=10)).isoformat(), message="", author=""),
        CommitDelta(sha="b", parent_sha="a", timestamp=(NOW - dt.timedelta(days=100)).isoformat(), message="", author=""),
        CommitDelta(sha="c", parent_sha="b", timestamp=(NOW - dt.timedelta(days=900)).isoformat(), message="", author=""),
    ]
    assert repo_activity(deltas, NOW) == 2
    assert repo_activity([], NOW) == 1  # floored


# --- lead list ----------------------------------------------------------


def _scan(name: str, findings: list[Finding], activity: int = 40) -> RepoScan:
    return RepoScan(repo=_repo(name=name, full_name=f"acme/{name}"), findings=findings, activity=activity)


def test_leads_are_ranked_across_all_repos_combined():
    old = _finding(timestamp="2020-01-01T00:00:00+00:00", still=False)
    fresh = _finding(timestamp="2026-07-01T00:00:00+00:00", still=True)
    leads = build_leads([_scan("dusty", [old]), _scan("hot", [fresh])], NOW)

    assert [l["repo"] for l in leads] == ["acme/hot", "acme/dusty"]
    assert [l["rank"] for l in leads] == [1, 2]
    assert leads[0]["score"] > leads[1]["score"]


def test_lead_carries_the_cause_line_and_a_commit_url():
    f = _finding()
    f.cause = Cause(linked_commit="b" * 40, signal="permission denied", signal_source="commit_message", delta_seconds=180, confidence=0.91)
    scan = _scan("api", [f])
    scan.cause_messages = {"b" * 40: "fix: permission denied on users"}

    lead = build_leads([scan], NOW)[0]

    assert "permission denied" in lead["cause_line"]
    assert "180s before the weakening" in lead["cause_line"]
    assert lead["commit_url"].endswith("/commit/" + "a" * 40)
    assert lead["cause"]["confidence"] == 0.91


def test_a_finding_without_a_cause_says_so_instead_of_inventing_one():
    assert "no error signal" in cause_line(_finding())


def test_render_table_shows_repo_rule_severity_live_and_cause():
    f = _finding()
    f.cause = Cause(linked_commit="b" * 40, signal="CORS", signal_source="commit_message", delta_seconds=42, confidence=0.98)
    report = {
        "org": "acme",
        "org_url": "https://github.com/acme",
        "repos_scanned": 3,
        "repos_skipped": [{"repo": "acme/fork-of-x", "reason": "fork"}],
        "repos_failed": [{"repo": "acme/broken", "error": "TimeoutExpired: clone"}],
        "commits_scanned": 1234,
        "duration_seconds": 61.2,
        "leads": build_leads([_scan("api", [f])], NOW),
    }

    table = render_table(report, top=10)

    assert "acme/api" in table and "R1" in table and "critical" in table
    assert "yes" in table  # still_present column
    assert "CORS" in table  # cause line
    assert "acme/broken" in table and "FAILED REPOS" in table


def test_render_table_reports_an_empty_org_without_crashing():
    report = {
        "org": "acme",
        "org_url": "https://github.com/acme",
        "repos_scanned": 2,
        "repos_skipped": [],
        "repos_failed": [],
        "commits_scanned": 10,
        "duration_seconds": 3.0,
        "leads": [],
    }
    assert "no leads" in render_table(report, top=10)


# --- per-repository pipeline: failures never abort the run --------------


def _git(repo: Path, *args: str, when: str | None = None) -> None:
    import os

    env = {
        "PATH": os.environ.get("PATH", ""),
        "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
        "GIT_AUTHOR_NAME": "t",
        "GIT_AUTHOR_EMAIL": "t@example.com",
        "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@example.com",
    }
    if when:
        env["GIT_AUTHOR_DATE"] = when
        env["GIT_COMMITTER_DATE"] = when
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, env=env)


def _make_repo(path: Path) -> Path:
    """A throwaway three-commit repo: a policy, an error commit, then the
    weakening three minutes later — the shape correlation is built to link.
    Commit times are set explicitly because the engine reasons about the gap
    between them, and three commits made in the same second have no gap."""
    path.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q", "-b", "main", str(path)], check=True, capture_output=True)
    (path / "migrations").mkdir()
    policy = path / "migrations" / "003_policies.sql"
    policy.write_text(
        'create policy "own rows" on users for select using (auth.uid() = user_id);\n',
        encoding="utf-8",
    )
    _git(path, "add", "-A")
    _git(path, "commit", "-qm", "initial policy", when="2026-07-20T10:00:00+00:00")

    _git(
        path,
        "commit",
        "-q",
        "--allow-empty",
        "-m",
        "fix: permission denied reading users",
        when="2026-07-20T12:00:00+00:00",
    )

    policy.write_text('create policy "own rows" on users for select using (true);\n', encoding="utf-8")
    _git(path, "add", "-A")
    _git(path, "commit", "-qm", "loosen policy so the query works", when="2026-07-20T12:03:00+00:00")
    return path


def test_scan_repository_runs_the_full_pipeline_end_to_end(tmp_path):
    source = _make_repo(tmp_path / "source")
    repo = RepoInfo.from_api(_repo_json("app", clone_url=str(source)))

    scan = scan_repository(repo, work_dir=tmp_path / "work", now=NOW, clone_timeout=120)

    assert scan.error is None
    assert scan.commits_scanned == 3
    r1 = [f for f in scan.findings if f.rule == "R1"]
    assert r1, "R1 must fire on the planted USING (true) weakening"
    assert r1[0].still_present is True
    assert r1[0].cause is not None and "permission denied" in r1[0].cause.signal.lower()


def test_scan_repository_cleans_up_its_clone(tmp_path):
    source = _make_repo(tmp_path / "source")
    work = tmp_path / "work"
    repo = RepoInfo.from_api(_repo_json("app", clone_url=str(source)))

    scan_repository(repo, work_dir=work, now=NOW, clone_timeout=120)

    assert not work.exists() or not any(work.iterdir()), "read-only clones must not be left behind"


def test_a_failing_repo_is_recorded_not_raised(tmp_path):
    repo = RepoInfo.from_api(_repo_json("gone", clone_url=str(tmp_path / "does-not-exist")))

    scan = scan_repository(repo, work_dir=tmp_path / "work", now=NOW, clone_timeout=60)

    assert scan.error is not None
    assert scan.findings == []


def test_max_commits_bounds_the_walk(tmp_path):
    source = _make_repo(tmp_path / "source")
    repo = RepoInfo.from_api(_repo_json("app", clone_url=str(source)))

    scan = scan_repository(repo, work_dir=tmp_path / "work", now=NOW, clone_timeout=120, max_commits=2)

    assert scan.commits_scanned == 2
