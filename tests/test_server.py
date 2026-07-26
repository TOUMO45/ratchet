"""Tests for the web interface's API (ratchet/server.py).

Network-free. The one test that runs a real scan points at a throwaway git
repository in tmp_path, never at the frozen fixture.
"""

from __future__ import annotations

import json
import subprocess
import time

import pytest
from fastapi.testclient import TestClient

from ratchet.server import create_app, looks_local, split_targets


@pytest.fixture()
def client():
    return TestClient(create_app())


# ── target parsing ─────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("acme/app", ["acme/app"]),
        ("  https://github.com/acme  ", ["https://github.com/acme"]),
        ("a/b, c/d", ["a/b", "c/d"]),
        ("a/b\nc/d\n\n", ["a/b", "c/d"]),
        ("a/b  c/d", ["a/b", "c/d"]),
        ("", []),
        ("   ", []),
    ],
)
def test_split_targets_accepts_one_or_many(raw, expected):
    """One input box has to take a single repo, an org, or several of either."""
    assert split_targets(raw) == expected


def test_looks_local_rejects_urls():
    assert looks_local("https://github.com/acme/app") is None
    assert looks_local("http://example.com") is None
    assert looks_local("git@github.com:acme/app.git") is None


def test_looks_local_rejects_a_path_that_is_not_a_repo(tmp_path):
    plain = tmp_path / "notarepo"
    plain.mkdir()
    assert looks_local(str(plain)) is None


def test_looks_local_accepts_a_git_checkout(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    assert looks_local(str(repo)) == repo.resolve()


# ── endpoints ──────────────────────────────────────────────────────────


def test_health(client):
    body = client.get("/api/health").json()
    assert body["ok"] is True


def test_index_serves_the_app(client):
    res = client.get("/")
    assert res.status_code == 200
    assert "Ratchet" in res.text


def test_static_assets_are_served(client):
    assert client.get("/static/app.js").status_code == 200
    assert client.get("/static/styles.css").status_code == 200


def test_reports_listing_is_shaped(client):
    body = client.get("/api/reports").json()
    assert "reports" in body
    for entry in body["reports"]:
        assert "name" in entry and entry["name"].endswith(".json")


def test_report_name_traversal_is_refused(client):
    for name in ["../CLAUDE.md", "..\\CLAUDE.md", "a/b.json", ".hidden"]:
        assert client.get("/api/reports/" + name).status_code in (400, 404)


def test_unknown_report_is_404(client):
    assert client.get("/api/reports/does-not-exist.json").status_code == 404


def test_unknown_job_is_404(client):
    assert client.get("/api/scan/nope").status_code == 404


def test_empty_target_is_rejected(client):
    assert client.post("/api/scan", json={"target": "   "}).status_code == 400


# ── a real (local, throwaway) scan through the API ──────────────────────


def _commit(repo, name, body, message):
    (repo / name).write_text(body, encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-q", "-m", message],
        check=True,
        env={
            "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@e",
            "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@e",
            "PATH": __import__("os").environ.get("PATH", ""),
        },
    )


def test_scan_job_runs_and_returns_a_report_with_a_decay_curve(tmp_path, client):
    repo = tmp_path / "target"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", "-b", "main", str(repo)], check=True)

    _commit(repo, "p.sql", 'create policy "p" on t using (auth.uid() = user_id);\n', "init")
    _commit(repo, "p.sql", 'create policy "p" on t using (true);\n', "fix: permission denied on dashboard")
    _commit(repo, "readme.md", "docs\n", "docs")

    started = client.post("/api/scan", json={"target": str(repo)})
    assert started.status_code == 200
    job_id = started.json()["job_id"]

    for _ in range(100):
        job = client.get(f"/api/scan/{job_id}").json()
        if job["status"] != "running":
            break
        time.sleep(0.1)

    assert job["status"] == "done", job.get("error")
    report = job["report"]

    # the report is the same shape the CLI writes
    assert report["repos_scanned"] == 1
    assert report["commits_scanned"] == 3
    assert isinstance(report["leads"], list)

    # one point per commit — this is what the UI plots
    entry = report["repos"][0]
    assert len(entry["decay"]) == 3
    assert entry["decay_summary"]["points"] == 3

    # and the finding carries the three things the detail view renders
    lead = report["leads"][0]
    assert lead["rule"] == "R1"
    assert lead["still_present"] is True
    assert lead["before"] and lead["after"]
    assert lead["cause_line"]


def test_progress_lines_are_streamed_incrementally(tmp_path, client):
    repo = tmp_path / "quiet"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", "-b", "main", str(repo)], check=True)
    _commit(repo, "a.txt", "a\n", "init")

    job_id = client.post("/api/scan", json={"target": str(repo)}).json()["job_id"]
    for _ in range(100):
        job = client.get(f"/api/scan/{job_id}").json()
        if job["status"] != "running":
            break
        time.sleep(0.1)

    assert job["line_count"] >= 1
    # `since` is what keeps the browser from re-rendering the whole log
    tail = client.get(f"/api/scan/{job_id}?since={job['line_count']}").json()
    assert tail["lines"] == []


def test_an_empty_repository_is_reported_not_crashed(tmp_path, client):
    """A target that yields nothing is recorded on the job — the same contract
    org mode gives a single failing repository. Kept local so the suite stays
    network-free."""
    repo = tmp_path / "empty"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", "-b", "main", str(repo)], check=True)

    job_id = client.post("/api/scan", json={"target": str(repo)}).json()["job_id"]
    for _ in range(100):
        job = client.get(f"/api/scan/{job_id}").json()
        if job["status"] != "running":
            break
        time.sleep(0.1)

    # The scan completes; the repository is listed as failed rather than the
    # request 500-ing or the job hanging.
    assert job["status"] == "done", job.get("error")
    assert job["report"]["repos_failed"]
    assert job["report"]["leads"] == []


def test_saved_reports_round_trip_through_the_api(client, tmp_path):
    """Whatever the UI lists, it must also be able to fetch and parse."""
    listing = client.get("/api/reports").json()["reports"]
    if not listing:
        pytest.skip("no saved reports in examples/")

    body = client.get("/api/reports/" + listing[0]["name"])
    assert body.status_code == 200
    parsed = body.json()
    assert "leads" in parsed
    assert json.dumps(parsed)  # serialisable, i.e. the browser can consume it
