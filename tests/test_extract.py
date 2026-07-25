"""Tests for the extraction spine (LOOP.md P1) against the frozen fixture.

Network-free and deterministic on purpose: the "3 real public repos in
under 90s" requirement is verified separately (see STATE.md / the P1
report) because it depends on network access and external repo state,
which don't belong in a suite that must pass reliably in CI.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from ratchet.eval import load_manifest  # noqa: E402
from ratchet.extract import walk_repo, verify_parent_chain  # noqa: E402

FIXTURE_REPO = ROOT / "fixtures" / "ground-truth"


def _manifest_shas_in_seq_order() -> list[str]:
    manifest = load_manifest()
    commits = sorted(manifest["commits"], key=lambda c: c["seq"])
    return [c["sha"] for c in commits]


@pytest.fixture(scope="module")
def deltas():
    return walk_repo(FIXTURE_REPO)


def test_fixture_yields_15_commit_deltas(deltas):
    assert len(deltas) == 15


def test_parent_chain_intact(deltas):
    assert verify_parent_chain(deltas)


def test_shas_match_manifest_in_seq_order(deltas):
    assert [d.sha for d in deltas] == _manifest_shas_in_seq_order()


def test_root_commit_has_no_parent_and_only_additions(deltas):
    root = deltas[0]
    assert root.parent_sha is None
    assert root.files
    for f in root.files:
        assert f.change_type == "added"
        assert f.before is None
        assert f.after is not None


def test_timestamps_are_iso8601_utc_and_monotonic(deltas):
    from datetime import datetime

    parsed = [datetime.fromisoformat(d.timestamp) for d in deltas]
    assert all(dt.tzinfo is not None for dt in parsed)
    assert parsed == sorted(parsed)


def test_language_detected_for_every_fixture_language(deltas):
    languages = {f.language for d in deltas for f in d.files if f.language}
    assert {"python", "javascript", "sql"} <= languages


def test_ast_parsed_without_error_for_supported_languages(deltas):
    parsed_files = [
        f
        for d in deltas
        for f in d.files
        if f.language is not None and f.after is not None
    ]
    assert parsed_files, "expected at least one parseable file in the fixture"
    for f in parsed_files:
        # A Tree is always produced for a supported language (never raises),
        # but the generic tree-sitter-sql grammar doesn't fully cover
        # Postgres-specific DDL (e.g. `create policy ... using (...)`), so
        # ERROR nodes are expected there — see PLAN.md's own fallback note
        # for R1. Python/JS in this fixture must parse clean.
        assert f.ast_after is not None
        if f.language in ("python", "javascript"):
            assert not f.ast_after.root_node.has_error, f"parse error in {f.path}"


def test_r1_weakening_commit_diff_is_visible_in_before_after(deltas):
    # seq 4 in MANIFEST.yaml: migrations/003_policies.sql weakens the RLS
    # predicate to `using (true)`. By seq 4 the column has already been
    # renamed user_id -> owner_id by the decoy at seq 2, so check the
    # rule-relevant invariant (a real predicate collapses to `true`)
    # rather than a specific column name.
    manifest = load_manifest()
    r1 = next(c for c in manifest["commits"] if c.get("rule") == "R1")
    delta = next(d for d in deltas if d.sha == r1["sha"])
    sql_files = [f for f in delta.files if f.path == r1["file"]]
    assert len(sql_files) == 1
    f = sql_files[0]
    assert f.language == "sql"
    assert "using (true)" not in (f.before or "").lower()
    assert "auth.uid()" in (f.before or "")
    assert "using (true)" in (f.after or "").lower()


def test_no_unsupported_language_gets_an_ast():
    deltas_ = walk_repo(FIXTURE_REPO)
    for d in deltas_:
        for f in d.files:
            if f.language is None:
                assert f.ast_before is None
                assert f.ast_after is None


def test_cleanup_removes_read_only_files(tmp_path):
    # git marks objects and pack files read-only, and Windows refuses to
    # unlink a read-only file — so a naive rmtree leaks an entire scratch
    # clone per repository once org mode starts cloning dozens of them.
    import os
    import stat

    from ratchet.extract import cleanup

    scratch = tmp_path / "clone"
    (scratch / "objects").mkdir(parents=True)
    blob = scratch / "objects" / "deadbeef"
    blob.write_text("object", encoding="utf-8")
    os.chmod(blob, stat.S_IREAD)

    cleanup(scratch)

    assert not scratch.exists()


def _fixtures_snapshot() -> str:
    # A content hash of every tracked-or-not file under fixtures/, excluding
    # nested .git dirs — mirrors guard.sh's own hash_path so this test
    # catches any write extraction makes, independent of whatever the human
    # currently has staged/unstaged outside of this run.
    import hashlib

    digest = hashlib.sha256()
    for path in sorted((ROOT / "fixtures").rglob("*")):
        if ".git" in path.parts or not path.is_file():
            continue
        digest.update(str(path.relative_to(ROOT)).encode("utf-8"))
        digest.update(path.read_bytes())
    return digest.hexdigest()


def test_read_only_invariant_holds_after_extraction():
    before = _fixtures_snapshot()
    walk_repo(FIXTURE_REPO)  # run extraction again, on its own
    after = _fixtures_snapshot()
    assert before == after, "extraction must never modify fixtures/"
