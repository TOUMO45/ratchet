"""Tests for the still-present re-check (CHECKLIST POINT 8).

These build small throwaway git repos in a temp dir rather than touching the
frozen fixture: the point being proven — that a control *restored* after it
was weakened reports still_present=False — needs a commit history the fixture
deliberately doesn't contain (all its planted weakenings survive to HEAD).
Network-free and deterministic.
"""

from __future__ import annotations

import sys
from pathlib import Path

import git
import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from ratchet.extract import walk_repo  # noqa: E402
from ratchet.live import check_still_present  # noqa: E402
from ratchet.rules import r1  # noqa: E402

_ACTOR = git.Actor("Ratchet Test", "test@example.com")

_POLICY = 'CREATE POLICY "p_users" ON users\n  FOR SELECT USING ({predicate});\n'
_SECURE = _POLICY.format(predicate="auth.uid() = user_id")
_WEAK = _POLICY.format(predicate="true")


def _commit(repo: git.Repo, path: Path, content: str, message: str) -> None:
    path.write_text(content, encoding="utf-8")
    repo.index.add([str(path.relative_to(repo.working_tree_dir))])
    repo.index.commit(message, author=_ACTOR, committer=_ACTOR)


def _r1_finding(repo_path: Path):
    """The single R1 finding planted in `repo_path`'s history."""
    findings = [f for d in walk_repo(repo_path) for f in r1.detect(d)]
    assert len(findings) == 1, f"expected exactly one R1 finding, got {len(findings)}"
    return findings[0]


def _init_repo(tmp_path: Path, name: str) -> tuple[git.Repo, Path]:
    root = tmp_path / name
    root.mkdir()
    repo = git.Repo.init(root)
    return repo, root / "policies.sql"


def test_restored_control_reports_not_present(tmp_path):
    """secure -> weakened -> restored: the weakening is history, not a lead."""
    repo, sql = _init_repo(tmp_path, "restored")
    _commit(repo, sql, _SECURE, "add users RLS policy")
    _commit(repo, sql, _WEAK, "loosen policy to silence permission denied")
    _commit(repo, sql, _SECURE, "restore the ownership predicate")

    finding = _r1_finding(repo.working_tree_dir)
    check_still_present([finding], repo.working_tree_dir)

    assert finding.still_present is False


def test_persisting_weakening_reports_present(tmp_path):
    """secure -> weakened, still weak at HEAD: a live lead."""
    repo, sql = _init_repo(tmp_path, "still-weak")
    _commit(repo, sql, _SECURE, "add users RLS policy")
    _commit(repo, sql, _WEAK, "loosen policy to silence permission denied")

    finding = _r1_finding(repo.working_tree_dir)
    check_still_present([finding], repo.working_tree_dir)

    assert finding.still_present is True


def test_only_live_filter_drops_restored(tmp_path):
    """The --only-live filter (still_present is True) keeps the live finding
    and drops the restored one when both are present."""
    repo_a, sql_a = _init_repo(tmp_path, "live")
    _commit(repo_a, sql_a, _SECURE, "add policy")
    _commit(repo_a, sql_a, _WEAK, "loosen policy")
    live_finding = _r1_finding(repo_a.working_tree_dir)
    check_still_present([live_finding], repo_a.working_tree_dir)

    repo_b, sql_b = _init_repo(tmp_path, "dead")
    _commit(repo_b, sql_b, _SECURE, "add policy")
    _commit(repo_b, sql_b, _WEAK, "loosen policy")
    _commit(repo_b, sql_b, _SECURE, "restore policy")
    dead_finding = _r1_finding(repo_b.working_tree_dir)
    check_still_present([dead_finding], repo_b.working_tree_dir)

    findings = [live_finding, dead_finding]
    only_live = [f for f in findings if f.still_present]

    assert only_live == [live_finding]
