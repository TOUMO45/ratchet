"""Still-present re-check (CHECKLIST POINT 8).

A finding records a *historical* weakening: at some commit, a secure control
was diffed away. That alone doesn't tell a bug-bounty hunter whether the hole
is still open. `check_still_present` answers that question by re-running the
finding's own rule detector against a synthetic diff whose "before" is the
secure state that existed just before the weakening, and whose "after" is the
file as it stands at the repo's current HEAD:

  - if the rule still fires, the weakening survived into HEAD  -> still_present=True
  - if it doesn't (the control was restored, or the file/construct is gone)
    -> still_present=False

Re-using each rule's `detect()` — rather than a second, parallel matcher per
rule — means "still present" is judged by exactly the same logic that raised
the finding, so the two can never disagree about what counts as weakened.

Read-only: only reads blobs from the repo, matching CLAUDE.md's read-only
invariant on targets. No LLM.
"""

from __future__ import annotations

import datetime as dt
import importlib
from pathlib import Path
from typing import Callable

import git

from ratchet.extract import CommitDelta, FileDelta, detect_language, parse_ast
from ratchet.findings import Finding
from ratchet.rules import RULE_MODULES


def _load_detector(rule_id: str) -> Callable[[CommitDelta], list[Finding]] | None:
    module_path = RULE_MODULES.get(rule_id)
    if module_path is None:
        return None
    return getattr(importlib.import_module(module_path), "detect", None)


def _blob_text(commit: "git.Commit | None", path: str) -> str | None:
    """Text of `path` at `commit`, or None if absent/binary/undecodable.
    Mirrors extract._read_blob's decoding so the synthetic diff sees the same
    content the historical walk did."""
    if commit is None:
        return None
    try:
        blob = commit.tree / path
    except KeyError:
        return None
    try:
        data = blob.data_stream.read()
    except Exception:
        return None
    if b"\x00" in data[:8000]:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")


def _recheck(repo: "git.Repo", head_commit: "git.Commit", finding: Finding) -> bool | None:
    """True/False whether `finding`'s weakening still matches at head_commit;
    None if the rule has no registered detector or the finding's own commit
    can't be resolved (so we don't assert either way)."""
    detector = _load_detector(finding.rule)
    if detector is None:
        return None
    try:
        weak_commit = repo.commit(finding.commit)
    except Exception:
        return None

    path = finding.file
    parent = weak_commit.parents[0] if weak_commit.parents else None
    before = _blob_text(parent, path)  # secure state, just before the weakening
    after = _blob_text(head_commit, path)  # the file as it stands today

    language = detect_language(path)
    synthetic = CommitDelta(
        sha=head_commit.hexsha,
        parent_sha=parent.hexsha if parent is not None else None,
        timestamp=head_commit.committed_datetime.astimezone(dt.timezone.utc).isoformat(),
        message="",
        author="",
        files=[
            FileDelta(
                path=path,
                change_type="modified",
                before_path=path,
                after_path=path,
                before=before,
                after=after,
                language=language,
                ast_before=parse_ast(before, language),
                ast_after=parse_ast(after, language),
            )
        ],
    )
    return any(f.rule == finding.rule for f in detector(synthetic))


def check_still_present(
    findings: list[Finding], repo_path: str | Path, head_rev: str = "HEAD"
) -> list[Finding]:
    """Set `still_present` on every finding by re-checking its weakening
    against `head_rev` of the repo at `repo_path`. Mutates in place and also
    returns the list for convenience. Read-only on the repo."""
    repo = git.Repo(str(repo_path))
    head_commit = repo.commit(head_rev)
    for finding in findings:
        finding.still_present = _recheck(repo, head_commit, finding)
    return findings
