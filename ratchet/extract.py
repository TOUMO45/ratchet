"""Extraction spine (LOOP.md P1).

Walks a git repository's commit history oldest -> newest and emits
normalized `CommitDelta` objects: one per commit, each carrying its
`FileDelta`s (before/after content, detected language, and a tree-sitter
AST where the language is supported).

Read-only: this module never writes to a repository it walks. Real target
repositories are cloned into a scratch `ratchet-work/` directory under the
system temp dir and only ever read from afterwards — see `clone_read_only`.

No detection logic lives here. This is purely the data spine that later
phases (P2 rules, P3 correlation, P4 prosecutor) consume.
"""

from __future__ import annotations

import datetime as dt
import sys
import tempfile
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import git
from tree_sitter import Language, Parser, Tree

# --- language detection ----------------------------------------------------

_EXTENSION_LANGUAGE = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "tsx",
    ".sql": "sql",
}

# Populated lazily on first use so importing this module never requires the
# tree-sitter language packages unless a parse is actually attempted.
_PARSERS: dict[str, Parser] = {}


def _build_parsers() -> dict[str, Parser]:
    import tree_sitter_javascript as tsjavascript
    import tree_sitter_python as tspython
    import tree_sitter_sql as tssql
    import tree_sitter_typescript as tstypescript

    grammars = {
        "python": tspython.language(),
        "javascript": tsjavascript.language(),
        "typescript": tstypescript.language_typescript(),
        "tsx": tstypescript.language_tsx(),
        "sql": tssql.language(),
    }
    return {name: Parser(Language(grammar)) for name, grammar in grammars.items()}


def detect_language(path: str | None) -> str | None:
    if not path:
        return None
    return _EXTENSION_LANGUAGE.get(Path(path).suffix.lower())


def parse_ast(content: str | None, language: str | None) -> Tree | None:
    """Parse `content` with tree-sitter if `language` is supported. Returns
    None for unsupported languages or missing content — never raises on
    malformed source (tree-sitter always produces a tree, possibly with
    ERROR nodes)."""
    if content is None or language is None:
        return None
    if not _PARSERS:
        _PARSERS.update(_build_parsers())
    parser = _PARSERS.get(language)
    if parser is None:
        return None
    return parser.parse(content.encode("utf-8", errors="replace"))


# --- normalized objects ------------------------------------------------

@dataclass
class FileDelta:
    path: str
    change_type: str  # "added" | "modified" | "deleted" | "renamed"
    before_path: str | None
    after_path: str | None
    before: str | None
    after: str | None
    language: str | None
    ast_before: Tree | None
    ast_after: Tree | None
    binary: bool = False


@dataclass
class CommitDelta:
    sha: str
    parent_sha: str | None
    timestamp: str  # ISO 8601, UTC
    message: str
    author: str
    files: list[FileDelta] = field(default_factory=list)

    def summary(self) -> dict[str, Any]:
        return {
            "sha": self.sha,
            "parent_sha": self.parent_sha,
            "timestamp": self.timestamp,
            "message": self.message.splitlines()[0] if self.message else "",
            "files": len(self.files),
            "languages": sorted({f.language for f in self.files if f.language}),
        }


# --- blob decoding -----------------------------------------------------

def _read_blob(blob: "git.Blob | None") -> tuple[str | None, bool]:
    """Return (text, is_binary) for a git blob. Never raises: undecodable
    or absent blobs come back as (None, is_binary)."""
    if blob is None:
        return None, False
    try:
        data = blob.data_stream.read()
    except Exception:
        return None, True
    if b"\x00" in data[:8000]:
        return None, True
    try:
        return data.decode("utf-8"), False
    except UnicodeDecodeError:
        return data.decode("latin-1"), False


_CHANGE_TYPES = {
    "A": "added",
    "D": "deleted",
    "M": "modified",
    "R": "renamed",
    "C": "added",  # copy — treat as a new file at the destination path
    "T": "modified",  # type change (e.g. symlink <-> file)
}


def _file_deltas_for_commit(commit: "git.Commit", parent: "git.Commit | None") -> list[FileDelta]:
    if parent is None:
        # Diffing the root commit against NULL_TREE already yields b_blob =
        # this commit's content and change_type "A" for every file — no
        # direction-swap needed.
        diffs = commit.diff(git.NULL_TREE, create_patch=False)
    else:
        diffs = parent.diff(commit, create_patch=False)

    deltas: list[FileDelta] = []
    for d in diffs:
        change_type = _CHANGE_TYPES.get(d.change_type, "modified")
        path = d.b_path or d.a_path
        before, before_binary = _read_blob(d.a_blob)
        after, after_binary = _read_blob(d.b_blob)
        language = detect_language(path)
        deltas.append(
            FileDelta(
                path=path,
                change_type=change_type,
                before_path=d.a_path,
                after_path=d.b_path,
                before=before,
                after=after,
                language=language,
                ast_before=parse_ast(before, language),
                ast_after=parse_ast(after, language),
                binary=before_binary or after_binary,
            )
        )
    return deltas


def walk_repo(repo_path: str | Path) -> list[CommitDelta]:
    """Walk a git repository oldest -> newest, emitting one CommitDelta per
    commit on the current HEAD. Read-only: issues no writes to repo_path."""
    repo = git.Repo(str(repo_path))
    commits = list(repo.iter_commits("HEAD", reverse=True))

    deltas: list[CommitDelta] = []
    for commit in commits:
        parent = commit.parents[0] if commit.parents else None
        timestamp = commit.committed_datetime.astimezone(dt.timezone.utc).isoformat()
        deltas.append(
            CommitDelta(
                sha=commit.hexsha,
                parent_sha=parent.hexsha if parent else None,
                timestamp=timestamp,
                message=commit.message.strip(),
                author=str(commit.author),
                files=_file_deltas_for_commit(commit, parent),
            )
        )
    return deltas


def verify_parent_chain(deltas: list[CommitDelta]) -> bool:
    """True iff deltas are oldest->newest and each commit's parent_sha is
    exactly the previous delta's sha (root commit's parent_sha is None)."""
    if not deltas:
        return False
    if deltas[0].parent_sha is not None:
        return False
    for prev, cur in zip(deltas, deltas[1:]):
        if cur.parent_sha != prev.sha:
            return False
    return True


# --- read-only cloning of real target repos -----------------------------

def clone_read_only(url: str, work_dir: Path | None = None) -> Path:
    """Clone `url` into a scratch directory for reading only. Never pushes,
    never writes back to the source. Caller owns cleanup of the returned
    path (see `cleanup`)."""
    base = work_dir or Path(tempfile.gettempdir()) / "ratchet-work"
    base.mkdir(parents=True, exist_ok=True)
    name = url.rstrip("/").rsplit("/", 1)[-1]
    if name.endswith(".git"):
        name = name[:-4]
    target = base / f"{name}-{uuid.uuid4().hex[:8]}"
    git.Repo.clone_from(url, target)
    return target


def cleanup(path: Path) -> None:
    import shutil

    shutil.rmtree(path, ignore_errors=True)


# --- manual CLI: `python -m ratchet.extract <repo-path-or-url>` ---------

def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if not argv:
        print("usage: python -m ratchet.extract <repo-path>")
        return 1

    target = argv[0]
    cloned: Path | None = None
    try:
        if target.startswith("http://") or target.startswith("https://") or target.endswith(".git"):
            cloned = clone_read_only(target)
            repo_path = cloned
        else:
            repo_path = Path(target)

        started = dt.datetime.now(dt.timezone.utc)
        deltas = walk_repo(repo_path)
        elapsed = (dt.datetime.now(dt.timezone.utc) - started).total_seconds()

        print(f"{len(deltas)} CommitDelta objects in {elapsed:.2f}s")
        print(f"parent chain intact: {verify_parent_chain(deltas)}")
        for d in deltas[-5:]:
            print(" ", d.summary())
        return 0
    finally:
        if cloned is not None:
            cleanup(cloned)


if __name__ == "__main__":
    sys.exit(main())
