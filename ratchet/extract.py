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
import os
import subprocess
import sys
import tempfile
import threading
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

# Parsers are built lazily on first use (so importing this module never
# requires the tree-sitter language packages unless a parse is attempted) and
# held per thread: a tree-sitter `Parser` carries parse state and is not safe
# to share between threads, which org mode does when it scans repositories in
# parallel. `Language` objects are immutable and are rebuilt per thread too,
# which costs nothing measurable next to a clone.
_PARSER_STATE = threading.local()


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


def _parsers() -> dict[str, Parser]:
    parsers = getattr(_PARSER_STATE, "parsers", None)
    if parsers is None:
        parsers = _build_parsers()
        _PARSER_STATE.parsers = parsers
    return parsers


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
    parser = _parsers().get(language)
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


def walk_repo(repo_path: str | Path, max_commits: int | None = None) -> list[CommitDelta]:
    """Walk a git repository oldest -> newest, emitting one CommitDelta per
    commit on the current HEAD. Read-only: issues no writes to repo_path.

    `max_commits` bounds the walk to the newest N commits (still emitted
    oldest -> newest) so a single huge repository can't stall an org scan.
    The clone is still complete, so every emitted commit is diffed against
    its real parent; only older history is left unexamined. Default None =
    full history, which is what every fixture/eval path uses.
    """
    repo = git.Repo(str(repo_path))
    commits = list(repo.iter_commits("HEAD", reverse=True))
    if max_commits is not None and len(commits) > max_commits:
        commits = commits[-max_commits:]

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

def _authed_url(url: str, token: str | None) -> str:
    """Return `url` with an x-access-token credential injected for github.com.

    Only rewrites `https://github.com/...`. Non-GitHub hosts, ssh URLs and
    already-credentialed URLs are returned unchanged so a token pulled from
    the environment can't accidentally travel to the wrong host.
    """
    if not token:
        return url
    prefix = "https://github.com/"
    if url.startswith(prefix) and "@" not in url[len("https://"):].split("/", 1)[0]:
        return f"https://x-access-token:{token}@github.com/{url[len(prefix):]}"
    return url


def _scrub(text: str, token: str | None) -> str:
    """Remove a token from a text blob before it enters a report / UI / DataHub.

    Called on every error path in `clone_read_only`: `TimeoutExpired.cmd`,
    stderr from a failed clone, RuntimeError messages — all include the URL
    we passed to `git clone`, which carries the token. Missing this scrub
    would leak the token into `repos_failed[].error`, which the UI renders
    verbatim and the DataHub sink emits as an assertion property.
    """
    if not token or not text:
        return text
    replaced = text.replace(token, "***REDACTED***")
    # Also scrub the whole `x-access-token:TOKEN@` credential prefix in case
    # some other place echoes the URL with a slightly-mangled token form.
    return replaced.replace(f"x-access-token:{token}", "x-access-token:***REDACTED***")


def _scrubbed_args(args: list[str], token: str | None) -> list[str]:
    """Argv for the git command with the token redacted, safe to include in
    exceptions/logs. Used to build `TimeoutExpired.cmd` so pyexc formatting
    of that field never surfaces the credential."""
    return [_scrub(str(a), token) for a in args]


def clone_read_only(
    url: str,
    work_dir: Path | None = None,
    timeout: float | None = None,
    token: str | None = None,
) -> Path:
    """Clone `url` into a scratch directory for reading only. Never pushes,
    never writes back to the source. Caller owns cleanup of the returned
    path (see `cleanup`).

    With `timeout` (seconds) the clone is run as a plain `git clone`
    subprocess so it can actually be killed when it overruns — GitPython's
    `kill_after_timeout` is documented as a no-op both under `as_process`
    (which `Repo.clone_from` uses internally) and on Windows, so it cannot
    bound an org scan. Both paths run the same read-only `git clone` and
    return the same layout; only the timeout capability differs.

    `token` (optional) is a GitHub PAT; when set, `https://github.com/...`
    clone URLs are rewritten to `https://x-access-token:{token}@github.com/...`
    so the clone is authenticated (5000 req/hr instead of ~60). The token is
    scrubbed from every error message before propagation — `TimeoutExpired`,
    `RuntimeError`, and stderr all pass through `_scrub` so the credential
    never enters `repos_failed[].error`, the web UI, or DataHub.

    Raises `subprocess.TimeoutExpired` on overrun and `RuntimeError` on a
    clone failure.
    """
    base = work_dir or Path(tempfile.gettempdir()) / "ratchet-work"
    base.mkdir(parents=True, exist_ok=True)
    name = url.rstrip("/").rsplit("/", 1)[-1]
    if name.endswith(".git"):
        name = name[:-4]
    target = base / f"{name}-{uuid.uuid4().hex[:8]}"

    effective_url = _authed_url(url, token)

    if timeout is None:
        git.Repo.clone_from(effective_url, target)
        return target

    # Public read only: prompting is disabled outright so a repository that
    # has gone private/404 fails fast instead of blocking on a credential
    # prompt that no one is there to answer.
    env = {
        **os.environ,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ASKPASS": "",
        "GCM_INTERACTIVE": "never",
    }

    # `git clone` spawns grandchildren (git-remote-https, git-index-pack).
    # subprocess.run's built-in timeout only kills the direct child, and
    # Popen.communicate then blocks on grandchildren that still hold the
    # pipe FDs — the exact deadlock BPO-31447 describes. So we manage the
    # timeout ourselves and kill the whole process tree on overrun.
    popen_args = ["git", "clone", "--quiet", "--", effective_url, str(target)]
    popen_kwargs: dict[str, Any] = dict(
        args=popen_args,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    if sys.platform == "win32":
        # New process group so Ctrl-Break / taskkill /T can reach the tree.
        popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
    else:
        popen_kwargs["start_new_session"] = True

    proc = subprocess.Popen(**popen_kwargs)
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        _kill_tree(proc.pid)
        # Drain in the background so we never block on grandchildren that
        # still hold the pipe FDs.
        def _drain() -> None:
            try:
                proc.communicate(timeout=5)
            except Exception:
                pass
        threading.Thread(target=_drain, daemon=True).start()
        # Re-raise with a token-scrubbed cmd so `str(exc)` (which the report
        # displays verbatim) never shows the credential.
        raise subprocess.TimeoutExpired(
            cmd=_scrubbed_args(popen_args, token), timeout=timeout
        )
    stderr_text = (stderr or b"").decode("utf-8", errors="replace")
    if proc.returncode != 0:
        raise RuntimeError(
            f"git clone failed ({proc.returncode}): "
            f"{_scrub(stderr_text.strip(), token)[:400]}"
        )
    return target


def _kill_tree(pid: int) -> None:
    """Kill a subprocess and every one of its descendants.

    Windows: `taskkill /F /T` walks the process tree; SIGTERM/os.kill only
    hits the direct child, leaving git-remote-https / git-index-pack alive.
    Unix: `os.killpg` on the group we opened with start_new_session=True.
    Best-effort: a failure here must not mask the timeout it accompanies.
    """
    try:
        if sys.platform == "win32":
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(pid)],
                capture_output=True,
                timeout=10,
            )
        else:
            import signal
            os.killpg(os.getpgid(pid), signal.SIGKILL)
    except Exception:
        pass


def cleanup_work_dir(work_dir: Path | None = None, max_age_seconds: float = 2 * 3600) -> int:
    """Delete stale scratch clones from the work directory.

    Called at server startup so previous crashes don't snowball into slow,
    disk-thrashing scans. `max_age_seconds` defaults to 2h — long enough
    for a legitimately slow scan to finish, short enough that no partial
    clone hangs around into the next demo session.

    Returns the number of directories deleted. Never raises: a permission
    error on one clone must not prevent removing the rest.
    """
    import time as _time

    root = work_dir or Path(tempfile.gettempdir()) / "ratchet-work"
    if not root.is_dir():
        return 0

    removed = 0
    cutoff = _time.time() - max_age_seconds
    for child in root.iterdir():
        if not child.is_dir():
            continue
        try:
            if child.stat().st_mtime > cutoff:
                continue
        except OSError:
            continue
        try:
            cleanup(child)
            if not child.exists():
                removed += 1
        except Exception:
            continue
    return removed


def _force_writable(func: Any, target: Any, _exc: Any) -> None:
    """rmtree error handler: git marks objects and pack files read-only, and
    on Windows a read-only file cannot be unlinked. Clear the bit and retry
    once, then give up quietly — a leftover scratch clone must never fail a
    scan, but silently leaking one per repository (which `ignore_errors`
    did) is not acceptable either once org mode clones dozens of them."""
    import os
    import stat

    try:
        os.chmod(target, stat.S_IWRITE)
        func(target)
    except Exception:
        pass


def cleanup(path: Path) -> None:
    """Delete a scratch clone. Best-effort by design; never raises."""
    import shutil

    try:
        if sys.version_info >= (3, 12):
            shutil.rmtree(path, onexc=_force_writable)
        else:  # onexc was added in 3.12; onerror is the 3.11 spelling
            shutil.rmtree(path, onerror=_force_writable)
    except Exception:
        pass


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
