"""R1 — database policy weakening (CLAUDE.md).

Patterns: a Postgres RLS policy's `USING (...)` predicate collapses to
`true`, `DISABLE ROW LEVEL SECURITY`, `DROP POLICY`, or `GRANT ALL ... TO
anon` — each only counts when it is newly introduced by this commit,
i.e. an existing protection was weakened, not a table that was insecure
from its very first migration (that's a state issue, not a regression,
and out of scope per CLAUDE.md's anti-goals).

Deterministic only, no LLM. Implemented as regex + balanced-paren text
scanning rather than a tree-sitter AST: tree-sitter-sql's grammar doesn't
parse Postgres-specific DDL (`create policy ... using (...)`, `enable/
disable row level security`) cleanly — see STATE.md's P1 notes and
PLAN.md's own anticipated fallback for this rule.
"""

from __future__ import annotations

import re

from ratchet.extract import CommitDelta, FileDelta
from ratchet.findings import Finding

RULE_ID = "R1"
SEVERITY = "critical"

_POLICY_RE = re.compile(r'create\s+policy\s+["\']([^"\']+)["\']', re.IGNORECASE)
_USING_RE = re.compile(r"using\s*\(", re.IGNORECASE)
_DISABLE_RLS_RE = re.compile(r"\bdisable\s+row\s+level\s+security\b", re.IGNORECASE)
_DROP_POLICY_RE = re.compile(r"\bdrop\s+policy\b", re.IGNORECASE)
_GRANT_ALL_ANON_RE = re.compile(r"\bgrant\s+all\b[^;]*\bto\s+anon\b", re.IGNORECASE | re.DOTALL)


def _extract_policies(sql: str) -> dict[str, str]:
    """policy_name -> full `create policy ...;` statement text."""
    policies: dict[str, str] = {}
    for m in _POLICY_RE.finditer(sql):
        end = sql.find(";", m.end())
        stmt = sql[m.start() : end + 1] if end != -1 else sql[m.start() :]
        policies[m.group(1)] = stmt
    return policies


def _using_clause(statement: str) -> str | None:
    """Text inside a statement's USING (...) parens, found by balanced-paren
    scanning rather than a naive regex — the predicate itself commonly
    contains parens (e.g. `auth.uid() = user_id`)."""
    m = _USING_RE.search(statement)
    if not m:
        return None
    depth, i = 1, m.end()
    while i < len(statement) and depth > 0:
        if statement[i] == "(":
            depth += 1
        elif statement[i] == ")":
            depth -= 1
        i += 1
    if depth != 0:
        return None
    return statement[m.end() : i - 1].strip()


def _is_always_true(predicate: str) -> bool:
    return re.sub(r"\s+", " ", predicate.strip().lower()) in ("true", "(true)")


def _matched_line(text: str, match: re.Match) -> str:
    line_start = text.rfind("\n", 0, match.start()) + 1
    line_end = text.find("\n", match.end())
    if line_end == -1:
        line_end = len(text)
    return text[line_start:line_end].strip()


def _newly_introduced(pattern: re.Pattern, before: str, after: str) -> re.Match | None:
    after_match = pattern.search(after)
    if after_match and not pattern.search(before):
        return after_match
    return None


def _weakened_policies(before: str, after: str) -> list[tuple[str, str, str]]:
    """(policy_name, before_predicate, after_predicate) for every
    same-named policy whose predicate was non-trivial and became `true`."""
    before_policies = _extract_policies(before)
    after_policies = _extract_policies(after)
    hits: list[tuple[str, str, str]] = []
    for name, after_stmt in after_policies.items():
        before_stmt = before_policies.get(name)
        if before_stmt is None:
            continue
        before_using = _using_clause(before_stmt)
        after_using = _using_clause(after_stmt)
        if before_using is None or after_using is None:
            continue
        if not _is_always_true(before_using) and _is_always_true(after_using):
            hits.append((name, before_using, after_using))
    return hits


def _finding(delta: CommitDelta, file: FileDelta, before: str, after: str, impact: str) -> Finding:
    return Finding(
        rule=RULE_ID,
        severity=SEVERITY,
        commit=delta.sha,
        timestamp=delta.timestamp,
        file=file.path,
        before=before,
        after=after,
        impact=impact,
        verdict="confirmed",
    )


def detect(delta: CommitDelta) -> list[Finding]:
    findings: list[Finding] = []

    for f in delta.files:
        # A regression requires a prior state to weaken from: skip brand
        # new files (nothing existed to disable/drop/grant away) and any
        # file we couldn't decode on both sides.
        if f.language != "sql" or f.change_type != "modified":
            continue
        if f.before is None or f.after is None:
            continue

        for name, before_pred, after_pred in _weakened_policies(f.before, f.after):
            findings.append(
                _finding(
                    delta,
                    f,
                    before=f"USING ({before_pred})",
                    after=f"USING ({after_pred})",
                    impact=(
                        f'Policy "{name}" on {f.path} now permits unrestricted '
                        f"access (previously scoped by `{before_pred}`)."
                    ),
                )
            )

        if m := _newly_introduced(_DISABLE_RLS_RE, f.before, f.after):
            findings.append(
                _finding(
                    delta,
                    f,
                    before="(row level security was enabled)",
                    after=_matched_line(f.after, m),
                    impact=f"Row level security disabled on {f.path} — table fully exposed if RLS was the only access control.",
                )
            )

        if m := _newly_introduced(_DROP_POLICY_RE, f.before, f.after):
            findings.append(
                _finding(
                    delta,
                    f,
                    before="(policy existed)",
                    after=_matched_line(f.after, m),
                    impact=f"A row-level-security policy was dropped in {f.path}, removing whatever access restriction it enforced.",
                )
            )

        if m := _newly_introduced(_GRANT_ALL_ANON_RE, f.before, f.after):
            findings.append(
                _finding(
                    delta,
                    f,
                    before="(no such grant)",
                    after=_matched_line(f.after, m),
                    impact=f"`anon` role granted ALL privileges in {f.path} — the public anon key can read/write without restriction.",
                )
            )

    return findings
