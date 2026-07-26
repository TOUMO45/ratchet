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

# Postgres accepts a quoted or a bare identifier for a policy name; both
# spellings have to resolve to the same name or a `drop "X" / create X` pair
# looks like a removal when it is one statement re-declaring the other.
_POLICY_NAME = r"""(?:"([^"]+)"|'([^']+)'|([A-Za-z_][\w$]*))"""
_POLICY_RE = re.compile(rf"create\s+policy\s+{_POLICY_NAME}", re.IGNORECASE)
_DROP_POLICY_NAMED_RE = re.compile(
    rf"drop\s+policy\s+(?:if\s+exists\s+)?{_POLICY_NAME}", re.IGNORECASE
)
# `... ON [schema.]table` on either a drop or a create, so a drop can be
# checked against what still guards the same table.
_ON_TABLE_RE = re.compile(r"\s+on\s+((?:\"[^\"]+\"|[\w$]+)(?:\s*\.\s*(?:\"[^\"]+\"|[\w$]+))?)", re.IGNORECASE)


def _table_after(text: str, pos: int) -> str | None:
    """Normalized table name in the `ON ...` clause starting at `pos`."""
    m = _ON_TABLE_RE.match(text, pos)
    if not m:
        return None
    return re.sub(r"[\s\"]", "", m.group(1)).lower()


def _tables_with_policies(sql: str) -> set[str]:
    """Every table that still has a `create policy ... on <table>` in `sql`."""
    tables: set[str] = set()
    for m in _POLICY_RE.finditer(sql):
        table = _table_after(sql, m.end())
        if table:
            tables.add(table)
    return tables


def _policy_name(match: re.Match) -> str:
    """The name from whichever of the quoted/bare alternatives matched."""
    return next(g for g in match.groups()[:3] if g is not None)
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
        policies[_policy_name(m)] = stmt
    return policies


def _dropped_without_replacement(before: str, after: str) -> list[re.Match]:
    """Newly-introduced `drop policy X` statements where X is *not* created
    again in the same file.

    Two real-world shapes are excluded, both observed on real repositories
    and both previously reported as critical regressions:

    1. `drop policy if exists "p"; create policy "p" ...` — the standard
       idiom for making a migration re-runnable. The policy exists, with the
       same predicate, the moment the script finishes.
    2. A drop whose table is still guarded by some other policy created in
       the same file. Dropping a *legacy* policy is routinely how a table
       gets safer: two permissive policies on one table OR together, so
       removing the looser one tightens access rather than loosening it.

    The residual false negative is deliberate and precision-first (CLAUDE.md
    rule 2, and the eval's precision==1.00 bar): dropping one of several
    policies on a table is not reported, because deciding whether the
    survivors are weaker is a semantic judgement that belongs to the
    prosecutor (R2/R4), not to a text-matching rule. A policy whose
    replacement is outright permissive is still caught — by the
    `USING (true)` collapse path, which does not depend on this one.
    """
    recreated = set(_extract_policies(after))
    still_guarded = _tables_with_policies(after)
    already_dropped = {_policy_name(m) for m in _DROP_POLICY_NAMED_RE.finditer(before)}

    hits: list[re.Match] = []
    for m in _DROP_POLICY_NAMED_RE.finditer(after):
        name = _policy_name(m)
        if name in already_dropped or name in recreated:
            continue
        table = _table_after(after, m.end())
        if table is not None and table in still_guarded:
            continue
        hits.append(m)
    return hits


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

        for m in _dropped_without_replacement(f.before, f.after):
            findings.append(
                _finding(
                    delta,
                    f,
                    before=f'(policy "{_policy_name(m)}" existed)',
                    after=_matched_line(f.after, m),
                    impact=(
                        f'Row-level-security policy "{_policy_name(m)}" was dropped in {f.path} '
                        "and not re-created, removing the access restriction it enforced."
                    ),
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
