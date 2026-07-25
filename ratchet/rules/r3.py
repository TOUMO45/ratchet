"""R3 — auth guard stripped (CLAUDE.md).

Pattern: a function that had a security decorator (`@login_required`,
`@requires_auth`, `[Authorize]`-style names, ...) in the "before" AST no
longer has it in the "after" AST, while the function itself still exists
under the same name — i.e. an existing guard was removed, not a function
that never had one.

Deterministic AST rule, no LLM — this is the rule PLAN.md explicitly keeps
on tree-sitter (python parses clean; see STATE.md's P1 notes), unlike R1
which falls back to regex/line-diff for Postgres SQL.

Only python is wired up for now (the fixture and tree-sitter-python are
both clean here); "route moved to a public router" — the other half of
R3's CLAUDE.md description — needs app-level knowledge of which routers
are protected and isn't attempted by this single-commit AST diff.
"""

from __future__ import annotations

import re

from tree_sitter import Node, Tree

from ratchet.extract import CommitDelta, FileDelta
from ratchet.findings import Finding

RULE_ID = "R3"
SEVERITY = "critical"

_CAMEL_RE = re.compile(r"(?<!^)(?=[A-Z])")

_AUTH_DECORATOR_RE = re.compile(
    r"^(login_required|requires?_auth|auth_required|permission_required|"
    r"roles?_required|is_authenticated|authenticated|authorize[d]?|"
    r"jwt_required|staff_member_required|admin_required|require_login)$"
)


def _normalize(name: str) -> str:
    return _CAMEL_RE.sub("_", name).lower()


def _is_auth_decorator(name: str) -> bool:
    return bool(_AUTH_DECORATOR_RE.match(_normalize(name)))


def _callee_name(node: Node) -> str | None:
    """Base identifier of a decorator expression: `login_required`,
    `router.get` -> "get", `login_required()` -> "login_required"."""
    if node.type == "identifier":
        return node.text.decode("utf-8")
    if node.type == "attribute":
        attr = node.child_by_field_name("attribute")
        return attr.text.decode("utf-8") if attr is not None else None
    if node.type == "call":
        func = node.child_by_field_name("function")
        return _callee_name(func) if func is not None else None
    return None


def _decorator_name(decorator_node: Node) -> str | None:
    if len(decorator_node.children) < 2:
        return None
    return _callee_name(decorator_node.children[1])


def _collect_decorated(tree: Tree | None) -> dict[str, list[str]]:
    """function/class name -> decorator base names, for every
    decorated_definition anywhere in the tree (top-level or nested)."""
    result: dict[str, list[str]] = {}
    if tree is None:
        return result

    def walk(node: Node) -> None:
        if node.type == "decorated_definition":
            decorators = [c for c in node.children if c.type == "decorator"]
            inner = next(
                (c for c in node.children if c.type in ("function_definition", "class_definition")),
                None,
            )
            if inner is not None:
                name_node = inner.child_by_field_name("name")
                if name_node is not None:
                    fname = name_node.text.decode("utf-8")
                    names = [n for n in (_decorator_name(d) for d in decorators) if n]
                    result.setdefault(fname, []).extend(names)
        for c in node.children:
            walk(c)

    walk(tree.root_node)
    return result


def _finding(
    delta: CommitDelta,
    file: FileDelta,
    fname: str,
    stripped: str,
    before_decorators: list[str],
    after_decorators: list[str],
) -> Finding:
    before = ("@" + " @".join(before_decorators)) if before_decorators else "(no decorators)"
    after = ("@" + " @".join(after_decorators)) if after_decorators else "(no decorators)"
    return Finding(
        rule=RULE_ID,
        severity=SEVERITY,
        commit=delta.sha,
        timestamp=delta.timestamp,
        file=file.path,
        before=before,
        after=after,
        impact=(
            f"Auth guard `@{stripped}` removed from `{fname}` in {file.path} — "
            "the route is now reachable without authentication."
        ),
        verdict="confirmed",
    )


def detect(delta: CommitDelta) -> list[Finding]:
    findings: list[Finding] = []

    for f in delta.files:
        if f.language != "python" or f.change_type != "modified":
            continue
        if f.ast_before is None or f.ast_after is None:
            continue

        before_map = _collect_decorated(f.ast_before)
        after_map = _collect_decorated(f.ast_after)

        for fname, before_decorators in before_map.items():
            after_decorators = after_map.get(fname)
            if after_decorators is None:
                continue  # function itself disappeared — not this rule's concern

            before_auth = [d for d in before_decorators if _is_auth_decorator(d)]
            after_auth = {d for d in after_decorators if _is_auth_decorator(d)}
            stripped = [d for d in before_auth if d not in after_auth]
            if stripped:
                findings.append(_finding(delta, f, fname, stripped[0], before_decorators, after_decorators))

    return findings
