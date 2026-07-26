"""R7 — rate limit / abuse-prevention check removed (CLAUDE.md style).

Two independent sub-patterns, deterministic, no LLM:

  A. **Python decorator removed.** A function that had a rate-limit
     decorator (`@ratelimit`, `@rate_limit`, `@limiter.limit`, `@throttle`,
     `@throttle_classes`, `@limits(calls=...)`, `@sleep_and_retry`) in the
     before AST no longer has one in the after AST — the function itself
     still exists under the same name, so the guard was stripped, not the
     endpoint deleted. AST-based (same technique as R3).

  B. **JS/TS middleware call removed.** The file imports a known rate-limit
     library (`express-rate-limit`, `express-slow-down`, `@upstash/ratelimit`,
     `rate-limiter-flexible`, `next-rate-limit`) and the number of rate-limit
     construction calls (`rateLimit(`, `slowDown(`, `RateLimiterMemory(`,
     `Ratelimit(`) strictly dropped between before and after. Regex/text-scan
     with an import guard, same discipline as R5's TLS-context check.

All fire only on `change_type == "modified"` — a brand-new file has no
prior guard to remove (state/SAST, out of scope per CLAUDE.md anti-goals).
"""

from __future__ import annotations

import re

from tree_sitter import Node, Tree

from ratchet.extract import CommitDelta, FileDelta
from ratchet.findings import Finding

RULE_ID = "R7"
SEVERITY = "high"


# --- A: Python rate-limit decorator removed ------------------------------

# Full decorator text (identifier or dotted path, without any call args).
# Matched against a normalized form of `@thing.other(...)` -> `thing.other`.
_PY_RL_DECORATOR_RE = re.compile(
    r"""^(?:
          ratelimit
        | rate_limit
        | throttle
        | throttle_classes
        | limits
        | sleep_and_retry
        | [A-Za-z_]\w*\.(?: limit | shared_limit | ratelimit | rate_limit )
    )$""",
    re.VERBOSE,
)


def _decorator_path(decorator_node: Node) -> str | None:
    """Full identifier path of the decorator target.

    `@ratelimit(...)` -> "ratelimit", `@limiter.limit("5/m")` -> "limiter.limit",
    `@router.get(...)` -> "router.get". Excludes the leading `@` and any call
    parentheses/arguments. Returns None if the shape isn't recognised."""
    if len(decorator_node.children) < 2:
        return None
    target = decorator_node.children[1]
    if target.type == "call":
        func = target.child_by_field_name("function")
        if func is None:
            return None
        target = func
    return _dotted(target)


def _dotted(node: Node) -> str | None:
    if node.type == "identifier":
        return node.text.decode("utf-8")
    if node.type == "attribute":
        obj = node.child_by_field_name("object")
        attr = node.child_by_field_name("attribute")
        if obj is None or attr is None:
            return None
        head = _dotted(obj)
        if head is None:
            return None
        return f"{head}.{attr.text.decode('utf-8')}"
    return None


def _is_rate_limit_decorator(path: str) -> bool:
    return bool(_PY_RL_DECORATOR_RE.match(path))


def _collect_decorated(tree: Tree | None) -> dict[str, list[str]]:
    """function name -> full decorator paths for every function_definition
    in the tree — decorated OR bare. An undecorated function shows as
    `name -> []`, which is deliberate: a function that lost its ONLY
    decorator between before and after must still be visible in `after` for
    the stripped-decorator diff to be computed."""
    result: dict[str, list[str]] = {}
    if tree is None:
        return result

    def record(fn_node: Node, decorators: list[Node]) -> None:
        name_node = fn_node.child_by_field_name("name")
        if name_node is None:
            return
        fname = name_node.text.decode("utf-8")
        paths = [p for p in (_decorator_path(d) for d in decorators) if p]
        result.setdefault(fname, []).extend(paths)

    def walk(node: Node) -> None:
        if node.type == "decorated_definition":
            decorators = [c for c in node.children if c.type == "decorator"]
            inner = next(
                (c for c in node.children if c.type in ("function_definition", "class_definition")),
                None,
            )
            if inner is not None:
                record(inner, decorators)
            # Do not descend further — the wrapped function has been recorded
            # already, and walking into it would double-record it as bare.
            return
        if node.type in ("function_definition", "class_definition"):
            record(node, [])
        for c in node.children:
            walk(c)

    walk(tree.root_node)
    return result


def _python_decorator_removed(f: FileDelta) -> list[tuple[str, str, list[str], list[str]]]:
    """(fname, stripped_decorator, before_decorators, after_decorators) per
    function that lost a rate-limit decorator while surviving."""
    if f.language != "python" or f.ast_before is None or f.ast_after is None:
        return []
    before_map = _collect_decorated(f.ast_before)
    after_map = _collect_decorated(f.ast_after)
    out: list[tuple[str, str, list[str], list[str]]] = []
    for fname, before_decs in before_map.items():
        after_decs = after_map.get(fname)
        if after_decs is None:
            continue
        before_rl = [d for d in before_decs if _is_rate_limit_decorator(d)]
        after_rl = {d for d in after_decs if _is_rate_limit_decorator(d)}
        stripped = [d for d in before_rl if d not in after_rl]
        if stripped:
            out.append((fname, stripped[0], before_decs, after_decs))
    return out


# --- B: JS/TS middleware / limiter construction dropped ------------------

_JS_RL_LIB_IMPORT_RE = re.compile(
    r"""(?xi)
    (?:require\s*\(\s*|from\s+|import\s*\(\s*)
    ['"](?:
          express-rate-limit
        | express-slow-down
        | @upstash/ratelimit
        | rate-limiter-flexible
        | next-rate-limit
        | @nestjs/throttler
        | fastify-rate-limit
        | @fastify/rate-limit
        | koa-ratelimit
    )['"]
    """,
)

# Constructors/factories a rate-limit library exposes. Named tightly to
# avoid false-firing on any English word: uppercase-first for `RateLimit*`
# and `Ratelimit`, and full names for the lower-case entry points.
_JS_RL_CALL_RE = re.compile(
    r"""\b(?:
          rateLimit
        | slowDown
        | Ratelimit
        | RateLimiterMemory
        | RateLimiterRedis
        | RateLimiterCluster
        | RateLimiterMongo
        | ThrottlerGuard
        | ThrottlerModule
    )\s*\(""",
    re.VERBOSE,
)


def _js_rate_limit_call_dropped(f: FileDelta) -> int | None:
    """Positive count of rate-limit calls dropped from a JS/TS file that
    imports one of the known rate-limit libraries. None if the language
    doesn't apply or no import is present.

    Requires both before AND after to still import the library, OR at
    minimum for the before to have had it — if after removed the import
    outright, that's still a removal of the whole subsystem and counts.
    We match on "before had the import" so we don't fire on a file that
    never used a rate-limit library at all."""
    if f.language not in ("javascript", "typescript", "tsx"):
        return None
    if f.before is None or f.after is None:
        return None
    if not _JS_RL_LIB_IMPORT_RE.search(f.before):
        return None
    before_calls = len(_JS_RL_CALL_RE.findall(f.before))
    after_calls = len(_JS_RL_CALL_RE.findall(f.after))
    dropped = before_calls - after_calls
    return dropped if dropped > 0 else None


# --- assemble findings ---------------------------------------------------

def _finding(
    delta: CommitDelta,
    file: FileDelta,
    before: str,
    after: str,
    impact: str,
) -> Finding:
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
        if f.change_type != "modified":
            continue

        for fname, stripped, before_decs, after_decs in _python_decorator_removed(f):
            before = ("@" + " @".join(before_decs)) if before_decs else "(no decorators)"
            after = ("@" + " @".join(after_decs)) if after_decs else "(no decorators)"
            findings.append(
                _finding(
                    delta,
                    f,
                    before=before,
                    after=after,
                    impact=(
                        f"Rate-limit decorator `@{stripped}` removed from `{fname}` in "
                        f"{f.path} — the endpoint no longer bounds request frequency."
                    ),
                )
            )

        dropped = _js_rate_limit_call_dropped(f)
        if dropped:
            findings.append(
                _finding(
                    delta,
                    f,
                    before=f"{dropped} rate-limit call(s) present",
                    after="rate-limit call(s) removed",
                    impact=(
                        f"Rate-limit middleware removed from {f.path} — routes served by "
                        f"this file no longer bound request frequency."
                    ),
                )
            )

    return findings
