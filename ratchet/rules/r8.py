"""R8 — input validation / sanitization schema weakened (CLAUDE.md style).

Two independent sub-patterns, deterministic, no LLM — schemas are chained
expressions across JS/TS/Python and don't share a clean AST target, so
regex/text-scan with an import guard (same discipline as R5's TLS-context
check and R6's client-scope check).

  A. **Schema chain shrank.** The file imports one of the validation
     libraries (zod / yup / joi / superstruct / valibot). A same-named
     schema assignment (`const email = z.string().min(3).email()`) exists
     in both before and after, and the after chain contains a strict
     subset of the constraint calls the before chain had. Fires only when
     a constraint was removed — a chain reordered or extended stays quiet.

  B. **Validation call deleted.** The file imports one of the validation
     libraries, and the count of validation entry-point calls (`.parse(`,
     `.safeParse(`, `.parseAsync(`, `.safeParseAsync(`, `.validate(`,
     `.validateSync(`, `.assert(`, plus pydantic `.model_validate(`,
     `.parse_obj(`, `.parse_raw(`) strictly dropped between before and
     after. A schema being defined but no longer applied is a weakening of
     equivalent shape to the constraint chain shrinking on the schema
     itself.

Both fire only on `change_type == "modified"` — a brand-new file has no
prior validation to remove (state/SAST, out of scope per CLAUDE.md
anti-goals). Both require the file to actually import a validation library
so that a call named `.parse(` on an unrelated data structure (a Python
`argparse` parser, a URL parse, ...) cannot be mistaken for a schema
validation entry point.
"""

from __future__ import annotations

import re

from ratchet.extract import CommitDelta, FileDelta
from ratchet.findings import Finding

RULE_ID = "R8"
SEVERITY = "high"


# --- import guards -------------------------------------------------------

_JS_VALIDATION_IMPORT_RE = re.compile(
    r"""(?xi)
    (?:require\s*\(\s*|from\s+|import\s*\(\s*)
    ['"](?:
          zod
        | yup
        | joi
        | @hapi/joi
        | superstruct
        | valibot
        | class-validator
    )['"]
    """,
)

_PY_VALIDATION_IMPORT_RE = re.compile(
    r"^\s*(?:import|from)\s+(?:pydantic|marshmallow|voluptuous|cerberus|attrs)\b",
    re.MULTILINE,
)


def _has_validation_import(f: FileDelta) -> bool:
    """True iff before-or-after imports one of the validation libraries."""
    for text in (f.before, f.after):
        if text is None:
            continue
        if f.language in ("javascript", "typescript", "tsx"):
            if _JS_VALIDATION_IMPORT_RE.search(text):
                return True
        if f.language == "python":
            if _PY_VALIDATION_IMPORT_RE.search(text):
                return True
    return False


# --- A: schema chain shrank ---------------------------------------------
#
# Zod/Yup/Joi/Valibot chains all look like `builder.foo().bar().baz(...)`
# — every constraint is a call on the previous return. Capturing the set
# of method names in the chain is enough to spot a lost constraint.

_CONSTRAINT_METHODS = frozenset({
    # zod
    "min", "max", "length", "email", "url", "uuid", "regex",
    "int", "positive", "negative", "nonnegative", "nonpositive",
    "nonempty", "refine", "superRefine", "datetime", "ip", "cidr",
    "startsWith", "endsWith", "includes", "trim", "toLowerCase",
    "toUpperCase", "brand", "readonly", "strict", "strip",
    # yup / joi additions
    "matches", "oneOf", "notOneOf", "integer", "required", "defined",
    "test", "pattern", "alphanum", "token", "guid", "hex",
    # valibot
    "minLength", "maxLength", "minValue", "maxValue",
})

_JS_VAR_ASSIGN_RE = re.compile(
    r"""
    \b(?:const|let|var|export\s+const|export\s+let|export\s+var)\s+
    ([A-Za-z_$][\w$]*)\s*(?::\s*[^=;\n]+)?\s*=\s*
    ([^;\n]+)
    """,
    re.VERBOSE,
)

# Object-literal property style used inside `z.object({...})` etc.:
#   email: z.string().email().min(5).max(320),
# The property key is captured; the value must start with a schema builder
# head (see _SCHEMA_BUILDER_HEAD_RE) so that unrelated `foo: something()`
# lines never turn into schema assignments.
_JS_PROP_ASSIGN_RE = re.compile(
    r"""
    (?m)^\s*
    ([A-Za-z_$][\w$]*)\s*:\s*
    ((?:z|Yup|yup|Joi|joi|v|s)\.[A-Za-z_$][\w$]*\s*\([^\n]*)
    """,
    re.VERBOSE,
)

_CHAIN_CALL_RE = re.compile(r"\.([A-Za-z_$][\w$]*)\s*\(")
_SCHEMA_BUILDER_HEAD_RE = re.compile(
    r"^\s*(?:z|Yup|yup|Joi|joi|v|s)\.[A-Za-z_$][\w$]*\s*\("
)


def _chain_methods(expr: str) -> set[str]:
    return {m for m in _CHAIN_CALL_RE.findall(expr) if m in _CONSTRAINT_METHODS}


def _js_schema_assignments(text: str) -> dict[str, tuple[str, set[str]]]:
    """assignment name -> (raw expression text, set of constraint method
    names in the chain). Covers both variable-style `const foo = z.string()...`
    and object-property-style `foo: z.string()...` inside e.g. `z.object({...})`.
    Only expressions beginning with a schema builder head are kept, so an
    unrelated `handler = req.body.parse(...)` cannot be mistaken for a
    schema definition.

    A schema-name that occurs MORE THAN ONCE in the file is dropped, not
    kept with a last-write-wins value: a validations package typically
    defines several sibling schemas sharing the same property keys (a
    `title:` / `clientName:` / `priority:` in each of several z.object
    schemas), and comparing the last-in-file occurrence in `before` to the
    last-in-file occurrence in `after` reports weakenings that don't
    actually exist — the two occurrences are simply different schemas. Fail
    closed on the ambiguity, same discipline as R5's TLS-context check.
    Real-world FP that motivated this: eagleprotectindonesia/guards_app_backend
    commits 2aa18ccbaa / ca141cf397 / d39e02fc00 in packages/validations/src/index.ts.
    """
    hits: dict[str, list[tuple[str, set[str]]]] = {}
    for m in _JS_VAR_ASSIGN_RE.finditer(text):
        name = m.group(1)
        expr = m.group(2).strip()
        if _SCHEMA_BUILDER_HEAD_RE.match(expr):
            hits.setdefault(name, []).append((expr, _chain_methods(expr)))
    for m in _JS_PROP_ASSIGN_RE.finditer(text):
        name = m.group(1)
        expr = m.group(2).strip().rstrip(",")
        hits.setdefault(name, []).append((expr, _chain_methods(expr)))
    return {n: v[0] for n, v in hits.items() if len(v) == 1}


def _schema_chain_shrunk(f: FileDelta) -> list[tuple[str, str, str, set[str]]]:
    """(name, before_expr, after_expr, dropped_methods) per schema whose
    constraint set strictly shrank in after — constraints removed and none
    added. A chain that swaps one constraint for another (e.g. `.min(1)`
    replaced with `.regex(objectIdRegex)`) is a REPLACEMENT, not a shrink:
    the new constraint may be stricter, weaker, or equivalent, and this
    deterministic rule can't say which. Fail closed on the ambiguity, same
    discipline as R5's TLS-context check.

    Real-world FP class that motivated the added-methods filter:
    SRV30/Box_Office_Inc-Movie_Sim replaced `z.string().min(1, "X is required")`
    with `z.string().regex(objectIdRegex, "Invalid X format")` across ~10
    fields — a strictly stricter transformation (regex implies non-empty)
    that the shrunk-set check reported as a weakening.
    """
    if f.language not in ("javascript", "typescript", "tsx"):
        return []
    if f.before is None or f.after is None:
        return []
    before = _js_schema_assignments(f.before)
    after = _js_schema_assignments(f.after)
    out: list[tuple[str, str, str, set[str]]] = []
    for name, (before_expr, before_methods) in before.items():
        after_pair = after.get(name)
        if after_pair is None:
            continue
        after_expr, after_methods = after_pair
        dropped = before_methods - after_methods
        added = after_methods - before_methods
        if dropped and not added:
            out.append((name, before_expr, after_expr, dropped))
    return out


# --- B: validation entry-point call deleted -----------------------------

_VALIDATION_CALL_RE = re.compile(
    r"""\.(?:
          parse
        | safeParse
        | parseAsync
        | safeParseAsync
        | validate
        | validateSync
        | assert
        | model_validate
        | model_validate_json
        | parse_obj
        | parse_raw
    )\s*\(""",
    re.VERBOSE,
)


def _validation_calls_dropped(f: FileDelta) -> int | None:
    """Positive count only when the after file has ZERO validation entry
    points and the before file had at least one — i.e. validation was
    completely removed from this file, not decremented.

    A file that simply had 5 `.parse(` calls before and 1 after is almost
    always a refactor that consolidated the boilerplate into a helper
    (validation preserved, just relocated), not a weakening — real-world
    FP that motivated the tightening: shiphrahx/scoop commit 66f37d517f
    collapsed 5 `client.messages.parse(...)` sites into one `parseStructured`
    helper. False negative (a genuine 2->1 removal) is safer than the
    refactor false positive, per CLAUDE.md and the R5 library-collision
    fix's precedent.
    """
    if not _has_validation_import(f):
        return None
    if f.before is None or f.after is None:
        return None
    before_calls = len(_VALIDATION_CALL_RE.findall(f.before))
    after_calls = len(_VALIDATION_CALL_RE.findall(f.after))
    if before_calls > 0 and after_calls == 0:
        return before_calls
    return None


# --- assemble findings --------------------------------------------------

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
        if not _has_validation_import(f):
            continue

        for name, before_expr, after_expr, dropped in _schema_chain_shrunk(f):
            findings.append(
                _finding(
                    delta,
                    f,
                    before=before_expr,
                    after=after_expr,
                    impact=(
                        f"Validation schema `{name}` in {f.path} lost constraint(s): "
                        f"{', '.join(sorted(dropped))} — inputs previously rejected are now accepted."
                    ),
                )
            )

        dropped_calls = _validation_calls_dropped(f)
        if dropped_calls:
            findings.append(
                _finding(
                    delta,
                    f,
                    before=f"{dropped_calls} validation call(s) present",
                    after="validation call(s) removed",
                    impact=(
                        f"Schema validation call removed from {f.path} — inputs reach the "
                        f"handler without being checked against the schema."
                    ),
                )
            )

    return findings
