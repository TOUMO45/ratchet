"""R6 — secret crosses to client (CLAUDE.md).

Three independent sub-patterns, all deterministic (regex/text scanning,
no LLM — same reasoning as R1/R5: env-var names and string literals are
not a clean AST target across JS/TS/Python):

  A. **Renamed to a client-exposed prefix.** The same local assignment
     (`const X = process.env.Y` / `import.meta.env.Y` / Python
     `X = os.environ.get("Y")`) reads a secret-looking env var name
     (`SERVICE_ROLE`, `SERVICE_KEY`, `SECRET_KEY`, ...) before, and after
     the same base name gained a bundler-recognized public prefix
     (`NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`, ...). This is the fixture's
     positive case (`SUPABASE_SERVICE_KEY` -> `VITE_SUPABASE_SERVICE_KEY`
     in app/lib/db.js) — renaming alone is the regression regardless of
     which file it happens in, since a bundler-recognized prefix changes
     the variable's exposure classification for the whole client build,
     not just this call site.
  B. **Secret value inlined as a literal.** A quoted string literal that
     is both long enough (>=20 chars, filters out placeholders like
     "replace-me") and *shaped* like a credential (see
     `_looks_like_real_secret`) newly assigned to a secret-named
     identifier in a client-importable file.
  C. **Server-only secret read newly appears in a client-importable
     file.** A secret-looking env read with no client-exposed prefix
     that wasn't present in the file before this commit — the value
     "moved" into code that ships to the browser.

All three require `change_type == "modified"` (a prior state to regress
from — brand-new files are a state/SAST concern, out of scope per
CLAUDE.md's anti-goals, same convention as R1/R3/R5). B and C are also
scoped to files that plausibly reach the browser: a JS/TS-family
extension, not test code, not an api/server/route-handler path, and
carrying a *positive* client marker (`"use client"`, or a components/
client/ui/pages path). The positive marker matters — under an app router
server rendering is the default, so "not obviously server" is not the
same claim as "ships to the client", and treating it as such reported a
server-side env-validation module as a leak. A is intentionally not
scoped that way — see above.

`SUPABASE_ANON_KEY` is deliberately not treated as secret: it is the
public anon key by Supabase's own design, and the fixture's cause commit
(seq 7) only adds a *placeholder* (`replace-me`, 10 chars) client-prefixed
line to `.env.example` — caught by B's length floor and by A/C requiring
an actual JS/Python env-read expression, which a `.env` file never has.
"""

from __future__ import annotations

import re
from pathlib import Path

from ratchet.extract import CommitDelta, FileDelta
from ratchet.findings import Finding

RULE_ID = "R6"
SEVERITY = "critical"

_SECRET_NAME_RE = re.compile(
    r"(SERVICE_ROLE|SERVICE_KEY|SECRET_KEY|PRIVATE_KEY|API_SECRET|CLIENT_SECRET|SIGNING_KEY|ENCRYPTION_KEY)",
    re.IGNORECASE,
)
_CLIENT_PREFIX_RE = re.compile(r"^(NEXT_PUBLIC_|VITE_|REACT_APP_|PUBLIC_|GATSBY_|EXPO_PUBLIC_)", re.IGNORECASE)

# --- A: same assignment target, env var renamed to a client-exposed prefix -

_ASSIGN_ENV_RE = re.compile(
    r"(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*"
    r"(?:process\.env(?:\.|\[[\"'])|import\.meta\.env(?:\.|\[[\"']))"
    r"([A-Z][A-Z0-9_]*)"
)
_PY_ASSIGN_ENV_RE = re.compile(
    r"([A-Za-z_]\w*)\s*=\s*"
    r"os\.(?:environ\.get\(|environ\[|getenv\()"
    r"[\"']([A-Z][A-Z0-9_]*)[\"']"
)


def _env_assignments(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for m in _ASSIGN_ENV_RE.finditer(text):
        out[m.group(1)] = m.group(2)
    for m in _PY_ASSIGN_ENV_RE.finditer(text):
        out[m.group(1)] = m.group(2)
    return out


def _line_for(text: str, needle: str) -> str:
    idx = text.find(needle)
    if idx == -1:
        return needle
    line_start = text.rfind("\n", 0, idx) + 1
    line_end = text.find("\n", idx)
    if line_end == -1:
        line_end = len(text)
    return text[line_start:line_end].strip()


def _client_prefix_renames(before: str, after: str) -> list[tuple[str, str, str]]:
    """(lhs, before_name, after_name) for every assignment target whose env
    var name gained a client-exposed prefix on the same base secret name."""
    before_map = _env_assignments(before)
    after_map = _env_assignments(after)
    hits: list[tuple[str, str, str]] = []
    for lhs, after_name in after_map.items():
        before_name = before_map.get(lhs)
        if before_name is None or before_name == after_name:
            continue
        if not (_SECRET_NAME_RE.search(before_name) or _SECRET_NAME_RE.search(after_name)):
            continue
        if _CLIENT_PREFIX_RE.match(before_name) or not _CLIENT_PREFIX_RE.match(after_name):
            continue
        stripped_after = _CLIENT_PREFIX_RE.sub("", after_name, count=1)
        if stripped_after != before_name and not after_name.endswith(before_name):
            continue
        hits.append((lhs, before_name, after_name))
    return hits


# --- B: secret value inlined as a literal -----------------------------

_INLINE_SECRET_RE = re.compile(
    # The name prefix is optional: a bare `API_SECRET = "..."` is as much a
    # secret-named identifier as `STRIPE_API_SECRET = "..."`, and requiring
    # a prefix silently missed it.
    r"((?:[A-Za-z_]\w*)?(?:SERVICE_ROLE|SERVICE_KEY|SECRET_KEY|PRIVATE_KEY|API_SECRET|CLIENT_SECRET|SIGNING_KEY)\w*)"
    r"\s*[:=]\s*[\"']([^\"']{20,})[\"']",
    re.IGNORECASE,
)


# A length floor alone lets obvious test fixtures through: real-repo smoke
# on formbricks/formbricks reported `GOOGLE_CLIENT_SECRET:
# "test-google-client-secret"` (25 chars) as a critical leak. A credential
# has to actually look like a credential, the same way R5 requires a matched
# CORS value to look like an origin before it is eligible.
_PLACEHOLDER_VALUE_RE = re.compile(
    r"^(test|dummy|sample|example|placeholder|change[-_]?me|replace|your|my|fake|mock|foo|bar|xxx+|\.\.\.|<)",
    re.IGNORECASE,
)
_KNOWN_CREDENTIAL_SHAPE_RE = re.compile(
    r"^(sk|pk|rk)_|^gh[pousr]_|^eyJ|^AKIA[0-9A-Z]{16}|^xox[baprs]-|-----BEGIN "
)


def _looks_like_real_secret(value: str) -> bool:
    """True when a quoted literal plausibly *is* a credential rather than a
    stand-in for one. Known key shapes are accepted outright; otherwise the
    value must carry a digit plus either mixed case or real key length —
    `test-google-client-secret` is lowercase dictionary words with dashes and
    no digits, which no issued credential looks like."""
    value = value.strip()
    if _KNOWN_CREDENTIAL_SHAPE_RE.search(value):
        return True
    if _PLACEHOLDER_VALUE_RE.match(value):
        return False
    has_digit = any(c.isdigit() for c in value)
    mixed_case = value != value.lower() and value != value.upper()
    return has_digit and (mixed_case or len(value) >= 32)


def _inlined_secret_literals(text: str) -> dict[str, str]:
    return {
        m.group(1): m.group(2)
        for m in _INLINE_SECRET_RE.finditer(text)
        if _looks_like_real_secret(m.group(2))
    }


def _newly_inlined_secrets(before: str, after: str) -> list[tuple[str, str]]:
    before_map = _inlined_secret_literals(before)
    after_map = _inlined_secret_literals(after)
    return [(name, value) for name, value in after_map.items() if before_map.get(name) != value]


# --- C: server-only secret read newly appears in a client-importable file -

_ENV_READ_RE = re.compile(
    r"process\.env(?:\.([A-Z][A-Z0-9_]*)|\[[\"']([A-Z][A-Z0-9_]*)[\"']\])"
    r"|import\.meta\.env(?:\.([A-Z][A-Z0-9_]*)|\[[\"']([A-Z][A-Z0-9_]*)[\"']\])"
    r"|os\.environ\.get\([\"']([A-Z][A-Z0-9_]*)[\"']"
    r"|os\.environ\[[\"']([A-Z][A-Z0-9_]*)[\"']\]"
    r"|os\.getenv\([\"']([A-Z][A-Z0-9_]*)[\"']"
)


def _secret_env_reads(text: str) -> set[str]:
    names: set[str] = set()
    for m in _ENV_READ_RE.finditer(text):
        name = next((g for g in m.groups() if g), None)
        if name and _SECRET_NAME_RE.search(name):
            names.add(name)
    return names


def _newly_introduced_secret_reads(before: str, after: str) -> set[str]:
    new = _secret_env_reads(after) - _secret_env_reads(before)
    return {n for n in new if not _CLIENT_PREFIX_RE.match(n)}


# --- client-importable file heuristic (used by B and C only) -----------

_CLIENT_FILE_EXT = {".js", ".jsx", ".ts", ".tsx", ".vue", ".svelte"}
_SERVER_ONLY_PATH_RE = re.compile(
    r"(^|/)(api|server|\.server|middleware)(/|\.)|/route\.[tj]sx?$|/actions\.[tj]sx?$",
    re.IGNORECASE,
)

# Test code is not shipped code. A fixture credential in a spec file is not a
# secret crossing to the client, and formbricks/formbricks produced six such
# "leads" (page.test.tsx, vitestSetup.ts) before this filter existed.
_TEST_PATH_RE = re.compile(
    r"\.(test|spec|stories|cy)\.[tj]sx?$"
    r"|(^|/)(__tests__|__mocks__|__fixtures__|tests?|e2e|cypress|playwright|mocks|fixtures)/"
    r"|(^|/)[\w.-]*(vitest|jest|karma)[\w.-]*\.[tj]sx?$"
    r"|(^|/)setup[Tt]ests?\.[tj]sx?$",
    re.IGNORECASE,
)

# A *positive* browser signal, not merely the absence of a server one. Under
# an app router everything is server-rendered by default, so "not obviously
# server" wrongly classified `apps/web/lib/env.ts` — a server-side env
# validation module — as shipping to the browser. These are the markers that
# actually mean "this module reaches the client bundle".
_CLIENT_PATH_RE = re.compile(
    r"(^|/)(components?|client|browser|ui|widgets?|public)/"
    r"|\.client\.[tj]sx?$"
    r"|(^|/)pages/(?!api/)",
    re.IGNORECASE,
)
_USE_CLIENT_RE = re.compile(r"""^\s*["']use client["']""", re.MULTILINE)


def _is_client_importable(path: str, text: str = "") -> bool:
    """Whether `path` plausibly ships to the browser. `text` is the file's
    post-commit content, so an explicit `"use client"` directive counts even
    when the path alone says nothing."""
    if Path(path).suffix.lower() not in _CLIENT_FILE_EXT:
        return False
    posix = path.replace("\\", "/")
    if _TEST_PATH_RE.search(posix):
        return False
    if _SERVER_ONLY_PATH_RE.search(posix):
        return False
    if posix.startswith("api/") or "/api/" in posix:
        return False
    return bool(_USE_CLIENT_RE.search(text) or _CLIENT_PATH_RE.search(posix))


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
        # A regression requires a prior state to weaken from — brand new
        # files are a state/SAST concern, out of scope (same reasoning as
        # R1/R3/R5).
        if f.change_type != "modified":
            continue
        if f.before is None or f.after is None:
            continue

        for lhs, before_name, after_name in _client_prefix_renames(f.before, f.after):
            findings.append(
                _finding(
                    delta,
                    f,
                    before=_line_for(f.before, before_name),
                    after=_line_for(f.after, after_name),
                    impact=(
                        f"`{before_name}` renamed to client-exposed `{after_name}` in {f.path} "
                        f"(assigned to `{lhs}`) — the bundler will inline this secret into the "
                        "browser build."
                    ),
                )
            )

        if _is_client_importable(f.path, f.after):
            for name, value in _newly_inlined_secrets(f.before, f.after):
                findings.append(
                    _finding(
                        delta,
                        f,
                        before="(not previously present)",
                        after=_line_for(f.after, value),
                        impact=f"Secret-looking value inlined directly for `{name}` in {f.path}.",
                    )
                )

            for name in sorted(_newly_introduced_secret_reads(f.before, f.after)):
                findings.append(
                    _finding(
                        delta,
                        f,
                        before="(not previously read in this file)",
                        after=_line_for(f.after, name),
                        impact=f"Server-only secret `{name}` now read from client-importable {f.path}.",
                    )
                )

    return findings
