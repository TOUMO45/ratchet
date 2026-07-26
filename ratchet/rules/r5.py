"""R5 — trust boundary widened (CLAUDE.md).

Patterns, all deterministic (no LLM), all "this is config, not structured
code" so regex + text scanning rather than AST — same reasoning as R1
(and unlike R3, whose python decorators are a clean AST target):

  - CORS origin allowlist collapses to `*` (FastAPI/Starlette
    `allow_origins=`, Express `cors({origin: ...})`, generic `origins:`)
  - `verify=False` (Python requests/httpx TLS verification)
  - `rejectUnauthorized: false` (Node TLS)
  - `InsecureSkipVerify: true` (Go TLS)
  - CSRF protection disabled (Flask-WTF, Django, common JS middleware)
  - A cookie's `secure` / `httponly` / `samesite` flag is dropped

These patterns span Python, JS, Go and plain config text, so — deliberately
unlike R1/R3 — this rule does not filter by `FileDelta.language`; it scans
any modified file's raw before/after text. Everything still requires an
existing prior state to weaken: brand-new files are skipped, matching R1
and R3's reasoning that a control absent since a file's first commit is a
state/SAST finding, not a regression, and out of scope per CLAUDE.md's
anti-goals.
"""

from __future__ import annotations

import re

from ratchet.extract import CommitDelta, FileDelta
from ratchet.findings import Finding

RULE_ID = "R5"
SEVERITY = "high"

# --- TLS-verification-off flags -----------------------------------------
#
# The three flag names below all mean "skip a TLS certificate check" *in
# their respective TLS-config types*, but each is also a plausible field
# name in unrelated code. Real-world false positive that motivated the
# context check: `denn-gubsky/loomcycle` uses `InsecureSkipVerify` inside
# `websocket.AcceptOptions{}` (coder/websocket), where it disables the
# WebSocket Origin check — nothing to do with TLS. Scanning by name alone
# fired R5 on that commit; scanning with the enclosing-struct check
# correctly ignores it. See tests/test_r5_tls_context.py.
#
# Each entry is (pattern, kind, description). `kind` selects the
# per-language context check in `_in_tls_context`.
_TLS_OFF_PATTERNS: list[tuple[re.Pattern, str, str]] = [
    (re.compile(r"\bverify\s*=\s*False\b"), "python", "TLS certificate verification disabled (`verify=False`)"),
    (re.compile(r"\brejectUnauthorized\s*:\s*false\b", re.IGNORECASE), "js", "TLS certificate verification disabled (`rejectUnauthorized: false`)"),
    (re.compile(r"\bInsecureSkipVerify\s*:\s*true\b", re.IGNORECASE), "go", "TLS certificate verification disabled (`InsecureSkipVerify: true`)"),
]

_CSRF_PATTERN = re.compile(
    r"\bCSRF_ENABLED\s*=\s*False\b"
    r"|\bWTF_CSRF_ENABLED\s*=\s*False\b"
    r"|@csrf_exempt\b"
    r"|\bcsrf_exempt\s*\("
    r"|\bcsrfProtection\s*:\s*false\b"
    r"|\bcsrf\s*:\s*false\b",
    re.IGNORECASE,
)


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


# --- TLS-context guard for the three verification-off flags --------------

_IDENT_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_."
)

# Text-based, so string/comment contents can technically desync the
# bracket balance. That's fine here: a desync makes the identifier
# scan resolve to something outside the TLS allowlist, which fails
# closed (no finding) — the safe direction per CLAUDE.md.
def _enclosing_opener(text: str, offset: int) -> tuple[str, str] | None:
    """Innermost `{` / `(` / `[` that frames `offset`, plus the identifier
    immediately preceding it. None at file scope."""
    depth = 0
    i = offset - 1
    while i >= 0:
        c = text[i]
        if c in ")]}":
            depth += 1
        elif c in "([{":
            if depth == 0:
                j = i - 1
                while j >= 0 and text[j] in " \t\r\n":
                    j -= 1
                end = j + 1
                while j >= 0 and text[j] in _IDENT_CHARS:
                    j -= 1
                return c, text[j + 1 : end]
            depth -= 1
        i -= 1
    return None


_GO_TLS_CONFIG_TYPES = {"tls.Config", "TLSConfig", "TLSClientConfig"}
_GO_TLS_IMPORT_RE = re.compile(r'"crypto/tls"')

_PY_HTTP_MODULES = {"requests", "httpx", "urllib3", "aiohttp"}
_PY_HTTP_METHOD_TAILS = {
    "get", "post", "put", "delete", "patch", "head", "options",
    "request", "send", "Client", "AsyncClient", "Session",
}
_PY_HTTP_IMPORT_RE = re.compile(
    r"^\s*(?:import|from)\s+(?:requests|httpx|urllib3|aiohttp)\b",
    re.MULTILINE,
)

_JS_TLS_LIB_IMPORT_RE = re.compile(
    r"""(?xi)
    (?:require\s*\(\s*|from\s+|import\s*\(\s*)
    ['"](?:node:)?(?:https?|tls|axios|node-fetch|got|undici|request)['"]
    """,
)


def _in_tls_context(kind: str, text: str, match_start: int) -> bool:
    """True iff `match_start` is inside a genuine TLS-configuration frame
    for its language. Fails closed: unknown → False."""
    enc = _enclosing_opener(text, match_start)
    if enc is None:
        return False
    opener, name = enc

    if kind == "go":
        if opener != "{":
            return False
        if name in _GO_TLS_CONFIG_TYPES:
            return True
        if name == "Config" and _GO_TLS_IMPORT_RE.search(text):
            return True
        return False

    if kind == "python":
        if opener != "(" or not name:
            return False
        if not _PY_HTTP_IMPORT_RE.search(text):
            return False
        head = name.split(".", 1)[0]
        tail = name.rsplit(".", 1)[-1]
        return head in _PY_HTTP_MODULES or tail in _PY_HTTP_METHOD_TAILS

    if kind == "js":
        if opener != "{":
            return False
        return bool(_JS_TLS_LIB_IMPORT_RE.search(text))

    return False


def _newly_introduced_in_tls_context(
    pattern: re.Pattern, kind: str, before: str, after: str
) -> re.Match | None:
    """First `after` match that (a) sits inside a TLS-config frame and
    (b) had no TLS-context counterpart already in `before`. A pattern
    that was already present-and-in-context isn't a regression."""
    before_has_tls_ctx = any(
        _in_tls_context(kind, before, m.start()) for m in pattern.finditer(before)
    )
    if before_has_tls_ctx:
        return None
    for m in pattern.finditer(after):
        if _in_tls_context(kind, after, m.start()):
            return m
    return None


# --- CORS origin allowlist widened to * ---------------------------------

_ORIGIN_KEY_RE = re.compile(
    r"\b(?:allow_origins|origins|origin)\s*[:=]\s*(\[[^\]]*\]|\"[^\"]*\"|'[^']*')",
    re.IGNORECASE,
)
_CREDENTIALS_ON_RE = re.compile(r"\b(?:allow_credentials|credentials)\s*[:=]\s*(?:True|true)\b")


def _origin_entries(value: str) -> list[str]:
    inner = value.strip()
    if inner.startswith("[") and inner.endswith("]"):
        inner = inner[1:-1]
    return [p.strip().strip("\"'").strip() for p in inner.split(",") if p.strip()]


def _is_wildcard_origin(value: str) -> bool:
    return any(entry == "*" for entry in _origin_entries(value))


_DOMAIN_LIKE_RE = re.compile(r"^[\w*.-]+\.[a-zA-Z]{2,}$")


def _looks_like_origin_entry(entry: str) -> bool:
    """True for entries that plausibly denote an origin: `*`, `null`, a URL,
    `localhost[:port]`, or a bare domain. Rejects incidental text that
    happens to sit after `origin(s) = '...'` in real code — e.g.
    `origin = ', '.join(origin)`, a separator string, not a config value."""
    if entry in ("*", "null"):
        return True
    if "://" in entry:
        return True
    if entry.startswith("localhost"):
        return True
    return bool(_DOMAIN_LIKE_RE.match(entry))


def _looks_like_origin_value(value: str) -> bool:
    entries = _origin_entries(value)
    return bool(entries) and all(_looks_like_origin_entry(e) for e in entries)


def _cors_widened(before: str, after: str) -> tuple[str, str] | None:
    """(before_value, after_value) if the *first* origins config in the file
    went from a real allowlist to one containing a bare `*` entry. Scoped to
    the origins key specifically — allow_methods=["*"]/allow_headers=["*"]
    are common and unrelated, so a blanket "*" search would false-positive
    on nearly every CORS config. Matched values are further required to
    look like actual origins (see _looks_like_origin_value) so an unrelated
    `origin = ', '.join(...)` reassignment elsewhere in the file can't be
    mistaken for a real "before" config."""
    before_values = [v for v in _ORIGIN_KEY_RE.findall(before) if _looks_like_origin_value(v)]
    after_values = [v for v in _ORIGIN_KEY_RE.findall(after) if _looks_like_origin_value(v)]
    if not before_values or not after_values:
        return None
    before_val, after_val = before_values[0], after_values[0]
    if not _is_wildcard_origin(before_val) and _is_wildcard_origin(after_val):
        return before_val, after_val
    return None


# --- cookie security flags dropped --------------------------------------

_SET_COOKIE_RE = re.compile(r"\.set_cookie\s*\(|\bres(?:ponse)?\.cookie\s*\(", re.IGNORECASE)
_COOKIE_NAME_RE = re.compile(r'^\s*["\']([^"\']+)["\']')
_SECURE_TRUE_RE = re.compile(r"\bsecure\s*=\s*True\b|\bsecure\s*:\s*true\b", re.IGNORECASE)
_HTTPONLY_TRUE_RE = re.compile(r"\bhttponly\s*=\s*True\b|\bhttpOnly\s*:\s*true\b", re.IGNORECASE)
_SAMESITE_STRICT_RE = re.compile(
    r'\bsamesite\s*=\s*["\']?(?:strict|lax)["\']?\b|\bsameSite\s*:\s*["\']?(?:[Ss]trict|[Ll]ax)["\']?\b'
)


def _call_args(text: str, from_index: int) -> str | None:
    """Balanced-paren scan for a call's argument text, given the index of
    (or just before) its opening '('."""
    open_idx = text.find("(", from_index)
    if open_idx == -1:
        return None
    depth, i = 1, open_idx + 1
    while i < len(text) and depth > 0:
        if text[i] == "(":
            depth += 1
        elif text[i] == ")":
            depth -= 1
        i += 1
    if depth != 0:
        return None
    return text[open_idx + 1 : i - 1]


def _cookie_calls(text: str) -> dict[str, str]:
    calls: dict[str, str] = {}
    for m in _SET_COOKIE_RE.finditer(text):
        args = _call_args(text, m.end() - 1)
        if args is None:
            continue
        name_m = _COOKIE_NAME_RE.match(args)
        key = name_m.group(1) if name_m else args[:30]
        calls[key] = args
    return calls


def _dropped_cookie_flags(before: str, after: str) -> list[tuple[str, str, str]]:
    """(before_evidence, after_evidence, flag_description) for every
    same-named set_cookie(...) call that had a security flag on before and
    lost it (removed or flipped false) after."""
    before_calls = _cookie_calls(before)
    after_calls = _cookie_calls(after)
    hits: list[tuple[str, str, str]] = []
    for name, after_args in after_calls.items():
        before_args = before_calls.get(name)
        if before_args is None:
            continue
        for flag_re, label in (
            (_SECURE_TRUE_RE, "secure"),
            (_HTTPONLY_TRUE_RE, "httponly"),
            (_SAMESITE_STRICT_RE, "samesite"),
        ):
            if flag_re.search(before_args) and not flag_re.search(after_args):
                hits.append(
                    (
                        f'set_cookie("{name}", ...) with `{label}` set',
                        f'set_cookie("{name}", ...) — `{label}` no longer set',
                        label,
                    )
                )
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
        # A regression requires a prior state to weaken from — brand new
        # files are a state/SAST concern, out of scope (same reasoning as
        # R1/R3).
        if f.change_type != "modified":
            continue
        if f.before is None or f.after is None:
            continue

        cors = _cors_widened(f.before, f.after)
        if cors is not None:
            before_val, after_val = cors
            impact = f"CORS origin allowlist in {f.path} widened to `*`"
            if _CREDENTIALS_ON_RE.search(f.after):
                impact += " while credentials are allowed — any site can make authenticated cross-origin requests."
            else:
                impact += " — any site can make cross-origin requests."
            findings.append(
                _finding(delta, f, before=f"origins={before_val}", after=f"origins={after_val}", impact=impact)
            )

        for pattern, kind, description in _TLS_OFF_PATTERNS:
            m = _newly_introduced_in_tls_context(pattern, kind, f.before, f.after)
            if m:
                findings.append(
                    _finding(
                        delta,
                        f,
                        before="(not previously present)",
                        after=_matched_line(f.after, m),
                        impact=f"{description} in {f.path}.",
                    )
                )

        csrf_match = _newly_introduced(_CSRF_PATTERN, f.before, f.after)
        if csrf_match:
            findings.append(
                _finding(
                    delta,
                    f,
                    before="(not previously present)",
                    after=_matched_line(f.after, csrf_match),
                    impact=f"CSRF protection disabled in {f.path}.",
                )
            )

        for before_ev, after_ev, label in _dropped_cookie_flags(f.before, f.after):
            findings.append(
                _finding(
                    delta,
                    f,
                    before=before_ev,
                    after=after_ev,
                    impact=f"Cookie `{label}` flag dropped in {f.path}.",
                )
            )

    return findings
