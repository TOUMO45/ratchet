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

# --- simple newly-introduced insecure flags -----------------------------

_SIMPLE_PATTERNS: list[tuple[re.Pattern, str]] = [
    (re.compile(r"\bverify\s*=\s*False\b"), "TLS certificate verification disabled (`verify=False`)"),
    (re.compile(r"\brejectUnauthorized\s*:\s*false\b", re.IGNORECASE), "TLS certificate verification disabled (`rejectUnauthorized: false`)"),
    (re.compile(r"\bInsecureSkipVerify\s*:\s*true\b", re.IGNORECASE), "TLS certificate verification disabled (`InsecureSkipVerify: true`)"),
    (
        re.compile(
            r"\bCSRF_ENABLED\s*=\s*False\b"
            r"|\bWTF_CSRF_ENABLED\s*=\s*False\b"
            r"|@csrf_exempt\b"
            r"|\bcsrf_exempt\s*\("
            r"|\bcsrfProtection\s*:\s*false\b"
            r"|\bcsrf\s*:\s*false\b",
            re.IGNORECASE,
        ),
        "CSRF protection disabled",
    ),
]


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

        for pattern, description in _SIMPLE_PATTERNS:
            m = _newly_introduced(pattern, f.before, f.after)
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
