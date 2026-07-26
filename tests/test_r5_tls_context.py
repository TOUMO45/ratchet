"""R5 regression tests for the TLS-context guard.

Motivating real-world false positive: `denn-gubsky/loomcycle` uses
`InsecureSkipVerify` inside `websocket.AcceptOptions{}` (coder/websocket),
where the field disables the WebSocket Origin check rather than TLS
verification. Scanning by the field name alone fired R5 on that commit;
the enclosing-struct check must ignore it.

These tests guard the three TLS-verification-off flag paths — `verify=False`,
`rejectUnauthorized: false`, `InsecureSkipVerify: true` — with matching
true-positive cases (inside a genuine TLS-config frame, in a file that
imports the relevant library) and false-positive cases (same field name,
unrelated struct/call/import).
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from ratchet.extract import CommitDelta, FileDelta  # noqa: E402
from ratchet.rules import r5  # noqa: E402


def _delta(path: str, before: str, after: str, language: str | None = None) -> CommitDelta:
    return CommitDelta(
        sha="e" * 40,
        parent_sha="p" * 40,
        timestamp="2026-07-26T00:00:00+00:00",
        message="",
        author="",
        files=[
            FileDelta(
                path=path,
                change_type="modified",
                before_path=path,
                after_path=path,
                before=before,
                after=after,
                language=language,
                ast_before=None,
                ast_after=None,
            )
        ],
    )


# --- Go: InsecureSkipVerify --------------------------------------------

LOOMCYCLE_BEFORE = """\
package ws

import (
\t"net/http"

\t"github.com/coder/websocket"
)

func Handle(w http.ResponseWriter, r *http.Request) {
\tconn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
\t\tSubprotocols: []string{"json"},
\t})
\tif err != nil {
\t\treturn
\t}
\t_ = conn
}
"""

LOOMCYCLE_AFTER = """\
package ws

import (
\t"net/http"

\t"github.com/coder/websocket"
)

func Handle(w http.ResponseWriter, r *http.Request) {
\tconn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
\t\tSubprotocols:       []string{"json"},
\t\tInsecureSkipVerify: true,
\t})
\tif err != nil {
\t\treturn
\t}
\t_ = conn
}
"""


def test_insecureskipverify_in_websocket_acceptoptions_does_not_fire():
    # Real-world shape from denn-gubsky/loomcycle: the field is the
    # coder/websocket Origin-check bypass, not TLS.
    assert r5.detect(_delta("internal/ws/handler.go", LOOMCYCLE_BEFORE, LOOMCYCLE_AFTER)) == []


TLS_CONFIG_BEFORE = """\
package client

import (
\t"crypto/tls"
\t"net/http"
)

func New() *http.Client {
\ttr := &http.Transport{
\t\tTLSClientConfig: &tls.Config{
\t\t\tServerName: "example.com",
\t\t},
\t}
\treturn &http.Client{Transport: tr}
}
"""

TLS_CONFIG_AFTER = """\
package client

import (
\t"crypto/tls"
\t"net/http"
)

func New() *http.Client {
\ttr := &http.Transport{
\t\tTLSClientConfig: &tls.Config{
\t\t\tServerName:         "example.com",
\t\t\tInsecureSkipVerify: true,
\t\t},
\t}
\treturn &http.Client{Transport: tr}
}
"""


def test_insecureskipverify_in_tls_config_fires():
    findings = r5.detect(_delta("client/client.go", TLS_CONFIG_BEFORE, TLS_CONFIG_AFTER))
    assert [f.rule for f in findings] == ["R5"]
    assert "InsecureSkipVerify" in findings[0].after


def test_insecureskipverify_in_bare_config_with_crypto_tls_import_fires():
    # Users often dot-import or alias so the type appears as bare `Config`.
    # We accept it only when the file actually imports crypto/tls.
    before = 'package p\nimport "crypto/tls"\nvar c = Config{ServerName: "x"}\n'
    after = 'package p\nimport "crypto/tls"\nvar c = Config{ServerName: "x", InsecureSkipVerify: true}\n'
    findings = r5.detect(_delta("p.go", before, after))
    assert [f.rule for f in findings] == ["R5"]


def test_insecureskipverify_in_bare_config_without_tls_import_does_not_fire():
    before = "package p\nvar c = Config{Name: \"x\"}\n"
    after = "package p\nvar c = Config{Name: \"x\", InsecureSkipVerify: true}\n"
    assert r5.detect(_delta("p.go", before, after)) == []


# --- Python: verify=False ----------------------------------------------

def test_verify_false_in_requests_call_fires():
    before = "import requests\nr = requests.get('https://example.com')\n"
    after = "import requests\nr = requests.get('https://example.com', verify=False)\n"
    findings = r5.detect(_delta("client.py", before, after))
    assert [f.rule for f in findings] == ["R5"]


def test_verify_false_on_httpx_client_fires():
    before = "import httpx\nc = httpx.Client()\n"
    after = "import httpx\nc = httpx.Client(verify=False)\n"
    findings = r5.detect(_delta("client.py", before, after))
    assert [f.rule for f in findings] == ["R5"]


def test_verify_false_in_unrelated_function_signature_does_not_fire():
    # `verify` is a common parameter name in domain code. Without a
    # requests/httpx call site there is no TLS decision being made.
    before = "def check(payload):\n    return payload\n"
    after = "def check(payload, verify=False):\n    return payload\n"
    assert r5.detect(_delta("service.py", before, after)) == []


def test_verify_false_as_class_attribute_does_not_fire():
    before = "class Options:\n    pass\n"
    after = "class Options:\n    verify = False\n"
    assert r5.detect(_delta("opts.py", before, after)) == []


def test_verify_false_without_http_import_does_not_fire():
    # Someone's own helper called .get(verify=False) — unless the file
    # actually pulls in a real HTTP client, we can't distinguish it from
    # `mydict.get('k', verify=False)` and must fail closed.
    before = "s = Session()\ns.get('/x')\n"
    after = "s = Session()\ns.get('/x', verify=False)\n"
    assert r5.detect(_delta("thing.py", before, after)) == []


# --- JS: rejectUnauthorized: false ------------------------------------

def test_rejectunauthorized_false_in_https_request_fires():
    before = (
        "const https = require('https');\n"
        "https.request({ hostname: 'example.com' }, cb);\n"
    )
    after = (
        "const https = require('https');\n"
        "https.request({ hostname: 'example.com', rejectUnauthorized: false }, cb);\n"
    )
    findings = r5.detect(_delta("client.js", before, after))
    assert [f.rule for f in findings] == ["R5"]


def test_rejectunauthorized_false_without_tls_lib_import_does_not_fire():
    # Some app-specific options object that happens to reuse the field
    # name; no https/tls/axios import means it isn't a TLS decision.
    before = "const opts = { name: 'x' };\n"
    after = "const opts = { name: 'x', rejectUnauthorized: false };\n"
    assert r5.detect(_delta("opts.js", before, after)) == []


# --- unaffected paths --------------------------------------------------

def test_csrf_disabled_still_fires_without_context_check():
    before = "class Config:\n    pass\n"
    after = "class Config:\n    WTF_CSRF_ENABLED = False\n"
    findings = r5.detect(_delta("config.py", before, after))
    assert [f.rule for f in findings] == ["R5"]
    assert "CSRF" in findings[0].impact


def test_cors_widening_still_fires():
    before = (
        "from fastapi.middleware.cors import CORSMiddleware\n"
        "app.add_middleware(CORSMiddleware, allow_origins=['https://a.example.com'])\n"
    )
    after = (
        "from fastapi.middleware.cors import CORSMiddleware\n"
        "app.add_middleware(CORSMiddleware, allow_origins=['*'])\n"
    )
    findings = r5.detect(_delta("api/main.py", before, after))
    assert any("CORS" in f.impact for f in findings)
