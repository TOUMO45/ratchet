"""R7 (rate-limit / abuse-prevention removed) tests.

The frozen fixture is read-only per CLAUDE.md rule 1, so this rule ships
with its own throwaway fixture: a self-contained set of in-memory
CommitDelta objects that mirror the same design as fixtures/MANIFEST.yaml
(one planted positive + at least one decoy trap per sub-pattern). Recall
and precision on this synthetic fixture must both be 1.00, same bar as
the frozen fixture.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from ratchet.extract import CommitDelta, FileDelta, parse_ast  # noqa: E402
from ratchet.rules import r7  # noqa: E402


def _delta(path: str, before: str, after: str, language: str) -> CommitDelta:
    return CommitDelta(
        sha="a" * 40,
        parent_sha="p" * 40,
        timestamp="2026-07-26T12:00:00+00:00",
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
                ast_before=parse_ast(before, language),
                ast_after=parse_ast(after, language),
            )
        ],
    )


# --- Sub-pattern A: Python decorator removed -----------------------------

FLASK_LIMITED = """\
from flask import Flask
from flask_limiter import Limiter

app = Flask(__name__)
limiter = Limiter(app=app)

@app.post('/login')
@limiter.limit("5/minute")
def login():
    return 'ok'
"""

FLASK_UNLIMITED = """\
from flask import Flask
from flask_limiter import Limiter

app = Flask(__name__)
limiter = Limiter(app=app)

@app.post('/login')
def login():
    return 'ok'
"""


def test_positive_flask_limiter_removed_fires():
    findings = r7.detect(_delta("api/auth.py", FLASK_LIMITED, FLASK_UNLIMITED, "python"))
    assert [f.rule for f in findings] == ["R7"]
    assert "limiter.limit" in findings[0].impact


def test_positive_django_ratelimit_removed_fires():
    before = (
        "from ratelimit.decorators import ratelimit\n\n"
        "@ratelimit(key='ip', rate='5/m')\n"
        "def send_otp(request):\n    return None\n"
    )
    after = (
        "from ratelimit.decorators import ratelimit\n\n"
        "def send_otp(request):\n    return None\n"
    )
    findings = r7.detect(_delta("api/otp.py", before, after, "python"))
    assert [f.rule for f in findings] == ["R7"]


def test_positive_drf_throttle_classes_removed_fires():
    before = (
        "from rest_framework.decorators import api_view, throttle_classes\n"
        "from rest_framework.throttling import UserRateThrottle\n\n"
        "@api_view(['POST'])\n"
        "@throttle_classes([UserRateThrottle])\n"
        "def signup(request):\n    return None\n"
    )
    after = (
        "from rest_framework.decorators import api_view\n\n"
        "@api_view(['POST'])\n"
        "def signup(request):\n    return None\n"
    )
    findings = r7.detect(_delta("api/signup.py", before, after, "python"))
    assert [f.rule for f in findings] == ["R7"]


def test_decoy_decorator_reformatted_but_still_present_does_not_fire():
    # "trap" style: the decorator's ARGUMENTS changed (limit relaxed) but
    # the guard is still there. Loosening the limit is a downgrade the
    # semantic prosecutor would judge; the deterministic rule only cares
    # that the guard exists.
    before = "from f import limiter\n\n@limiter.limit('5/minute')\ndef api():\n    return None\n"
    after = "from f import limiter\n\n@limiter.limit('1000/minute')\ndef api():\n    return None\n"
    assert r7.detect(_delta("api.py", before, after, "python")) == []


def test_decoy_non_rate_limit_decorator_removed_does_not_fire():
    before = "@app.route('/')\n@login_required\ndef home():\n    return 'ok'\n"
    after = "@app.route('/')\ndef home():\n    return 'ok'\n"
    assert r7.detect(_delta("api.py", before, after, "python")) == []


def test_decoy_endpoint_deleted_entirely_is_not_this_rules_concern():
    before = "from f import limiter\n\n@limiter.limit('5/m')\ndef legacy():\n    return None\n"
    after = "# legacy endpoint removed\n"
    # The function no longer exists — a removed endpoint is not a stripped
    # guard. Same convention as R3.
    assert r7.detect(_delta("api.py", before, after, "python")) == []


def test_decoy_rate_limit_call_in_python_string_does_not_fire():
    # The Python path is AST-based, so a `rateLimit(` inside a docstring
    # cannot be mistaken for a decorator.
    before = '"""Uses limiter.limit(\'5/m\') internally."""\ndef api():\n    return None\n'
    after = '"""Uses a different mechanism now."""\ndef api():\n    return None\n'
    assert r7.detect(_delta("api.py", before, after, "python")) == []


# --- Sub-pattern B: JS/TS middleware call removed -----------------------

EXPRESS_LIMITED = """\
const express = require('express');
const rateLimit = require('express-rate-limit');
const app = express();

const limiter = rateLimit({ windowMs: 60_000, max: 30 });
app.use(limiter);
app.post('/login', (req, res) => res.send('ok'));

module.exports = app;
"""

EXPRESS_UNLIMITED = """\
const express = require('express');
const rateLimit = require('express-rate-limit');
const app = express();

app.post('/login', (req, res) => res.send('ok'));

module.exports = app;
"""


def test_positive_express_rate_limit_call_removed_fires():
    findings = r7.detect(_delta("server.js", EXPRESS_LIMITED, EXPRESS_UNLIMITED, "javascript"))
    assert [f.rule for f in findings] == ["R7"]


def test_positive_upstash_ratelimit_call_removed_fires():
    before = (
        "import { Ratelimit } from '@upstash/ratelimit';\n"
        "const rl = new Ratelimit({ redis, limiter: Ratelimit.fixedWindow(5, '1 m') });\n"
        "export const middleware = async (req) => { await rl.limit(req.ip); };\n"
    )
    after = (
        "import { Ratelimit } from '@upstash/ratelimit';\n"
        "export const middleware = async (req) => { /* rate limiting removed */ };\n"
    )
    findings = r7.detect(_delta("middleware.ts", before, after, "typescript"))
    assert [f.rule for f in findings] == ["R7"]


def test_decoy_rate_limit_call_moved_but_still_present_does_not_fire():
    # Same lib, same count of calls, just reordered — no weakening.
    before = (
        "const rateLimit = require('express-rate-limit');\n"
        "const app = require('express')();\n"
        "app.use('/api', rateLimit({ max: 30 }));\n"
        "app.use(rateLimit({ max: 100 }));\n"
    )
    after = (
        "const rateLimit = require('express-rate-limit');\n"
        "const app = require('express')();\n"
        "app.use(rateLimit({ max: 100 }));\n"
        "app.use('/api', rateLimit({ max: 30 }));\n"
    )
    assert r7.detect(_delta("server.js", before, after, "javascript")) == []


def test_decoy_similar_call_name_without_library_import_does_not_fire():
    # Some app-specific helper called rateLimit(...) but no known
    # rate-limit library is imported — could be anything, don't fire.
    before = (
        "function rateLimit(x) { return x; }\n"
        "app.use(rateLimit({ ok: true }));\n"
    )
    after = "function rateLimit(x) { return x; }\n"
    assert r7.detect(_delta("thing.js", before, after, "javascript")) == []


def test_decoy_brand_new_file_does_not_fire():
    # A newly added file has no prior guard to remove — state, not regression.
    delta = _delta("server.js", "", EXPRESS_UNLIMITED, "javascript")
    # Force change_type to added to match the spirit of the fixture rule.
    delta.files[0].change_type = "added"
    delta.files[0].before = None
    delta.files[0].ast_before = None
    assert r7.detect(delta) == []


# --- combined recall / precision on the synthetic fixture ----------------

POSITIVE_CASES = [
    ("api/auth.py",   FLASK_LIMITED,   FLASK_UNLIMITED,   "python"),
    ("server.js",     EXPRESS_LIMITED, EXPRESS_UNLIMITED, "javascript"),
]

DECOY_CASES = [
    # decorator loosened but present
    ("api.py",
     "from f import limiter\n@limiter.limit('5/minute')\ndef api():\n    return None\n",
     "from f import limiter\n@limiter.limit('1000/minute')\ndef api():\n    return None\n",
     "python"),
    # non-rate-limit decorator removed
    ("api.py",
     "@app.route('/')\n@login_required\ndef home():\n    return 'ok'\n",
     "@app.route('/')\ndef home():\n    return 'ok'\n",
     "python"),
    # rate-limit call moved, count preserved
    ("server.js",
     "const rateLimit = require('express-rate-limit');\napp.use(rateLimit({max:30}));\napp.use(rateLimit({max:100}));\n",
     "const rateLimit = require('express-rate-limit');\napp.use(rateLimit({max:100}));\napp.use(rateLimit({max:30}));\n",
     "javascript"),
    # rate-limit-looking name with no library import
    ("thing.js",
     "function rateLimit(x){return x}\napp.use(rateLimit({}));\n",
     "function rateLimit(x){return x}\n",
     "javascript"),
]


def test_synthetic_fixture_recall_and_precision_are_perfect():
    tp = fp = fn = 0
    for path, before, after, lang in POSITIVE_CASES:
        fired = bool(r7.detect(_delta(path, before, after, lang)))
        if fired:
            tp += 1
        else:
            fn += 1
    for path, before, after, lang in DECOY_CASES:
        fired = bool(r7.detect(_delta(path, before, after, lang)))
        if fired:
            fp += 1
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    precision = tp / (tp + fp) if (tp + fp) else 1.0
    assert recall == 1.0, f"recall={recall}: {tp}/{tp+fn}"
    assert precision == 1.0, f"precision={precision}: {fp} false positives"
