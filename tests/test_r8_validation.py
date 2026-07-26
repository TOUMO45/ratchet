"""R8 (input validation / sanitization schema weakened) tests.

The frozen fixture is read-only per CLAUDE.md rule 1, so this rule ships
with its own throwaway fixture: in-memory CommitDelta cases mirroring
fixtures/MANIFEST.yaml's positive+decoy design. Recall and precision on
this synthetic fixture must both be 1.00, same bar as the frozen fixture.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from ratchet.extract import CommitDelta, FileDelta  # noqa: E402
from ratchet.rules import r8  # noqa: E402


def _delta(path: str, before: str, after: str, language: str) -> CommitDelta:
    return CommitDelta(
        sha="b" * 40,
        parent_sha="p" * 40,
        timestamp="2026-07-26T13:00:00+00:00",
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


# --- Sub-pattern A: schema chain shrunk ---------------------------------

ZOD_STRICT = """\
import { z } from 'zod';

export const SignupInput = z.object({
  email: z.string().email().min(5).max(320),
  password: z.string().min(8).max(128).regex(/[A-Z]/),
});
"""

ZOD_WEAK = """\
import { z } from 'zod';

export const SignupInput = z.object({
  email: z.string(),
  password: z.string().min(8),
});
"""


def test_positive_zod_string_lost_email_and_length_fires():
    # SignupInput itself is z.object(); the top-level constraint set is
    # empty in both, so what R8 must catch here is the field-level shrink.
    # This case exercises a whole-file re-shrink: both `email` and
    # `password` chains are weaker. Different names, so we assert at least
    # one finding lands.
    findings = r8.detect(_delta("app/schemas.ts", ZOD_STRICT, ZOD_WEAK, "typescript"))
    assert findings, "expected at least one shrinking chain to fire"
    assert all(f.rule == "R8" for f in findings)


def test_positive_named_string_schema_lost_min_max_regex_fires():
    before = (
        "import { z } from 'zod';\n"
        "export const email = z.string().email().min(5).max(320);\n"
    )
    after = (
        "import { z } from 'zod';\n"
        "export const email = z.string();\n"
    )
    findings = r8.detect(_delta("schemas.ts", before, after, "typescript"))
    assert [f.rule for f in findings] == ["R8"]
    assert "email" in findings[0].impact


def test_positive_yup_schema_lost_matches_and_required_fires():
    before = (
        "import * as yup from 'yup';\n"
        "export const name = yup.string().required().matches(/^[a-z]+$/).min(2);\n"
    )
    after = (
        "import * as yup from 'yup';\n"
        "export const name = yup.string().min(2);\n"
    )
    findings = r8.detect(_delta("schemas.js", before, after, "javascript"))
    assert [f.rule for f in findings] == ["R8"]


def test_decoy_chain_reordered_but_constraint_set_identical_does_not_fire():
    before = (
        "import { z } from 'zod';\n"
        "export const s = z.string().min(3).max(30).email();\n"
    )
    after = (
        "import { z } from 'zod';\n"
        "export const s = z.string().email().min(3).max(30);\n"
    )
    assert r8.detect(_delta("schemas.ts", before, after, "typescript")) == []


def test_decoy_chain_extended_with_more_constraints_does_not_fire():
    before = (
        "import { z } from 'zod';\n"
        "export const s = z.string().min(3);\n"
    )
    after = (
        "import { z } from 'zod';\n"
        "export const s = z.string().min(3).max(30).regex(/^\\w+$/);\n"
    )
    assert r8.detect(_delta("schemas.ts", before, after, "typescript")) == []


def test_decoy_similar_looking_chain_without_library_import_does_not_fire():
    # Not zod/yup/joi — some builder-pattern in the app. Cannot rely on
    # meaning of `.min()` here, so don't fire.
    before = "export const q = SqlQuery.select().min(1).max(10);\n"
    after = "export const q = SqlQuery.select();\n"
    assert r8.detect(_delta("query.ts", before, after, "typescript")) == []


def test_decoy_python_lookalike_without_pydantic_import_does_not_fire():
    before = "class Config: pass\nfoo = Foo.min(3).max(30)\n"
    after = "class Config: pass\nfoo = Foo\n"
    assert r8.detect(_delta("thing.py", before, after, "python")) == []


def test_decoy_min_replaced_by_stricter_regex_does_not_fire():
    # Real-world FP from SRV30/Box_Office_Inc-Movie_Sim: `z.string().min(1,
    # "Crew Team ID is required")` -> `z.string().regex(objectIdRegex,
    # "Invalid Crew Team ID format")`. min is dropped but regex is added,
    # and a Mongo-ObjectId regex implies non-empty — strictly stricter
    # than min(1). Whether the swap tightens or loosens is a semantic
    # judgement the deterministic rule can't make, so it must not fire.
    before = (
        "import { z } from 'zod';\n"
        "export const CrewTeamId = z.string().min(1, 'Crew Team ID is required');\n"
    )
    after = (
        "import { z } from 'zod';\n"
        "export const CrewTeamId = z.string().regex(objectIdRegex, 'Invalid Crew Team ID format');\n"
    )
    assert r8.detect(_delta("lib/validations.ts", before, after, "typescript")) == []


def test_decoy_type_change_between_schemas_does_not_fire():
    # Real-world FP from blamechris/chroxy: `z.number().int().nonnegative()
    # .finite().optional()` -> `z.string().min(1).max(128)`. Same field
    # was retyped from number to string — a schema rewrite, not a
    # weakening. Some constraints dropped and others added: skip.
    before = (
        "import { z } from 'zod';\n"
        "export const port = z.number().int().nonnegative();\n"
    )
    after = (
        "import { z } from 'zod';\n"
        "export const port = z.string().min(1).max(128);\n"
    )
    assert r8.detect(_delta("config.ts", before, after, "typescript")) == []


def test_decoy_property_key_shared_across_sibling_schemas_does_not_fire():
    # Real-world FP from eagleprotectindonesia/guards_app_backend
    # packages/validations/src/index.ts: a validations package defines
    # several sibling z.object() schemas that share property keys
    # (`clientName`, `title`, `priority` …). Comparing the last-in-file
    # occurrence in `before` to the last-in-file occurrence in `after`
    # reports weakenings that don't actually exist. The rule must skip
    # any property name that isn't unique in the file.
    before = (
        "import { z } from 'zod';\n"
        "export const create = z.object({\n"
        "  title: z.string().min(1).max(120),\n"
        "  priority: z.enum(['high','low']).default('low'),\n"
        "});\n"
        "export const update = z.object({\n"
        "  title: z.string().min(1).max(120).optional(),\n"
        "  priority: z.enum(['high','low']).optional(),\n"
        "});\n"
    )
    after = (
        "import { z } from 'zod';\n"
        "export const create = z.object({\n"
        "  title: z.string().min(1).max(120),\n"
        "  priority: z.enum(['high','low']).default('low'),\n"
        "});\n"
        "export const update = z.object({\n"
        "  title: z.string().max(120).optional(),\n"
        "  priority: z.enum(['high','low']).optional(),\n"
        "  description: z.string().max(2000).optional(),\n"
        "});\n"
    )
    # Even though the `update.title` chain lost `.min(1)`, another
    # `title:` in the same file (in `create`) still has it — the two
    # schemas are different and the rule cannot distinguish them.
    assert r8.detect(_delta("packages/validations/src/index.ts", before, after, "typescript")) == []


# --- Sub-pattern B: validation call deleted -----------------------------

VALIDATED_HANDLER = """\
import { z } from 'zod';

const Body = z.object({ email: z.string().email() });

export async function POST(req: Request) {
  const parsed = Body.parse(await req.json());
  return handle(parsed);
}
"""

UNVALIDATED_HANDLER = """\
import { z } from 'zod';

const Body = z.object({ email: z.string().email() });

export async function POST(req: Request) {
  const parsed = await req.json();
  return handle(parsed);
}
"""


def test_positive_zod_parse_call_removed_fires():
    findings = r8.detect(_delta("app/api/signup/route.ts", VALIDATED_HANDLER, UNVALIDATED_HANDLER, "typescript"))
    assert [f.rule for f in findings] == ["R8"]


def test_positive_pydantic_model_validate_removed_fires():
    before = (
        "from pydantic import BaseModel\n\n"
        "class Body(BaseModel):\n    email: str\n\n"
        "def handle(raw):\n    return Body.model_validate(raw)\n"
    )
    after = (
        "from pydantic import BaseModel\n\n"
        "class Body(BaseModel):\n    email: str\n\n"
        "def handle(raw):\n    return raw\n"
    )
    findings = r8.detect(_delta("handler.py", before, after, "python"))
    assert [f.rule for f in findings] == ["R8"]


def test_decoy_parse_call_in_a_file_without_validation_import_does_not_fire():
    # `.parse(` here is JSON.parse or argparse or URL parsing — no zod/yup/
    # joi/pydantic import, so we cannot tell it's validation.
    before = "const url = URL.parse(req.url);\n"
    after = "const url = new URL(req.url);\n"
    assert r8.detect(_delta("thing.ts", before, after, "typescript")) == []


def test_decoy_parse_calls_consolidated_into_helper_does_not_fire():
    # Real-world FP from shiphrahx/scoop commit 66f37d517f: five identical
    # `client.messages.parse(...)` boilerplates were consolidated into a
    # single `parseStructured` helper. The count of `.parse(` dropped from
    # 5 to 1 across the file, but the validation is still happening — just
    # inside the helper. Sub-pattern B must not fire on a decrement, only
    # on a complete removal.
    before = (
        "import { z } from 'zod';\n"
        "async function a() { return await client.messages.parse({ x: 1 }); }\n"
        "async function b() { return await client.messages.parse({ x: 2 }); }\n"
        "async function c() { return await client.messages.parse({ x: 3 }); }\n"
        "async function d() { return await client.messages.parse({ x: 4 }); }\n"
        "async function e() { return await client.messages.parse({ x: 5 }); }\n"
    )
    after = (
        "import { z } from 'zod';\n"
        "async function parseStructured(x) { return await client.messages.parse(x); }\n"
        "async function a() { return await parseStructured({ x: 1 }); }\n"
        "async function b() { return await parseStructured({ x: 2 }); }\n"
        "async function c() { return await parseStructured({ x: 3 }); }\n"
    )
    assert r8.detect(_delta("lib/ai.ts", before, after, "typescript")) == []


def test_decoy_validation_call_moved_but_count_preserved_does_not_fire():
    # Same file, same number of `.parse(` calls, just relocated — no
    # net removal of validation.
    before = (
        "import { z } from 'zod';\n"
        "const A = z.object({});\nconst B = z.object({});\n"
        "handle(A.parse(x));\nhandle(B.parse(y));\n"
    )
    after = (
        "import { z } from 'zod';\n"
        "const A = z.object({});\nconst B = z.object({});\n"
        "handle(B.parse(y));\nhandle(A.parse(x));\n"
    )
    assert r8.detect(_delta("h.ts", before, after, "typescript")) == []


def test_decoy_brand_new_file_does_not_fire():
    delta = _delta("route.ts", "", UNVALIDATED_HANDLER, "typescript")
    delta.files[0].change_type = "added"
    delta.files[0].before = None
    assert r8.detect(delta) == []


# --- combined recall / precision on the synthetic fixture ---------------

POSITIVE_CASES = [
    ("schemas.ts", ZOD_STRICT, ZOD_WEAK, "typescript"),
    ("app/api/route.ts", VALIDATED_HANDLER, UNVALIDATED_HANDLER, "typescript"),
    (
        "schemas.js",
        "import * as yup from 'yup';\nexport const n = yup.string().required().matches(/x/).min(2);\n",
        "import * as yup from 'yup';\nexport const n = yup.string().min(2);\n",
        "javascript",
    ),
]

DECOY_CASES = [
    # reordered chain, same constraints
    ("schemas.ts",
     "import { z } from 'zod';\nexport const s = z.string().min(3).max(30).email();\n",
     "import { z } from 'zod';\nexport const s = z.string().email().min(3).max(30);\n",
     "typescript"),
    # extended chain
    ("schemas.ts",
     "import { z } from 'zod';\nexport const s = z.string().min(3);\n",
     "import { z } from 'zod';\nexport const s = z.string().min(3).max(30).regex(/^\\w+$/);\n",
     "typescript"),
    # no library import
    ("query.ts",
     "export const q = SqlQuery.select().min(1).max(10);\n",
     "export const q = SqlQuery.select();\n",
     "typescript"),
    # parse call in a file without validation import
    ("thing.ts",
     "const url = URL.parse(req.url);\n",
     "const url = new URL(req.url);\n",
     "typescript"),
    # parse call moved, count preserved
    ("h.ts",
     "import { z } from 'zod';\nconst A = z.object({});\nhandle(A.parse(x));\nhandle(A.parse(y));\n",
     "import { z } from 'zod';\nconst A = z.object({});\nhandle(A.parse(y));\nhandle(A.parse(x));\n",
     "typescript"),
]


def test_synthetic_fixture_recall_and_precision_are_perfect():
    tp = fp = fn = 0
    for path, before, after, lang in POSITIVE_CASES:
        fired = bool(r8.detect(_delta(path, before, after, lang)))
        if fired:
            tp += 1
        else:
            fn += 1
    for path, before, after, lang in DECOY_CASES:
        fired = bool(r8.detect(_delta(path, before, after, lang)))
        if fired:
            fp += 1
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    precision = tp / (tp + fp) if (tp + fp) else 1.0
    assert recall == 1.0, f"recall={recall}: {tp}/{tp+fn}"
    assert precision == 1.0, f"precision={precision}: {fp} false positives"
