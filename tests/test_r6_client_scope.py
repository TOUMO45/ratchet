"""R6 regression tests from real-repo smoke (LOOP.md: "encode the fix into
the eval harness so every future iteration inherits it").

Every case here is a shape that the first `scan-org formbricks` run actually
reported as a critical lead and that a human would reject on sight. They are
written against synthetic file contents rather than the frozen fixture — the
fixture is read-only and its R6 positive covers sub-pattern A, while these
guard sub-patterns B and C.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from ratchet.extract import CommitDelta, FileDelta  # noqa: E402
from ratchet.rules import r6  # noqa: E402


def _delta(path: str, before: str, after: str) -> CommitDelta:
    return CommitDelta(
        sha="c" * 40,
        parent_sha="p" * 40,
        timestamp="2026-05-15T10:00:00+00:00",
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
                language="tsx" if path.endswith(".tsx") else "typescript",
                ast_before=None,
                ast_after=None,
            )
        ],
    )


# --- test code is not shipped code --------------------------------------

TEST_FIXTURE_AFTER = """
vi.mock("@/lib/env", () => ({
  env: {
    GOOGLE_CLIENT_SECRET: "test-google-client-secret",
    OIDC_CLIENT_SECRET: "test-oidc-client-secret",
  },
}));
"""


def test_fixture_credentials_in_a_test_file_are_not_a_leak():
    # formbricks/formbricks: apps/web/modules/.../page.test.tsx and
    # apps/web/vitestSetup.ts, reported as two critical leads each.
    for path in (
        "apps/web/modules/projects/settings/(setup)/app-connection/page.test.tsx",
        "apps/web/vitestSetup.ts",
        "packages/lib/__tests__/auth.spec.ts",
        "src/components/Login.stories.tsx",
    ):
        assert r6.detect(_delta(path, "vi.mock('@/lib/env');\n", TEST_FIXTURE_AFTER)) == [], path


def test_placeholder_values_are_not_credentials():
    assert not r6._looks_like_real_secret("test-google-client-secret")
    assert not r6._looks_like_real_secret("your-client-secret-here")
    assert not r6._looks_like_real_secret("replace-me-with-real-secret")
    assert not r6._looks_like_real_secret("xxxxxxxxxxxxxxxxxxxxxxxx")


def test_real_credential_shapes_are_still_accepted():
    assert r6._looks_like_real_secret("sk_live_51H8xQ2Lm9dPqR4tVwXyZ")
    assert r6._looks_like_real_secret("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9")
    assert r6._looks_like_real_secret("ghp_16C7e42F292c6912E7710c838347Ae178B4a")
    assert r6._looks_like_real_secret("a3F9d2C7b1E4f70A8c5D6e9F2b3A4c5D")  # 32-char mixed hex


def test_a_real_inlined_credential_in_a_client_component_still_fires():
    before = '"use client";\nexport const config = {};\n'
    after = '"use client";\nexport const config = { API_SECRET: "sk_live_51H8xQ2Lm9dPqR4tVwXyZ" };\n'
    findings = r6.detect(_delta("apps/web/components/Checkout.tsx", before, after))
    assert [f.rule for f in findings] == ["R6"]


# --- "not obviously server" is not the same claim as "client" -----------

ENV_SCHEMA_BEFORE = """
export const env = createEnv({
  server: {
    DATABASE_URL: z.string().url(),
  },
});
"""

ENV_SCHEMA_AFTER = """
export const env = createEnv({
  server: {
    DATABASE_URL: z.string().url(),
    CUBEJS_API_SECRET: z.string().trim().min(1),
  },
  runtimeEnv: {
    CUBEJS_API_SECRET: process.env.CUBEJS_API_SECRET,
  },
});
"""


def test_server_env_validation_module_is_not_a_client_leak():
    # formbricks/formbricks apps/web/lib/env.ts — ranked lead #1 before the
    # client heuristic required a positive browser marker.
    assert r6.detect(_delta("apps/web/lib/env.ts", ENV_SCHEMA_BEFORE, ENV_SCHEMA_AFTER)) == []


def test_the_same_read_inside_a_use_client_module_does_fire():
    before = '"use client";\nexport function Panel() { return null; }\n'
    after = '"use client";\nconst k = process.env.CUBEJS_API_SECRET;\nexport function Panel() { return null; }\n'
    findings = r6.detect(_delta("apps/web/lib/panel.ts", before, after))
    assert [f.rule for f in findings] == ["R6"]


def test_client_path_without_a_directive_still_counts():
    before = "export const Widget = () => null;\n"
    after = "const k = process.env.STRIPE_SECRET_KEY;\nexport const Widget = () => null;\n"
    findings = r6.detect(_delta("src/components/Widget.tsx", before, after))
    assert [f.rule for f in findings] == ["R6"]


def test_pattern_a_rename_is_still_unscoped_by_path():
    # A (the fixture's positive) fires anywhere, including a server path:
    # the bundler prefix reclassifies the variable for the whole build.
    before = "const key = process.env.SUPABASE_SERVICE_KEY;\n"
    after = "const key = process.env.VITE_SUPABASE_SERVICE_KEY;\n"
    findings = r6.detect(_delta("apps/api/server/db.ts", before, after))
    assert [f.rule for f in findings] == ["R6"]
