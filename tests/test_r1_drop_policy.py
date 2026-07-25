"""R1 regression tests from real-repo smoke (LOOP.md: encode the fix into the
harness so every future iteration inherits it).

The drop-then-recreate case here is taken verbatim in shape from
Shahrukhxkhan/Code-Graveyard commit 07d7c001, which the first search-driven
scan reported as a live critical R1 lead. Reading the diff showed the policy
was re-created in the same statement block with its ownership predicate
intact — the standard idempotent-migration idiom, not a regression.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from ratchet.extract import CommitDelta, FileDelta  # noqa: E402
from ratchet.rules import r1  # noqa: E402


def _delta(before: str, after: str, path: str = "supabase/schema.sql") -> CommitDelta:
    return CommitDelta(
        sha="d" * 40,
        parent_sha="p" * 40,
        timestamp="2026-07-25T22:07:16+00:00",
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
                language="sql",
                ast_before=None,
                ast_after=None,
            )
        ],
    )


BASE = 'create policy "existing" on public.notes for select using (auth.uid() = user_id);\n'

RECREATE = BASE + """
alter table public.reports enable row level security;

drop policy if exists "Authenticated users can insert reports" on public.reports;
create policy "Authenticated users can insert reports"
  on public.reports for insert
  with check (auth.uid() = reporter_id);
"""


def test_drop_then_recreate_is_not_a_weakening():
    assert r1.detect(_delta(BASE, RECREATE)) == []


def test_drop_then_recreate_with_bare_identifiers_is_not_a_weakening():
    after = BASE + (
        "drop policy if exists insert_reports on public.reports;\n"
        "create policy insert_reports on public.reports for insert "
        "with check (auth.uid() = reporter_id);\n"
    )
    assert r1.detect(_delta(BASE, after)) == []


def test_mixed_quoting_still_resolves_to_the_same_policy():
    after = BASE + (
        'drop policy if exists "insert_reports" on public.reports;\n'
        "create policy insert_reports on public.reports for insert "
        "with check (auth.uid() = reporter_id);\n"
    )
    assert r1.detect(_delta(BASE, after)) == []


def test_a_policy_dropped_and_left_dropped_still_fires():
    before = BASE + 'create policy "own rows" on public.notes for select using (auth.uid() = user_id);\n'
    after = BASE + 'drop policy if exists "own rows" on public.notes;\n'

    findings = r1.detect(_delta(before, after))

    assert [f.rule for f in findings] == ["R1"]
    assert "own rows" in findings[0].impact


def test_a_drop_already_present_before_the_commit_is_not_newly_introduced():
    before = BASE + 'drop policy if exists "own rows" on public.notes;\n'
    after = before + "-- unrelated change\n"
    assert r1.detect(_delta(before, after)) == []


def test_predicate_collapse_to_true_is_unaffected_by_the_drop_logic():
    before = 'create policy "own rows" on public.notes for select using (auth.uid() = user_id);\n'
    after = 'create policy "own rows" on public.notes for select using (true);\n'

    findings = r1.detect(_delta(before, after))

    assert [f.rule for f in findings] == ["R1"]
    assert findings[0].after == "USING (true)"
