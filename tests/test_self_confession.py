"""Self-confession correlation: a weakening commit that states its own cause.

Cross-commit correlation answers "what error came just before this?". Some
commits skip the question and answer it in place — "Reverting all files to
working state", written on the very commit that collapsed an RLS predicate
(demeesterroel/sacred-fire-songs e027002, found by a real scan). Reporting
cause=None there discards the plainest evidence in the corpus.

The ordering rule these tests pin down: cross-commit always wins. It names a
distinct event and carries a measured gap, and — because self-confession is
timestamp-independent — letting it pre-empt a cross-commit link would mask
the degradation that `--shuffle-timestamps` exists to measure.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from ratchet.correlate import (  # noqa: E402
    SELF_CONFESSION_ERROR_CONFIDENCE,
    SELF_CONFESSION_RETREAT_CONFIDENCE,
    correlate,
    find_self_confession,
    find_signal,
)
from ratchet.extract import CommitDelta  # noqa: E402
from ratchet.findings import Finding  # noqa: E402


def _delta(sha: str, ts: str, message: str) -> CommitDelta:
    return CommitDelta(sha=sha, parent_sha=None, timestamp=ts, message=message, author="")


def _finding(sha: str, ts: str) -> Finding:
    return Finding(
        rule="R1",
        severity="critical",
        commit=sha,
        timestamp=ts,
        file="db-schema.sql",
        before="USING (is_public = true)",
        after="USING (true)",
        impact="table fully readable",
    )


# --- the real-world case ------------------------------------------------


def test_a_revert_message_on_the_weakening_commit_becomes_its_own_cause():
    weak = _delta("a" * 40, "2026-02-27T22:46:03+00:00", "Reverting all files to working state 94e4c72")
    finding = _finding("a" * 40, "2026-02-27T22:46:03+00:00")

    correlate([finding], [weak])

    assert finding.cause is not None
    assert finding.cause.self_confessed is True
    assert finding.cause.linked_commit == "a" * 40
    assert finding.cause.delta_seconds == 0
    assert finding.cause.signal.lower().startswith("revert")
    assert finding.cause.signal_source == "self_commit_message"


def test_confidence_reflects_directness_not_elapsed_time():
    named = _delta("b" * 40, "2026-02-27T22:46:03+00:00", "disable RLS, permission denied on insert")
    retreat = _delta("c" * 40, "2026-02-27T22:46:03+00:00", "reverting to working state")

    f_named, f_retreat = _finding("b" * 40, named.timestamp), _finding("c" * 40, retreat.timestamp)
    correlate([f_named], [named])
    correlate([f_retreat], [retreat])

    assert f_named.cause.confidence == SELF_CONFESSION_ERROR_CONFIDENCE
    assert f_retreat.cause.confidence == SELF_CONFESSION_RETREAT_CONFIDENCE
    assert f_named.cause.confidence > f_retreat.cause.confidence


def test_an_ordinary_commit_message_still_yields_no_cause():
    plain = _delta("d" * 40, "2026-02-27T22:46:03+00:00", "chore: bump deps and tidy imports")
    finding = _finding("d" * 40, plain.timestamp)

    correlate([finding], [plain])

    assert finding.cause is None


# --- ordering: cross-commit wins ---------------------------------------


def test_an_earlier_error_commit_outranks_a_self_confession():
    error = _delta("e" * 40, "2026-02-27T22:43:03+00:00", "debug: permission denied reading songs")
    weak = _delta("f" * 40, "2026-02-27T22:46:03+00:00", "reverting to working state")
    finding = _finding("f" * 40, weak.timestamp)

    correlate([finding], [error, weak])

    assert finding.cause.self_confessed is False
    assert finding.cause.linked_commit == "e" * 40
    assert finding.cause.delta_seconds == 180


def test_self_confession_only_applies_to_the_findings_own_commit():
    # A *different* commit confessing must never be borrowed as a cause: it
    # is neither an earlier signal (no lexicon match) nor this commit's own
    # statement.
    other = _delta("0" * 40, "2026-02-27T22:40:00+00:00", "reverting to working state")
    weak = _delta("1" * 40, "2026-02-27T22:46:03+00:00", "update schema")
    finding = _finding("1" * 40, weak.timestamp)

    correlate([finding], [other, weak])

    # `revert` is in the shared lexicon, so the earlier commit is a legitimate
    # cross-commit link — but it must be reported as one, not as a confession.
    assert finding.cause is not None
    assert finding.cause.self_confessed is False
    assert finding.cause.linked_commit == "0" * 40


# --- lexicon integrity --------------------------------------------------


def test_cross_commit_lexicon_coverage_is_unchanged_by_the_split():
    for message in (
        "permission denied",
        "access denied",
        "got a 403",
        "fix 401",
        "unauthorized",
        "forbidden",
        "CORS blocked",
        "RLS policy violation",
        "row-level security",
        "not allowed",
        "undefined in browser build",
        "revert this",
        "tests failing",
        "failing test",
    ):
        assert find_signal(message) is not None, message


def test_self_only_phrases_never_blame_an_earlier_commit():
    # "working state" is far too common to attribute causation across
    # commits; it only counts on the weakening commit itself.
    assert find_signal("restore working state") is None
    assert find_self_confession("restore working state") is not None


def test_self_confessed_is_serialised_in_the_finding_schema():
    weak = _delta("2" * 40, "2026-02-27T22:46:03+00:00", "reverting to working state")
    finding = _finding("2" * 40, weak.timestamp)
    correlate([finding], [weak])

    payload = finding.to_dict()

    assert payload["cause"]["self_confessed"] is True
    assert payload["cause"]["delta_seconds"] == 0
