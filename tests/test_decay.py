"""Tests for the security decay curve (ratchet/decay.py).

Network-free and fixture-free: every case builds its own CommitDelta list, so
nothing here can touch the frozen ground truth.
"""

from __future__ import annotations

import datetime as dt

import pytest

from ratchet.decay import (
    SEVERITY_PENALTY,
    STARTING_SCORE,
    decay_series,
    decay_summary,
    penalty,
)
from ratchet.extract import CommitDelta
from ratchet.findings import Finding


def make_delta(index: int, message: str = "work") -> CommitDelta:
    stamp = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc) + dt.timedelta(minutes=index)
    return CommitDelta(
        sha=f"{index:040x}",
        parent_sha=None if index == 0 else f"{index - 1:040x}",
        timestamp=stamp.isoformat(),
        message=message,
        author="a",
        files=[],
    )


def make_finding(delta: CommitDelta, rule: str = "R1", severity: str = "critical") -> Finding:
    return Finding(
        rule=rule,
        severity=severity,
        commit=delta.sha,
        timestamp=delta.timestamp,
        file="f.sql",
        before="USING (auth.uid() = user_id)",
        after="USING (true)",
        impact="",
    )


def test_one_point_per_commit():
    deltas = [make_delta(i) for i in range(15)]
    points = decay_series(deltas, [])
    assert len(points) == 15
    assert [p["index"] for p in points] == list(range(15))


def test_clean_history_stays_flat_at_100():
    points = decay_series([make_delta(i) for i in range(5)], [])
    assert {p["score"] for p in points} == {STARTING_SCORE}
    assert all(p["drop"] == 0 for p in points)


def test_score_drops_at_the_weakening_commit_and_holds():
    deltas = [make_delta(i) for i in range(5)]
    findings = [make_finding(deltas[2])]
    points = decay_series(deltas, findings)

    assert [p["score"] for p in points] == [100.0, 100.0, 88.0, 88.0, 88.0]
    assert points[2]["drop"] == SEVERITY_PENALTY["critical"]
    assert points[2]["rules"] == ["R1"]
    assert points[2]["findings"] == 1


def test_curve_never_recovers():
    """Ratchet detects removals, not additions — the line only goes down."""
    deltas = [make_delta(i) for i in range(6)]
    points = decay_series(deltas, [make_finding(deltas[1]), make_finding(deltas[4])])
    scores = [p["score"] for p in points]
    assert scores == sorted(scores, reverse=True)


def test_severity_sets_the_size_of_the_drop():
    deltas = [make_delta(i) for i in range(3)]
    points = decay_series(deltas, [make_finding(deltas[1], severity="high")])
    assert points[1]["drop"] == SEVERITY_PENALTY["high"]
    assert points[-1]["score"] == 100.0 - SEVERITY_PENALTY["high"]


def test_unknown_severity_uses_the_default_penalty():
    deltas = [make_delta(i) for i in range(2)]
    finding = make_finding(deltas[1], severity="weird")
    assert penalty(finding) == 2.0


def test_several_findings_on_one_commit_stack():
    deltas = [make_delta(i) for i in range(3)]
    findings = [
        make_finding(deltas[1], rule="R1", severity="critical"),
        make_finding(deltas[1], rule="R5", severity="high"),
    ]
    points = decay_series(deltas, findings)
    assert points[1]["drop"] == SEVERITY_PENALTY["critical"] + SEVERITY_PENALTY["high"]
    assert points[1]["rules"] == ["R1", "R5"]
    # worst severity first, so the chart can colour the marker by it
    assert points[1]["severities"][0] == "critical"


def test_score_is_floored_at_zero():
    deltas = [make_delta(i) for i in range(12)]
    findings = [make_finding(d) for d in deltas[1:11]]  # 10 criticals = -120
    points = decay_series(deltas, findings)
    assert points[-1]["score"] == 0.0
    assert all(p["score"] >= 0 for p in points)


def test_finding_outside_the_walked_window_still_counts():
    """A weakening older than a `max_commits` window is applied to the first
    point rather than dropped — the history simply starts discounted."""
    deltas = [make_delta(i) for i in range(3, 6)]
    orphan = make_finding(make_delta(0))
    points = decay_series(deltas, [orphan])
    assert points[0]["score"] == 100.0 - SEVERITY_PENALTY["critical"]
    assert points[0]["findings"] == 1


def test_empty_history_yields_no_points():
    assert decay_series([], []) == []


def test_message_is_first_line_only_and_collapsed():
    deltas = [make_delta(0, "fix: disable RLS\n\nlong body that should not appear")]
    points = decay_series(deltas, [])
    assert points[0]["message"] == "fix: disable RLS"


def test_summary_reports_the_trajectory():
    deltas = [make_delta(i) for i in range(5)]
    points = decay_series(deltas, [make_finding(deltas[1]), make_finding(deltas[3])])
    summary = decay_summary(points)

    assert summary["points"] == 5
    assert summary["start_score"] == 100.0
    assert summary["end_score"] == 76.0
    assert summary["total_drop"] == 24.0
    assert summary["weakening_commits"] == 2
    assert summary["first_weakening"] == deltas[1].timestamp
    assert summary["last_weakening"] == deltas[3].timestamp


def test_summary_of_empty_series():
    summary = decay_summary([])
    assert summary["points"] == 0
    assert summary["total_drop"] == 0.0


@pytest.mark.parametrize("severity", ["critical", "high", "medium", "low"])
def test_every_declared_severity_has_a_penalty(severity):
    assert SEVERITY_PENALTY[severity] > 0
