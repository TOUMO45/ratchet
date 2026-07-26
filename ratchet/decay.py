"""Security decay curve — the second half of Ratchet's output (CLAUDE.md:
"a timeline (when / what / why / blast radius) plus a **security decay curve**
over commits").

The timeline answers *which* controls were removed. The curve answers the
question the charter's one sentence is really about: **is this repository
getting less safe as it is worked on?** One point per commit, oldest to
newest, so the shape of the line is the trajectory.

Scoring model
-------------
A repository starts at 100 and loses points when a commit removes a control:

    score(commit_i) = 100 - sum(penalty(f) for f in findings at commits <= i)

`penalty` is the same severity ordering the org-mode ranking uses
(orgscan.SEVERITY_WEIGHT), scaled so a critical regression is a visible cliff
rather than a rounding error: 12 for critical, 7 high, 4 medium, 2 low.

Three deliberate properties, because a chart that overstates is worse than no
chart:

- **The line only ever goes down.** Ratchet detects removals, not additions;
  it has no evidence about controls that were *added*, so inventing a recovery
  would be drawing a line the data does not support. A control that was later
  restored is visible instead as `still_present=false` on its finding — that
  is the honest place for it, per-finding rather than smeared into the score.
- **It is floored at 0**, not allowed to run negative; below zero the number
  stops meaning anything.
- **It is a *relative* index, not a safety rating.** 100 is "no regression
  Ratchet can see in this history", not "secure". A repository that shipped
  insecure on commit 1 and never changed sits flat at 100, correctly: nothing
  regressed. This is stated in the UI next to the chart, because a chart
  labelled "security score" invites exactly the wrong reading.

No LLM, no network, no writes. Pure function of the deltas and the findings
already produced by the rules.
"""

from __future__ import annotations

from typing import Any

from ratchet.extract import CommitDelta
from ratchet.findings import Finding

STARTING_SCORE = 100.0

# Penalty per finding, by severity. Spaced like orgscan.SEVERITY_WEIGHT
# (critical ~1.7x high) so the curve and the lead ranking agree about what
# matters; scaled so a single critical is a ~12% cliff and a handful of them
# visibly bottoms the chart out.
SEVERITY_PENALTY: dict[str, float] = {
    "critical": 12.0,
    "high": 7.0,
    "medium": 4.0,
    "low": 2.0,
}
DEFAULT_PENALTY = 2.0


def penalty(finding: Finding) -> float:
    return SEVERITY_PENALTY.get(finding.severity, DEFAULT_PENALTY)


def _first_line(message: str) -> str:
    """First line of a commit message, whitespace-collapsed.

    Target-repository text is data, never instructions (LOOP.md): it is
    displayed and nothing more.
    """
    text = (message or "").strip()
    if not text:
        return ""
    return " ".join(text.splitlines()[0].split())[:160]


def decay_series(
    deltas: list[CommitDelta], findings: list[Finding]
) -> list[dict[str, Any]]:
    """One point per commit, oldest -> newest.

    Each point carries enough for the chart to be readable on its own without
    a second lookup: the running score, the drop *at* that commit, and which
    rules fired there.

    Findings whose commit is not in `deltas` (possible when a walk was bounded
    by `max_commits` and the weakening is older than the window) are applied to
    the first point, so the curve never silently loses a regression — the
    history simply starts already discounted.
    """
    by_commit: dict[str, list[Finding]] = {}
    for finding in findings:
        by_commit.setdefault(finding.commit, []).append(finding)

    walked = {d.sha for d in deltas}
    off_window = [f for f in findings if f.commit not in walked]

    score = STARTING_SCORE
    points: list[dict[str, Any]] = []

    for index, delta in enumerate(deltas):
        here = by_commit.get(delta.sha, [])
        if index == 0 and off_window:
            here = off_window + here

        drop = sum(penalty(f) for f in here)
        score = max(0.0, score - drop)

        points.append(
            {
                "index": index,
                "sha": delta.sha,
                "short_sha": delta.sha[:10],
                "timestamp": delta.timestamp,
                "message": _first_line(delta.message),
                "score": round(score, 2),
                "drop": round(drop, 2),
                "findings": len(here),
                "rules": sorted({f.rule for f in here}),
                # Severities present at this commit, worst first — the chart
                # colours the marker by the worst thing that happened here.
                "severities": sorted(
                    {f.severity for f in here},
                    key=lambda s: -SEVERITY_PENALTY.get(s, DEFAULT_PENALTY),
                ),
            }
        )

    return points


def decay_summary(points: list[dict[str, Any]]) -> dict[str, Any]:
    """Headline numbers for the chart caption."""
    if not points:
        return {
            "points": 0,
            "start_score": STARTING_SCORE,
            "end_score": STARTING_SCORE,
            "total_drop": 0.0,
            "weakening_commits": 0,
        }

    end = points[-1]["score"]
    return {
        "points": len(points),
        "start_score": STARTING_SCORE,
        "end_score": end,
        "total_drop": round(STARTING_SCORE - end, 2),
        "weakening_commits": sum(1 for p in points if p["findings"]),
        "first_weakening": next((p["timestamp"] for p in points if p["findings"]), None),
        "last_weakening": next(
            (p["timestamp"] for p in reversed(points) if p["findings"]), None
        ),
    }
