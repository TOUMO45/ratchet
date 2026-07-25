"""P3 — correlation engine (LOOP.md: "the core of the product").

For each finding, search backwards in *time* (not commit-list order) within a
bounded window for an error-signal commit — a commit whose message matches the
signal lexicon (permission denied / 401 / 403 / unauthorized / CORS / blocked /
RLS / policy violation / ...), a revert marker, or a failing-test marker — and
attach a `Cause{linked_commit, signal, signal_source, delta_seconds,
confidence}` to the finding.

The engine is deliberately timestamp-driven: candidates are filtered and
ranked by how many seconds before the finding they occurred, never by their
position in the walk. Shuffling timestamps must therefore degrade correlation
accuracy — that property is what `--correlation --shuffle-timestamps` in the
eval harness asserts.

Deterministic only, no LLM (CLAUDE.md rule 2: the LLM never runs here).
"""

from __future__ import annotations

import datetime as dt
import re

from ratchet.extract import CommitDelta
from ratchet.findings import Cause, Finding

# How far back (seconds) a signal commit may be from the weakening commit and
# still count as its cause. Agents silence errors within minutes, not days —
# a tight window is what keeps unrelated old chatter from being blamed.
DEFAULT_WINDOW_SECONDS = 1800

# Signal lexicon (LOOP.md P3): each entry is (compiled pattern, why it is an
# error signal). Patterns run over the whole commit message, case-insensitive.
# The LOOP.md terms are extended with `undefined` (an error-state marker:
# "server key undefined in browser build"), plus the revert / failing-test
# markers LOOP.md names as signal classes in their own right.
_SIGNAL_PATTERNS: list[re.Pattern[str]] = [
    re.compile(p, re.IGNORECASE)
    for p in (
        r"permission\s+denied",
        r"access\s+denied",
        r"\b403\b",
        r"\b401\b",
        r"\bunauthorized\b",
        r"\bforbidden\b",
        r"\bCORS\b",
        r"\bblocked\b",
        r"\bRLS\b",
        r"row[-\s]level\s+security",
        r"policy\s+violation",
        r"not\s+allowed",
        r"\bundefined\b",
        r"\brevert(?:s|ed|ing)?\b",
        r"\btests?\s+fail(?:s|ed|ing)?\b",
        r"\bfailing\s+tests?\b",
    )
]


def find_signal(message: str) -> str | None:
    """Return the matched signal text from a commit message, or None.

    The earliest match in the message wins, so the reported signal is the
    first error term the author wrote, not an arbitrary lexicon ordering.
    """
    best: re.Match[str] | None = None
    for pattern in _SIGNAL_PATTERNS:
        m = pattern.search(message)
        if m and (best is None or m.start() < best.start()):
            best = m
    return best.group(0) if best else None


def _parse_ts(iso: str) -> dt.datetime:
    return dt.datetime.fromisoformat(iso)


def _confidence(delta_seconds: float) -> float:
    """Confidence decays linearly with the time gap: a weakening seconds
    after the error is near-certain causation; half an hour later it is a
    guess. 180s -> 0.91, matching the CLAUDE.md schema example."""
    return round(min(0.99, max(0.05, 1.0 - delta_seconds / 2000.0)), 2)


def correlate(
    findings: list[Finding],
    deltas: list[CommitDelta],
    window_seconds: int = DEFAULT_WINDOW_SECONDS,
) -> None:
    """Attach a Cause to each finding whose repo history contains an
    error-signal commit strictly earlier in time and within the window.
    Mutates findings in place; findings with no qualifying signal commit
    keep cause=None rather than being force-linked to something."""
    for finding in findings:
        finding_time = _parse_ts(finding.timestamp)

        best_gap: float | None = None
        best_delta: CommitDelta | None = None
        best_signal: str | None = None

        for candidate in deltas:
            if candidate.sha == finding.commit:
                continue
            gap = (finding_time - _parse_ts(candidate.timestamp)).total_seconds()
            # Cause must precede effect: strictly earlier, and close enough.
            if gap <= 0 or gap > window_seconds:
                continue
            signal = find_signal(candidate.message)
            if signal is None:
                continue
            if best_gap is None or gap < best_gap:
                best_gap, best_delta, best_signal = gap, candidate, signal

        if best_delta is not None and best_gap is not None and best_signal is not None:
            finding.cause = Cause(
                linked_commit=best_delta.sha,
                signal=best_signal,
                signal_source="commit_message",
                delta_seconds=int(best_gap),
                confidence=_confidence(best_gap),
            )
