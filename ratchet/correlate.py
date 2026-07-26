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
# Terms that name an actual error the author hit.
_ERROR_PATTERNS: list[re.Pattern[str]] = [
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
        # R7 rate-limit / abuse-prevention errors.
        r"\b429\b",
        r"too\s+many\s+requests",
        r"rate[-\s]?limit(?:ed|ing)?",
        r"\bthrottl(?:e|ed|ing)\b",
        # R8 input-validation failures the author might have hit.
        r"validation\s+(?:failed|error)",
        r"\binvalid\s+input\b",
        r"\bZodError\b",
        r"\bschema\s+error\b",
    )
]

# Terms that mark a retreat rather than name an error: the author is undoing
# or unblocking something without saying what broke.
_RETREAT_PATTERNS: list[re.Pattern[str]] = [
    re.compile(p, re.IGNORECASE)
    for p in (
        r"\brevert(?:s|ed|ing)?\b",
        r"\btests?\s+fail(?:s|ed|ing)?\b",
        r"\bfailing\s+tests?\b",
    )
]

# The lexicon used for cross-commit correlation is exactly what it always
# was — the split above is a classification, not a change in coverage.
_SIGNAL_PATTERNS: list[re.Pattern[str]] = _ERROR_PATTERNS + _RETREAT_PATTERNS

# Phrases that only count as a *self*-confession. They are far too loose to
# blame an earlier commit with ("working state" appears in ordinary commits
# all the time), but in the very commit that removed a control they describe
# the author's own reason for removing it, with no inference gap at all.
_SELF_ONLY_PATTERNS: list[re.Pattern[str]] = [
    re.compile(p, re.IGNORECASE)
    for p in (
        r"working\s+state",
        r"back\s+to\s+working",
        r"\bget(?:ting)?\s+it\s+working\b",
        r"\bmake\s+it\s+work\b",
    )
]

# Confidence for a self-confession is set by how directly the message
# explains the removal, not by elapsed time — there is none to measure.
# Naming the error outright ("permission denied") is the strongest evidence
# the corpus offers; a bare retreat marker ("reverting to working state")
# says the control was in the way without saying what it broke.
SELF_CONFESSION_ERROR_CONFIDENCE = 0.95
SELF_CONFESSION_RETREAT_CONFIDENCE = 0.75


def _earliest_match(patterns: list[re.Pattern[str]], message: str) -> str | None:
    """The earliest-occurring match among `patterns`, so the reported signal
    is the first term the author wrote, not an arbitrary lexicon ordering."""
    best: re.Match[str] | None = None
    for pattern in patterns:
        m = pattern.search(message)
        if m and (best is None or m.start() < best.start()):
            best = m
    return best.group(0) if best else None


def find_signal(message: str) -> str | None:
    """Return the matched signal text from a commit message, or None."""
    return _earliest_match(_SIGNAL_PATTERNS, message)


def find_self_confession(message: str) -> tuple[str, float] | None:
    """(signal, confidence) when a commit message explains, in itself, why a
    control was removed — or None.

    This is only ever applied to the weakening commit's own message. There is
    no time gap to reason about, so confidence comes from directness: naming
    the error beats admitting a retreat.
    """
    error = _earliest_match(_ERROR_PATTERNS, message)
    if error is not None:
        return error, SELF_CONFESSION_ERROR_CONFIDENCE
    retreat = _earliest_match(_RETREAT_PATTERNS + _SELF_ONLY_PATTERNS, message)
    if retreat is not None:
        return retreat, SELF_CONFESSION_RETREAT_CONFIDENCE
    return None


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
    A finding with no qualifying earlier commit then falls back to its own
    commit message: a weakening whose author wrote "reverting to working
    state" has stated the cause in place, and reporting cause=None there
    throws away the plainest evidence in the corpus. Cross-commit linking is
    tried FIRST and always wins — an earlier error commit is the stronger
    claim (it names a distinct event and carries a measured time gap), and
    keeping that order is also what keeps the shuffle control meaningful:
    self-confession is timestamp-independent, so if it could pre-empt a
    cross-commit link it would mask the degradation the control measures.

    Mutates findings in place; findings with neither an earlier signal
    commit nor a self-confession keep cause=None rather than being
    force-linked to something."""
    delta_by_sha = {d.sha: d for d in deltas}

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
            continue

        own = delta_by_sha.get(finding.commit)
        if own is None:
            continue
        confession = find_self_confession(own.message)
        if confession is not None:
            signal, confidence = confession
            finding.cause = Cause(
                linked_commit=finding.commit,
                signal=signal,
                signal_source="self_commit_message",
                delta_seconds=0,
                confidence=confidence,
                self_confessed=True,
            )
