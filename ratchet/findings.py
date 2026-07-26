"""Finding schema (CLAUDE.md: "Definition of a finding — never change silently").

Kept separate from any single rule module since every rule (R1..R6) and the
correlation engine (P3) produce/consume this same shape.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass
class Cause:
    linked_commit: str
    signal: str
    signal_source: str
    delta_seconds: int
    confidence: float
    # True when the weakening commit's *own* message carries the signal —
    # the author said why in the same commit that removed the control, so
    # `linked_commit` is the finding's own commit and `delta_seconds` is 0.
    # False is the cross-commit case the schema example describes: an
    # earlier error commit linked by time.
    self_confessed: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "linked_commit": self.linked_commit,
            "signal": self.signal,
            "signal_source": self.signal_source,
            "delta_seconds": self.delta_seconds,
            "confidence": self.confidence,
            "self_confessed": self.self_confessed,
        }


@dataclass
class Finding:
    rule: str
    severity: str
    commit: str
    timestamp: str
    file: str
    before: str
    after: str
    impact: str
    verdict: str = "confirmed"
    cause: Cause | None = None
    # Whether the weakened construct still matches against the repo's current
    # HEAD (CHECKLIST POINT 8). None = not yet re-checked; True = still weak
    # today (a live lead); False = restored since, historical only. Computed
    # by ratchet.live.check_still_present, never assumed.
    still_present: bool | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "commit": self.commit,
            "timestamp": self.timestamp,
            "file": self.file,
            "before": self.before,
            "after": self.after,
            "cause": None if self.cause is None else self.cause.to_dict(),
            "impact": self.impact,
            "verdict": self.verdict,
            "still_present": self.still_present,
        }
