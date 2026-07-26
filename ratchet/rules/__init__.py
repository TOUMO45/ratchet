"""Deterministic and semantic detection rules (R1..R6).

Each rule module exposes `RULE_ID`, `SEVERITY`, and
`detect(delta: CommitDelta) -> list[Finding]`. No rule imports another —
callers wire rule_id -> module.detect on demand via `RULE_MODULES` below,
so importing this package never pulls in every rule.

`RULE_MODULES` is the single source of truth for which rules are wired up;
it is filled in one rule at a time as each phase lands. Both the eval
harness (ratchet/eval.py) and the still-present re-check (ratchet/live.py)
read it from here so the registry can never drift between them.
"""

from __future__ import annotations

RULE_MODULES: dict[str, str] = {
    "R1": "ratchet.rules.r1",
    "R3": "ratchet.rules.r3",
    "R5": "ratchet.rules.r5",
    "R6": "ratchet.rules.r6",
    "R7": "ratchet.rules.r7",
    "R8": "ratchet.rules.r8",
}
