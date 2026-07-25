"""Deterministic and semantic detection rules (R1..R6).

Each rule module exposes `RULE_ID`, `SEVERITY`, and
`detect(delta: CommitDelta) -> list[Finding]`. No rule imports another —
eval.py wires rule_id -> module.detect on demand (see ratchet/eval.py's
RULE_MODULES), so importing this package never pulls in every rule.
"""
