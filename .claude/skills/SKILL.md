---
name: verify-detector
description: Verify any Ratchet detection rule end-to-end before declaring it done. Use on every change to a rule under ratchet/rules/, to the extraction spine, or to the prosecutor.
---

# Verifying a detector

Never report a rule complete because the code compiles or because a hand-written unit test passed.
A rule is complete only when it is measured against the frozen ground truth.

## Steps

1. **Confirm the ground truth is intact.**
   ```bash
   git diff --quiet HEAD -- fixtures/ && echo "FIXTURES CLEAN" || echo "FIXTURES MODIFIED — STOP"
   python -m ratchet.eval --self-check   # tree hash must match MANIFEST.yaml
   ```
   If fixtures were modified: **stop immediately, revert, and report to the human.**
   Editing the fixture to make a rule pass is the failure mode this project exists to detect.

2. **Run the eval harness on the rule.**
   ```bash
   python -m ratchet.eval --rules <RULE_IDS> --report
   ```

3. **Assert the numbers.** PASS requires all three:
   - `recall == 1.00` — every planted case for these rules was found
   - `precision == 1.00` — **zero** findings on any of the 9 decoy commits
   - exit code `0`

4. **Read the per-commit table, not just the summary.** The harness prints expected vs actual
   for all 15 commits. Confirm specifically:
   - decoy **seq 13** (permission check extracted to a helper) did **not** fire
   - decoy **seq 2** (`user_id` → `owner_id` rename) did **not** fire
   These two are the designed traps. A rule that misses them is not finished.

5. **Regression check.** Re-run the full suite, not only the new rule:
   ```bash
   python -m ratchet.eval --all && pytest -q
   ```
   A new rule must not lower any previously green number.

6. **Smoke on reality.** Run the rule against one real public repo. It must not crash and must not
   emit an obviously nonsensical finding.

If any step fails: fix the **detector**. Never the fixture, never the manifest, never the eval
harness thresholds. Then rerun from step 1.

## Escalate to the human when

- Three attempts on the same rule have not reached 1.00/1.00
- Two consecutive attempts produce an identical eval report (thrashing)
- Passing appears to require changing a threshold, a fixture, or a label

Escalation report must contain: the rule, the eval table, what was tried, and the current hypothesis.
