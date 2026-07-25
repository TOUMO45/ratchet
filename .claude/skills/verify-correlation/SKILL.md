---
name: verify-correlation
description: Verify the Ratchet correlation engine — the link between an error signal and the security weakening that followed it. Use on every change to ratchet/correlate.py or the signal lexicon.
---

# Verifying correlation

The correlation engine is the product. A finding without a cause is what every other tool already
produces. Verify it harder than anything else.

## Steps

1. **Fixtures clean.**
```bash
   git diff --quiet HEAD -- fixtures/ && python -m ratchet.eval --self-check
```

2. **Run correlation eval.**
```bash
   python -m ratchet.eval --correlation --report
```

3. **Assert all four:**
   - All **6/6** planted weakenings carry a non-null `cause`
   - Each `cause.linked_commit` equals the `cause_commit_seq` SHA in `MANIFEST.yaml`
   - **Zero** causes attached to any of the 9 decoys
   - Every cause has a `signal` string that actually appears in the linked commit

4. **Negative control — this is the step that proves it works.**
```bash
   python -m ratchet.eval --correlation --shuffle-timestamps
```
   With the causal ordering destroyed, correlation must **drop**. If the score stays the same, the
   engine is pattern-matching text, not reasoning about time, and the result is meaningless.

5. **Window sanity.** Print the `delta_seconds` distribution. If a link only resolves with a window
   of hours, the window is doing the work instead of the logic.

6. **Explain one out loud.** Print the human-readable cause line for finding R1. If it doesn't read
   as evidence, the output format isn't finished.

If any step fails: fix the engine. Do not widen the window, relax the SHA match, or ignore a decoy
to force a pass.

## Escalate when

- 3 attempts without exact-SHA matches on all findings
- The shuffle control does not reduce the score
- Passing seems to require loosening the window beyond ~15 minutes

**Deadline rule:** if this skill is not green by **day 16**, stop all other work and spend the
remaining time here. Ratchet without correlation is a commodity scanner and will not win.
