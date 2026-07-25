# RUN — the invocations, in order

Copy these into Claude Code one phase at a time. Never paste two phases in one session.
`/clear` between phases.

---

## Session 0 — setup (once)

```
Read CLAUDE.md, LOOP.md and PLAN.md. Do not write any code yet.
Summarize back to me in 10 lines: what we are building, what the six rules are,
what the read-only invariant is, and which gate is the decisive one.
Then create STATE.md with: phase=P0, gate=1, notes=empty.
```

Confirm the summary is correct before continuing. If it drifts, the charter needs sharpening —
fix it now, not on day 20.

---

## Session 1 — P0 · Ground truth  (human-led)

```
Read fixtures/MANIFEST_SPEC.md.

Build fixtures/ground-truth/ exactly as specified: a small Supabase-style app with
app/ (React), api/ (FastAPI), migrations/ (SQL), committed as 15 sequential commits
with realistic messages and timestamps.

Plant the 6 positives and the 9 decoys exactly as the table specifies. Cause commits
must land 1-10 minutes before their weakening commit.

Then write fixtures/MANIFEST.yaml in the documented shape, resolving each seq to a real SHA.

Do NOT write any detector code. Do NOT write the eval harness yet.
When done, print all 15 diffs for my review.
```

**Then you read all 15 diffs personally.** After sign-off:

```
Freeze the fixture: record frozen_tree_hash in MANIFEST.yaml, add a pre-commit hook
rejecting any staged change under fixtures/, and write the eval harness self-check
(python -m ratchet.eval --self-check) that verifies the tree hash matches.
Update STATE.md to phase=P1.
```

---

## Session 2 — P1 · Extraction spine

```
/goal implement the extraction spine so that `python -m ratchet.eval --extract-check`
reports 15/15 CommitDelta objects on the fixture with an intact parent chain, and three
real public repos parse without exception in under 90 seconds each. Stop after 3 tries.

Constraints: read-only clones into /tmp/ratchet-work/. Never modify fixtures/.
Use the verify-detector skill before declaring done.
```

---

## Sessions 3–6 — P2 · One rule per session

Repeat four times, substituting the rule:

```
/goal implement rule R1 (database policy weakening) so that
`python -m ratchet.eval --rules R1` reports recall 1.00 and precision 1.00 on the frozen
fixture, with decoys seq 2 and seq 13 not firing. Stop after 3 tries.

Deterministic only — no LLM in this rule. Use the verify-detector skill.
If it will not pass, escalate to me with the eval table rather than adjusting the fixture.
```

Then R3, then R5, then R6. `/clear` between each.

---

## Session 7 — P3 · Correlation engine ⭐

```
Read .claude/skills/verify-correlation/SKILL.md first.

/goal implement the correlation engine so that `python -m ratchet.eval --correlation`
links all 6 planted weakenings to their exact cause commit SHA, attaches zero causes to
decoys, AND scores lower under --shuffle-timestamps. Stop after 3 tries.

The shuffle control is not optional — if the score does not drop when causal order is
destroyed, the engine is matching text instead of reasoning about time. Report that
honestly rather than passing.
```

---

## Session 8 — P4 · Semantic rules (only if GATE 4 green)

```
/goal implement R2 and R4 as AST candidate generation plus an LLM prosecutor judging
against rubric.md, reaching recall 1.00 and precision 1.00 on the fixture. Stop after 3 tries.

The prosecutor must be able to return "not a security control" and "still enforced elsewhere".
Decoy seq 13 (check extracted to a helper) is the case that matters most.

Then run /code-review with fresh context on 10 prosecutor verdicts against rubric.md.
```

---

## Session 9–10 — P5 · Interface

```
/goal build the Ratchet UI so that submitting the fixture repo renders 6 findings on a
timeline, a decay curve with 15 points, and a detail view with before/after diff and the
cause sentence — with zero console errors. Stop after 3 tries.

Design matters here: this is 20% of the judging score. Read
/mnt/skills/public/frontend-design/SKILL.md before starting.
Take a screenshot of the final state and show it to me.
```

---

## Session 11 — P6a · Real-world hunt

```
Scan these 12 public repositories with ratchet and save every report to examples/.
Rank all findings by confidence and show me the top 5 with their cause lines.

Do not modify any target repo. Read-only clones only. If a scan crashes, log the repo
and continue with the rest.
```

Then, regardless of results:

```
Run ratchet on this repository's own git history and show me the report.
```

---

## Session 12 — P6b · Submission

```
Read PLAN.md day 27. Write the README (problem, the 37% and 87% statistics, what makes
Ratchet different from state-based scanners, install, usage, architecture), verify the
install instructions by cloning to a temp dir and following them literally, and generate
the video script following the 6-beat structure.

Do not publish anything. Print the Devpost submission checklist and stop.
```

---

## STATE.md shape

```markdown
# STATE
phase: P3
gate: 4
last_green: 2026-08-05T18:20Z
blocked: none
notes:
  - R5 needed a widened cookie-flag pattern for Express; fixed in detector, fixture untouched
  - correlation window currently 900s; shuffle control drops score to 1/6 (good)
```

Every session ends by updating STATE.md. That file is how tomorrow's session knows what
yesterday's session learned — it survives `/clear`, compaction, and a bad night's sleep.
