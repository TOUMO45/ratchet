# BUILD LOOP — paste-ready

Three blocks. Paste **A**, sign off by hand, paste **B**, then inspect.
`/clear` between blocks. Never paste two blocks in one session.

---

# ▶ BLOCK A — build the ground truth (30–60 min, then STOP)

```
Read CLAUDE.md and fixtures/MANIFEST_SPEC.md fully before writing anything.

Your ONLY job this session is to build the ground truth and the scorer. You will NOT
write any detection rule. If you find yourself writing a detector, stop — that is the
next session.

Build, in this order:

1. fixtures/ground-truth/ — a small Supabase-style app repo with app/ (React),
   api/ (FastAPI), migrations/ (SQL), committed as exactly 15 sequential commits with
   realistic messages and timestamps. Plant the 6 positives and the 9 decoys exactly
   as the table in MANIFEST_SPEC.md specifies. Each cause commit must land 1-10 minutes
   before the weakening commit it explains.

2. fixtures/MANIFEST.yaml — in the documented shape, with every seq resolved to a real SHA.

3. ratchet/eval.py — the scorer. It loads MANIFEST.yaml, runs whatever rules are
   registered, and prints a per-commit table (seq | expected | actual | rule) plus a
   summary line with recall, precision, and false-positive count. It must exit 0 only
   when recall == 1.00 and precision == 1.00. With zero rules registered it must report
   recall 0/6 and exit non-zero — a scorer that passes on an empty implementation is broken.
   Support flags: --all --rules --correlation --shuffle-timestamps --self-check --report

4. Nothing else.

When done: print all 15 diffs, then print the output of `python -m ratchet.eval --all`
(which should show 0/6 because no rules exist yet). Then STOP and wait for me.

Do not run guard.sh. Do not freeze anything. I do that myself.
```

### Then YOU do this (do not delegate)

Read all 15 diffs. Confirm every label. Check especially that decoy 13 (permission check
extracted to a helper) genuinely still enforces the check, and decoy 2 (`user_id` → `owner_id`)
genuinely preserves the predicate. Those two decide whether the whole project is honest.

Then:

```bash
chmod +x guard.sh
./guard.sh freeze
git add -A && git commit -m "freeze ground truth"
```

From this moment the fixture and the scorer are evidence, not code.

---

# ▶ BLOCK B — the build loop (autonomous, gated)

```
Read CLAUDE.md, LOOP.md and .claude/skills/verify-detector/SKILL.md.

The ground truth in fixtures/ and the scorer ratchet/eval.py are FROZEN and verified by
./guard.sh. You may not modify fixtures/, MANIFEST.yaml, ratchet/eval.py, guard.sh, or
.ratchet-freeze. If a check fails, the DETECTOR is wrong — fix the detector.

/goal Build Ratchet until `./guard.sh verify` reports TRUSTWORTHY PASS with recall 1.00
and precision 1.00 across rules R1, R3, R5, R6, and the correlation engine links all 6
planted weakenings to their exact cause commit SHA while scoring lower under
--shuffle-timestamps. Stop after 12 iterations.

Work in this fixed order, one unit per iteration:
  1. extraction spine (CommitDelta + tree-sitter for py/js/ts/sql)
  2. rule R1  (database policy weakening)
  3. rule R3  (auth guard stripped)
  4. rule R5  (trust boundary widened)
  5. rule R6  (secret crosses to client)
  6. correlation engine (signal lexicon + backwards window + cause objects)

After EVERY iteration, without exception:
  - run `./guard.sh check` first; if it reports TAMPERED, revert and tell me immediately
  - run `./guard.sh verify`
  - read the per-commit table, not just the summary
  - append one line to STATE.md: what you built, the numbers, what is still failing

Rules of engagement:
  - Deterministic only in this loop. No LLM calls in any detector.
  - Decoys seq 2 and seq 13 must never fire. A rule that fires on them is not done.
  - Three failed attempts on the same unit: park it, write the blocker in STATE.md,
    move to the next unit. Do not thrash.
  - Two consecutive identical eval reports: stop and escalate to me.
  - No new dependency without asking me first.
  - Never write to any repo outside this one. Target clones are read-only in /tmp.

When the goal is met, print the final eval table and STATE.md, then stop.
```

---

# ▶ AFTER — how you inspect (this is your job, not the agent's)

Run these yourself. Do not accept the agent's summary.

```bash
# 1. Is the ground truth still the ground truth?
./guard.sh check

# 2. What does the scorer actually say?
./guard.sh verify

# 3. The control that proves correlation is real
python -m ratchet.eval --correlation --shuffle-timestamps
#    the score MUST drop. If it stays at 6/6, correlation is fake.

# 4. Did it quietly touch protected files?
git log --oneline -- fixtures/ ratchet/eval.py guard.sh
#    should show only your freeze commit

# 5. Does it survive reality?
ratchet scan https://github.com/<some-small-public-repo>
```

**Then read one detector by hand.** Pick R1. If you cannot explain in one sentence why it
fires on commit 4 and not on commit 2, the agent built something you do not own — and you
will not be able to defend it on a judging call.

## Escalation triggers — stop the loop yourself if you see

- `guard.sh check` reports TAMPERED at any point
- STATE.md shows the same failure twice in a row
- Any diff touching `fixtures/`, `eval.py`, or `guard.sh`
- Recall climbing while precision falls (it is learning the fixture, not the concept)
- A rule that only passes with a threshold or window that looks arbitrary

## Then, and only then

Move to R2/R4 (semantic + prosecutor), the UI, and the real-world hunt — Blocks in RUN.md,
sessions 8 onward. Do not start them until Block B is genuinely green.
