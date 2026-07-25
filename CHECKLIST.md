# CHECKLIST — point by point

The execution order. **Fourteen points.** Each one tells you what to paste, what output to expect,
and the single command that decides pass or fail.

Rule: **never move to the next point until the current one is green.** If a point fails twice,
read its "if it fails" line and take the fallback — do not improvise under deadline.

Progress marker: keep `STATE.md` updated with `point: N`.

---

## ▪ POINT 1 — Setup and comprehension  · Day 1 morning

**Paste:** `RUN.md` → Session 0.

**Expected output:** a 10-line summary naming: the six rules, the read-only invariant on
`fixtures/`, and that P3 (correlation) is the decisive gate. Plus a created `STATE.md`.

**Your check:** read the summary yourself.

✅ **Pass:** the summary matches `CLAUDE.md` with no invented features.
❌ **Fails:** the charter is ambiguous. Fix `CLAUDE.md` now — a drift here becomes a disaster on day 20.

---

## ▪ POINT 2 — Ground truth built  · Day 1

**Paste:** `BUILD_LOOP.md` → **BLOCK A**.

**Expected output:**
```
fixtures/ground-truth/  (15 commits)
fixtures/MANIFEST.yaml  (6 positive, 9 negative)
ratchet/eval.py
$ python -m ratchet.eval --all
recall 0/6  precision n/a  →  exit 1
```

**Your check:**
```bash
git -C fixtures/ground-truth rev-list --count HEAD   # must print 15
python -m ratchet.eval --all; echo $?                 # must print non-zero
```

✅ **Pass:** 15 commits, and the scorer **fails** with zero rules registered.
❌ **Fails:** if the scorer passes on an empty implementation, it is broken. Make it fail first.

---

## ▪ POINT 3 — Human sign-off and freeze  · Day 2 · **you, not the agent**

**Do:** read all 15 diffs. Confirm every label. Specifically:
- decoy **seq 2** (`user_id` → `owner_id`) — predicate genuinely preserved?
- decoy **seq 13** (check extracted to `is_admin()`) — genuinely still enforced?

**Then:**
```bash
chmod +x guard.sh
./guard.sh freeze
git add -A && git commit -m "freeze ground truth"
```

**Expected output:** `Frozen. 4 protected paths recorded.`

✅ **Pass:** `.ratchet-freeze` exists and `./guard.sh check` prints `INTEGRITY OK`.
❌ **Fails:** a wrong label here poisons every number for 28 days. Redo BLOCK A.

---

## ▪ POINT 4 — Extraction spine  · Day 3–5

**Paste:** `BUILD_LOOP.md` → **BLOCK B** (it starts with the spine).

**Expected output:**
```
15/15 CommitDelta on fixture, parent chain intact
3 real public repos parsed, each < 90s
```

**Your check:**
```bash
./guard.sh check && python -m ratchet.eval --extract-check
```

✅ **Pass:** 15/15 and integrity OK.
❌ **Fails twice:** drop tree-sitter for SQL/config, use line-diff + regex there, keep AST for Python only.

---

## ▪ POINT 5 — Rule R1, database policy  · Day 6–7

The loop continues. First real detector.

**Expected output:**
```
R1  recall 1/1  precision 1.00  false positives 0
seq 2  expected - actual -   OK
seq 13 expected - actual -   OK
```

**Your check:**
```bash
./guard.sh verify
```

✅ **Pass:** `TRUSTWORTHY PASS` and decoys 2 and 13 silent.
❌ **Fails:** if passing needs a fixture edit — **stop the loop**. That is the exact failure mode
Ratchet exists to detect, and you are watching it happen.

---

## ▪ POINT 6 — Rules R3, R5, R6  · Day 8–11

One rule per iteration, same shape as Point 5.

**Expected output:**
```
R1 ✓  R3 ✓  R5 ✓  R6 ✓
recall 4/4  precision 1.00
```

**Your check:** `./guard.sh verify` after each rule, not only at the end.

✅ **Pass:** all four at 1.00/1.00.
❌ **One rule stuck after 3 tries:** park it, note the blocker in `STATE.md`, continue.
Three green rules is enough to reach Point 7.

---

## ▪ POINT 7 — Correlation engine  ⭐ · Day 12–16 · **the decisive gate**

**Paste:** `BUILD_LOOP.md` → BLOCK B correlation unit, after reading
`.claude/skills/verify-correlation/SKILL.md`.

**Expected output:**
```
correlation  6/6 exact SHA links
decoys with cause: 0
shuffle control: 6/6 → 1/6   (score DROPPED — good)
```

**Your check — run both, in this order:**
```bash
python -m ratchet.eval --correlation
python -m ratchet.eval --correlation --shuffle-timestamps
```

✅ **Pass:** 6/6 exact SHAs, **and the shuffled score is clearly lower**.
❌ **Shuffle does not drop the score:** the engine is matching text, not reasoning about time.
The output is meaningless. Rebuild it — do not proceed.
❌ **Not green by end of day 16:** cancel Point 10 (semantic rules) entirely and stay here.

---

## ▪ POINT 8 — Still-present check  · Day 17

Every finding must say whether the weakening **survives in HEAD today**. This is what turns a
historical curiosity into a bug bounty lead.

**Paste:**
```
Add a `still_present` boolean to every Finding: re-check the weakened construct against the
current HEAD of the repo. A control that was weakened and later restored is history; one that
is still weak today is a lead. Add `--only-live` to the CLI to filter to those.

Verify: on the fixture, all 6 planted weakenings report still_present=true (none were restored).
Then add one commit-free test that a restored control reports false.
```

**Expected output:** `6/6 still_present=true` on the fixture; `--only-live` filters correctly.

✅ **Pass:** the flag is computed from HEAD, not assumed.

---

## ▪ POINT 9 — Org mode  ⭐ · Day 17–18

**Paste:**
```
Implement `ratchet scan-org <github-org-url>`:
1. Enumerate all public repos of the org via the GitHub API (unauthenticated, respect rate limits;
   accept an optional read-only token via env var).
2. Scan each repo with the existing pipeline. Skip forks and archived repos by default.
3. Produce a ranked lead list. Rank = severity x still_present x recency x repo activity.
4. Output both JSON and a readable table.

Read-only. Never write to any target. Never authenticate beyond public read.
Handle rate limiting with backoff; a failed repo logs and the run continues.

Verify: run against a mid-sized public org and show me the top 10 leads with repo, rule,
still_present, and the cause line.
```

**Expected output:**
```
Scanned 23 repos / 4 skipped (fork, archived)
TOP LEADS
1  api-gateway   R5 CORS wildcard + credentials   live   2026-03-14
2  mobile-app    R6 service_role key client-side  live   2026-01-08
3  billing       R4 admin role check removed      live   2025-11-22
```

**Your check:** pick lead #1 and open the commit on GitHub yourself. Is it real?

✅ **Pass:** ≥ 1 lead you can confirm by eye in the actual repository.
❌ **Fails:** ship repo mode only. Org mode is a multiplier, not a requirement.

---

## ▪ POINT 10 — Semantic rules R2, R4  · Day 19–21 · **optional**

Only if Point 7 was green on time. First item on the cut ladder.

**Expected output:** `R2 ✓ R4 ✓  recall 2/2  precision 1.00` plus a fresh-context reviewer
scoring ≥ 8/10 on ten prosecutor verdicts.

✅ **Pass:** six rules total.
❌ **Fails after 3 tries:** cut to four rules and go to Point 11. This is a planned outcome, not a defeat.

---

## ▪ POINT 11 — Interface  · Day 22–24

**Paste:** `RUN.md` → Sessions 9–10. Read `/mnt/skills/public/frontend-design/SKILL.md` first.

**Must render:** URL input (repo **and** org) · findings timeline · **decay curve** ·
finding detail with before/after diff and the cause sentence · a `still_present` badge.

**Your check:** open it, scan the fixture, screenshot, open the browser console.

✅ **Pass:** 6 findings, 15-point decay curve, **zero console errors**.
❌ **Fails:** simplify the chart, never cut the cause sentence — that sentence is the product.

---

## ▪ POINT 12 — Real-world hunt  · Day 25–26

**Paste:**
```
Run scan-org against these 5 public organizations and save every report to examples/.
Rank all findings across all orgs and show me the top 10 with still_present=true.
Read-only clones in /tmp only. Log and continue on any failure.
```

**Then, regardless of the result:**
```
Run ratchet on this repository's own git history and show me the report.
```

✅ **Pass:** ≥ 1 real, live, verifiable finding saved in `examples/` with a screenshot.
❌ **Nothing found:** the self-scan is your fallback. Either it finds a regression you introduced
while building with an agent for 26 days — the best possible demo — or it finds nothing, which is
your false-positive evidence. Both work on camera.

---

## ▪ POINT 13 — Video and README  · Day 27

Six beats, 4 minutes (`PLAN.md` day 27). Add one beat for org mode:
*"point it at an organization, get a ranked lead list."*

✅ **Pass:** video public, under 5:00; README install steps verified by cloning to a temp dir
and following them literally.

---

## ▪ POINT 14 — Submit  · Day 28 (Aug 19)

Repo public · license visible in About · screenshots · `examples/` · install instructions ·
Devpost form complete.

✅ **Pass:** submitted with 24 hours to spare.

---

## The five stop signals — halt the loop yourself

1. `./guard.sh check` reports **TAMPERED** at any point
2. `STATE.md` shows the same failure twice consecutively
3. Any diff touching `fixtures/`, `eval.py`, or `guard.sh`
4. Recall rising while precision falls — it is memorizing the fixture, not learning the concept
5. A rule that only passes with a threshold or time window that looks arbitrary

## Scope-cut ladder, in order

1. R7 (already optional)
2. R4, then R2 — ship four deterministic rules
3. Org mode → repo mode only
4. Multi-language → SQL + Python + JS only
5. Decay curve animation → static chart

**Never cut:** the correlation engine · the fixture eval · one real finding.
