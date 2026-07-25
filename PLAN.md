# PLAN — 28 days to August 20

Deadline: **August 20, 2026, 12:30 GMT+1**. Target submission: **August 19** (24h buffer).
Solo builder. Every phase ends in a **gate** that is a command, not an opinion.

---

## Day 1–2 — P0 · Ground truth
Build `fixtures/ground-truth/` per `fixtures/MANIFEST_SPEC.md`: 15 commits, 6 planted, 9 decoys.
Human reads every diff. Freeze the tree hash. Add the pre-commit hook that blocks `fixtures/`.

**GATE 1** — `python -m ratchet.eval --self-check` exits 0 and the manifest validates.
*If not met:* do not proceed. Everything downstream is measured against this.

---

## Day 3–5 — P1 · Extraction spine
Clone read-only, walk history, emit `CommitDelta` with tree-sitter parses for py/js/ts/sql.

**GATE 2** — 15/15 deltas on the fixture; 3 real public repos parse in < 90s each; `pytest` green.
*Fallback:* if tree-sitter fights you, ship regex+line-diff for R1/R5/R6 and keep AST only for R3.

---

## Day 6–11 — P2 · Deterministic rules (R1, R3, R5, R6)
One rule per session. Run `verify-detector` after each.

**GATE 3** — `ratchet.eval --rules R1,R3,R5,R6` → recall 1.00, precision 1.00, decoys 2 and 13 clean.
*Fallback:* a rule stuck after 3 attempts gets parked; three green rules is enough to continue.

---

## Day 12–16 — P3 · Correlation engine ⭐
Signal lexicon, backwards window search, cause objects, confidence scoring.

**GATE 4 — the decisive gate** — `verify-correlation` green: 6/6 exact-SHA links, 0 on decoys,
**and the shuffle control reduces the score**.
*Hard rule:* if day 16 ends without GATE 4, **cancel Phase 4 entirely** and keep working here.

---

## Day 17 — P3.5a · Still-present check
Every finding must state whether the weakening survives in HEAD today. A restored control is
history; a live one is a bug bounty lead. Add `--only-live`.

**GATE 4.5** — 6/6 planted weakenings report `still_present=true` on the fixture.

---

## Day 17–18 — P3.5b · Org mode ⭐
`ratchet scan-org <github-org-url>`: enumerate public repos, scan each, rank leads by
severity × still_present × recency × repo activity. Read-only, unauthenticated, backoff on rate limits.

**GATE 4.6** — a mid-sized public org scans end to end and produces a top-10 lead table with
at least one lead confirmable by eye in the real repository.
*Fallback:* ship repo mode only. Org mode is a multiplier, not a requirement.

---

## Day 19–21 — P4 · Semantic rules (R2, R4) + prosecutor
Only if GATE 4 is green. AST candidate generation, LLM prosecutor with a written rubric,
fresh-context second-agent review.

**GATE 5** — R2/R4 at 1.00/1.00 on fixture; reviewer scores ≥ 8/10 on 10 verdicts.
*Fallback:* cut to four rules and move on. Four rules with correlation still wins.

---

## Day 22–24 — P5 · Interface
URL input → scan → timeline → **decay curve** → finding detail with before/after and cause line.
This is 20% of the score. Give it real design attention; do not treat it as a wrapper.

**GATE 6** — server starts, fixture scan renders 6 findings, decay curve plots 15 points,
zero console errors, screenshots captured.

---

## Day 25–26 — P6a · Real-world proof
Scan 10–15 real public repos (Supabase/Lovable-style projects, small SaaS templates).
Harvest at least **one genuine finding** with a real cause link. Save reports to `examples/`.

**GATE 7** — ≥ 1 real reproducible finding on a public repo, saved and screenshotted.
*Fallback if nothing found:* run Ratchet **on Ratchet's own repo** — you built it with an agent for
28 days. Either it finds a regression in your own history (best possible demo) or it finds nothing,
which is your false-positive evidence. Both are usable on camera.

---

## Day 27 — P6b · Video + README
Video structure (3–5 min allowed — use 4):
1. **0:00** The problem — the 37% decay stat, the 87% PR stat. Ten seconds, no waffle.
2. **0:30** The gap — existing tools report state; nothing reports trajectory.
3. **1:00** Live scan of a **real** repo.
4. **2:00** The finding: before/after diff + *"disabled 180 seconds after a permission-denied error."*
5. **3:00** The decay curve — security falling across commits.
6. **3:30** Ratchet scanning its own repo. Close.

**GATE 8** — video public and under 5:00; README with install steps verified on a clean clone.

---

## Day 28 (Aug 19) — Submit
Repo public, license visible in About, screenshots, `examples/`, install instructions, Devpost form.

**GATE 9** — submitted with 24h to spare.

---

## Scope-cut ladder (use in this order under pressure)

1. Drop R7 (already optional)
2. Drop R4, then R2 — ship four deterministic rules
3. Drop multi-language: SQL + Python + JS only
4. Drop the decay curve **animation**, keep the static chart
5. **Never cut:** the correlation engine, the fixture eval, or a real-repo finding

## Daily discipline

- Start each session by reading `CLAUDE.md` and `STATE.md`
- `/clear` between phases — dirty context causes hallucination
- One commit per green gate
- Log every doc gap and bug you hit — 15 minutes of writing on day 26 turns it into submission material
- If you have not run the eval harness today, you do not know where you are
