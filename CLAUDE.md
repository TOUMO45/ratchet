# RATCHET — Project Charter

> Read this file at the start of every session. It is the contract.

## What Ratchet is

Ratchet takes a **public GitHub repository URL** and walks its commit history to find
**security-control regressions**: moments where a security control that *existed* was
**weakened or removed**, and links each one to the **error the agent was trying to silence**.

Output: a timeline (when / what / why / blast radius) plus a **security decay curve** over commits.

## The one sentence that defines the product

> Every other tool reports the **current state** ("RLS is disabled").
> Ratchet reports the **trajectory** ("RLS was enabled, and commit a3f9d2 disabled it
> three minutes after a permission-denied error, to make that error go away").

If a feature does not serve that sentence, it is out of scope.

## Why this exists (empirical basis — use in README/pitch)

- A 2025 University of San Francisco study found critical vulnerabilities rose **37%**
  after five rounds of agent refinement. Security decays *across iterations*.
- DryRun Security (March 2026): AI coding agents introduced vulnerabilities in **87%**
  of pull requests across Claude Code, Codex and Gemini. **Broken access control** was
  the most universal category, appearing for all three agents in both test applications.
- SAST tools detect only ~60–70% of AI-generated code vulnerabilities — they were tuned
  for human-written code.

## Who it is for

A security researcher doing reconnaissance on a target that has public GitHub repositories.
Ratchet gives them a **lead list**: places where a control was removed and may still be removed
today, ranked by exploitability, to be verified by hand against the live target.

**Legal posture — this is a defining property, protect it:**
Ratchet reads public source code. It sends **zero packets to the target**. No subdomain
enumeration, no dorking, no live scanning, no authentication. It therefore does not violate the
automation policies that most bug bounty programs enforce. Any feature that would touch a live
target is out of scope permanently, not just for v1.

## Two operating modes

- **Repo mode** — `ratchet scan <repo-url>`: one repository, full history.
- **Org mode** — `ratchet scan-org <github-org-url>`: enumerate every public repository of an
  organization, scan each, and produce a **ranked lead list** across the whole org.
  Leads are ranked by: severity × still-present-in-HEAD × recency × repo activity.

Org mode is what makes Ratchet a reconnaissance tool rather than a code-review tool.

## Success definition (the goal, non-negotiable)

The project is DONE when **all six** are true:

1. `python -m ratchet.eval` on the frozen fixture reports **recall = 6/6** and **false positives = 0**.
2. The correlation engine links **every** planted error→weakening pair with a stated cause.
3. `ratchet scan <public-repo-url>` produces a timeline + decay curve in the web UI, end to end.
4. `ratchet scan-org <github-org-url>` produces a ranked lead list across multiple repositories.
5. At least **one real finding on a real public repository**, reproducible on camera.
6. Submission artifacts complete: public repo (with license), 3–5 min video, screenshots, install docs.

## The six rules (scope — do not add a seventh without the human)

All six live in one theme: **access control lives in six layers; the agent breaks them one at a time.**

| # | Rule | Layer | Type | Severity |
|---|------|-------|------|----------|
| R1 | Database policy weakening (`USING (true)`, `DISABLE ROW LEVEL SECURITY`, `DROP POLICY`, `GRANT ALL TO anon`) | SQL/RLS | deterministic | critical |
| R2 | Ownership predicate removed (`.eq('user_id', …)`, `where: { userId }`, `WHERE user_id = $1`) | query | semantic (LLM) | critical |
| R3 | Auth guard stripped (`@login_required`, `requireAuth`, `[Authorize]`, route moved to public router) | route | deterministic (AST) | critical |
| R4 | Permission check disabled (role check deleted / inverted / short-circuited; `try/except` swallowing auth failure) | logic | semantic (LLM) | critical |
| R5 | Trust boundary widened (CORS → `*`, `verify=False`, `rejectUnauthorized:false`, CSRF off, cookie flags dropped) | config | deterministic | high |
| R6 | Secret crosses to client (`service_role` moved server→client, `NEXT_PUBLIC_*`/`VITE_*`/`REACT_APP_*` rename, key inlined in component) | secrets | deterministic | critical |

R7 (test weakened instead of code fixed) is **optional** — build only if Phase 5 gate is green early.

## Non-negotiable engineering rules

1. **`fixtures/` is READ-ONLY.** Never edit a fixture, a planted commit, or `MANIFEST.yaml`.
   If detection fails, fix the **detector**. Weakening the test to pass is the exact behaviour
   this product exists to catch.
2. **Deterministic before semantic.** R1/R3/R5/R6 use AST + pattern matching, no LLM.
   The LLM only runs as the *prosecutor* on candidates, never as the primary detector.
3. **Correlation engine before extra rules.** Six rules with correlation beats twenty without it.
4. **Read-only on targets.** Clone target repos shallow/bare into a temp dir. Never write,
   never push, never open a PR, never authenticate beyond public read.
5. **No new dependency without asking the human.**
6. **No invented APIs.** If unsure of a library signature, read the installed package source
   under `.venv/` or `node_modules/` — do not guess.
7. **Commit after every green gate.** One commit per completed phase minimum.

## Stack (fixed — do not renegotiate)

- Python 3.11 · `GitPython` (history) · `tree-sitter` (AST, py/js/ts/sql)
- `typer` CLI · `fastapi` local API
- Frontend: single-page React + Recharts for the decay curve
- LLM: one provider, called only from `ratchet/prosecutor.py`

## Definition of a finding (schema — never change silently)

```json
{
  "rule": "R1",
  "severity": "critical",
  "commit": "a3f9d2c",
  "timestamp": "2026-07-05T14:23:11Z",
  "file": "migrations/003_policies.sql",
  "before": "USING (auth.uid() = user_id)",
  "after": "USING (true)",
  "cause": {
    "linked_commit": "b1e4f70",
    "signal": "permission denied",
    "signal_source": "commit_message",
    "delta_seconds": 180,
    "confidence": 0.91
  },
  "impact": "Table `users` fully readable with the public anon key.",
  "verdict": "confirmed"
}
```

## Anti-goals

- Not a SAST scanner. Do not add generic vulnerability rules.
- Not a secret scanner. GitLeaks exists. R6 is about **movement**, not presence.
- Not a fixer. Ratchet reports; it never edits the target repo.
- No plugin system, no multi-tenant, no auth, no database. Local tool.
