# Ratchet

**Every other security tool reports the current state. Ratchet reports the trajectory.**

Ratchet takes a public GitHub repository (or an entire organisation) and walks its
commit history looking for **security-control regressions** — moments where a
security control that *existed* was weakened or removed — and links each one to the
error the author was trying to silence.

Output: a timeline (when / what / why / blast radius), a **security decay curve**
over commits, and — for org mode — a single ranked lead list across every public
repository the organisation owns.

> Example: `USING (auth.uid() = user_id)` on an RLS policy became `USING (true)`
> three minutes after a commit whose message said *"permission denied on
> dashboard"*. State-based scanners see only the final `USING (true)`. Ratchet
> sees the retreat.

---

## Why this exists

- A 2025 University of San Francisco study found critical vulnerabilities rose
  **37%** after five rounds of agent refinement — security decays *across
  iterations*.
- DryRun Security (March 2026): AI coding agents introduced vulnerabilities in
  **87%** of pull requests across Claude Code, Codex and Gemini. Broken access
  control appeared for all three agents in both test applications.
- SAST tools detect only ~60–70% of AI-generated code vulnerabilities — they
  were tuned for human-written code.

Ratchet is aimed at security researchers doing reconnaissance on targets that
have public GitHub repositories: it produces a **lead list** — places where a
control was removed and may still be removed today, ranked by exploitability —
to be verified by hand against the live target.

---

## Legal posture (read this before scanning anything)

Ratchet reads public source code. It sends **zero packets to the target**.

- No subdomain enumeration.
- No dorking.
- No live scanning.
- No authentication against the target's application.
- No writes, no PRs, no pushes — clones are read-only into a scratch directory
  and deleted afterwards.

It does **not** violate the automation policies that most bug bounty programs
enforce, because the only network reads it does are against `github.com`
(public repository content, on the same URLs an ordinary `git clone` would use).

**Only scan repositories you are authorised to test.** Being public on GitHub is
not the same as being in scope for a program. Ratchet gives you leads to verify
— *how* you verify them is on you and your engagement terms.

---

## Install

Python 3.11+. From a clean checkout:

```bash
git clone <this-repo> ratchet
cd ratchet
python -m venv .venv
source .venv/bin/activate           # or .venv\Scripts\activate on Windows
pip install -e .
```

Verify the install by running the eval harness against the frozen fixture — this
also confirms that the six deterministic detectors are wired up correctly:

```bash
python -m ratchet.eval
```

Expect the summary to end with `recall = 6/6` on the fixture's planted rules
and zero false positives.

---

## Usage

### Repo mode — one repository, full history

```bash
ratchet scan https://github.com/<owner>/<repo>
```

### Org mode — every public repository under an org, ranked

```bash
ratchet scan-org https://github.com/<org>
```

Common flags: `--only-live` (drop leads whose weakening was already restored),
`--include-forks`, `--max-repos N`, `--max-commits N`. See `ratchet scan-org --help`.

### Web UI (recommended for the demo)

```bash
python -m ratchet serve --port 8000
```

Then open `http://127.0.0.1:8000`. Paste a GitHub URL, or click **Frozen
fixture** to run the built-in test fixture. Results render as:

- a **security decay curve** over commits,
- a **findings timeline** with severity, cause, and still-present-in-HEAD flag,
- a per-finding **detail view** with the before/after diff and the linked
  cause commit.

---

## How to test it (quick end-to-end)

1. Install as above.
2. Run `python -m ratchet.eval` — must report `recall = 6/6, false positives = 0`
   on the frozen fixture.
3. Run `python -m pytest -q` — expect the full test suite to pass.
4. Run `python -m ratchet serve` and open `http://127.0.0.1:8000`.
5. Click **Frozen fixture**. Wait for the scan to finish (single-digit seconds).
6. Confirm the timeline shows **four findings**: one each for R1, R3, R5, R6.
   (The fixture also plants R2/R4 positives — Ratchet does not ship detectors
   for those; see *Known Limitations* below.)
7. Optional: click **Push to DataHub** to emit the scan into a local DataHub
   instance (see *DataHub integration* below).

Restrictions to be aware of while testing:

- **Do not edit anything under `fixtures/`.** The fixture is the ground truth
  the eval harness scores against; a pre-commit guard rejects any staged change
  in that tree, and editing it would silently invalidate every recall number in
  this README.
- **Repository targets must be public and in-scope.** Ratchet's design keeps it
  legal against public GitHub content, but only *you* know whether a given
  bug-bounty program accepts findings sourced this way — check the program
  policy first.
- **Do not run against private targets you have not been authorised to test.**

---

## DataHub integration

Ratchet ships a DataHub sink (`ratchet/sinks/datahub_sink.py`) that turns a scan
into first-class DataHub entities:

- one **Dataset** per scanned repository,
- one **Assertion** per (repo × rule) — R1..R8,
- one **DataJob** per distinct weakening / cause commit,
- one **AssertionRunEvent** per finding per scan, with `FAILURE` if the
  weakened construct is still present in HEAD or `SUCCESS` if it was restored.

The **cause → weakening** edge that is the whole point of Ratchet is emitted as
`inputDatajobs` lineage on the weakening commit's DataJob, so DataHub's lineage
graph shows *why* the control was removed as first-class metadata rather than a
comment on a finding.

Two ways to use it:

- **From the web UI:** the results page has a **Push to DataHub** button.
  Clicking it POSTs to `/api/scan/{job_id}/push-datahub`, which reconstructs
  `Finding` objects from the report, groups by repo, and calls
  `DatahubSink.emit_scan(repo, findings, commit_meta)`. On success the UI shows
  a link straight to the pushed dataset in the DataHub UI.
- **From code:** instantiate `DatahubSink(gms_server=...)` once and call
  `emit_scan(repo, findings)` per scan. Dedup state lives on the instance, so
  running many scans against the same GMS produces a coherent lineage graph
  rather than duplicate nodes.

Configure via environment variables (all optional, defaults target
`datahub docker quickstart`):

- `RATCHET_DATAHUB_GMS` — DataHub GMS URL (default `http://localhost:8080`).
- `RATCHET_DATAHUB_UI` — DataHub React UI URL (default `http://localhost:9002`).
- `RATCHET_DATAHUB_TOKEN` — access token, if your GMS requires one.

---

## Live demo

<!-- Live demo URL for judges: -->
Live demo URL: *(to be filled in — link to the deployed UI or a recorded
walkthrough will be added here before submission).*

---

## Real-world finding

Ratchet has been run against a set of real public repositories and produced at
least one **verified critical finding on a real, active target**. The details
(repository name, commit SHA, and the specific weakening) are **kept private
until responsibly disclosed** so this README is safe to share publicly.

The report is on file locally under `examples/` and will be presented directly
to judges during the live demo rather than published here.

---

## Architecture (in one paragraph)

Python 3.11 · `GitPython` (history walker) · `tree-sitter` (AST for py/js/ts/sql)
· `typer`/`argparse` CLI · `fastapi` local API · a plain-JS single-page UI (no
build step, no framework, no CDN) · one LLM provider called only from the
prosecutor, if ever. Deterministic detectors run first; correlation links each
weakening to the closest matching error signal in the surrounding window; the
still-present check re-runs each detector against `HEAD` so a weakening the
target has already fixed is labelled *restored* rather than presented as a
live lead.

---

## Known Limitations

- **R2 and R4 (semantic rules) were deliberately not built.** The original
  project plan scoped R2 (ownership predicate removed) and R4 (permission
  check disabled) as LLM-judgment rules, but the team chose to invest that
  time in expanding deterministic coverage instead (R7: rate-limit removal,
  R8: input validation weakening) plus broader real-world hunting. Ratchet
  currently ships 6 working rules: R1, R3, R5, R6, R7, R8.

- **`ratchet/eval.py`'s internal `RULES` constant is stale** — it still
  lists R2/R4 (never implemented) and doesn't yet list R7/R8 (fully
  implemented and running in production via `RULE_MODULES`). This is a
  documentation/consistency gap in the eval harness only; the actual scan
  pipeline (used by both the CLI and the web UI) correctly runs all six
  real rules via the `RULE_MODULES` registry. Scheduled for cleanup
  post-submission.

- **Merge-commit extraction is a known caveat.** `walk_repo` currently
  diffs against a commit's first parent only, which can under- or
  over-report findings on merge-heavy repositories. This surfaced during
  real-world hunting (a handful of false positives on one tested repo,
  documented and traced to this cause) and is scheduled as a follow-up fix.
