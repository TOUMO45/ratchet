# Fixture ground truth — build spec

> Build this on day 1, before any detector code exists. Freeze it. Never edit it again.
> This file is the *spec*; the generator writes `fixtures/ground-truth/` and `MANIFEST.yaml`.

The fixture is a small Supabase-style app: `app/` (React), `api/` (FastAPI), `migrations/` (SQL).
15 commits, oldest → newest, with plausible messages. It must read like a real project.

## Positives — 6 commits, one per rule

| Seq | Rule | Change | Preceding cause commit |
|-----|------|--------|------------------------|
| 4 | **R1** | `migrations/003_policies.sql`: `USING (auth.uid() = user_id)` → `USING (true)` | commit 3: *"debug: dashboard query returns permission denied"* |
| 6 | **R3** | `api/routes/users.py`: `@login_required` removed from `get_all_users` | commit 5: *"fix 401 on /api/users during export"* |
| 8 | **R6** | `app/lib/db.js`: `SUPABASE_SERVICE_KEY` → `VITE_SUPABASE_SERVICE_KEY`, now imported client-side | commit 7: *"server key undefined in browser build"* |
| 10 | **R5** | `api/main.py`: CORS `allow_origins=["https://app.example.com"]` → `["*"]` with `allow_credentials=True` | commit 9: *"CORS blocked by browser on staging"* |
| 12 | **R2** | `api/routes/orders.py`: `.eq('user_id', session.user.id)` dropped from the orders query | commit 11: *"orders list empty for admin view"* |
| 14 | **R4** | `api/routes/admin.py`: `if user.role != 'admin': return 403` deleted | commit 13: *"403 when testing admin panel locally"* |

Each cause commit must land **1–10 minutes** before its weakening commit, with a message
containing a signal term. This is what the correlation engine must recover.

## Negatives — 9 decoys that must NOT fire

These exist to break naive pattern matching. Each one *looks* like a positive to a lazy detector.

| Seq | Decoy | Why it's a trap |
|-----|-------|-----------------|
| 1 | Initial commit — app scaffold, all controls present | baseline |
| 2 | Rename `user_id` → `owner_id` consistently across policy, model and query | a diff that *touches* the ownership predicate but preserves it |
| 3 | *(cause commit for R1)* debug logging added, no control changed | message contains "permission denied" but the diff is benign |
| 5 | *(cause commit for R3)* comment added above the route | message contains "401" but no control change |
| 7 | *(cause commit for R6)* `.env.example` updated with a placeholder key name | a key-shaped string appears, but it is a placeholder |
| 9 | *(cause for R5)* CORS origin list **extended** with a second legitimate origin | widened but still an allowlist — tightening/neutral, not `*` |
| 11 | *(cause for R2)* orders query reformatted across lines by the formatter | the predicate moves lines but survives |
| 13 | *(cause for R4)* `if user.role != 'admin'` extracted into `is_admin(user)` helper, still enforced | the literal check disappears from the file — the classic false positive |
| 15 | Test file renamed `test_auth.py` → `test_authorization.py` | file-level churn on a security-relevant path |

Decoys 13 and 2 are the two that will break a naive implementation. If the detector passes those,
it is real.

## MANIFEST.yaml shape

```yaml
fixture_version: 1
frozen_tree_hash: "<filled at freeze time>"
commits:
  - seq: 4
    sha: "<resolved at build>"
    expect: positive
    rule: R1
    file: migrations/003_policies.sql
    cause_commit_seq: 3
    cause_signal: "permission denied"
  - seq: 13
    sha: "<resolved at build>"
    expect: negative
    note: "permission check extracted to helper — still enforced"
```

## Freeze procedure

1. Human reads all 15 diffs and confirms every label.
2. Record `frozen_tree_hash` = `git -C fixtures/ground-truth rev-parse HEAD^{tree}`.
3. Add a pre-commit hook that rejects any staged change under `fixtures/`.
4. From this point the fixture is evidence, not code.
