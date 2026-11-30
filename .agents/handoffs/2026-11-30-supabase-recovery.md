# Supabase recovery handoff — 30 November 2026

## Current state

The Supabase project `xznuvxduwkfxljpezufa` is restricted for database-size
quota exhaustion. The physical recovery is intentionally blocked until
Supabase restores authenticated database access and the 14 December capacity
window. Do not treat the unauthenticated REST gateway's 401 as a database
health signal.

Containment is deployed and verified:

- GitHub `CT Ingest` (`ingest.yml`) is `disabled_manually`.
- GitHub repository variable `SGCERTWATCH_INGEST_ENABLED` is `false`.
- `main` has `2d1233b` (`fix: fail closed during database recovery`):
  `scheduler/wrangler.jsonc` defaults to `DISPATCH_ENABLED=false`, and the
  ingest job requires `vars.SGCERTWATCH_INGEST_ENABLED == 'true'`.
- Cloudflare's deployed scheduler was read back on 29 November with
  `DISPATCH_ENABLED=false` and no active cron schedule.
- Vercel production has `SGCERTWATCH_STORAGE_RECOVERY=true`; latest production
  deployment `dpl_3WEfqJ9wS68uS79yUgvcRnd1cVx3` is READY from `3c74ee5`.
  Public `/api/findings` returns `503 storage_recovery` with
  `Cache-Control: private, no-store`, not a Supabase error.
- Local scheduler verification passed: 78/78 tests. The remote GitHub workflow
  gate, Worker default, variable, and Vercel behavior were read back after
  deployment.

No Supabase SQL, row deletion, or database write was performed in this phase.

## Read first

1. `.agents/STATE.md`
2. `supabase-diag-2026-11-28.md`
3. `supabase/space-recovery.sql`
4. `supabase/index-cleanup.sql` and `supabase/source-index-cleanup.sql`

The diagnosis documents the historic growth evidence and separates the small,
lossless index candidates from the larger physical rewrite.

## Recovery runbook after Supabase is available

1. Keep all collection and dashboard protections enabled. Do **not** set the
   GitHub variable true, enable `ingest.yml`, enable Cloudflare dispatch, or
   clear Vercel recovery mode yet.
2. Authenticate using approved operator credentials without storing them in
   tracked files, shell history, agent state, or this handoff. First perform
   read-only checks: database size, total relation/index sizes for `findings`,
   `finding_sources`, and `ct_source_runs`, row counts, dead tuples, active
   queries, and long transactions. Save only sanitized measurement results in
   `.agents/STATE.md`/`JOURNAL.md`.
3. Confirm whether the guarded indexes still exist. README records that
   `findings_cert_identity_idx` and `finding_sources_finding_id_idx` were
   already removed in September; do not expect those scripts to recover space.
4. With enough working disk headroom and collection still paused, run the
   reviewed `supabase/space-recovery.sql`. It conditionally drops only the two
   reviewed unused `finding_sources` indexes, then runs `VACUUM FULL` and
   `REINDEX` on `ct_source_runs`, `findings`, and `finding_sources`. It takes
   ACCESS EXCLUSIVE locks and is intentionally not a live-traffic operation.
5. Re-measure the same relations and database size. Validate application
   database reads and the minimum safe write path before clearing Vercel
   recovery mode.
6. Do not delete findings or `finding_sources` without an explicit owner
   retention decision, backup/export plan, and tested migration. There is no
   approved retention period in the repository. Deleting parent findings
   cascades to provenance sightings.
7. Only after measured capacity is safe: set
   `SGCERTWATCH_INGEST_ENABLED=true`, re-enable the GitHub workflow, explicitly
   deploy Cloudflare with `DISPATCH_ENABLED=true`, and clear/redeploy the
   Vercel recovery flag. Verify one controlled ingest and its committed
   heartbeat before allowing normal cadence.

## Important constraints

- The goal is blocked by external Supabase capacity/access, not by a local code
  failure. Do not retry write or recovery commands while the service is still
  restricted.
- Do not expose API keys, service-role credentials, Vercel environment values,
  or Cloudflare tokens in logs, commits, state, or handoffs.
- Before reactivation, retain the fail-closed controls until the owner approves
  the final capacity/retention policy.
