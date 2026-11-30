# Supabase capacity diagnosis — 28 November 2026

## Scope and evidence limit

This is a read-only diagnosis of project `xznuvxduwkfxljpezufa`. No database
connection, SQL execution, write, deletion, scheduler change, or workflow
change was attempted. The reported live snapshot is: `402 DB Size Exceeded`,
CPU 99%, Disk IO balance 0% over the last 60 minutes, and last successful sync
on 23 November 2026. The current branch's latest commit is also a heartbeat
sync from 23 November, so there is no newer checked-in protection.

The code proves the persistent write path and its unbounded retention. It
cannot attribute a particular 60-minute CPU/IO sample to one relation while
the database rejects connections; that needs a recovered database's relation
sizes and activity statistics.

## Execution update — 30 November 2026

The diagnosis itself remained read-only. Its immediate containment actions were
subsequently completed and verified without a database operation:

- GitHub CT Ingest is `disabled_manually`; the repository variable
  `SGCERTWATCH_INGEST_ENABLED` is also explicitly `false`.
- The deployed Cloudflare scheduler was previously read back with
  `DISPATCH_ENABLED=false` and no active cron schedule.
- Vercel production now has `SGCERTWATCH_STORAGE_RECOVERY=true`; deployment
  `dpl_FnPuhUX14AReWKLur3GHjKLgrJtM` is READY, and public
  `/api/findings` returns the designed `503 storage_recovery` response with
  `Cache-Control: private, no-store`, rather than the upstream Supabase 402.
- Local, uncommitted safeguards now make the checked-in Worker default paused
  and the CT workflow fail closed until the repository variable is explicitly
  set to `true`. They must be committed and deployed before treating them as
  durable remote protection.

## Root cause: retained CT history has no capacity boundary

`findings` is an append/upsert table and `finding_sources` is an append/upsert
table keyed by `(finding_id, source, source_ref)`. The source reference is
unique per CT observation (for example, a direct-log URL plus entry index, a
CertStream fingerprint, or a crt.sh ID), so distinct sightings accumulate.
There is no expiry, partitioning, retention job, or delete path for either
table in `supabase/schema.sql` or the runtime. A finding deletion would cascade
to its sightings, but no policy defines which findings are disposable.

Each successful ingest additionally inserts four `ct_source_runs` rows (one
per source), also without retention. This is much smaller than finding data,
but it is unbounded. `source_health` is likewise append-only in the schema,
although the current ingest path does not insert it.

The historic measurements already show that index-only recovery could not
solve this:

| UTC interval | Findings | Finding sources | Database size result |
| --- | ---: | ---: | --- |
| 10 Sep 10:55 | 157,227 | 455,108 | 774.7 MB after the certificate-identity index removal |
| 11 Sep 02:02 | 192,699 | 576,075 | 933.8 MB after a further 20,013,056-byte index removal |
| Change in 15 h 7 m | +35,472 | +120,967 | +159.1 MB net after the second saving |
| Approximate rate in that observed interval | +2,347/hour | +8,002/hour | +10.5 MB/hour net |

These figures are recorded in `README.md`, not inferred from the unavailable
database. The source-to-finding ratio rose from 2.89 to 2.99 overall; the
incremental ratio was 3.41 sightings per finding. `finding_sources` is thus
the most likely large retained relation, but live relation-size evidence is
required before making a destructive retention decision.

## Why ingestion can grow it this quickly

The Actions workflow runs every 15 minutes and supplies a 14-minute minimum
interval. It calls `scripts/run-ingest.mjs`, which writes findings, then source
sightings, then four source-run summaries before advancing the checkpoint.
The DB lease prevents concurrent commits, but it is not a storage budget or a
retention limit.

Per normal run, the configured maximum input is substantial:

- CertStream samples for 25 seconds and accepts up to 2,500 messages. At four
  successful 15-minute runs per hour, its configuration alone permits up to
  10,000 messages/hour (240,000/day) before scoring. This is an input cap, not
  a finding cap.
- Direct CT reads six logs × 128 entries = 768 entries/run.
- Static CT reads up to 30 tiles per log; each tile represents up to 256
  entries. The 90-second source budget determines how many logs/tiles actually
  complete, so the code does not yield a single fixed maximum per run.
- crt.sh is normally one bounded batch per hour (at most two tokens × 15
  retained entries), and is not the principal growth driver.

The historical journal records one successful run scanning 58,109 entries and
saving 2,536 findings. This confirms the static/direct pipeline, not only the
CertStream ceiling, can generate material write volume. There is no code-level
finding/sighting daily quota, high-water mark, or automatic pause on a Supabase
402.

## Scheduler-worker analysis

The Worker wakes every five minutes, evaluates ingest on a 15-minute interval,
and dispatches the GitHub ingest workflow when it sees no recent run. GitHub
also has its own four scheduled ingest starts per hour. The scheduler normally
suppresses its fallback dispatch if a run is active/recent, so the intended
steady state is four ingests/hour rather than the sum of both schedulers.

This is not a capacity circuit breaker:

1. The Worker reads the two Supabase heartbeat rows with a publishable/anon
   key. When that read fails, it records a heartbeat error and chooses
   `heartbeat_unavailable`; it does not disable GitHub's native schedule.
2. GitHub's native `schedule` continues to start the ingest workflow every 15
   minutes. Each run first needs a service-state read and therefore fails
   against the currently inaccessible database; it cannot self-pause the
   schedule.
3. The workflow has no test for `402`, database size, CPU, Disk IO balance, or
   last successful write. Concurrency and leases prevent overlapping commits,
   not repeated scheduled attempts or storage exhaustion.

Consequently, the code explains continued scheduled connection pressure after
the 23 November last sync. It does not prove that these failed attempts alone
caused the reported 99% CPU/0% IO balance; the exhausted retained data and
prior update-heavy upserts are sufficient documented contributors.

## What can be cut now, and what must wait

### Safe to stop now (prevents more pressure; frees no bytes)

1. Pause the CT ingest workflow's native schedule and the Cloudflare worker's
   dispatch. This is the only immediate non-destructive measure that prevents
   further connection attempts and future growth. Both must be paused: the
   Worker does not control GitHub's native cron.
2. Keep the Vercel storage-recovery response enabled while the DB is unhealthy.
   It avoids public read traffic but, by design, does **not** stop collectors
   or recover storage.

These actions are recommendations only; neither was performed in this
diagnosis.

### Small, guarded physical cuts — only if their indexes are still present

`index-cleanup.sql` may drop only `findings_cert_identity_idx`, after verifying
its exact definition and absence of dependencies. README records this as
already applied on 10 September, saving 27,762,688 bytes. It is therefore
unlikely to offer anything now.

`source-index-cleanup.sql` may drop only the redundant
`finding_sources_finding_id_idx`; the source primary key has the same leftmost
`finding_id` lookup prefix. README records this as already applied on 11
September, saving 20,013,056 bytes. It too is unlikely to remain available.

`space-recovery.sql` contains two further guarded candidates:
`finding_sources_source_idx` and `finding_sources_observed_at_idx`. The
application does not filter `finding_sources` on either field, and the script
requires exact definitions, no dependent object, and short lock timeouts.
If either still exists, this is the only code-proven index cut not documented
as already applied. The script estimates each at tens of MB around 605k
sightings. It cannot run while connections are refused, and it cannot bridge a
hundreds-of-MB deficit by itself.

### Needs the 14 December refill / recovery window

1. `VACUUM FULL` and `REINDEX` in `space-recovery.sql` are the only prepared
   lossless way to reclaim bloat in `ct_source_runs`, `findings`, and
   `finding_sources`. They take `ACCESS EXCLUSIVE` locks and rewrite whole
   relations/indexes. With 0% Disk IO balance and rejected connections, do not
   attempt them now. Run only during the recovery window, with collection
   paused and measured free headroom; table rewriting can need temporary space.
2. Any meaningful data deletion needs an explicit retention decision and a
   tested migration. There is no existing retention SQL for findings or
   sightings. Deleting findings cascades into `finding_sources`; deleting
   source rows alone destroys provenance. Both are materially different from
   the existing lossless scripts and should wait for capacity, a backup/export
   decision, and relation-size evidence.
3. Expired `intel_evidence` is the lone existing data-prune routine. The intel
   job deletes it after a successful run, but it is not a recovery mechanism,
   requires a working DB, and its reclaimed logical space still needs vacuum.

## Ranked next fixes (not executed)

1. **Immediately pause both ingest triggers.** Prevent the native GitHub cron
   and Cloudflare fallback from repeatedly hitting a database known to reject
   connections. Do not rely on the scheduler's heartbeat error to do this.
2. **At the first available administrative window, measure before changing
   anything.** Record `pg_database_size`, `pg_total_relation_size` for
   `findings`, `finding_sources`, and `ct_source_runs`, every index size, row
   counts, dead tuples, long transactions, and active queries. This separates
   retained data from bloat and identifies whether either remaining index
   exists.
3. **Run only a still-present guarded index cleanup, if it is confirmed by the
   measurements.** The two README-recorded cuts must not be repeated as an
   expected recovery; the scripts are safely idempotent, but would yield zero
   bytes if already absent.
4. **Use the 14 December window for the paused, lossless physical recovery.**
   Run the reviewed `space-recovery.sql` only after capacity/headroom is
   restored; validate sizes and application reads before resuming collection.
5. **Before resuming CT, implement a retention/budget decision.** The minimum
   durable policy needs a maximum database budget plus retention for at least
   `ct_source_runs`/`source_health`, and an explicit provenance policy for
   findings/sightings. Without it, any physical recovery is temporary because
   the active pipeline is intentionally unbounded.
6. **Add a quota circuit breaker before unpausing.** A 402 or size threshold
   must stop both collection paths and expose a clear recovery status. The
   current scheduler only observes heartbeat failure and leaves GitHub's cron
   live.

## Code evidence

- Schema: `supabase/schema.sql` lines 1–64 (`findings` and
  `finding_sources`), 66–92 (`ct_source_runs`), and 146–165
  (`source_health`).
- Ingest writes: `scripts/run-ingest.mjs` lines 164–185; batching/upsert
  semantics: `lib/supabase.js` lines 56–99.
- CertStream bounds: `lib/ct/certstream.js` lines 4–7 and 50–110.
- Direct/static/crt.sh bounds: `lib/ct/direct-logs.js` lines 5–8 and 200–257;
  `lib/ct/static/client.js` lines 5–7 and 52–80; `lib/ct/crtsh.js` lines
  79–128.
- Workflow cadence: `.github/workflows/ingest.yml` lines 1–50.
- Scheduler cadence, fallback dispatch, and heartbeat behavior:
  `scheduler/wrangler.jsonc` lines 7–20; `scheduler/core.mjs` lines 5–12,
  354–441, and 445–501.
- Physical recovery/locks: `supabase/space-recovery.sql` lines 1–42 and
  100–114.
- Exact guarded index removals: `supabase/index-cleanup.sql` and
  `supabase/source-index-cleanup.sql`.
- Historic measurements: `README.md` lines 58–95 and `.agents/JOURNAL.md`
  line 126.
