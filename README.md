# sgCertWatch2026

sgCertWatch2026 is a Singapore-focused Certificate Transparency monitoring dashboard. It collects the static watch lists, keyword lists, allow lists, and scheme metadata that define what the monitor should look for, and includes a deployable multi-source scoring and monitoring surface.

## What It Contains

- `watchlist.json` stores the domains and organisations to monitor.
- `keywords.json` stores matching terms used to classify certificate activity.
- `allowlist.json` stores expected or intentionally ignored certificate patterns.
- `schemes.json` stores structured scheme metadata for downstream dashboard work.
- `lib/scoring.js` scores CT certificate entries against the seed data.
- `lib/ct/` contains the CertStream, direct CT log, and `crt.sh` source adapters.
- `api/findings.js` exposes recent stored findings for the dashboard.
- `api/source-status.js` exposes source health for the dashboard.
- `.github/workflows/ingest.yml` polls CT sources on GitHub Actions with a 15-minute target.
## Usage

### Dashboard refresh

The findings display refreshes two minutes after each completed check; operational
status refreshes after one minute. Hidden tabs pause both loops and cancel active
reads. Returning to the tab refreshes immediately, and filter changes replace the
previous findings request. Each panel has at most one active request, a 15-second
deadline covering the response body, and failure backoff capped at ten minutes.
The live feed loads independently of the static watch-list files.

These are display intervals. CT/intelligence collection, cursor advancement and
stored history follow the existing scheduler. A continuously visible tab makes
up to 30 scheduled findings checks per hour instead of 60, plus initial, return
and filter-triggered checks; caching and API fan-out affect actual resource use.
Monthly egress and cost savings have not been measured.

### Analyst sign-in and reviews

The dashboard can save private analyst reviews for approved Supabase Auth users.
Signing in alone does not grant review access: the server checks the account's
user UUID against `REVIEWER_USER_IDS` on every review request.

To configure an existing analyst account:

1. In the matching Supabase project's **Authentication > Users**, copy the
   account's **User UID**. Use its UUID, not its email address or password.
2. In Vercel project `sgcertwatch`, open **Settings > Environment Variables**.
   Add `REVIEWER_USER_IDS` for **Production**, with the UUID as its value. For
   multiple reviewers, separate their UUIDs with commas.
3. Redeploy the production deployment so the new setting takes effect. An
   environment-only change does not need another code commit.
4. On the dashboard, use **Sign in** with that account's email and password,
   then open a finding's **Analyst Review** panel.

The review API also needs `SUPABASE_URL`, `SUPABASE_ANON_KEY` and
`SUPABASE_SERVICE_ROLE_KEY`, plus the `supabase/workbench-review.sql` migration.
Keep actual credentials and reviewer IDs in server configuration, outside Git.
An empty allowlist closes reviewer access; public findings stay available.
The browser holds the login session only in memory, so a page reload requires
signing in again. Enabling reviews does not restart collection.

### Database storage maintenance

`supabase/source-index-cleanup.sql` separately removes the overlapping
`finding_sources_finding_id_idx`. The source primary key starts with finding_id
and supports the same equality lookups. The migration locks briefly, verifies
both exact index definitions and the primary-key constraint, and aborts on
drift or contention. It changes no records or permissions. The 22-check synthetic
PostgreSQL suite covers preservation, indexed reads, upserts, foreign keys,
permissions, rollback and failure guards. The fixture required one extra index
page per source lookup; production cache pressure can differ. If needed, run
`supabase/source-index-cleanup-rollback.sql` outside a transaction to restore the
lookup index concurrently. This approximately 20 MB saving is only partial;
retained-data growth still exceeds the Free capacity. Applied September 11 at
02:02 UTC: 20,013,056 bytes recovered, with all 192,699 findings and 576,075
sightings present before and after. Production source lookups use the retained
primary key. The database measured 933.8 MB (949.1 MB across all databases)
immediately afterward; these are point-in-time sizes, excluding WAL and monthly usage.

New databases use `supabase/schema.sql`. Existing databases can apply
`supabase/index-cleanup.sql` to remove the unused certificate-identity index
after reviewing current query usage. The September 10 audit found zero scans,
no dependent constraints/objects, and no identity-column lookup in the runtime.
The scanner computes the finding ID and upserts through its primary key.
The migration checks the exact index definition, aborts if it has changed, and
uses a one-second lock timeout and five-second statement timeout. It preserves
all findings, sightings, evidence, keys, policies and other indexes.

If a future identity lookup needs it, run `supabase/index-cleanup-rollback.sql`
as a standalone statement outside a transaction. It rebuilds the index
concurrently. This is a limited storage saving; retained history continues to
grow, and it does not by itself bring the database under the Free allowance.

Applied on September 10 at 10:55 UTC after hosted PostgreSQL tests passed:
27,762,688 bytes recovered, with all 157,227 findings and 455,108 sightings
present before and after. The application database measured 774.7 MB and the
cluster database total 790.0 MB immediately afterward; ongoing ingestion changes
these sizes. Fourteen migration checks cover full synthetic row equality,
unchanged plans, keys/policies, idempotence, rollback and lock contention.

Validate the seed data and scoring engine:

```bash
npm run validate
npm run test:unit
npm run test:intel
npm run test:reliability
```

### Local development database

`docker compose up -d` starts a single `postgres:16-alpine` service on `127.0.0.1:5432`. `docker/init-db.sh` runs once at first start and creates seven fixture databases and the cluster-level roles `anon`, `authenticated` and `service_role` expected by workbench and evidence migrations. The service is capped at 256 MB and 0.5 CPU. Tear down with `docker compose down -v`; that removes the container and the named volume. The init script runs only when the volume is empty: subsequent `docker compose up -d` calls reuse the existing data.

All connection strings require `?sslmode=disable`. Password: `devpassword`.

| Env var | Database | Used by |
| --- | --- | --- |
| `EVIDENCE_TEST_DATABASE_URL` | `prawn_evidence_fixture_pg` | `test_evidence_postgres.mjs`, `test_evidence_metadata.mjs` |
| `EVIDENCE_ROWS_DATABASE_URL` | `prawn_evidence_fixture_rows` | `test_evidence_rows.mjs` |
| `EVIDENCE_HTTP_DATABASE_URL` | `prawn_evidence_fixture_http` | `test_evidence_http.mjs` |
| `WORKBENCH_SQL_DATABASE_URL` | `workbench_search_fixture_local` | `test_workbench_search.mjs` |
| `WORKBENCH_CAPACITY_DATABASE_URL` | `workbench_capacity_fixture_local` | `test_workbench_capacity.mjs` |
| `WORKBENCH_REVIEW_DATABASE_URL` | `workbench_review_fixture_local` | `test_workbench_review.mjs` |
| `OUTBOX_TEST_DATABASE_URL` | `notification_outbox_test` | `test_notification_outbox.js`, `test_run_lock_postgres.mjs` |
| `INDEX_TEST_DATABASE_URL` | `notification_outbox_test` | `test_index_cleanup.py`, `test_source_index_cleanup.py` |

Example workbench runs verified against this stack:

```bash
WORKBENCH_SQL_DATABASE_URL=postgres://postgres:devpassword@127.0.0.1:5432/workbench_search_fixture_local?sslmode=disable \
  node --test scripts/test_workbench_search.mjs
WORKBENCH_REVIEW_DATABASE_URL=postgres://postgres:devpassword@127.0.0.1:5432/workbench_review_fixture_local?sslmode=disable \
  node --test scripts/test_workbench_review.mjs
```

`test_evidence_postgres.mjs`, `test_evidence_rows.mjs` and `test_evidence_metadata.mjs` verify `inet_server_addr()` against `['127.0.0.1', '::1']` as a loopback safety guard. Under Docker bridge networking PostgreSQL reports the container's bridge IP, so these checks fail against the compose stack with standard port mapping. Run them against a direct-host PostgreSQL instance or enable Docker Desktop's experimental host networking feature (`network_mode: host`). `test_evidence_http.mjs` additionally requires `EVIDENCE_POSTGREST_BINARY` pointing to a checksum-verified PostgREST 14.5 binary.

`test_notification_outbox.js` bootstraps its own `anon`, `authenticated` and `service_role` roles with bare `CREATE ROLE` statements. The compose stack pre-creates those roles at the cluster level (required by workbench migrations), so the SQL bootstrap fails against this cluster. Run that test against a separate PostgreSQL instance that has no pre-existing roles.

## Ingestion

CT polling runs on GitHub Actions (`scripts/run-ingest.mjs`), which executes the multi-source
orchestrator directly against Supabase using repository secrets - no HTTP hop through Vercel.
Cursors stay in Supabase `ingest_state`, so a delayed or skipped run catches up on the next tick.
The `CT Ingest` workflow is fail-closed: set the repository variable
`SGCERTWATCH_INGEST_ENABLED=true` only after a verified database recovery. Leaving it unset or
`false` allows the workflow trigger to run but skips its database-writing job.

GitHub's fallback schedule targets `:07`, `:22`, `:37`, and `:52` UTC each hour. A September 8 audit found gaps of several hours. The independent Cloudflare dispatcher in `scheduler/` targets the same workflow every 15 minutes, with hourly intelligence. It dispatches and watches only these two scan workflows; scanning never runs on Cloudflare or Vercel. GitHub runner queues can still delay starts. See [GitHub's schedule limitations](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#schedule).

Required repository secrets: `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`. Public dashboard reads need `SUPABASE_URL` and `SUPABASE_ANON_KEY`; private analyst reviews additionally need the service role key and `REVIEWER_USER_IDS` as described above. Apply `supabase/schema.sql` for a new database, then `supabase/run-locks.sql` before deploying the reliability runners. No messaging credentials are required.

During a database recovery, set Vercel production `SGCERTWATCH_STORAGE_RECOVERY=true`
and deploy. Findings, source status and authenticated triage then return a no-store
503 recovery response without contacting Supabase. The dashboard explains the
outage and pauses automatic and visibility-triggered refreshes until the page is
reloaded. This guard does not pause collectors: their GitHub workflows and external
scheduler must be paused separately. It neither deletes records nor recovers disk
space. Clear the flag and redeploy only after database health, retained data and
bounded reads/writes are validated. Keep collection paused until measured capacity
and a growth guard pass. Rolling back the code removes this guard; it does not
repair the database or restore quota.

The poller samples CertStream, tails a rotating set of direct RFC6962 CT logs, reads Let's Encrypt logs through the Static CT API tile reader, and keeps `crt.sh` as a fallback comparison source. Findings and source health are stored in Supabase so the dashboard can show partial coverage instead of treating one source outage as a total outage.

The Actions job polls six direct logs with up to 128 entries each, and permits 30 tiles per static log within a 90-second static-source budget. Logs rotate across runs so later logs are not starved. Malformed responses retain the failed range for retry, while earlier completed static tiles are retained. HTTP 429 pauses sibling logs for at least one hour within each adapter, honoring longer `Retry-After` values. Cooldowns are saved before scoring and survive restarts or later write failures without advancing unsaved cursors. Other operators continue. Findings and CT sightings are saved in batches of 200 rows. These are sampling limits, not full CT coverage.

Primary health comes from direct/static CT, so an idle WebSocket or backup cannot hide a primary outage. Atomic service-only database leases supplement GitHub concurrency. Renewal/release are owner-checked, and cursor/status writes validate and lock the lease row in the same transaction. Database or lease failure stops checkpoint advancement. CT has a 13-minute execution deadline within its 15-minute lease; intel has seven minutes within ten. Recent-start gates prevent fallback dispatches from repeating expensive work.

Findings and sightings are saved before cursor advancement. Telegram notifications were removed at the user's request: the scanner never enqueues notifications, the notification workflow has no automatic triggers or delivery steps, and its CLI is a retired no-op. The Monitor panel has no notification queue dependency. Historical outbox tables, migrations and internal regression helpers are retained without deleting stored data; they are not part of the active pipeline. The Domains view remains the authoritative findings list.

### Independent Scheduler Setup

Use the existing Cloudflare account's free Workers plan. The scheduler uses one cron and one SQLite Durable Object for dispatch reservations, cooldowns and deduplicated incidents. Do not change its Worker name, binding or migration tag after activation without migrating state. No paid plan is required for this small dispatcher; usage shares account limits.

Create a fine-grained GitHub token with resource owner `hongyime`, selected repository `sgCertWatch2026`, and Actions read/write. A token targeting your personal account cannot dispatch this organization-owned repository, even when Actions write is enabled. Place setup values in ignored `.env.scheduler`, never tracked files or chat. Install it as Worker `GITHUB_TOKEN`, not the machine's broad GitHub token. Install a random `STATUS_TOKEN` of at least 32 characters. Configure `SUPABASE_URL` and an anon/publishable `SUPABASE_PUBLISHABLE_KEY` for actual pipeline heartbeats; never install a service-role database key in the Worker. Dashboard-only monitoring is the default: incidents and recoveries are recorded without sending messages. An existing private HTTPS `ALERT_WEBHOOK_URL` (optional bearer `ALERT_WEBHOOK_SECRET`) remains opt-in, not a setup requirement. Telegram variables are ignored.

Validate with `wrangler deploy --dry-run --config scheduler/wrangler.jsonc`, then deploy with the same config after tests and workflow rollout. The checked-in config defaults to paused. After the scoped token's Actions write access is verified, explicitly activate with `--var DISPATCH_ENABLED:true`; retain that override on subsequent active deployments. The protected `GET /status` requires `Authorization: Bearer <STATUS_TOKEN>`; public requests cannot dispatch scans. Missing dispatch credentials remain explicit, while dashboard-only mode is valid without a messaging channel. Monitor shows external triggering only after the scanner records an actual Cloudflare-origin dispatch. A full reliability verification requires live recovery checks and a measured 24-hour CT/intel soak, not only unit-test success.

Run `node scripts/verify_soak.mjs` with `SCHEDULER_STATUS_URL`, `SCHEDULER_STATUS_TOKEN`, `SUPABASE_URL` and `SUPABASE_ANON_KEY` in the local environment. It requires 24 observed hours, fresh CT/intel heartbeats, cadence counters, no scheduler gaps and independent committed CT run history. Dashboard mode does not require notification-worker runs or delivery receipts; active incidents still fail verification. Optional webhook mode also checks unresolved delivery failures. An unfinished soak exits nonzero. CI uses disposable PostgreSQL 17 for retained outbox tests and lease fencing; never point the disposable-database tests at production.

### crt.sh Backup

The supported endpoint is `https://crt.sh/?identity=<encoded-token>&output=json&exclude=expired`, not `/api` or a CT log `/ct/v1` path. Identity search uses the provider's text index; it is not complete substring discovery. Expired certificates are excluded upstream, while the 14-day observation filter and newest-15 limit are applied locally. `minNotBefore` is not a date filter for identity queries. See the [operator's implementation](https://github.com/crtsh/certwatch_db/blob/master/fnc/web_apis.fnc).

The [operator's May 2026 notice](https://groups.google.com/g/crtsh/c/PsNhy2WVXhg) documents overloaded replicas, recurring HTTP 50x failures and inefficient result sorting. This optional comparison source cannot be an availability dependency for the monitor.

By default, one rotating token is queried at most hourly. The entire request/body has a 20-second deadline and a 4 MiB response cap. There are no immediate retries: failures pause for 1, 2, 4, 8, 16, then 24 hours; HTTP 429 pauses for at least 24 hours, honoring longer `Retry-After` values. The cursor, last attempt, last success and next poll are persisted in Supabase across Actions runs. A valid JSON `[]` means no results; HTTP 404, HTML errors and malformed JSON never count as successful empty searches. Monitor shows the error and retry time while direct/static CT continue separately.

## Threat Intelligence

Apply `supabase/intel.sql` to an existing database before deploying this feature. New installations also include its definitions in `supabase/schema.sql`.

`.github/workflows/intel.yml` runs hourly at minute 7 and supports manual dispatch from GitHub's Actions tab. Supabase stores the next permitted request time before each provider call, so manual runs and restarts respect the same limits. Add repository secrets `ABUSECH_AUTH_KEY` and `URLSCAN_API_KEY`; these are not Vercel environment variables.

| Source | Requests | Evidence |
| --- | --- | --- |
| [OpenPhish](https://openphish.com/phishing_feeds.html) | One community feed download per 12 hours | Phishing host, feed fingerprint |
| [URLhaus](https://urlhaus-api.abuse.ch/) | One recent-URLs request per 6 hours | Malware report and online/offline state |
| [ThreatFox](https://threatfox.abuse.ch/api/) | One recent-IOCs request per 6 hours | Domain/URL IOC, confidence and malware family |
| [urlscan](https://urlscan.io/docs/api/) | Up to three searches and three result reads per 6 hours | Existing public scan, title, report and screenshot link |

URLhaus and ThreatFox share an account cooldown: HTTP 429 pauses both for at least 72 hours (longer when requested by the provider). Authentication failures pause for 24 hours. urlscan respects quota response headers. No automatic URL submissions, paid tiers, PhishTank, Google Cloud or Vercel scanning are used.

Feed results are matched locally against up to 500 distinct stored, unsuppressed CT candidates scoring at least 60. Selection alternates between scores 60-69 and scores >=70, allowing near-threshold domains to gain evidence alongside existing alerts. Exact certificate hostnames must match; sibling hosts, shared IPs and parent domains do not inherit evidence. OpenPhish's community feed is limited and updates every 12 hours; URLhaus's recent endpoint returns at most 1,000 entries from three days. This enrichment is supplementary and incomplete.

Expiring observations live in `intel_evidence`. The CT score and training corpus remain unchanged. A fresh OpenPhish hit, online URLhaus report, ThreatFox confidence >=75, or explicit urlscan phishing/malware verdict adds at most 10 review-priority points when the CT score is >=60. An ordinary urlscan sighting adds context only. The Domains view uses review priority for Watch now; evidence details link to provider reports. Monitor displays intelligence health separately from CT health.

## Experimental evidence storage

`lib/storage/` prepares a lossless representation for findings and private source
sightings. It stores original JSON bytes in bounded, checksummed frames and
publishes immutable object pointers only after upload verification. Complete
source identity tuples and optimistic database revisions protect concurrent
updates. Unchanged findings are not uploaded again for source-only updates.

Manifest pointers use 40 binary bytes: the complete 32-byte SHA-256 digest,
then big-endian four-byte offset and length. Finding IDs remain their original
strings. SQL and REST clients reconstruct the same object/offset/length shape;
source pointers remain private. Invalid lengths, bounds and unrecognized JSON
pointer fields fail before publication instead of silently losing metadata.

`publishBatch` groups at most 200 complete finding/source snapshots, with a
combined four-MiB raw-byte budget, into shared immutable objects. One service-only
RPC publishes their pointers in a consistent lock order. Revision conflicts are
reported for each finding; a validation or visibility error rolls back the
entire RPC. Callers must resolve every conflict before advancing collection
cursors. In the 200-finding synthetic fixture, grouping changes 400 object uploads
to two and 200 publication calls to one, while a 100-finding public page downloads
one packed object. These counts depend on record sizes; they are not production
usage or savings measurements.

Packed objects must remain private. The public reader first obtains manifests
through the anonymous database role and RLS, then returns only authorized finding
frames. A page downloads each required packed object once; private sightings,
suppressed findings and sibling frames are not returned. No object URLs or service
credentials are exposed to clients.

This adapter is not connected to production. The SQL under
`supabase/experimental/` is for an isolated fixture database, not an installation
step. Existing feed/watch/intel, triage and capture contracts, complete production
writer integration, full-data sizing, migration space, growth, object lifecycle
and rollback must be verified before switching representations.
The earlier packed-size projection does not establish production free-tier fit.

Run `node --test scripts/test_evidence_objects.mjs` for offline transport/frame
tests. PostgreSQL checks require a fresh loopback database whose name starts with
`prawn_evidence_fixture_`, supplied through `EVIDENCE_TEST_DATABASE_URL`; run
`node --test scripts/test_evidence_postgres.mjs`. The dedicated workflow runs these
checks on Node 20/24 and PostgreSQL 17.11 without production credentials.

`upsertSourceRows` accepts the partial source payloads used by ingestion. Its
service-only `prepare_evidence_rows` RPC applies the current PostgreSQL column
types/defaults before publication, preserving omitted stored fields and original
`created_at` values. Existing rows and results travel as JSON text, so large JSONB
numbers and microsecond timestamps do not pass through JavaScript serialization.
Conflicts reload the winning snapshot and normalize again; identical updates
reuse the original bytes and publish nothing. Empty source names/references are
retained as distinct SQL key values. Complete-snapshot `upsertSources` remains
available for fixtures and migration preparation.

Run `node --test scripts/test_evidence_rows.mjs` with
`EVIDENCE_ROWS_DATABASE_URL` pointing to a separate fresh loopback fixture
database named `prawn_evidence_fixture_*`. These differential tests compare with
native PostgreSQL `INSERT ... ON CONFLICT`, not a live PostgREST HTTP server.
The workflow also checks concurrent partial writes through the real manifest
RPC. A local 10,000-source fixture exposed quadratic map rebuilding; one SQL
aggregate completed normalization in 785 ms under the eight-second statement
deadline. This synthetic timing is not a production capacity or billing result.

The workflow also runs `node --test scripts/test_evidence_http.mjs` against a
checksum-pinned PostgREST 14.5 binary, matching the production API version checked
on 13 September 2026. Supply `EVIDENCE_HTTP_DATABASE_URL` for another fresh
loopback fixture database and `EVIDENCE_POSTGREST_BINARY` for that binary. The
test starts and stops its own loopback HTTP server with synthetic credentials.
It verifies contracts through actual HTTP: identifier-only acknowledgements,
partial fields, defaults, numeric/timestamp precision, rejected batches, JWT/RLS
permissions, binary manifest pointers, atomic CAS and source retries. Bulk rows
must have the same column set, matching the production PostgREST upsert; property
order can differ. Native SQL and HTTP tests remain separate oracles. Private
object bytes in this HTTP suite use an in-memory fixture, not live Storage.

The reviewed boundary is the current schema and ingestion payloads: at most 200
incoming rows, 10,000 existing sources, and a 4 MiB transport budget. Finding IDs
must still be nonempty and all identity components are byte-bounded. Generated
or identity columns are rejected; arbitrary future defaults and schema changes
need a new contract review. Search, capture, intel, triage, outbox, full production
writer integration, oversized-row handling and the storage migration remain open.
No production entry point imports this experimental adapter.

The experimental `evidenceIngestWriter` now accepts the finding/source methods
used by `runIngest`. An explicitly injected `writerFactory` receives that run's
fresh, immutable lease identity after acquisition. The default writer is unchanged
and no environment switch enables the experimental path. Finding batches use one
context read, one native normalization RPC and one atomic row/manifest commit,
plus a lease preflight. Original JSON numbers and timestamps travel as text.
First publication preserves existing sightings; later finding updates retain their
source pointers. Relational edits and manifest conflicts retry within a fixed
budget, and a failed upload/publication prevents the ingest cursor from advancing.

The 200-new-finding fixture uploads and verifies one packed object. An identical
retry verifies each shared object once and performs no uploads or revision writes.
This verification matters because legacy edits can leave an object's body stale
without changing its manifest revision. Finding rows and pointers commit together
after uploads; locks never span Storage calls. Real HTTP tests cover rollback,
lease takeover, legacy edits during upload/lock waits and ingest failure stages.
The SQL deliberately preserves wide relational finding rows.

Source batches now use one context read, one native normalization RPC and one
atomic source-row/manifest commit, plus a lease preflight. Up to 200 incoming
sightings across different findings share packed objects. In the 200-finding
fixture, one source object is uploaded and verified; one additional object read
checks the shared parent snapshots. An identical retry reads the two existing
objects without uploads, native row updates or manifest revision changes.
Native source rows remain authoritative during coexistence. Their original
numbers, timestamps, omitted fields and untouched sightings are preserved.
Concurrent parent/source edits and competing publications cause bounded retries.
SQL failures roll back the whole RPC, and failed materialization leaves the
collector cursor unchanged. Parent and child locks are ordered and acquired only
after object verification; publication rechecks the same acquired run lease.

The older standalone object-only source updater is a separate draft interface.
The ingest writer refuses to discard sightings present only in an old object;
those snapshots require explicit reconciliation before using coexistence writes.
All readers/writers, capacity, egress, lifecycle and migration rollback must pass
before production cutover. These fixture request counts do not prove monthly
free-tier fit. Real HTTP tests use an isolated PostgREST/PostgreSQL database with
synthetic in-memory object storage; they do not contact production providers.

## Licence

This repository is licensed under Apache-2.0. See `LICENSE` and `NOTICE` for details.

For the isolated storage contract, run `node --test scripts/test_evidence_objects.mjs`
and `node --test scripts/test_evidence_postgres.mjs`. The latter requires an owned
loopback fixture database; the workflow supplies one. Afterwards,
`node scripts/test_evidence_metadata.mjs` compares physical JSONB and binary
manifest tables, including primary keys, using synthetic data only. It defaults
to 2,000 rows; `EVIDENCE_METADATA_ROWS` accepts up to 1,000,000. A terminally
interrupted measurement can resume its existing fixture with
`EVIDENCE_METADATA_RESUME=1`; it verifies the final row equality before reporting.
Do not target a production database. This component measurement excludes parent
findings, evidence objects, Storage metadata, query indexes, versions, orphans,
bloat and migration peak space, so it does not establish whole-project Free fit.

The 2026-09-12 local PostgreSQL 17.11 comparison contains 300,000 synthetic
manifests with both pointers present. Compact tables plus primary keys occupy
72,949,760 bytes versus 129,744,896 bytes for JSONB: 56,795,136 bytes (43.77%)
less, with all 300,000 pointer pairs equal after decoding. The initial four-minute
measurement process ended after populating the tables; its preserved fixture
was resumed to complete equality and size checks. The final schema also passes
a 2,000-row measurement and completed-fixture resume check. These measurements
do not include full application or Storage metadata and do not prove Free fit.
