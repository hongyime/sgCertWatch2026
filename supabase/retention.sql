-- Retention cleanup for the paused SGCertWatch database.
--
-- Deletes expired rows in small committed batches so WAL stays bounded on
-- the Free plan's fixed 2 GB disk:
--   * findings older than the cutoff (finding_sources cascade via FK)
--   * ct_source_runs older than the cutoff
--
-- Safety: the CALL at the end is commented out. Before enabling it:
--   1. Confirm collection is paused (SGCERTWATCH_INGEST_ENABLED=false,
--      Worker dispatch off) - see .agents/handoffs/2026-11-30-supabase-recovery.md
--   2. Take a full backup (Free plan has no automatic backups/PITR).
--   3. Run the preview counts below and record relation sizes.
--   4. Uncomment the CALL with retention windows sized to the measured
--      steady-state growth rate (target: database well under 500 MB).
--
-- Reclaimed logical space still needs VACUUM to return to the OS; run
-- space-recovery.sql afterwards if physical size must shrink immediately.

-- Preview (read-only):
select count(*) as findings_to_delete
from public.findings
where observed_at < now() - interval '30 days';
select count(*) as source_runs_to_delete
from public.ct_source_runs
where checked_at < now() - interval '14 days';
select count(*) as captures_to_delete
from public.captures
where captured_at < now() - interval '30 days';
select pg_size_pretty(pg_database_size(current_database())) as db_size;

create or replace procedure public.retention_cleanup(findings_days integer, runs_days integer, batch integer default 1000)
language plpgsql
as $$
declare
  findings_cutoff timestamptz := now() - make_interval(days => findings_days);
  runs_cutoff timestamptz := now() - make_interval(days => runs_days);
  deleted integer;
  total_findings integer := 0;
  total_runs integer := 0;
  total_captures integer := 0;
begin
  if findings_days < 1 or runs_days < 1 or batch < 1 then
    raise exception 'retention_cleanup: days and batch must be positive';
  end if;

  loop
    delete from public.findings
    where id in (select id from public.findings where observed_at < findings_cutoff limit batch);
    get diagnostics deleted = row_count;
    total_findings := total_findings + deleted;
    exit when deleted = 0;
    commit;
  end loop;

  loop
    delete from public.ct_source_runs
    where id in (select id from public.ct_source_runs where checked_at < runs_cutoff limit batch);
    get diagnostics deleted = row_count;
    total_runs := total_runs + deleted;
    exit when deleted = 0;
    commit;
  end loop;

  loop
    delete from public.captures
    where id in (select id from public.captures where captured_at < findings_cutoff limit batch);
    get diagnostics deleted = row_count;
    total_captures := total_captures + deleted;
    exit when deleted = 0;
    commit;
  end loop;

  raise notice 'retention_cleanup: deleted % findings (sightings cascaded), % source runs, % captures', total_findings, total_runs, total_captures;
end;
$$;

-- Enable only after backup + measurement (see header):
-- call public.retention_cleanup(30, 14, 1000);
