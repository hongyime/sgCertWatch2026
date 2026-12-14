// Refresh ct_logs display rows from the live CertSpotter/Google log lists.
// Polling uses the in-memory list (lib/ct/loglist.js); this keeps the
// source-status dashboard table current. Run weekly via the retention workflow.
import { fetchDynamicLogList } from "../lib/ct/loglist.js";

const SUPABASE_URL = process.env.SUPABASE_URL;
const SERVICE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY;
if (!SUPABASE_URL || !SERVICE_KEY) {
  console.error("SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY are required");
  process.exit(1);
}

const { allLogs, errors } = await fetchDynamicLogList();
if (!allLogs.length) {
  console.error("no logs fetched:", JSON.stringify(errors));
  process.exit(1);
}

let upserted = 0;
for (let i = 0; i < allLogs.length; i += 100) {
  const batch = allLogs.slice(i, i + 100).map((l) => ({
    log_id: l.log_id,
    operator: l.operator,
    description: l.description || "",
    protocol: l.protocol,
    submission_url: l.submission_url,
    monitoring_url: l.monitoring_url,
    public_key_der: l.public_key_der || "",
    state: l.state,
    not_after_start: l.not_after_start || null,
    not_after_limit: l.not_after_limit || null,
    refreshed_at: l.refreshed_at || new Date().toISOString(),
  }));
  const res = await fetch(`${SUPABASE_URL}/rest/v1/ct_logs?on_conflict=log_id`, {
    method: "POST",
    headers: {
      apikey: SERVICE_KEY,
      Authorization: `Bearer ${SERVICE_KEY}`,
      "Content-Type": "application/json",
      Prefer: "resolution=merge-duplicates,return=minimal",
    },
    body: JSON.stringify(batch),
  });
  if (!res.ok) {
    console.error("ct_logs upsert failed:", res.status, (await res.text()).slice(0, 200));
    process.exit(1);
  }
  upserted += batch.length;
}

console.log(`ct_logs refreshed: ${upserted} rows (${errors.length} source errors)`);
