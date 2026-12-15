// Git-primary findings snapshot (T3): Supabase keeps ops tables (leases,
// cursors, intel, captures, reviews); findings primary copy moves to git.
// Read-only exporter: never writes to the database, never advances cursors.
import { mkdir, writeFile } from "node:fs/promises";
import path from "node:path";
import { pathToFileURL } from "node:url";

export function buildSnapshot(findings, generatedAt = new Date().toISOString()) {
  const rows = [...findings].sort((a, b) =>
    String(b.observed_at || "").localeCompare(String(a.observed_at || "")) ||
    String(a.id || "").localeCompare(String(b.id || "")));
  return { generated_at: generatedAt, storage: "git-primary-snapshot", count: rows.length, findings: rows };
}

export async function fetchAllFindings({ baseUrl, key, fetchImpl = fetch, pageSize = 500 } = {}) {
  if (!baseUrl || !key) throw new Error("SUPABASE_URL and SUPABASE_ANON_KEY (or service role) are required");
  const findings = [];
  for (let page = 0; ; page++) {
    const url = `${String(baseUrl).replace(/\/$/, "")}/rest/v1/findings?select=*&suppressed=eq.false&order=observed_at.desc,id.asc`;
    const response = await fetchImpl(url, {
      headers: {
        apikey: key,
        Authorization: `Bearer ${key}`,
        Range: `${page * pageSize}-${(page + 1) * pageSize - 1}`,
      },
    });
    if (!response.ok) throw new Error(`findings export failed: HTTP ${response.status}`);
    const rows = await response.json();
    if (!Array.isArray(rows) || rows.length === 0) break;
    findings.push(...rows);
    if (rows.length < pageSize) break;
  }
  return findings;
}

export async function main(argv = process.argv.slice(2), env = process.env) {
  const outArg = argv.find((arg) => arg.startsWith("--out="));
  const out = outArg ? outArg.slice("--out=".length) : "data/latest.json";
  const findings = await fetchAllFindings({
    baseUrl: env.SUPABASE_URL,
    key: env.SUPABASE_ANON_KEY || env.SUPABASE_SERVICE_ROLE_KEY,
  });
  const snapshot = buildSnapshot(findings);
  await mkdir(path.dirname(out), { recursive: true });
  await writeFile(out, `${JSON.stringify(snapshot, null, 1)}\n`);
  console.log(JSON.stringify({ exported: snapshot.count, out, generated_at: snapshot.generated_at }));
  return snapshot;
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  main().catch((error) => { console.error(error.message); process.exitCode = 1; });
}
