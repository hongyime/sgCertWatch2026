import assert from "node:assert/strict";
import { test } from "node:test";
import { buildSnapshot, fetchAllFindings } from "./export-findings-snapshot.mjs";

const row = (id, observed_at) => ({ id, observed_at, registrable: "example.sg", score: 80 });

test("snapshot sorts newest first with stable id tie-break and counts rows", () => {
  const snapshot = buildSnapshot([row("b", "2026-01-01T00:00:00Z"), row("a", "2026-01-01T00:00:00Z"), row("c", "2026-02-01T00:00:00Z")], "2026-03-01T00:00:00Z");
  assert.equal(snapshot.count, 3);
  assert.deepEqual(snapshot.findings.map((finding) => finding.id), ["c", "a", "b"]);
  assert.equal(snapshot.storage, "git-primary-snapshot");
});

test("fetchAllFindings pages with Range and filters suppressed server-side", async () => {
  const seen = [];
  const fetchImpl = async (url, init) => {
    seen.push({ url, range: init.headers.Range });
    const from = Number(init.headers.Range.split("-")[0]);
    const rows = from === 0 ? [row("1", "2026-01-02T00:00:00Z"), row("2", "2026-01-01T00:00:00Z")] : [row("3", "2026-01-01T00:00:00Z")];
    return { ok: true, json: async () => rows };
  };
  const findings = await fetchAllFindings({ baseUrl: "https://example.supabase.co/", key: "test-key", fetchImpl, pageSize: 2 });
  assert.equal(findings.length, 3);
  assert.match(seen[0].url, /suppressed=eq\.false/);
  assert.equal(seen[0].range, "0-1");
  assert.equal(seen[1].range, "2-3");
  await assert.rejects(fetchAllFindings({ baseUrl: "", key: "" }), /SUPABASE_URL/);
});
