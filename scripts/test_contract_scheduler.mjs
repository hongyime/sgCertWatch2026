import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import worker from "../scheduler/worker.mjs";
import { retryTime, SafeError, safeCode } from "../scheduler/http.mjs";

const dts = readFileSync(new URL("../scheduler/contracts.d.ts", import.meta.url), "utf8");

test("scheduler contract declares dispatch payload + status + webhook v1", () => {
  assert.match(dts, /workflow_dispatch/);
  assert.match(dts, /scheduler:\s*"cloudflare"/);
  assert.match(dts, /GET \/status requires Authorization: Bearer STATUS_TOKEN/);
  assert.match(dts, /Payload schema v1/);
  for (const f of ["schema_version", "event_id", "subject", "kind", "observed_at"]) assert.ok(dts.includes(f), `missing ${f}`);
  assert.match(dts, /workflows, assessments and soak\.workflows contain only ingest and intel/);
});

test("worker /status fails closed (401 without token, 503 without secret)", async () => {
  assert.equal((await worker.fetch(new Request("https://scheduler.test/status", { headers: { Authorization: "Bearer x" } }), { STATUS_TOKEN: "t".repeat(32) })).status, 401);
  assert.equal((await worker.fetch(new Request("https://scheduler.test/status"), {})).status, 503);
});

test("retryTime is finite and >= now + capped local backoff; safeCode sanitizes", () => {
  const now = 1767225600000;
  const v = retryTime(new Headers({}), now);
  assert.ok(Number.isFinite(v));
  assert.ok(v >= now + 60000);
  assert.equal(safeCode(new SafeError("request_timeout", { ambiguous: true })), "request_timeout");
  assert.equal(safeCode(new Error("secret /private token")), "internal_failure");
});
