import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { defangUrl, defangHost } from "../lib/defang.js";
import { retryTime } from "../scheduler/http.mjs";

// Regression / snapshot: lock serialized outputs against unintended change.
// Update the golden file only with a deliberate, reviewed behavior change.
const golden = JSON.parse(readFileSync(new URL("./golden_defang.json", import.meta.url), "utf8"));

test("defangHost is snapshot-stable", () => {
  assert.deepEqual(golden.hosts.map(h => defangHost(h.input)), golden.hosts.map(h => h.output));
});

test("defangUrl is snapshot-stable", () => {
  assert.deepEqual(golden.urls.map(u => defangUrl(u.input)), golden.urls.map(u => u.output));
});

test("scheduler retryTime is snapshot-stable", () => {
  const out = golden.retryTime.map(r => retryTime(new Headers(r.headers), r.base));
  assert.deepEqual(out, golden.retryTime.map(r => r.output));
});
