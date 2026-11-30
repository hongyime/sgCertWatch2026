import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import Ajv2020 from "ajv/dist/2020.js";
import findings from "../api/findings.js";

const spec = JSON.parse(readFileSync(new URL("../api/openapi.json", import.meta.url), "utf8"));
const ajv = new Ajv2020({ allErrors: false, strict: false });
const validateFindings = ajv.compile(spec.components.schemas.FindingsResponse);
const validateRecovery = ajv.compile(spec.components.schemas.StorageRecovery);

function mockRes() {
  return {
    statusCode: 200, headers: {}, body: null,
    setHeader(k, v) { this.headers[k.toLowerCase()] = v; return this; },
    status(c) { this.statusCode = c; return this; },
    json(b) { this.body = b; return this; }
  };
}

test("OpenAPI spec parses and required paths exist", () => {
  assert.equal(spec.openapi.startsWith("3."), true);
  for (const p of ["/api/findings", "/api/source-status", "/api/reviews", "/api/triage", "/api/reviewer-session"]) {
    assert.ok(spec.paths[p], `missing path ${p}`);
  }
});

test("GET /api/findings 200 conforms to FindingsResponse schema", async () => {
  delete process.env.SGCERTWATCH_STORAGE_RECOVERY;
  const res = mockRes();
  await findings({ method: "GET", query: {} }, res);
  assert.equal(res.statusCode, 200);
  assert.ok(validateFindings(res.body), JSON.stringify(validateFindings.errors));
  assert.equal(res.body.findings.length, 0); // no Supabase configured in test
  assert.equal(res.body.storage_configured, false);
});

test("non-GET /api/findings -> 405 method_not_allowed", async () => {
  const res = mockRes();
  await findings({ method: "POST", query: {} }, res);
  assert.equal(res.statusCode, 405);
  assert.equal(res.headers["allow"], "GET");
  assert.equal(res.body.error, "method_not_allowed");
});

test("STORAGE_RECOVERY -> 503 storage_recovery schema + no-store + Retry-After", async () => {
  process.env.SGCERTWATCH_STORAGE_RECOVERY = "true";
  const res = mockRes();
  await findings({ method: "GET", query: {} }, res);
  assert.equal(res.statusCode, 503);
  assert.equal(res.headers["cache-control"], "private, no-store");
  assert.equal(res.headers["retry-after"], "900");
  assert.ok(validateRecovery(res.body), JSON.stringify(validateRecovery.errors));
  delete process.env.SGCERTWATCH_STORAGE_RECOVERY;
});
