import assert from "node:assert/strict";
import { test, afterEach } from "node:test";
import handler from "../api/domain-history.js";

const realFetch = globalThis.fetch;
afterEach(() => { globalThis.fetch = realFetch; });

function mockRes() {
  return {
    headers: {}, code: null, body: null,
    setHeader(k, v) { this.headers[k] = v; },
    status(c) { this.code = c; return this; },
    json(b) { this.body = b; return this; },
  };
}
const getReq = (query) => ({ method: "GET", query });

test("handler sends descriptive UA and parses/normalises registry history", async () => {
  let seenUrl; let seenInit;
  globalThis.fetch = async (url, init) => {
    seenUrl = url; seenInit = init;
    return {
      status: 200, ok: true,
      json: async () => ({
        events: [
          { eventAction: "expiration", eventDate: "2030-01-01T00:00:00Z" },
          { eventAction: "registration", eventDate: "2000-01-01T00:00:00Z" },
          { eventAction: "registration", eventDate: "2000-01-01T00:00:00Z" },
          { eventAction: "some other action", eventDate: "2020-01-01T00:00:00Z" },
        ],
        status: ["active", "client transfer prohibited"],
        entities: [{ roles: ["registrar"], vcardArray: ["vcard", [["fn", {}, "text", "Example Registrar Inc."]]] }],
      }),
    };
  };
  const res = mockRes();
  await handler(getReq({ domain: "example.com" }), res);
  assert.equal(seenUrl, "https://rdap.org/domain/example.com");
  // Regression: rdap.org returns 403 to Node's default fetch UA (probed 2026-12-28).
  assert.match(seenInit.headers["User-Agent"], /^sgcertwatch\//);
  assert.equal(res.code, 200);
  assert.equal(res.body.domain, "example.com");
  assert.equal(res.body.source, "rdap.org");
  assert.deepEqual(res.body.events, [
    { kind: "registration", at: "2000-01-01T00:00:00.000Z" },
    { kind: "expiration", at: "2030-01-01T00:00:00.000Z" },
  ]);
  assert.equal(res.body.registrar, "Example Registrar Inc.");
  assert.deepEqual(res.body.status, ["active", "client transfer prohibited"]);
});

test("handler maps upstream 404 to rdap_not_found", async () => {
  globalThis.fetch = async () => ({ status: 404, ok: false, json: async () => ({}) });
  const res = mockRes();
  await handler(getReq({ domain: "example.com" }), res);
  assert.equal(res.code, 404);
  assert.equal(res.body.error, "rdap_not_found");
  assert.equal(res.body.domain, "example.com");
});

test("handler maps upstream 429 to rdap_rate_limited with Retry-After", async () => {
  globalThis.fetch = async () => ({ status: 429, ok: false, json: async () => ({}) });
  const res = mockRes();
  await handler(getReq({ domain: "example.com" }), res);
  assert.equal(res.code, 429);
  assert.equal(res.body.error, "rdap_rate_limited");
  assert.equal(res.headers["Retry-After"], "60");
});

test("handler maps network failure to 502 rdap_unavailable", async () => {
  globalThis.fetch = async () => { throw new TypeError("fetch failed"); };
  const res = mockRes();
  await handler(getReq({ domain: "example.com" }), res);
  assert.equal(res.code, 502);
  assert.equal(res.body.error, "rdap_unavailable");
});

test("handler rejects non-registrable and missing domains without fetching", async () => {
  globalThis.fetch = async () => { throw new Error("fetch must not be called"); };
  const sub = mockRes();
  await handler(getReq({ domain: "www.example.com" }), sub);
  assert.equal(sub.code, 400);
  assert.equal(sub.body.error, "invalid_domain");
  const missing = mockRes();
  await handler(getReq({}), missing);
  assert.equal(missing.code, 400);
});

test("handler rejects non-GET with 405", async () => {
  const res = mockRes();
  await handler({ method: "POST", query: { domain: "example.com" } }, res);
  assert.equal(res.code, 405);
  assert.equal(res.headers.Allow, "GET");
});
