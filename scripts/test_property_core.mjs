import test from "node:test";
import assert from "node:assert/strict";
import fc from "fast-check";
import { defangHost, defangUrl } from "../lib/defang.js";
import { normaliseName, registrableDomain } from "../lib/domain/registrable.js";

// Property-based / fuzz: invariants on pure, high-risk functions.
const NO_BARE_DOT = /(?<!\[)\.(?!\])/;

test("defangHost never emits a bare dot and never shrinks length", () => {
  fc.assert(fc.property(fc.string(), s => {
    const out = defangHost(s);
    assert.equal(NO_BARE_DOT.test(out), false);
    assert.ok(out.length >= String(s || "").length);
  }));
});

test("defangUrl strips scheme and bare dots", () => {
  fc.assert(fc.property(fc.string(), s => {
    const out = defangUrl(s);
    assert.equal(NO_BARE_DOT.test(out), false);
    assert.equal(/^https?:\/\//i.test(out), false);
  }));
});

test("normaliseName lowercases, trims, strips trailing dot and wildcard", () => {
  fc.assert(fc.property(fc.string(), s => {
    const r = normaliseName(s);
    if (r === null) return;
    assert.equal(r.name, r.name.toLowerCase());
    assert.equal(r.name.endsWith("."), false);
    assert.equal(r.name.startsWith("*."), false);
    assert.equal(r.name.includes(" "), false);
    assert.equal(typeof r.wildcard, "boolean");
  }));
});

test("registrableDomain returns null or a non-empty lowercase domain", () => {
  fc.assert(fc.property(fc.string(), s => {
    const r = registrableDomain(s);
    if (r === null) return;
    assert.equal(typeof r, "string");
    assert.ok(r.length > 0);
    assert.equal(r, r.toLowerCase());
  }));
});
