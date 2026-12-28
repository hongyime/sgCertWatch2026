import assert from "node:assert/strict";
import { test } from "node:test";
import { renderRelationshipMap } from "../lib/ui/related-findings.js";

const esc = (s) => String(s)
  .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
  .replace(/"/g, "&quot;").replace(/'/g, "&#39;");

const finding = (o) => ({ severity: "high", score: 80, cert_serial: null, cert_issuer_dn_sha256: null, matched_brands: [], ...o });

const target = finding({
  id: "t", registrable: "evil-example.sg", score: 90,
  cert_serial: "S1", cert_issuer_dn_sha256: "F1", matched_brands: ["dbs"],
});
const exact = finding({ id: "e", registrable: "other.test", cert_serial: "S1", cert_issuer_dn_sha256: "F1" });
const sameReg = finding({ id: "s", registrable: "evil-example.sg" });
const brand = finding({ id: "b", registrable: "brand-squat.test", matched_brands: ["dbs"] });

test("returns empty string when no related findings", () => {
  assert.equal(renderRelationshipMap(target, [target], esc), "");
  assert.equal(renderRelationshipMap(null, [target], esc), "");
  assert.equal(renderRelationshipMap(target, null, esc), "");
});

test("renders centre + related nodes with per-reason edge classes and counts", () => {
  const html = renderRelationshipMap(target, [target, exact, sameReg, brand], esc);
  assert.match(html, /<svg class="relationship-map"/);
  assert.match(html, /evil-example\.sg/);
  assert.match(html, /other\.test/);
  assert.match(html, /brand-squat\.test/);
  assert.match(html, /rm-edge-exact/);
  assert.match(html, /rm-edge-registrable/);
  assert.match(html, /rm-edge-brand/);
  assert.match(html, /Same certificate: 1/);
  assert.match(html, /Same registrable domain: 1/);
  assert.match(html, /Shared matched brand: 1/);
  assert.match(html, /this finding/);
});

test("escapes malicious registrable domains", () => {
  const evil = finding({ id: "x", registrable: "<img src=x onerror=alert(1)>", matched_brands: ["dbs"] });
  const html = renderRelationshipMap(target, [target, evil], esc);
  assert.ok(!html.includes("<img"), "raw tag must not appear");
  assert.match(html, /&lt;img/);
});

test("caps displayed nodes and notes truncation", () => {
  const many = [...Array(15)].map((_, i) => finding({ id: `s${i}`, registrable: "evil-example.sg" }));
  const html = renderRelationshipMap(target, [target, ...many], esc);
  assert.match(html, /Showing 12 of 15/);
});
