import assert from "node:assert/strict";
import { test } from "node:test";
import { selectCandidates } from "./mine-seed-candidates.mjs";

const finding = (registrable, host, score = 80, suppressed = false) =>
  ({ registrable, domains: [host], score, suppressed });
const sets = () => ({
  existingTokens: new Set(["dbs", "login"]),
  commonWordSet: new Set(["secure", "account"]),
  allowlistSet: new Set(["dbs.com"]),
});

test("frequent subdomain labels become capped additive keyword candidates", () => {
  const findings = [
    finding("alpha.sg", "secureverify.alpha.sg"),
    finding("beta.sg", "secureverify.beta.sg"),
    finding("gamma.sg", "login.secureverify.gamma.sg"),
    finding("delta.sg", "rarelabel.delta.sg"),
    finding("epsilon.sg", "secureverify.epsilon.sg", 40),
    finding("dbs.com", "secureverify.dbs.com"),
    finding("zeta.example", "secureverify.zeta.example"),
  ];
  assert.deepEqual(selectCandidates(findings, sets()), [
    { token: "secureverify", category: "auto-mined", affix: true },
  ]);
});

test("existing tokens, common words, short and numeric labels are excluded", () => {
  const findings = [
    finding("a.sg", "login.a.sg"), finding("b.sg", "login.b.sg"), finding("c.sg", "login.c.sg"),
    finding("d.sg", "secure.d.sg"), finding("e.sg", "secure.e.sg"), finding("f.sg", "secure.f.sg"),
    finding("g.sg", "12345.g.sg"), finding("h.sg", "12345.h.sg"), finding("i.sg", "12345.i.sg"),
  ];
  assert.deepEqual(selectCandidates(findings, sets()), []);
});
