// Auto-seed miner (T5): additive-only keyword candidates from frequent
// subdomain labels in high-score findings. Never removes seeds, never edits
// scoring thresholds, never invents scheme official domains. Free sources only.
import { readFile, writeFile } from "node:fs/promises";
import { pathToFileURL } from "node:url";
import { loadData } from "../lib/data.js";
import commonWords from "../common_words.json" with { type: "json" };

const compact = (value) => String(value || "").toLowerCase().replace(/[^a-z0-9]/g, "");
const GENERIC_LABELS = new Set(["admin", "staging", "accounts", "account", "secure", "login", "signin", "verify", "mail", "webmail", "portal", "dashboard", "autodiscover", "www", "api", "app", "online", "cloud", "support"]);

export function selectCandidates(findings, { existingTokens, commonWordSet, allowlistSet },
  { minScore = 60, minDistinct = 3, minLength = 5, cap = 5 } = {}) {
  const byToken = new Map();
  for (const finding of findings || []) {
    if (!finding?.registrable || finding.suppressed || Number(finding.score || 0) < minScore) continue;
    if (!String(finding.registrable).endsWith(".sg")) continue;
    if (allowlistSet?.has(finding.registrable)) continue;
    const registrableLabels = String(finding.registrable).split(".").length;
    const hosts = new Set([...(finding.domains || []), finding.registrable]);
    for (const host of hosts) {
      const labels = String(host).toLowerCase().split(".");
      for (const label of labels.slice(0, Math.max(0, labels.length - registrableLabels))) {
        const token = compact(label);
        if (token.length < minLength || /^\d+$/.test(token)) continue;
        if (existingTokens.has(token) || commonWordSet.has(token) || GENERIC_LABELS.has(token)) continue;
        if (!byToken.has(token)) byToken.set(token, new Set());
        byToken.get(token).add(finding.registrable);
      }
    }
  }
  return [...byToken.entries()]
    .filter(([, registrables]) => registrables.size >= minDistinct)
    .map(([token, registrables]) => ({ token, category: "auto-mined", affix: true, distinct_registrables: registrables.size, registrables: [...registrables].sort() }))
    .sort((a, b) => b.distinct_registrables - a.distinct_registrables || a.token.localeCompare(b.token))
    .slice(0, cap)
    .map(({ token, category, affix }) => ({ token, category, affix }));
}

export function existingTokenSet(data) {
  const tokens = new Set();
  for (const brand of data.watchlist.brands || []) for (const token of brand.tokens || []) tokens.add(compact(token));
  for (const scheme of data.schemes.schemes || []) for (const token of scheme.tokens || []) tokens.add(compact(token));
  for (const keyword of data.keywords.keywords || []) tokens.add(compact(keyword.token));
  return tokens;
}

export async function main(argv = process.argv.slice(2)) {
  const apply = argv.includes("--apply");
  const snapshot = JSON.parse(await readFile(new URL("../data/latest.json", import.meta.url), "utf8"));
  const data = loadData();
  const candidates = selectCandidates(snapshot.findings || [], {
    existingTokens: existingTokenSet(data),
    commonWordSet: new Set((commonWords.words || []).map(compact)),
    allowlistSet: data.allowlistSet,
  });
  const govSchemeCandidates = [...new Set((snapshot.findings || [])
    .filter((finding) => Number(finding.score || 0) >= 60 && String(finding.registrable || "").endsWith(".gov.sg"))
    .map((finding) => finding.registrable))].sort();
  const summary = { mode: apply ? "apply" : "dry-run", findings: snapshot.count ?? (snapshot.findings || []).length, candidates, gov_scheme_candidates_report_only: govSchemeCandidates };
  if (apply && candidates.length > 0) {
    const keywordsPath = new URL("../keywords.json", import.meta.url);
    const keywords = JSON.parse(await readFile(keywordsPath, "utf8"));
    const known = new Set(keywords.keywords.map((keyword) => keyword.token));
    keywords.keywords.push(...candidates.filter((candidate) => !known.has(candidate.token)));
    keywords.updated = new Date().toISOString().slice(0, 10);
    await writeFile(keywordsPath, `${JSON.stringify(keywords, null, 2)}\n`);
    summary.applied = candidates.length;
  }
  console.log(JSON.stringify(summary));
  return summary;
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  main().catch((error) => { console.error(error.message); process.exitCode = 1; });
}
