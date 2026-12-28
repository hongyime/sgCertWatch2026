/**
 * lib/ui/related-findings.js
 *
 * Pure ES module — no DOM, no fetch.
 * Groups findings by explicit, bounded relationships.
 *
 * Three independently labelled groups:
 *   1. exact-cert: exact nonempty (cert_serial, cert_issuer_dn_sha256) tuple
 *   2. same-registrable: same registrable domain
 *   3. shared-brand: shared matched brand
 *
 * Rules:
 * - Null/missing certificate identifiers never create an identity match.
 * - The issuer fingerprint alone is NOT certificate identity.
 * - Counts are loaded counts, not global campaign totals.
 * - Report related leads, never common attacker or inherited intel confidence.
 */

/**
 * Find findings related to a target finding from a loaded set.
 *
 * @param {object} target  the finding to find relations for
 * @param {object[]} allFindings  the full loaded set (including target)
 * @returns {{
 *   exactCert: object[],
 *   sameRegistrable: object[],
 *   sharedBrand: object[],
 * }}
 */
export function findRelated(target, allFindings) {
  if (!target || !Array.isArray(allFindings)) {
    return { exactCert: [], sameRegistrable: [], sharedBrand: [] };
  }

  const others = allFindings.filter((f) => f.id !== target.id && !f.suppressed);

  // Group 1: exact certificate identity
  // Both cert_serial AND cert_issuer_dn_sha256 must be nonempty and match.
  // The issuer fingerprint alone is not identity.
  const exactCert = (
    target.cert_serial && target.cert_issuer_dn_sha256
      ? others.filter((f) =>
          f.cert_serial &&
          f.cert_issuer_dn_sha256 &&
          f.cert_serial === target.cert_serial &&
          f.cert_issuer_dn_sha256 === target.cert_issuer_dn_sha256
        )
      : []
  );

  // Group 2: same registrable domain
  const sameRegistrable = target.registrable
    ? others.filter((f) => f.registrable === target.registrable && !exactCert.includes(f))
    : [];

  // Group 3: shared matched brand (at least one brand in common)
  const targetBrands = new Set(target.matched_brands ?? []);
  const sharedBrand = targetBrands.size > 0
    ? others.filter((f) =>
        !exactCert.includes(f) &&
        !sameRegistrable.includes(f) &&
        (f.matched_brands ?? []).some((b) => targetBrands.has(b))
      )
    : [];

  return { exactCert, sameRegistrable, sharedBrand };
}

/**
 * Render related findings as HTML sections.
 * Each group is independently labelled.
 * Overlapping findings show multiple reasons.
 *
 * @param {object} target
 * @param {object[]} allFindings
 * @param {function} escapeHtml  HTML escaping function
 * @returns {string} HTML
 */
export function renderRelated(target, allFindings, escapeHtml) {
  const { exactCert, sameRegistrable, sharedBrand } = findRelated(target, allFindings);

  const total = new Set([
    ...exactCert.map((f) => f.id),
    ...sameRegistrable.map((f) => f.id),
    ...sharedBrand.map((f) => f.id),
  ]).size;

  if (total === 0) {
    return `<p class="muted-text">No related findings in loaded results.</p>
<p class="muted-text">Use "Find in stored history" to search the full database.</p>`;
  }

  // Build a merged list with reasons
  const byId = new Map();
  for (const f of exactCert) {
    if (!byId.has(f.id)) byId.set(f.id, { finding: f, reasons: [] });
    byId.get(f.id).reasons.push("Same certificate (serial + issuer)");
  }
  for (const f of sameRegistrable) {
    if (!byId.has(f.id)) byId.set(f.id, { finding: f, reasons: [] });
    byId.get(f.id).reasons.push("Same registrable domain");
  }
  for (const f of sharedBrand) {
    if (!byId.has(f.id)) byId.set(f.id, { finding: f, reasons: [] });
    byId.get(f.id).reasons.push("Shared matched brand");
  }

  const items = [...byId.values()].map(({ finding: f, reasons }) => {
    const reasonList = reasons.map((r) => `<span class="related-reason">${escapeHtml(r)}</span>`).join(" ");
    return `<li class="related-finding">
      <strong>${escapeHtml(f.registrable)}</strong>
      <span class="severity ${escapeHtml(f.severity)}">${escapeHtml(f.severity)} ${escapeHtml(f.score ?? 0)}</span>
      <div class="related-reasons">${reasonList}</div>
      <p class="muted-text">These are investigative leads, not evidence of a shared attacker.</p>
    </li>`;
  }).join("");

  return `<p class="muted-text">In loaded results (${total} finding${total === 1 ? "" : "s"}):</p>
<ul class="related-list">${items}</ul>
<p class="muted-text">Use "Find in stored history" to search beyond the loaded set.</p>`;
}

/**
 * Render a bounded relationship map (SVG) for the case-file detail view.
 * Visual supplement to the text related list: centre node is the target
 * finding's registrable domain; satellites are findings related in the
 * loaded set, edges styled by the primary relationship reason.
 * Deterministic ellipse layout — no physics, no dependencies.
 * Returns "" when there are no related findings (the list already explains).
 *
 * @param {object} target
 * @param {object[]} allFindings
 * @param {function} escapeHtml  HTML escaping function
 * @returns {string} HTML (SVG + counts paragraph)
 */
export function renderRelationshipMap(target, allFindings, escapeHtml) {
  if (!target || !Array.isArray(allFindings) || typeof escapeHtml !== "function") return "";
  const groups = findRelated(target, allFindings);
  const order = [
    ["exactCert", "Same certificate", "exact"],
    ["sameRegistrable", "Same registrable domain", "registrable"],
    ["sharedBrand", "Shared matched brand", "brand"],
  ];
  const byId = new Map();
  for (const [key, label, kind] of order) {
    for (const f of groups[key]) {
      if (!byId.has(f.id)) byId.set(f.id, { finding: f, kinds: [], labels: [] });
      const e = byId.get(f.id);
      if (!e.kinds.includes(kind)) { e.kinds.push(kind); e.labels.push(label); }
    }
  }
  const entries = [...byId.values()];
  if (!entries.length) return "";

  const MAX = 12;
  const shown = entries
    .slice()
    .sort((a, b) => (b.finding.score ?? 0) - (a.finding.score ?? 0))
    .slice(0, MAX);

  const W = 640, H = 380, CX = 320, CY = 185, RX = 235, RY = 135;
  const shortLabel = (v) => {
    const s = String(v ?? "");
    return escapeHtml(s.length > 20 ? `${s.slice(0, 19)}…` : s);
  };
  const nodes = shown.map((e, i) => {
    const a = -Math.PI / 2 + i * (2 * Math.PI / Math.max(shown.length, 1));
    return { ...e, x: Math.round(CX + RX * Math.cos(a)), y: Math.round(CY + RY * Math.sin(a)) };
  });
  const edges = nodes
    .map((n) => `<line class="rm-edge rm-edge-${n.kinds[0]}" x1="${CX}" y1="${CY}" x2="${n.x}" y2="${n.y}"/>`)
    .join("");
  const circles = nodes
    .map((n) => `<g class="rm-node"><circle cx="${n.x}" cy="${n.y}" r="24"/><text x="${n.x}" y="${n.y - 2}" text-anchor="middle">${shortLabel(n.finding.registrable)}</text><text x="${n.x}" y="${n.y + 12}" text-anchor="middle" class="rm-score">${escapeHtml(n.finding.severity ?? "")} ${escapeHtml(n.finding.score ?? 0)}</text><title>${escapeHtml(n.finding.registrable ?? "")} — ${escapeHtml(n.labels.join("; "))}</title></g>`)
    .join("");

  const counts = order.map(([key, label]) => `${label}: ${groups[key].length}`).join("; ");
  const note = entries.length > shown.length ? ` Showing ${shown.length} of ${entries.length}; see list below.` : "";
  const centre = shortLabel(target.registrable);

  return `<svg class="relationship-map" viewBox="0 0 ${W} ${H}" role="img" aria-label="Relationship map for ${escapeHtml(target.registrable ?? "")} with ${entries.length} related finding${entries.length === 1 ? "" : "s"} in loaded results"><title>Relationship map — ${escapeHtml(target.registrable ?? "")}</title><desc>${escapeHtml(counts)}. Related findings are listed below.</desc>${edges}${circles}<g class="rm-node rm-center-node"><circle cx="${CX}" cy="${CY}" r="30"/><text x="${CX}" y="${CY - 2}" text-anchor="middle">${centre}</text><text x="${CX}" y="${CY + 12}" text-anchor="middle" class="rm-score">this finding</text></g></svg><p class="muted-text">${escapeHtml(counts)}.${note} Investigative leads only, not evidence of a shared attacker.</p>`;
}
