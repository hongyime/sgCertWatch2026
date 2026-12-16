/**
 * lib/ui/findings-list.js
 *
 * Pure ES module — no DOM access, no fetch.
 * Exports rendered HTML for finding cards and the parameterised filter.
 *
 * Shared helpers are imported from ./format.js and ./intel-badges.js;
 * bodies were byte-identical to those copies.
 */

import { INTEL_SOURCES, escapeHtml, formatTime, renderReasons } from "./format.js";
import { intelHitCount, priorityScore, renderPriority, renderIntelBadges } from "./intel-badges.js";

// Intentionally differs from format.js sourceLabel ("crt.sh" vs "crt.sh backup") — changing it would change rendered card text.
function sourceLabel(source) {
  const labels = {
    certstream: "Live stream",
    direct_ct: "Direct CT logs",
    static_ct: "Static CT logs",
    crtsh: "crt.sh",
    ...INTEL_SOURCES
  };
  return labels[source] || source;
}

// ---------------------------------------------------------------------------
// Exports
// ---------------------------------------------------------------------------

/**
 * Render a single finding card `<li>`.
 * Output is identical to the renderFindingCard function in app.js.
 *
 * @param {object} finding
 * @param {number} index  — 0-based position in the filtered findings array
 * @returns {string} HTML string
 */
export function renderFindingCard(finding, index) {
  const domains = (finding.domains || []).slice(0, 3).join(", ");
  const sources = (finding.sources || []).map(sourceLabel).join(", ") || "unknown";
  return `
    <li class="watch-card finding-card ledger-row interactive-card" data-finding-index="${index}" tabindex="0" role="button" aria-label="Review ${escapeHtml(finding.registrable)}">
      <div class="watch-card-head">
        <strong>${escapeHtml(finding.registrable)}</strong>
        <span class="severity ${escapeHtml(finding.severity)}">CT ${escapeHtml(finding.severity)} ${escapeHtml(finding.score)}</span>
      </div>
      <p>${escapeHtml(domains || "No domain names stored")}</p>
      ${renderPriority(finding)}
      ${renderIntelBadges(finding)}
      ${renderReasons(finding.signals)}
      <div class="watch-meta">
        <span>${escapeHtml(finding.source_count || 0)} CT source${finding.source_count === 1 ? "" : "s"}: ${escapeHtml(sources)}</span>
        <span>Cert seen ${escapeHtml(formatTime(finding.observed_at))}</span>
      </div>
    </li>
  `;
}

/**
 * Render a single finding table row `<tr>` for the desktop compact table
 * (>=1024px). Output is identical to the inline table row markup that
 * existed in app.js at commit 4f31167, before it was accidentally deleted
 * in commit 5dbf7483 while fixing an unrelated card-list regression.
 *
 * @param {object} finding
 * @param {string|null} selectedFindingId
 * @returns {string} HTML string
 */
export function renderFindingRow(finding, selectedFindingId, isSignedIn = false) {
  return `
    <tr class="ledger-table-row" data-finding-id="${escapeHtml(finding.id)}" aria-selected="${finding.id === selectedFindingId ? 'true' : 'false'}">
      <td class="col-domain">${escapeHtml(finding.registrable)}</td>
      <td>${escapeHtml((finding.matched_brands || []).join(', ') || '\u2014')}</td>
      <td><span class="severity ${escapeHtml(finding.severity)}">${escapeHtml(finding.severity)} ${escapeHtml(finding.priority_score ?? finding.score ?? 0)}</span></td>
      <td>${escapeHtml(intelHitCount(finding))}</td>
      <td>${escapeHtml(formatTime(finding.observed_at))}</td>
      <td class="col-review">${isSignedIn ? 'Open to review' : 'Sign in to review'}</td>
      <td><button type="button" class="btn-secondary" data-open-detail="${escapeHtml(finding.id)}">Details</button></td>
    </tr>`;
}

/**
 * Build the inner HTML (thead+tbody) for the desktop findings table.
 * The caller creates the `<table class="finding-list-table">` element and
 * assigns this string as its innerHTML.
 *
 * @param {object[]} findings
 * @param {string|null} selectedFindingId
 * @returns {string} HTML string
 */
export function renderFindingTableBody(findings, selectedFindingId, isSignedIn = false) {
  const head = '<thead><tr><th>Domain</th><th>Brand</th><th>Priority</th><th>Evidence</th><th>Observed</th><th>Review</th><th></th></tr></thead>';
  if (!findings.length) {
    return `${head}<tbody><tr><td colspan="7">No matching findings</td></tr></tbody>`;
  }
  const tbody = findings.map((f) => renderFindingRow(f, selectedFindingId, isSignedIn)).join('');
  return `${head}<tbody>${tbody}</tbody>`;
}

/**
 * Render a single manual-review card `<li>`.
 * Output is identical to the renderReviewCard function in app.js.
 *
 * @param {object} entry
 * @returns {string} HTML string
 */
export function renderReviewCard(entry) {
  return `
    <li class="watch-card review-card ledger-row">
      <div class="watch-card-head">
        <strong>${escapeHtml(entry.registrable)}</strong>
        <span class="review-badge">review</span>
      </div>
      <p>${escapeHtml(entry.brand)} is parked for human checking before it can suppress alerts.</p>
      <div class="watch-meta">
        <span>Not treated as official yet</span>
        <span>Manual source proof needed</span>
      </div>
    </li>
  `;
}

/**
 * Filter and sort findings.
 * Same logic as filteredFindings() in app.js but takes state as a parameter
 * so this module stays pure (no module-level state).
 *
 * @param {{ findings: Array, findingSeverity: string, findingQuery: string }} state
 * @returns {Array}
 */
export function filteredFindings(state) {
  return (state.findings || []).filter((f) => {
    const sevMatch = state.findingSeverity === "watch"
      ? priorityScore(f) >= 70
      : (!state.findingSeverity || f.severity === state.findingSeverity);
    const searchTarget = `${f.registrable} ${(f.domains || []).join(" ")} ${(f.matched_brands || []).join(" ")} ${(f.matched_schemes || []).join(" ")}`.toLowerCase();
    const queryMatch = !state.findingQuery || searchTarget.includes(state.findingQuery);
    return sevMatch && queryMatch;
  }).sort((a, b) => priorityScore(b) - priorityScore(a));
}
