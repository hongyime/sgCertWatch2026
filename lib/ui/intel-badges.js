import { INTEL_SOURCES, escapeHtml, formatTime, sourceLabel, unique } from "./format.js";

const SCAN_ID = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}";

export function intelEvidence(finding) {
  return Array.isArray(finding.intel_evidence)
    ? finding.intel_evidence.filter((item) => item && Object.hasOwn(INTEL_SOURCES, item.source))
    : [];
}

export function intelHitCount(finding) {
  return Number.isInteger(finding.intel_hit_count) && finding.intel_hit_count >= 0
    ? finding.intel_hit_count : new Set(intelEvidence(finding).map((item) => item.source)).size;
}

export function priorityScore(finding) {
  const score = Number(finding.priority_score ?? finding.score ?? 0);
  return Number.isFinite(score) ? score : 0;
}

export function renderPriority(finding) {
  const boost = finding.intel_priority_boost === 10 ? 10 : 0;
  const promoted = boost > 0 && Number(finding.score) < 70 && priorityScore(finding) >= 70;
  return `<div class="finding-priority${promoted ? " promoted" : ""}">
    <span>CT score ${escapeHtml(finding.score ?? 0)} + intel ${boost} = priority <b>${priorityScore(finding)}</b></span>
    ${promoted ? '<span class="promotion-label">Promoted to Watch</span>' : ""}
  </div>`;
}

export function intelVerdict(item) {
  if (item.verdict === "phishing" || item.verdict === "malware" || item.verdict === "observed") return item.verdict;
  return "unknown";
}

export function renderIntelBadges(finding) {
  const badges = unique(intelEvidence(finding).map((item) => `${sourceLabel(item.source)}: ${intelVerdict(item)}`));
  return `<div class="intel-badges"><span class="intel-count">Intel hits: ${intelHitCount(finding)}</span>
    ${badges.map((label) => `<span class="intel-source-badge">${escapeHtml(label)}</span>`).join("")}
  </div>`;
}

// Provider report paths only. Never turn an IOC or an arbitrary provider redirect into a link.
export function intelProviderUrl(value, source, screenshot = false) {
  if (typeof value !== "string" || !/^https:\/\//i.test(value) || /[\s\\\u0000-\u001f\u007f]/.test(value)) return null;
  try {
    const url = new URL(value);
    if (url.protocol !== "https:" || url.username || url.password || url.port || url.search || url.hash) return null;
    let allowed = false;
    if (source === "urlscan" && url.hostname === "urlscan.io") {
      const path = screenshot ? `^/screenshots/${SCAN_ID}\\.png$` : `^/result/${SCAN_ID}/?$`;
      allowed = new RegExp(path, "i").test(url.pathname);
    } else if (!screenshot && source === "openphish" && url.hostname === "openphish.com") {
      allowed = /^\/(?:feed\.txt|phishing_feeds\.html)?$/.test(url.pathname);
    } else if (!screenshot && source === "openphish" && url.hostname === "raw.githubusercontent.com") {
      allowed = url.pathname === "/openphish/public_feed/refs/heads/main/feed.txt";
    } else if (!screenshot && source === "urlhaus" && url.hostname === "urlhaus.abuse.ch") {
      allowed = /^\/url\/\d+\/?$/.test(url.pathname);
    } else if (!screenshot && source === "threatfox" && url.hostname === "threatfox.abuse.ch") {
      allowed = /^\/ioc\/\d+\/?$/.test(url.pathname);
    }
    return allowed ? url.href : null;
  } catch {
    return null;
  }
}

export function intelProviderLink(value, source, screenshot = false) {
  const url = intelProviderUrl(value, source, screenshot);
  const label = screenshot ? "Provider screenshot" : source === "openphish" ? "Provider feed" : "Provider report";
  return url
    ? `<a href="${escapeHtml(url)}" target="_blank" rel="noopener noreferrer" referrerpolicy="no-referrer">${label}</a>`
    : `<span class="muted-text">${label} unavailable</span>`;
}

export function renderIntelEvidence(finding) {
  const evidence = intelEvidence(finding);
  return `<section class="dialog-section intel-evidence" aria-labelledby="intel-evidence-heading">
    <h3 id="intel-evidence-heading">Intel evidence (${intelHitCount(finding)} sources)</h3>
    ${evidence.length ? `<ul class="evidence-list">${evidence.map((item) => {
      const verdict = intelVerdict(item);
      const expired = Date.parse(item.expires_at) <= Date.now();
      const details = item.details || {};
      return `<li class="evidence-row">
        <div class="evidence-heading"><strong>${escapeHtml(sourceLabel(item.source))}</strong>
          <span class="intel-verdict ${verdict}">${verdict}</span>${expired ? '<span class="muted-text">Expired</span>' : ""}</div>
        <dl class="evidence-facts">
          <div><dt>Matched host</dt><dd><code>${escapeHtml(item.domain || "Unknown")}</code></dd></div>
          <div><dt>Observed</dt><dd>${escapeHtml(formatTime(item.observed_at))}</dd></div>
          <div><dt>Expires</dt><dd>${escapeHtml(formatTime(item.expires_at))}</dd></div>
          ${details.title != null ? `<div><dt>Page title</dt><dd>${escapeHtml(details.title)}</dd></div>` : ""}
          ${details.confidence != null ? `<div><dt>Provider confidence</dt><dd>${escapeHtml(details.confidence)}</dd></div>` : ""}
        </dl>
        ${verdict === "observed" ? '<p class="muted-text">Observed only; no phishing or malware verdict.</p>' : ""}
        <div class="evidence-links">${intelProviderLink(item.source_ref, item.source)}
          ${details.screenshot_url ? intelProviderLink(details.screenshot_url, item.source, true) : ""}</div>
      </li>`;
    }).join("")}</ul>` : '<p class="muted-text">No current intel evidence recorded.</p>'}
  </section>`;
}
