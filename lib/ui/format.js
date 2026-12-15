export const INTEL_SOURCES = {
  openphish: "OpenPhish",
  urlscan: "urlscan.io",
  urlhaus: "URLhaus",
  threatfox: "ThreatFox"
};

export function unique(values) {
  return [...new Set(values.filter(Boolean))].sort((a, b) => a.localeCompare(b));
}

export function tokenList(values) {
  if (!values?.length) return "";
  return `<div class="token-list">${values.map((value) => `<span>${escapeHtml(value)}</span>`).join("")}</div>`;
}

export function escapeHtml(value) {
  // nosemgrep: javascript.audit.detect-replaceall-sanitization.detect-replaceall-sanitization
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

// Only http(s) URLs become links; anything else (javascript:, data:, garbage) renders as inert text.
export function safeLink(url, className) {
  const raw = String(url || "").trim();
  if (!/^https:\/\/[^\s"'<>]+$/i.test(raw)) return escapeHtml(raw);
  return `<a href="${escapeHtml(raw)}" target="_blank" rel="noopener noreferrer"${className ? ` class="${escapeHtml(className)}"` : ""}>${escapeHtml(raw)}</a>`;
}

export function sourceLabel(source) {
  const labels = {
    certstream: "Live stream",
    direct_ct: "Direct CT logs",
    static_ct: "Static CT logs",
    crtsh: "crt.sh backup",
    ...INTEL_SOURCES
  };
  return labels[source] || source;
}

export function searchable(row) {
  return JSON.stringify(row).toLowerCase();
}

export function formatTime(value) {
  if (!value) return "-";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "-";
  return date.toLocaleString("en-SG", {
    day: "2-digit",
    month: "short",
    hour: "2-digit",
    minute: "2-digit"
  });
}

export function signalText(signal) {
  if (signal.type?.startsWith("brand")) return `${signal.display || signal.brand} name (+${signal.points})`;
  if (signal.type === "tld:mismatch") return `unusual .${signal.actual} (+${signal.points})`;
  if (signal.type === "tld_high_risk") return `high-risk .${signal.tld} (+${signal.points})`;
  if (signal.type === "tld_medium_risk") return `medium-risk .${signal.tld} (+${signal.points})`;
  if (signal.type === "kw") return `${signal.token} keyword (+${signal.points})`;
  if (signal.type === "scheme") return `${signal.display || signal.scheme} scheme (+${signal.points})`;
  if (signal.type === "combo_brand_keyword") return `brand + keyword combo (+${signal.points})`;
  if (signal.type === "combo_scheme_keyword") return `scheme + keyword combo (+${signal.points})`;
  if (signal.type === "issuer_free_dv") return `free DV issuer (+${signal.points})`;
  if (signal.type === "cert_age_under_1h") return `issued < 1 hr ago (+${signal.points})`;
  if (signal.type === "cert_age_under_24h") return `issued < 24 hrs ago (+${signal.points})`;
  if (signal.type === "san_count_over_20") return `SAN count > 20 (+${signal.points})`;
  return `${signal.type || "signal"} (+${signal.points || 0})`;
}

export function renderReasons(signals = []) {
  const reasons = unique(signals.map(signalText)).slice(0, 4);
  return reasons.length ? tokenList(reasons) : "";
}
