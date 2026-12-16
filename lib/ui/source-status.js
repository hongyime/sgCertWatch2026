import { INTEL_SOURCES, escapeHtml, formatTime, sourceLabel } from "./format.js";

export { INTEL_SOURCES };

const $ = (id) => document.getElementById(id);

export function sourceState(item) {
  if (item.ok && (item.details?.state === "standby" || item.status === "standby")) {
    return { label: "standby", className: "standby" };
  }
  if (item.ok && item.details?.budget_exhausted) return { label: "budget limited", className: "standby" };
  if (item.ok || item.status === "ok") {
    return { label: "ok", className: "ok" };
  }
  if (item.status === "stale") return { label: "stale", className: "warn" };
  if (item.status === "failed") return { label: "failed", className: "bad" };
  return { label: item.status || "degraded", className: "warn" };
}

export function sourceDetail(item) {
  const checked = `${item.scanned_entries || 0} checked`;
  const matched = `${item.matched || 0} matches`;
  const persisted = Number.isFinite(item.persisted) ? ` - ${item.persisted} stored` : "";
  const error = item.errors?.[0];
  const note = [typeof error === "string" ? error : error?.message, item.details?.note,
    item.details?.budget_exhausted ? "Time budget reached; remaining logs resume next run." : ""].filter(Boolean).join(" - ");
  return note ? `${checked} - ${matched}${persisted} - ${note}` : `${checked} - ${matched}${persisted}`;
}

export function intelSourceState(item) {
  const status = item.status || item.details?.state;
  if (item.configured === false || status === "not_configured" || status === "unconfigured") return { label: "unconfigured", className: "standby" };
  if (status === "pending") return { label: "pending", className: "standby" };
  if (status === "cooldown" || status === "rate_limited") return { label: "cooldown", className: "warn" };
  if (status === "stale") return { label: "stale", className: "warn" };
  if (status === "failed" || status === "error") return { label: "failed", className: "bad" };
  if (status === "auth_error") return { label: "auth error", className: "bad" };
  if (status === "ok" || (!status && item.ok)) return { label: "ok", className: "ok" };
  return { label: status || "pending", className: "warn" };
}

export function formatPeriod(milliseconds) {
  if (!Number.isFinite(milliseconds) || milliseconds <= 0) return "";
  if (milliseconds >= 3600000) return `${Number((milliseconds / 3600000).toFixed(1))} hr`;
  return `${Number((milliseconds / 60000).toFixed(1))} min`;
}

export function renderIntelSourceStatus(source) {
  const sources = Array.isArray(source.intel_sources) ? source.intel_sources : [];
  const schedule = source.intel_schedule;
  const hourly = String(schedule?.cron || "").match(/^([0-5]?\d) \* \* \* \*$/);
  $("intel-schedule").textContent = schedule
    ? `${hourly ? `Hourly at :${hourly[1].padStart(2, "0")} UTC` : schedule.cron ? `Cron ${schedule.cron} (UTC)` : "Scheduled"} via ${schedule.runner === "github-actions" ? "GitHub Actions" : schedule.runner || "reported scheduler"}${schedule.workflow ? ` (${schedule.workflow})` : ""}`
    : "Intel schedule not reported";
  $("intel-source-list").innerHTML = Object.keys(INTEL_SOURCES).map((key) => {
    const item = sources.find((entry) => entry?.source === key) || { source: key, status: "pending" };
    const health = intelSourceState(item);
    const details = item.details || {};
    const checked = item.last_checked_at || item.checked_at || details.last_checked_at;
    const next = item.next_poll_at || details.next_poll_at;
    const cooldown = item.cooldown_until || details.cooldown_until;
    const period = formatPeriod(details.interval_hours != null ? Number(details.interval_hours) * 3600000
      : Number(details.period_ms ?? details.poll_interval_ms ?? details.interval_ms));
    const error = item.errors?.[0];
    const note = details.note || (typeof error === "string" ? error : error?.message) || "";
    return `<div class="source-row ledger-status-row ${health.className}" data-intel-source="${key}">
      <span>${escapeHtml(sourceLabel(key))}</span><strong>${escapeHtml(health.label)}</strong>
      <small>Last check: ${checked ? escapeHtml(formatTime(checked)) : "Not reported"}</small>
      <small>Next poll: ${next ? escapeHtml(formatTime(next)) : health.label === "unconfigured" ? "Not scheduled" : "Not reported"}</small>
      ${cooldown ? `<small>Cooldown until: ${escapeHtml(formatTime(cooldown))}</small>` : ""}
      ${period ? `<small>Provider interval: ${escapeHtml(period)}</small>` : ""}
      ${note ? `<small>${escapeHtml(note)}</small>` : ""}
    </div>`;
  }).join("");
}

export function renderMonitorOperations(source, unavailable = false) {
  const operations = source.operations || {};
  const time = (value) => typeof value === "string" && Number.isFinite(Date.parse(value)) ? formatTime(value) : "Not reported";
  const count = (value) => Number.isSafeInteger(value) && value >= 0 ? value.toLocaleString() : "Not reported";
  const external = source.schedule?.last_external_trigger_at;
  $("ct-scheduler").textContent = unavailable ? "Unavailable"
    : time(external) !== "Not reported" ? `GitHub Actions; external trigger observed ${time(external)}`
    : "GitHub Actions fallback; external trigger not observed";
  $("ct-last-start").textContent = time(operations.last_started_at);
  $("ct-last-success").textContent = time(operations.last_success_at);
  $("ct-next-due").textContent = time(operations.next_due_at);
  const runtime = operations.runtime_ms;
  $("ct-runtime").textContent = Number.isFinite(runtime) && runtime >= 0
    ? `${Math.floor(runtime / 60000)}m ${Math.floor(runtime / 1000) % 60}s${operations.state === "running" ? " elapsed" : ""}` : "Not reported";
  $("ct-run-state").textContent = unavailable ? "Unavailable"
    : ({ running: "Running", completed: "Completed", failed: "Failed" })[operations.state] || "Pending";
  $("ct-freshness").textContent = unavailable ? "Unavailable" : ({
    fresh: "Fresh", warning: "Warning (>30 min)", critical: "Critical (>60 min)"
  })[operations.freshness] || "No successful scan reported";
  $("ct-freshness").dataset.level = operations.freshness || "unknown";
  const lag = source.cursor_lag;
  $("ct-cursor-lag").textContent = lag?.measured_logs > 0 && count(lag.lag_entries) !== "Not reported"
    ? `${count(lag.lag_entries)} entries across ${count(lag.measured_logs)} measured ${lag.measured_logs === 1 ? "log" : "logs"}` : "Not measured";
  $("ct-run").textContent = [operations.run_id, operations.trigger].filter(Boolean).join(" / ") || "Not reported";
}

export function renderCoverageStrip(source, unavailable = false) {
  const operations = source.operations || {};

  function formatSgt(value) {
    if (typeof value !== "string" || !Number.isFinite(Date.parse(value))) return "Not reported";
    return new Date(value).toLocaleString("en-SG", {
      timeZone: "Asia/Singapore",
      day: "2-digit",
      month: "short",
      hour: "2-digit",
      minute: "2-digit",
      timeZoneName: "short",
    });
  }

  // Collection state — derived only from operations fields, never from storage_configured
  let collectionText;
  if (unavailable) {
    collectionText = "Unknown";
  } else if (operations.state === "running") {
    collectionText = "Scan running";
  } else if (operations.state === "completed") {
    collectionText = `Last scan: ${formatSgt(operations.last_success_at)}`;
  } else {
    // absent, "pending", "failed", or any unrecognised state
    collectionText = "Collection paused";
  }

  // Last CT scan time
  const lsText = `Last CT scan: ${formatSgt(operations.last_success_at)}`;

  // Evidence freshness
  const freshnessMap = {
    fresh: "Fresh",
    warning: "Warning \u2014 scan overdue",
    critical: "Critical \u2014 scan overdue",
  };
  const freshnessText = unavailable ? "Unknown" : (freshnessMap[operations.freshness] || "Unknown");

  const collectionEl = $("coverage-collection");
  const lastScanEl = $("coverage-last-scan");
  const evidenceEl = $("coverage-evidence");
  if (collectionEl) collectionEl.textContent = collectionText;
  if (lastScanEl) lastScanEl.textContent = lsText;
  if (evidenceEl) evidenceEl.textContent = `Evidence: ${freshnessText}`;
}
