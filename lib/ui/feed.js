import { escapeHtml, formatTime, sourceLabel } from "./format.js";
import { priorityScore, intelEvidence, intelVerdict } from "./intel-badges.js";
import { INTEL_SOURCES, sourceState, sourceDetail, renderIntelSourceStatus, renderMonitorOperations, renderCoverageStrip } from "./source-status.js";

const CT_SOURCE_STATUS_URL = "/api/source-status";

// "category:<id>" and "verdict:<id>" are reserved sentinel query values used
// by the built-in preset views (lib/ui/saved-views.js PRESET_VIEWS) so that
// "Government"/"Banks" match real watchlist.json brand category membership
// and "Provider-reported phishing" matches a real intel verdict, instead of
// a hardcoded English word that may never appear in any finding's fields.
const CATEGORY_QUERY_RE = /^category:([a-z0-9_-]+)$/i;
const VERDICT_QUERY_RE = /^verdict:([a-z0-9_-]+)$/i;

export function matchesFindingQuery(state, finding, query) {
  if (!query) return true;
  const categoryMatch = query.match(CATEGORY_QUERY_RE);
  if (categoryMatch) {
    const category = categoryMatch[1].toLowerCase();
    const brands = state.data?.watchlist?.brands || [];
    const brandIds = new Set(
      brands.filter((b) => String(b.category).toLowerCase() === category).map((b) => b.id)
    );
    return (finding.matched_brands || []).some((b) => brandIds.has(b));
  }
  const verdictMatch = query.match(VERDICT_QUERY_RE);
  if (verdictMatch) {
    const verdict = verdictMatch[1].toLowerCase();
    return intelEvidence(finding).some((item) => intelVerdict(item) === verdict);
  }
  const searchTarget = `${finding.registrable} ${(finding.domains || []).join(" ")} ${(finding.matched_brands || []).join(" ")} ${(finding.matched_schemes || []).join(" ")}`.toLowerCase();
  return searchTarget.includes(query);
}

export function filteredFindings(state) {
  return (state.findings || []).filter((f) => {
    const sevMatch = state.findingSeverity === "watch"
      ? priorityScore(f) >= 70
      : (!state.findingSeverity || f.severity === state.findingSeverity);
    return sevMatch && matchesFindingQuery(state, f, state.findingQuery);
  }).sort((a, b) => priorityScore(b) - priorityScore(a));
}

export async function renderFindingList(ctx) {
  const { state, $, getToken, openDetailPanel, closeDetailPanel } = ctx;
  if (state.feedError || (state.feedLoading && !state.findings.length)) return;
  // Captured so a render started by an older, already-superseded request
  // (findingsRequest bumped again while this call was paused at an
  // `await import(...)` below) can detect it lost the race and skip its
  // own DOM mutation instead of appending a second, stale table/card list
  // alongside the newer render's output.
  const renderGen = state.findingsRequest;
  const findings = filteredFindings(state);
  const totalLoaded = state.findings.length;
  $('feed-status').textContent = !state.feedConfigured ? 'Database not connected'
    : state.historicalSearch.active
      ? (findings.length ? `${findings.length} of ${totalLoaded} from stored history match` : 'No matches in stored history')
      : findings.length ? `${findings.length} of ${totalLoaded} loaded findings match`
        : state.findingSeverity === 'watch' ? 'No domains at priority 70 or above' : 'No matches in loaded findings';

  const isDesktop = typeof window !== 'undefined' && window.innerWidth >= 1024;
  const container = $('finding-list-container');

  if (isDesktop && container) {
    $('finding-list').style.display = 'none';
    const { renderFindingTableBody } = await import('./findings-list.js');
    if (renderGen !== state.findingsRequest) return;
    // Remove ALL matching tables (not just the first) immediately before
    // appending, in the same synchronous block as the guard check above —
    // never split remove-then-await-then-append, which lets an older and
    // a newer render's DOM writes interleave into duplicate/leaked tables.
    container.querySelectorAll('.finding-list-table').forEach((el) => el.remove());
    const table = document.createElement('table');
    table.className = 'finding-list-table ledger-table';
    table.innerHTML = renderFindingTableBody(findings, state.selectedFindingId, Boolean(getToken()));
    container.appendChild(table);
  } else {
    if (findings.length) {
      const { renderFindingCard } = await import('./findings-list.js');
      if (renderGen !== state.findingsRequest) return;
      if (container) container.querySelectorAll('.finding-list-table').forEach((el) => el.remove());
      $('finding-list').style.display = '';
      $('finding-list').innerHTML = findings.map((f, idx) => renderFindingCard(f, idx)).join('');
    } else {
      if (container) container.querySelectorAll('.finding-list-table').forEach((el) => el.remove());
      $('finding-list').style.display = '';
      $('finding-list').innerHTML = '<li class="watch-card finding-card"><div class="watch-card-head"><strong>No matching findings</strong><span class="review-badge ok">clear</span></div><p>No alerts match current search/filter criteria.</p></li>';
    }
  }

  // Refresh or stale-notice for the selected finding
  if (state.selectedFindingId && isDesktop) {
    const selected = findings.find((f) => f.id === state.selectedFindingId);
    if (selected) {
      openDetailPanel(selected);
    } else {
      const panel = $('detail-panel');
      const inner = $('detail-panel-inner');
      if (panel && inner) {
        panel.hidden = false;
        inner.innerHTML = `<div class="detail-stale-notice">Selected finding is no longer in the current view. <button type="button" id="close-stale-btn">Dismiss</button></div>`;
        const dismissBtn = inner.querySelector('#close-stale-btn');
        if (dismissBtn) dismissBtn.onclick = closeDetailPanel;
      }
    }
  }
}

export async function renderFindings(ctx, signal) {
  const { state, $, pauseFindingsAutomatic } = ctx;
  const request = ++state.findingsRequest;
  const view = state.findingSeverity === "watch" ? "&view=watch" : "";
  state.feedLoading = true;
  state.feedError = false;
  $("finding-list").setAttribute("aria-busy", "true");
  $("export-json-btn").disabled = true;
  $("export-csv-btn").disabled = true;
  try {
    const response = await fetch(`/api/findings?limit=50${view}`, { signal });
    if (response.status === 503) {
      const recovery = await response.json().catch(() => null);
      signal.throwIfAborted();
      if (recovery?.error === "storage_recovery" && recovery.maintenance === true) {
        pauseFindingsAutomatic();
        throw Object.assign(new Error("Database recovery in progress"), { maintenance: true });
      }
    }
    if (!response.ok) throw new Error("Feed unavailable");
    const payload = await response.json();
    signal.throwIfAborted();
    // A slow response from an earlier filter must not replace the current view.
    if (request !== state.findingsRequest) return false;
    let findings = Array.isArray(payload.findings) ? payload.findings : [];
    let feedConfigured = Boolean(payload.storage_configured);
    if (!feedConfigured || findings.length === 0) {
      try {
        const snapshotResponse = await fetch("/data/latest.json", { signal });
        if (snapshotResponse.ok) {
          const snapshot = await snapshotResponse.json();
          if (Array.isArray(snapshot.findings) && snapshot.findings.length > 0) {
            findings = snapshot.findings.slice(0, 50);
            feedConfigured = true;
          }
        }
      } catch (_snapshotError) { /* fall through to the API result */ }
    }
    state.findings = findings;
    state.feedConfigured = feedConfigured;
    state.feedLoading = false;
    $("feed-health").textContent = feedConfigured ? (payload.storage_configured ? "Live database connected" : "Git snapshot connected") : "Database not connected";
    $("feed-count").textContent = findings.length;
    $("last-feed-check").textContent = new Date().toLocaleTimeString("en-SG", { hour: "2-digit", minute: "2-digit" });

    await renderFindingList(ctx);
    return true;
  } catch (error) {
    if (request !== state.findingsRequest || (signal.aborted && signal.reason?.name !== "TimeoutError")) return false;
    state.findings = [];
    state.feedLoading = false;
    state.feedError = true;
    $("feed-status").textContent = error.message;
    $("feed-health").textContent = error.maintenance ? "Database recovery in progress" : "Feed check failed";
    $("feed-count").textContent = "—";
    $("last-feed-check").textContent = new Date().toLocaleTimeString("en-SG", { hour: "2-digit", minute: "2-digit" });
    $("finding-list").innerHTML = error.maintenance
      ? '<li class="watch-card finding-card"><div class="watch-card-head"><strong>Stored history is temporarily unavailable</strong><span class="review-badge">recovery</span></div><p>New collection is paused while database recovery is arranged. Automatic refresh is paused on this page. Reload later to check again.</p></li>'
      : '<li class="watch-card finding-card"><div class="watch-card-head"><strong>Could not load alerts</strong><span class="review-badge">unavailable</span></div><p>The findings API did not respond on this page load. The next automatic refresh will check again.</p></li>';
    return false;
  } finally {
    if (request === state.findingsRequest) {
      state.feedLoading = false;
      $("finding-list").setAttribute("aria-busy", "false");
      $("export-json-btn").disabled = state.feedError;
      $("export-csv-btn").disabled = state.feedError;
    }
  }
}

export async function renderSourceStatus(ctx, signal) {
  const { $, pauseStatusAutomatic } = ctx;
  try {
    const response = await fetch(CT_SOURCE_STATUS_URL, { signal });
    if (response.status === 503) {
      const recovery = await response.json().catch(() => null);
      signal.throwIfAborted();
      if (recovery?.error === "storage_recovery" && recovery.maintenance === true) {
        pauseStatusAutomatic();
        throw Object.assign(new Error("Database recovery in progress"), { maintenance: true });
      }
    }
    if (!response.ok) throw new Error("source check failed");
    const status = await response.json();
    signal.throwIfAborted();

    const source = status.status && typeof status.status === "object" ? status.status : status;
    const sources = (source.display_sources || source.sources || []).filter((item) => !Object.hasOwn(INTEL_SOURCES, item.source));
    renderIntelSourceStatus(source);
    renderMonitorOperations(source);
    renderCoverageStrip(source);
    const okCount = sources.filter((item) => item.ok || item.status === "ok").length;
    const health = source.health || source.overall;
    const primaryActive = sources.some((item) => item.source === "direct_ct" && item.ok)
      || sources.some((item) => item.source === "static_ct" && item.ok);

    $("source-status").dataset.level = health === "down" ? "critical" : source.operations?.freshness || "unknown";
    if (health === "down" || source.operations?.state === "failed") {
      $("source-status").textContent = "Scan failed";
    } else if (health === "stale") {
      $("source-status").textContent = source.operations?.freshness === "critical" ? "Scan overdue (critical)"
        : source.operations?.freshness === "warning" ? "Scan overdue (warning)" : "Scan overdue";
    } else if (source.operations?.state === "running") {
      $("source-status").textContent = "Scan running";
    } else if (health === "pending") {
      $("source-status").textContent = "waiting for scan";
    } else if (health === "healthy") {
      $("source-status").textContent = "Monitoring active";
    } else if (primaryActive) {
      $("source-status").textContent = "Primary sources active";
    } else if (health === "partial" || okCount > 0) {
      $("source-status").textContent = "Partial coverage";
    } else if (source.errors?.length) {
      $("source-status").textContent = "Source degraded";
    } else {
      $("source-status").textContent = "waiting for scan";
    }

    $("source-list").innerHTML = sources.length
      ? sources.map((item) => {
        const state = sourceState(item);
        const label = item.label || item.description || sourceLabel(item.source);
        return `
        <div class="source-row ${state.className}">
          <span>${escapeHtml(label)}</span>
          <strong>${escapeHtml(state.label)}</strong>
          <small>${escapeHtml(sourceDetail(item))}</small>
          <small>Last check: ${escapeHtml(formatTime(item.last_checked_at || item.checked_at))}</small>
          ${item.next_poll_at ? `<small>Next attempt: ${escapeHtml(formatTime(item.next_poll_at))}</small>` : ""}
          ${item.details?.next_retry_at ? `<small>Paused logs retry after: ${escapeHtml(formatTime(item.details.next_retry_at))}</small>` : ""}
        </div>
      `;
      }).join("")
      : '<div class="source-row"><span>Waiting for first scan</span><strong>pending</strong><small>No CT scan details reported</small></div>';
    return true;
  } catch (error) {
    if (signal.aborted && signal.reason?.name !== "TimeoutError") return false;
    renderMonitorOperations({}, true);
    renderCoverageStrip({}, true);
    $("source-status").dataset.level = "unknown";
    $("source-status").textContent = error.maintenance ? "Collection paused · database recovery" : "scan status unknown";
    $("source-list").innerHTML = error.maintenance
      ? '<div class="source-row warn"><span>Database recovery</span><strong>paused</strong><small>Source history is temporarily unavailable. Automatic refresh is paused on this page.</small></div>'
      : '<div class="source-row bad"><span>Status API</span><strong>unavailable</strong><small>Could not load source health</small></div>';
    $("intel-schedule").textContent = error.maintenance ? "Intel collection paused" : "Intel schedule unavailable";
    $("intel-source-list").innerHTML = error.maintenance
      ? '<div class="source-row warn"><span>Database recovery</span><strong>paused</strong><small>New collection is paused. Reload later to check again.</small></div>'
      : '<div class="source-row bad"><span>Intel status API</span><strong>unavailable</strong><small>Could not load intel source health</small></div>';
    return false;
  }
}
