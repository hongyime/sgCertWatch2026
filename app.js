import { visiblePoller } from "./refresh.js";
import { escapeHtml, sourceLabel, formatTime, signalText } from "./lib/ui/format.js";
import { intelEvidence, intelHitCount, priorityScore, renderPriority, intelVerdict, intelProviderUrl, renderIntelEvidence } from "./lib/ui/intel-badges.js";
import { renderCategories, renderTable } from "./lib/ui/dataset-table.js";
import { runHistoricalSearch, exitHistoricalSearch, cancelPendingHistoricalSearch, scheduleHistoricalSearch } from "./lib/ui/historical-search.js";
import { createReviewPanel } from "./lib/ui/review-panel.js";
import { filteredFindings, renderFindingList, renderFindings, renderSourceStatus } from "./lib/ui/feed.js";

const files = {
  watchlist: "/watchlist.json",
  keywords: "/keywords.json",
  allowlist: "/allowlist.json",
  schemes: "/schemes.json"
};

const state = {
  data: null,
  view: "alerts",
  dataset: "brands",
  query: "",
  category: "",
  findings: [],
  findingQuery: "",
  findingSeverity: "watch",
  findingsRequest: 0,
  feedConfigured: false,
  feedLoading: false,
  feedError: false,
  selectedFindingId: null,
  historicalSearch: { active: false, cursor: null, hasMore: false }
};

// Populated once lib/ui/reviewer-session.js resolves (see bottom of file).
let reviewerSession = null;

const $ = (id) => document.getElementById(id);

const { loadReviewPanel, reviewSectionElId } = createReviewPanel(() => reviewerSession?.currentToken());

const feedCtx = {
  state,
  $,
  getToken: () => reviewerSession?.currentToken(),
  openDetailPanel,
  closeDetailPanel,
  pauseFindingsAutomatic: () => findingsPoller.pauseAutomatic(),
  pauseStatusAutomatic: () => statusPoller.pauseAutomatic(),
};

const historicalCtx = {
  state,
  $,
  renderFindingList: () => renderFindingList(feedCtx),
  refreshFindings: () => findingsPoller.refresh(),
};

function setDataset(dataset) {
  state.dataset = dataset;
  state.category = "";
  setView("watch");
  render();

  document.querySelectorAll("[data-dataset]").forEach((element) => {
    const active = element.dataset.dataset === dataset;
    element.classList.toggle("active", active);
    if (element.hasAttribute("aria-pressed")) {
      element.setAttribute("aria-pressed", active ? "true" : "false");
    }
  });
}

function setView(view) {
  state.view = view;
  document.querySelectorAll("[data-view]").forEach((button) => {
    button.classList.toggle("active", button.dataset.view === view);
    if (button.dataset.view === view) {
      button.setAttribute("aria-current", "page");
    } else {
      button.removeAttribute("aria-current");
    }
  });
  document.querySelectorAll("[data-view-panel]").forEach((panel) => {
    const active = panel.dataset.viewPanel === view;
    panel.classList.toggle("active", active);
    panel.hidden = !active;
  });
}

async function renderSummary() {
  const { watchlist, keywords, allowlist, schemes } = state.data;
  const pending = allowlist.pending_verification?.entries || [];
  const unverifiedAllowlist = allowlist.entries.filter((entry) => !entry.verified).length;
  const unverifiedSchemes = schemes.schemes.filter((scheme) => !scheme.verified).length;

  $("brand-count").textContent = watchlist.brands.length;
  $("keyword-count").textContent = keywords.keywords.length;
  $("allowlist-count").textContent = allowlist.entries.length;
  $("scheme-count").textContent = schemes.schemes.length;
  $("allowlist-status").textContent = unverifiedAllowlist === 0 ? "Ready" : `${unverifiedAllowlist} unverified`;
  $("scheme-status").textContent = unverifiedSchemes === 0 ? "Ready" : `${unverifiedSchemes} unverified`;
  $("pending-status").textContent = pending.length === 0 ? "None" : `${pending.length} parked`;
  if (pending.length) {
    const { renderReviewCard } = await import('./lib/ui/findings-list.js');
    $("pending-list").innerHTML = pending.map(renderReviewCard).join("");
  } else {
    $("pending-list").innerHTML = '<li class="watch-card review-card"><div class="watch-card-head"><strong>No parked domains</strong><span class="review-badge ok">clear</span></div><p>Nothing is waiting for manual ownership review.</p></li>';
  }
  $("data-status").textContent = `Watchlist loaded at ${new Date().toLocaleTimeString("en-SG", { hour: "2-digit", minute: "2-digit" })}`;
}

async function buildDialogBodyHtml(finding) {
  const { renderDialogBody } = await import('./lib/ui/finding-details.js');
  return renderDialogBody(finding, {
    escapeHtml,
    formatTime,
    signalText,
    renderPriority,
    renderIntelEvidence,
    intelEvidence,
    intelProviderUrl,
    intelHitCount,
    priorityScore,
    sourceLabel,
    intelVerdict,
  });
}

/**
 * Append impersonation, timeline and related-findings sections to a
 * detail panel or dialog body after the synchronous body is rendered.
 * Fires async so the initial render is never delayed.
 * @param {object} finding
 * @param {Element} container — inner panel or dialog-body element
 */
async function enhanceDetailPanel(finding, container) {
  try {
    const [
      { buildTimeline, renderTimeline },
      { renderRelated, renderRelationshipMap },
      { explainImpersonation, renderImpersonation },
      { renderRegistryLoading, renderRegistryHistory, renderRegistryFailure },
    ] = await Promise.all([
      import('./lib/ui/evidence-timeline.js'),
      import('./lib/ui/related-findings.js'),
      import('./lib/ui/impersonation.js'),
      import('./lib/ui/registry-history.js'),
    ]);

    if (!container.isConnected) return;

    let extraHtml = '';
    extraHtml += `<section class="dialog-section" aria-labelledby="registry-hd">
      <h3 id="registry-hd">Registry History</h3>
      <div data-registry-history aria-live="polite">${renderRegistryLoading()}</div>
    </section>`;


    // Impersonation explanation (only if brand signals present and data loaded)
    if (state.data && (finding.signals || []).some((s) => s.type?.startsWith('brand'))) {
      const expls = explainImpersonation(
        finding,
        state.data.watchlist.brands,
        state.data.allowlist.entries
      );
      if (expls.length) {
        extraHtml += `<section class="dialog-section" aria-labelledby="imp-hd">
          <h3 id="imp-hd">Brand Impersonation Analysis</h3>
          ${renderImpersonation(expls, escapeHtml)}
        </section>`;
      }
    }

    // Evidence timeline
    const events = buildTimeline(finding);
    extraHtml += `<section class="dialog-section" aria-labelledby="timeline-hd">
      <h3 id="timeline-hd">Evidence Timeline</h3>
      ${renderTimeline(events, true)}
    </section>`;

    // Relationship map (visual supplement to the related list below; loaded set only)
    const relationshipMap = renderRelationshipMap(finding, state.findings, escapeHtml);
    if (relationshipMap) {
      extraHtml += `<section class="dialog-section" aria-labelledby="relmap-hd">
      <h3 id="relmap-hd">Relationship Map (loaded)</h3>
      ${relationshipMap}
    </section>`;
    }

    // Related findings in loaded set
    extraHtml += `<section class="dialog-section" aria-labelledby="related-hd">
      <h3 id="related-hd">Related Findings (loaded)</h3>
      ${renderRelated(finding, state.findings, escapeHtml)}
    </section>`;

    // Analyst review (Task 9) — requires sign-in; loaded async after the
    // synchronous body renders, matching the pattern for the sections above.
    if (reviewerSession?.currentToken()) {
      extraHtml += `<section class="dialog-section" aria-labelledby="review-hd">
        <h3 id="review-hd">Analyst Review</h3>
        <div id="${reviewSectionElId(finding.id)}" class="review-content">Loading review state…</div>
      </section>`;
    } else {
      extraHtml += `<section class="dialog-section" aria-labelledby="review-hd">
        <h3 id="review-hd">Analyst Review</h3>
        <p class="muted-text">Sign in to review this finding.</p>
      </section>`;
    }

    if (!container.isConnected) return;
    const extra = document.createElement('div');
    extra.className = 'dialog-extra-sections';
    extra.innerHTML = extraHtml;
    container.appendChild(extra);
    const registryTarget = extra.querySelector("[data-registry-history]");
    if (registryTarget && finding.registrable) {
      void (async () => {
        try {
          const response = await fetch(`/api/domain-history?domain=${encodeURIComponent(finding.registrable)}`);
          const history = response.ok ? await response.json() : null;
          if (!registryTarget.isConnected) return;
          registryTarget.innerHTML = response.ok && history
            ? renderRegistryHistory(history, escapeHtml, formatTime)
            : renderRegistryFailure(response.status);
        } catch {
          if (registryTarget.isConnected) registryTarget.innerHTML = renderRegistryFailure(0);
        }
      })();
    }
    if (reviewerSession?.currentToken()) {
      void loadReviewPanel(finding, container);
    }
  } catch {
    // Module load or render error — extra sections unavailable
  }
}
function wireCopyButton(finding, btn) {
  if (!btn) return;
  btn.onclick = async () => {
    const evidence = intelEvidence(finding).map((item) =>
      `  * ${sourceLabel(item.source)}: ${intelVerdict(item)}; host ${item.domain}; observed ${item.observed_at}; expires ${item.expires_at}; ${intelProviderUrl(item.source_ref, item.source) || "Provider reference unavailable"}`
    ).join("\n");
    const report = `# Triage Report: ${finding.registrable}\n- CT score: ${finding.score} (${finding.severity})\n- Priority: ${priorityScore(finding)} (intel +${finding.intel_priority_boost === 10 ? 10 : 0})\n- Intel hits: ${intelHitCount(finding)}\n${evidence}\n- Issuer: ${finding.issuer}\n- Observed: ${finding.observed_at}\n- Signals:\n${(finding.signals || []).map((s) => `  * ${s.type} (+${s.points})`).join("\n")}`;
    try {
      await navigator.clipboard.writeText(report);
      btn.textContent = "Copied!";
    } catch {
      btn.textContent = "Copy failed";
    }
    setTimeout(() => { btn.textContent = "Copy Triage Report"; }, 2000);
  };
}

async function openDetailPanel(finding) {
  const panel = $("detail-panel");
  const inner = $("detail-panel-inner");
  if (!panel || !inner) return;
  state.selectedFindingId = finding.id;
  inner.innerHTML = await buildDialogBodyHtml(finding);
  panel.hidden = false;
  const closeBtn = inner.querySelector("#close-dialog-btn");
  if (closeBtn) closeBtn.onclick = closeDetailPanel;
  const printBtn = inner.querySelector("#print-report-btn");
  if (printBtn) printBtn.onclick = () => window.print();
  wireCopyButton(finding, inner.querySelector("#copy-triage-btn"));
  void enhanceDetailPanel(finding, inner);
}

function closeDetailPanel() {
  const panel = $("detail-panel");
  if (panel) panel.hidden = true;
  state.selectedFindingId = null;
}

async function openFindingDetails(finding) {
  const dialog = $("finding-dialog");
  const body = $("dialog-body");
  if (!dialog || !body) return;
  body.innerHTML = await buildDialogBodyHtml(finding);
  dialog.showModal();
  const closeBtn = body.querySelector("#close-dialog-btn");
  if (closeBtn) closeBtn.onclick = () => dialog.close();
  const printBtn = body.querySelector("#print-report-btn");
  if (printBtn) printBtn.onclick = () => window.print();
  wireCopyButton(finding, body.querySelector("#copy-triage-btn"));
  void enhanceDetailPanel(finding, body);
}

async function exportFindingsJson() {
  const { toJson } = await import('./lib/ui/report.js');
  const findings = filteredFindings(state);
  const scope = `Loaded findings (${findings.length} of ${state.findings.length})`;
  const data = toJson(findings, scope);
  const blob = new Blob([data], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `sgcertwatch_findings_${new Date().toISOString().slice(0, 10)}.json`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 60000);
}

async function exportFindingsCsv() {
  const { toCsv } = await import('./lib/ui/report.js');
  const findings = filteredFindings(state);
  const scope = `Loaded findings (${findings.length} of ${state.findings.length})`;
  const data = toCsv(findings, scope);
  const blob = new Blob([data], { type: 'text/csv;charset=utf-8;' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `sgcertwatch_findings_${new Date().toISOString().slice(0, 10)}.csv`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 60000);
}

function render() {
  renderCategories(state, $);
  $("category-filter").value = state.category;
  renderTable(state, $);
}

async function loadData() {
  try {
    const entries = await Promise.all(Object.entries(files).map(async ([key, path]) => {
      const response = await fetch(path);
      if (!response.ok) throw new Error(`Failed to load ${path}`);
      return [key, await response.json()];
    }));

    state.data = Object.fromEntries(entries);
    renderSummary();
    render();
  } catch (error) {
    $("data-status").textContent = error.message;
    $("data-status").classList.add("error");
  }
}

$("search").addEventListener("input", (event) => {
  state.query = event.target.value.trim().toLowerCase();
  renderTable(state, $);
});

$("category-filter").addEventListener("change", (event) => {
  state.category = event.target.value;
  renderTable(state, $);
});

$("finding-search").addEventListener("input", (event) => {
  state.findingQuery = event.target.value.trim().toLowerCase();
  if (state.historicalSearch.active) {
    scheduleHistoricalSearch(historicalCtx);
    return;
  }
  renderFindingList(feedCtx);
});

$("severity-filter").addEventListener("change", (event) => {
  state.findingSeverity = event.target.value;
  if (state.historicalSearch.active) {
    void runHistoricalSearch(historicalCtx, true);
    return;
  }
  state.findings = [];
  $("feed-status").textContent = "Loading feed";
  $("finding-list").innerHTML = '<li class="watch-card finding-card">Loading findings</li>';
  findingsPoller.refresh();
});

$("export-json-btn").addEventListener("click", exportFindingsJson);
$("export-csv-btn").addEventListener("click", exportFindingsCsv);

$('historical-search-btn')?.addEventListener('click', () => {
  cancelPendingHistoricalSearch();
  void runHistoricalSearch(historicalCtx, true);
});
$('historical-search-more-btn')?.addEventListener('click', () => { void runHistoricalSearch(historicalCtx, false); });
$('historical-search-exit-btn')?.addEventListener('click', () => exitHistoricalSearch(historicalCtx));

// Handle clicks on both mobile cards (#finding-list) and desktop table buttons (#finding-list-container)
document.addEventListener("click", (event) => {
  // Desktop: [data-open-detail] button in table
  const detailBtn = event.target.closest("[data-open-detail]");
  if (detailBtn) {
    const id = detailBtn.dataset.openDetail;
    const finding = filteredFindings(state).find((f) => f.id === id);
    if (finding) void openDetailPanel(finding);
    return;
  }
  // Mobile: [data-finding-index] card in list
  const card = event.target.closest("[data-finding-index]");
  if (!card) return;
  const idx = parseInt(card.dataset.findingIndex, 10);
  const findings = filteredFindings(state);
  if (findings[idx]) openFindingDetails(findings[idx]);
});

document.addEventListener("keydown", (event) => {
  if ((event.key === "Enter" || event.key === " ") && event.target.matches("[data-finding-index]")) {
    event.preventDefault();
    event.target.click();
  }
});

// ---------------------------------------------------------------------------
// Saved views
// ---------------------------------------------------------------------------

function applyFilter(filter) {
  state.findingQuery = filter.query || "";
  state.findingSeverity = filter.severity ?? "watch";
  const searchEl = $("finding-search");
  const severityEl = $("severity-filter");
  if (searchEl) searchEl.value = state.findingQuery;
  if (severityEl) severityEl.value = state.findingSeverity;
  state.findings = [];
  $("feed-status").textContent = "Loading feed";
  $("finding-list").innerHTML = '<li class="watch-card finding-card">Loading findings</li>';
  findingsPoller.refresh();
}

function showViewsMsg(text, ms = 2000) {
  const el = $("saved-views-msg");
  if (!el) return;
  el.textContent = text;
  setTimeout(() => { if (el.textContent === text) el.textContent = ""; }, ms);
}

async function renderSavedViews() {
  const { loadViews, PRESET_VIEWS } = await import('./lib/ui/saved-views.js');
  const list = $("saved-views-list");
  if (!list) return;
  const saved = loadViews();
  const all = [...PRESET_VIEWS, ...saved];
  list.innerHTML = all.map((v, i) => {
    const isPreset = i < PRESET_VIEWS.length;
    const active = v.filter.query === state.findingQuery && v.filter.severity === state.findingSeverity;
    return `<span class="saved-view-item">
      <button type="button" class="saved-view-btn${active ? ' active' : ''}" data-view-idx="${i}" data-view-preset="${isPreset}">${escapeHtml(v.name)}</button>
      ${!isPreset ? `<button type="button" class="saved-view-delete" data-delete-view="${escapeHtml(v.name)}" aria-label="Delete view ${escapeHtml(v.name)}">&times;</button>` : ''}
    </span>`;
  }).join("");
}

$("save-view-btn")?.addEventListener("click", async () => {
  const name = prompt("Save view as:");
  if (!name || !name.trim()) return;
  const trimmed = name.trim().slice(0, 60);
  const { saveView } = await import('./lib/ui/saved-views.js');
  const result = saveView(trimmed, { query: state.findingQuery, severity: state.findingSeverity });
  if (result.ok) {
    showViewsMsg("Saved");
    renderSavedViews();
  } else {
    showViewsMsg(result.reason === "limit_reached" ? "Max 20 views" : "Save failed");
  }
});

$("copy-view-link-btn")?.addEventListener("click", async () => {
  const { encodeFilter } = await import('./lib/ui/saved-views.js');
  const qs = encodeFilter({ query: state.findingQuery, severity: state.findingSeverity });
  const url = `${location.origin}${location.pathname}${qs ? '?' + qs : ''}`;
  try {
    await navigator.clipboard.writeText(url);
    showViewsMsg("Link copied");
  } catch {
    showViewsMsg("Copy failed");
  }
});

$("saved-views-list")?.addEventListener("click", async (event) => {
  const deleteBtn = event.target.closest("[data-delete-view]");
  if (deleteBtn) {
    const { deleteView } = await import('./lib/ui/saved-views.js');
    deleteView(deleteBtn.dataset.deleteView);
    renderSavedViews();
    return;
  }
  const viewBtn = event.target.closest("[data-view-idx]");
  if (!viewBtn) return;
  const idx = parseInt(viewBtn.dataset.viewIdx, 10);
  const { loadViews, PRESET_VIEWS } = await import('./lib/ui/saved-views.js');
  const all = [...PRESET_VIEWS, ...loadViews()];
  if (all[idx]) {
    applyFilter(all[idx].filter);
    renderSavedViews();
  }
});

// Restore filter from URL on load
(async () => {
  const search = location.search;
  if (search) {
    const { decodeFilter } = await import('./lib/ui/saved-views.js');
    const filter = decodeFilter(search.slice(1));
    if (filter.query || filter.severity !== "watch") {
      applyFilter(filter);
    }
  }
  renderSavedViews();
})();

document.querySelectorAll("[data-dataset]").forEach((element) => {
  element.addEventListener("click", () => setDataset(element.dataset.dataset));
  element.addEventListener("keydown", (event) => {
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      setDataset(element.dataset.dataset);
    }
  });
});

loadData();
const findingsPoller = visiblePoller((signal) => renderFindings(feedCtx, signal), 120000);
const statusPoller = visiblePoller((signal) => renderSourceStatus(feedCtx, signal), 60000);
findingsPoller.refresh();
statusPoller.refresh();

document.querySelectorAll("[data-view]").forEach((button) => {
  button.addEventListener("click", () => setView(button.dataset.view));
});
setView(state.view);

// ---------------------------------------------------------------------------
// Analyst sign-in (Task 9) — memory-only session, same-origin password
// grant proxied through api/reviewer-session.js. Backed by the already-
// tested lib/ui/reviewer-session.js singleton.
// ---------------------------------------------------------------------------

function reviewerSignInErrorMessage(code) {
  const messages = {
    invalid_credentials: 'Incorrect email or password.',
    not_a_reviewer: 'This account is not an authorized reviewer.',
    reviewer_not_configured: 'Analyst sign-in is not configured yet.',
    auth_unavailable: 'Sign-in service unavailable. Try again shortly.',
    auth_stale: 'Sign-in was interrupted. Try again.',
  };
  return messages[code] || 'Sign-in failed.';
}

function updateReviewerAuthUI() {
  const user = reviewerSession?.currentUser?.();
  const signinBtn = $('reviewer-signin-btn');
  const signinDialog = $('reviewer-signin-dialog');
  const signedInBox = $('reviewer-signed-in');
  const signedInLabel = $('reviewer-signed-in-label');
  if (user) {
    if (signinBtn) signinBtn.hidden = true;
    if (signinDialog && signinDialog.open) signinDialog.close();
    if (signedInBox) signedInBox.hidden = false;
    if (signedInLabel) signedInLabel.textContent = `Signed in as ${user.id.slice(0, 8)}\u2026`;
  } else {
    if (signinBtn) signinBtn.hidden = false;
    if (signedInBox) signedInBox.hidden = true;
  }
  // Re-render the desktop table's Review column and any open detail view
  // now that sign-in state changed. The sign-in dialog is modal and blocks
  // interaction with the page while open, so no refresh is needed mid-sign-in.
  void renderFindingList(feedCtx);
  if (state.selectedFindingId) {
    const panel = $('detail-panel');
    if (panel && !panel.hidden) {
      const selected = filteredFindings(state).find((f) => f.id === state.selectedFindingId);
      if (selected) openDetailPanel(selected);
    }
  }
}

$('reviewer-signin-btn')?.addEventListener('click', () => {
  const dialog = $('reviewer-signin-dialog');
  if (dialog) { dialog.showModal(); $('reviewer-email')?.focus(); }
});

$('reviewer-signin-cancel')?.addEventListener('click', () => {
  $('reviewer-signin-dialog')?.close();
});

$('reviewer-signin-close')?.addEventListener('click', () => {
  $('reviewer-signin-dialog')?.close();
});

$('reviewer-signin-dialog')?.addEventListener('close', () => {
  const err = $('reviewer-signin-error');
  if (err) err.textContent = '';
  const btn = $('reviewer-signin-btn');
  if (btn && !btn.hidden) btn.focus();
});

$('reviewer-signin-form')?.addEventListener('submit', async (event) => {
  event.preventDefault();
  const errorEl = $('reviewer-signin-error');
  if (errorEl) errorEl.textContent = '';
  if (!reviewerSession) {
    if (errorEl) errorEl.textContent = 'Still loading, try again.';
    return;
  }
  const email = $('reviewer-email')?.value.trim() ?? '';
  const password = $('reviewer-password')?.value ?? '';
  const submit = event.currentTarget.querySelector('button[type=submit]');
  if (submit) submit.disabled = true;
  try {
    await reviewerSession.signIn(email, password);
    const pwField = $('reviewer-password');
    if (pwField) pwField.value = '';
    updateReviewerAuthUI();
  } catch (err) {
    if (errorEl) errorEl.textContent = reviewerSignInErrorMessage(err.message);
    const pwField = $('reviewer-password');
    if (pwField) { pwField.value = ''; pwField.focus(); }
  } finally {
    if (submit) submit.disabled = false;
  }
});

$('reviewer-signout-btn')?.addEventListener('click', async () => {
  await reviewerSession?.signOut();
  updateReviewerAuthUI();
});

(async () => {
  const { reviewerSession: session } = await import('./lib/ui/reviewer-session.js');
  reviewerSession = session;
  reviewerSession.onChange(() => updateReviewerAuthUI());
  updateReviewerAuthUI();
})();
