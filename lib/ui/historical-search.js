// ---------------------------------------------------------------------------
// Historical search (Task 8) — bounded stored-history search beyond the
// loaded batch, backed by the already-tested search=1 API in
// api/findings.js / lib/findings-query.js.
// ---------------------------------------------------------------------------

let historicalSearchDebounce = null;

export function historicalSeverityParams(state) {
  if (state.findingSeverity === 'watch') return { priority_min: '70' };
  if (!state.findingSeverity) return {};
  return { severity: state.findingSeverity };
}

function showHistoricalSearchError($, message) {
  const bar = $('historical-search-bar');
  const label = $('historical-search-label');
  const moreBtn = $('historical-search-more-btn');
  if (bar) bar.hidden = false;
  if (label) label.textContent = message;
  if (moreBtn) moreBtn.hidden = true;
}

export function updateHistoricalSearchBar(state, $) {
  const bar = $('historical-search-bar');
  const label = $('historical-search-label');
  const moreBtn = $('historical-search-more-btn');
  if (!bar) return;
  bar.hidden = !state.historicalSearch.active;
  if (label) label.textContent = `Searching stored history — ${state.findings.length} loaded`;
  if (moreBtn) moreBtn.hidden = !state.historicalSearch.hasMore;
}

export async function runHistoricalSearch(ctx, reset = true) {
  const { state, $, renderFindingList } = ctx;
  const q = state.findingQuery;
  if (q && q.length > 0 && q.length < 3) {
    showHistoricalSearchError($, 'Type at least 3 characters to search stored history.');
    return;
  }
  const params = new URLSearchParams({ search: '1', limit: '50', ...historicalSeverityParams(state) });
  if (q) params.set('q', q);
  if (!reset && state.historicalSearch.cursor) params.set('cursor', state.historicalSearch.cursor);

  const btn = $('historical-search-btn');
  const moreBtn = $('historical-search-more-btn');
  if (btn) btn.disabled = true;
  if (moreBtn) moreBtn.disabled = true;
  try {
    const resp = await fetch(`/api/findings?${params.toString()}`);
    const body = await resp.json().catch(() => ({}));
    if (resp.status === 400 && body.error === 'cursor_invalid' && !reset) {
      // Filters changed since the cursor was issued — restart the search.
      state.historicalSearch.cursor = null;
      if (btn) btn.disabled = false;
      if (moreBtn) moreBtn.disabled = false;
      return runHistoricalSearch(ctx, true);
    }
    if (!resp.ok) {
      showHistoricalSearchError($, body.message || 'Historical search failed.');
      return;
    }
    state.historicalSearch.active = true;
    state.historicalSearch.cursor = body.page?.next_cursor ?? null;
    state.historicalSearch.hasMore = Boolean(body.page?.has_more);
    state.findings = reset ? (body.findings || []) : [...state.findings, ...(body.findings || [])];
    state.feedConfigured = Boolean(body.storage_configured);
    updateHistoricalSearchBar(state, $);
    await renderFindingList();
  } catch {
    showHistoricalSearchError($, 'Historical search failed (network).');
  } finally {
    if (btn) btn.disabled = false;
    if (moreBtn) moreBtn.disabled = false;
  }
}

export function exitHistoricalSearch(ctx) {
  const { state, $, refreshFindings } = ctx;
  clearTimeout(historicalSearchDebounce);
  state.historicalSearch.active = false;
  state.historicalSearch.cursor = null;
  state.historicalSearch.hasMore = false;
  const bar = $('historical-search-bar');
  if (bar) bar.hidden = true;
  refreshFindings();
}

export function cancelPendingHistoricalSearch() {
  clearTimeout(historicalSearchDebounce);
}

export function scheduleHistoricalSearch(ctx) {
  clearTimeout(historicalSearchDebounce);
  historicalSearchDebounce = setTimeout(() => { void runHistoricalSearch(ctx, true); }, 300);
}
