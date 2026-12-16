import { escapeHtml, formatTime } from "./format.js";

export function createReviewPanel(getToken) {
  function reviewSectionElId(findingId) {
    return `review-content-${String(findingId).replace(/[^a-zA-Z0-9_-]/g, '')}`;
  }

  function renderReviewMessage(container, findingId, message) {
    const target = container.querySelector(`#${reviewSectionElId(findingId)}`);
    if (target) target.innerHTML = `<p class="muted-text">${escapeHtml(message)}</p>`;
  }

  async function loadReviewPanel(finding, container) {
    const token = getToken();
    if (!token) return;
    try {
      const resp = await fetch(`/api/reviews?finding_id=${encodeURIComponent(finding.id)}`, {
        headers: { Authorization: `Bearer ${token}` },
      });
      if (!container.isConnected) return;
      if (resp.status === 401) {
        renderReviewMessage(container, finding.id, 'Session expired. Sign in again.');
        return;
      }
      if (!resp.ok) {
        renderReviewMessage(container, finding.id, 'Could not load review state.');
        return;
      }
      const body = await resp.json();
      if (!container.isConnected) return;
      renderReviewForm(finding, container, body.review);
    } catch {
      if (container.isConnected) renderReviewMessage(container, finding.id, 'Could not load review state.');
    }
  }

  function renderReviewForm(finding, container, review) {
    const target = container.querySelector(`#${reviewSectionElId(finding.id)}`);
    if (!target) return;
    const status = review?.status || 'new';
    const disposition = review?.disposition || 'unassessed';
    const note = review?.note || '';
    const revision = review?.revision ?? 1;
    target.innerHTML = `
    <form class="review-form" data-revision="${escapeHtml(revision)}">
      <label>Status
        <select name="status" class="triage-select">
          <option value="new" ${status === 'new' ? 'selected' : ''}>New</option>
          <option value="investigating" ${status === 'investigating' ? 'selected' : ''}>Investigating</option>
          <option value="resolved" ${status === 'resolved' ? 'selected' : ''}>Resolved</option>
        </select>
      </label>
      <label>Disposition
        <select name="disposition" class="triage-select">
          <option value="unassessed" ${disposition === 'unassessed' ? 'selected' : ''}>Unassessed</option>
          <option value="false_positive" ${disposition === 'false_positive' ? 'selected' : ''}>False positive</option>
          <option value="reported_phishing" ${disposition === 'reported_phishing' ? 'selected' : ''}>Reported phishing</option>
        </select>
      </label>
      <label>Note
        <textarea name="note" maxlength="2000" rows="3" class="triage-input">${escapeHtml(note)}</textarea>
      </label>
      <div class="review-actions">
        <button type="submit" class="btn-primary btn-sm">Save review</button>
        <span class="review-form-msg" role="status"></span>
      </div>
      ${review ? `<p class="muted-text review-meta">Last updated ${escapeHtml(formatTime(review.updated_at))} (revision ${escapeHtml(review.revision)})</p>` : '<p class="muted-text review-meta">No review recorded yet.</p>'}
    </form>
  `;
    const form = target.querySelector('.review-form');
    form.addEventListener('submit', (event) => {
      event.preventDefault();
      void submitReview(finding, container, form);
    });
  }

  async function submitReview(finding, container, form) {
    const token = getToken();
    const msgEl = form.querySelector('.review-form-msg');
    if (!token) {
      if (msgEl) msgEl.textContent = 'Session expired. Sign in again.';
      return;
    }
    const fd = new FormData(form);
    const payload = {
      finding_id: finding.id,
      status: fd.get('status'),
      disposition: fd.get('disposition'),
      note: fd.get('note') || '',
      revision: Number(form.dataset.revision) || 1,
      request_uuid: crypto.randomUUID(),
    };
    if (msgEl) msgEl.textContent = 'Saving…';
    try {
      const resp = await fetch('/api/reviews', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
        body: JSON.stringify(payload),
      });
      const body = await resp.json().catch(() => ({}));
      if (resp.status === 409) {
        if (msgEl) msgEl.textContent = 'Someone else updated this review. Reloaded the latest state — please retry.';
        void loadReviewPanel(finding, container);
        return;
      }
      if (resp.status === 400 && body.error === 'disposition_required_for_resolved') {
        if (msgEl) msgEl.textContent = 'Choose a disposition before marking Resolved.';
        return;
      }
      if (resp.status === 401) {
        if (msgEl) msgEl.textContent = 'Session expired. Sign in again.';
        return;
      }
      if (!resp.ok) {
        if (msgEl) msgEl.textContent = 'Save failed.';
        return;
      }
      if (msgEl) msgEl.textContent = 'Saved.';
      form.dataset.revision = String(body.review.revision);
      const meta = form.querySelector('.review-meta');
      if (meta) meta.textContent = `Last updated ${formatTime(body.review.updated_at)} (revision ${body.review.revision})`;
      setTimeout(() => { if (msgEl && msgEl.textContent === 'Saved.') msgEl.textContent = ''; }, 2500);
    } catch {
      if (msgEl) msgEl.textContent = 'Save failed (network).';
    }
  }

  return { loadReviewPanel, reviewSectionElId };
}
