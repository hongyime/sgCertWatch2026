const LABELS = {
  registration: "Registration date",
  last_changed: "Last registry change",
  expiration: "Expiration date",
  transfer: "Transfer date",
};

export function renderRegistryLoading() {
  return '<p class="muted-text">Looking up public registry details…</p>';
}

export function renderRegistryFailure(status) {
  if (status === 404) return '<p class="muted-text">No public registry record was returned.</p>';
  if (status === 429) return '<p class="muted-text">The public registry is temporarily limiting lookups.</p>';
  return '<p class="muted-text">Registry details are unavailable; certificate and CT evidence remain available.</p>';
}

export function renderRegistryHistory(history, escapeHtml, formatTime) {
  const events = Array.isArray(history?.events) ? history.events : [];
  const items = events
    .filter((event) => LABELS[event?.kind] && typeof event.at === "string" && !Number.isNaN(Date.parse(event.at)))
    .map((event) => `<li class="timeline-event timeline-registry">
      <span class="timeline-ts"><time datetime="${escapeHtml(event.at)}">${escapeHtml(formatTime(event.at))}</time></span>
      <span class="timeline-label">${LABELS[event.kind]}</span>
    </li>`)
    .join("");
  const registrar = typeof history?.registrar === "string" && history.registrar
    ? `<p><strong>Registrar:</strong> ${escapeHtml(history.registrar)}</p>`
    : "";
  const statuses = Array.isArray(history?.status) && history.status.length
    ? `<p><strong>Registry status:</strong> ${escapeHtml(history.status.join(", "))}</p>`
    : "";

  return `<p class="muted-text">Public registry evidence; coverage may be incomplete.</p>
${items ? `<ol class="timeline-list">${items}</ol>` : '<p class="muted-text">The public registry returned no dated events.</p>'}
${registrar}${statuses}`;
}
