import { isIP } from "node:net";
import { normaliseName, registrableDomain } from "../lib/domain/registrable.js";

const RDAP_BASE = "https://rdap.org/domain/";
const RDAP_TIMEOUT_MS = 8000;
const EVENT_KINDS = new Map([
  ["registration", "registration"],
  ["last changed", "last_changed"],
  ["expiration", "expiration"],
  ["transfer", "transfer"],
]);

function setError(response, status, error, message, retryAfter = null) {
  response.setHeader("Cache-Control", "private, no-store");
  if (retryAfter) response.setHeader("Retry-After", String(retryAfter));
  response.status(status).json({ error, message });
}

function requestedDomain(query) {
  const raw = query?.domain;
  if (typeof raw !== "string" || raw.length === 0 || raw.length > 253) return null;
  const normalised = normaliseName(raw);
  if (!normalised || normalised.wildcard || isIP(normalised.name)) return null;
  const registrable = registrableDomain(normalised.name);
  return registrable === normalised.name ? registrable : null;
}

function isoDate(value) {
  if (typeof value !== "string" || Number.isNaN(Date.parse(value))) return null;
  return new Date(value).toISOString();
}

function text(value, limit) {
  return typeof value === "string" && value.length > 0 && value.length <= limit ? value : null;
}

function registrarName(entities) {
  if (!Array.isArray(entities)) return null;
  const entity = entities.find((item) => Array.isArray(item?.roles) && item.roles.includes("registrar"));
  const values = entity?.vcardArray?.[1];
  if (!Array.isArray(values)) return null;
  for (const field of values) {
    if (!Array.isArray(field) || !["fn", "org"].includes(field[0])) continue;
    const value = Array.isArray(field[3]) ? field[3][0] : field[3];
    const result = text(value, 160);
    if (result) return result;
  }
  return null;
}

function publicHistory(domain, record) {
  const seen = new Set();
  const events = (Array.isArray(record?.events) ? record.events : [])
    .map((event) => {
      const kind = EVENT_KINDS.get(String(event?.eventAction || "").toLowerCase());
      const at = isoDate(event?.eventDate);
      return kind && at ? { kind, at } : null;
    })
    .filter((event) => event && !seen.has(`${event.kind}:${event.at}`) && seen.add(`${event.kind}:${event.at}`))
    .sort((a, b) => a.at.localeCompare(b.at));

  return {
    domain,
    source: "rdap.org",
    events,
    registrar: registrarName(record?.entities),
    status: (Array.isArray(record?.status) ? record.status : [])
      .map((value) => text(value, 80))
      .filter(Boolean)
      .slice(0, 10),
    fetched_at: new Date().toISOString(),
  };
}

export default async function handler(request, response) {
  if (request.method !== "GET") {
    response.setHeader("Allow", "GET");
    setError(response, 405, "method_not_allowed", "Only GET is supported.");
    return;
  }

  const domain = requestedDomain(request.query);
  if (!domain) {
    setError(response, 400, "invalid_domain", "Provide one valid registrable domain.");
    return;
  }

  let upstream;
  try {
    upstream = await fetch(`${RDAP_BASE}${encodeURIComponent(domain)}`, {
      headers: { Accept: "application/rdap+json, application/json", "User-Agent": "sgcertwatch/0.1 (public-registry-lookup)" }, // rdap.org 403s the Node default UA; descriptive UA required (probed 2026-12-28)
      signal: AbortSignal.timeout(RDAP_TIMEOUT_MS),
    });
  } catch {
    setError(response, 502, "rdap_unavailable", "Public registry details are unavailable.");
    return;
  }

  if (upstream.status === 404) {
    response.setHeader("Cache-Control", "public, s-maxage=300, stale-while-revalidate=3600");
    response.status(404).json({ error: "rdap_not_found", message: "No public registry record was returned.", domain });
    return;
  }
  if (upstream.status === 429) {
    setError(response, 429, "rdap_rate_limited", "The public registry is temporarily limiting lookups.", 60);
    return;
  }
  if (!upstream.ok) {
    setError(response, 502, "rdap_unavailable", "Public registry details are unavailable.");
    return;
  }

  try {
    const result = publicHistory(domain, await upstream.json());
    response.setHeader("Cache-Control", "public, s-maxage=3600, stale-while-revalidate=86400");
    response.status(200).json(result);
  } catch {
    setError(response, 502, "rdap_unavailable", "Public registry details are unavailable.");
  }
}
