#!/usr/bin/env bash
# Scripted scheduler deploy (T4): tests -> dry-run -> deploy -> /status smoke.
# Requires wrangler auth. Secrets (GITHUB_TOKEN, STATUS_TOKEN) stay in
# Cloudflare, never in this script. Set WORKER_URL to smoke the deployment.
set -euo pipefail
cd "$(dirname "$0")/.."

node --test scheduler/tests/*.test.mjs
wrangler deploy --dry-run --config scheduler/wrangler.jsonc
wrangler deploy --config scheduler/wrangler.jsonc

if [[ -n "${WORKER_URL:-}" ]]; then
  unauth_code=$(curl -s -o /dev/null -w '%{http_code}' "$WORKER_URL/status" || true)
  echo "smoke unauthenticated /status: $unauth_code (expected 401)"
  [[ "$unauth_code" == "401" ]]
  if [[ -n "${STATUS_TOKEN:-}" ]]; then
    auth_code=$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $STATUS_TOKEN" "$WORKER_URL/status" || true)
    echo "smoke authenticated /status: $auth_code (expected 200)"
    [[ "$auth_code" == "200" ]]
  fi
else
  echo "smoke skipped: set WORKER_URL (and STATUS_TOKEN) to verify /status"
fi
echo "scheduler deploy complete"
