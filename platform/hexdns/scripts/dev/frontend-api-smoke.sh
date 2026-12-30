#!/usr/bin/env bash
set -euo pipefail

MANAGER_URL="${MANAGER_URL:-${VITE_HEXDNS_API_BASE_URL:-http://127.0.0.1:18080}}"
FRONTEND_DIR="${FRONTEND_DIR:-hexdns-console}"
TOKEN="${HEXDNS_SMOKE_TOKEN:-}"
AUTH_REQUIRED="${HEXDNS_FRONTEND_API_SMOKE_AUTH_REQUIRED:-true}"

fail() {
  printf 'frontend-api-smoke: ERROR: %s\n' "$*" >&2
  exit 1
}

info() {
  printf 'frontend-api-smoke: %s\n' "$*"
}

require_tool() {
  command -v "$1" >/dev/null 2>&1 || fail "required tool '$1' is missing"
}

curl_json() {
  curl -fsS -H 'Accept: application/json' "$@"
}

curl_bearer() {
  local token="$1"
  shift
  printf 'Authorization: Bearer %s\n' "$token" | curl -fsS -H 'Accept: application/json' --header @- "$@"
}

require_tool curl
require_tool npm

info "checking Manager health at $MANAGER_URL"
curl -fsS "$MANAGER_URL/healthz" >/dev/null
curl_json "$MANAGER_URL/api/v1/version" >/dev/null

if [ -n "$TOKEN" ]; then
  info "checking authenticated frontend contract endpoints"
  for path in \
    /api/v1/auth/me \
    /api/v1/ops/status \
    /api/v1/zones \
    /api/v1/records/search \
    /api/v1/change-requests \
    /api/v1/nodes \
    /api/v1/topology \
    /api/v1/security/compliance/summary \
    /api/v1/audit/integrity/status \
    /api/v1/backups \
    /api/v1/support-bundles \
    /api/v1/secure-dns/status; do
    curl_bearer "$TOKEN" "$MANAGER_URL$path" >/dev/null
  done
else
  if [ "$AUTH_REQUIRED" = true ]; then
    fail "HEXDNS_SMOKE_TOKEN is required for authenticated endpoint checks; set HEXDNS_FRONTEND_API_SMOKE_AUTH_REQUIRED=false only for explicit non-gating build checks"
  fi
  info "SKIP authenticated endpoint checks: HEXDNS_SMOKE_TOKEN not set and HEXDNS_FRONTEND_API_SMOKE_AUTH_REQUIRED=false"
fi

info "building frontend in API mode"
(
  cd "$FRONTEND_DIR"
  # API-mode browser requests are same-origin and are served by the console
  # BFF. The Manager URL remains a server-side deployment setting.
  VITE_HEXDNS_API_MODE=api \
  VITE_HEXDNS_API_BASE_URL=/ \
  VITE_HEXDNS_USE_MOCKS=false \
  npm run build
)

if [ -n "$TOKEN" ]; then
  info "PASS authenticated frontend API smoke completed"
else
  info "SKIP authenticated frontend API smoke; unauthenticated build check completed"
fi
