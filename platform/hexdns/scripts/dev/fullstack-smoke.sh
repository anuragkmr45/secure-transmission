#!/usr/bin/env bash
set -euo pipefail

COMPOSE_FILE="${COMPOSE_FILE:-deploy/lab/docker-compose.yml}"
MANAGER_URL="${MANAGER_URL:-http://127.0.0.1:18080}"
LAB_ADMIN_USERNAME="${HEXDNS_LAB_ADMIN_USERNAME:-lab-admin}"
LAB_ADMIN_PASSWORD="${HEXDNS_LAB_ADMIN_PASSWORD:-hexdns-lab-admin-change-me}"

fail() {
  printf 'fullstack-smoke: ERROR: %s\n' "$*" >&2
  exit 1
}

info() {
  printf 'fullstack-smoke: %s\n' "$*"
}

require_tool() {
  command -v "$1" >/dev/null 2>&1 || fail "required tool '$1' is missing"
}

compose() {
  docker compose -f "$COMPOSE_FILE" --profile manager "$@"
}

json_data_field() {
  local field="$1"
  python3 -c 'import json,sys; data=json.load(sys.stdin).get("data") or {}; print(data.get(sys.argv[1], ""))' "$field"
}

json_error_code() {
  python3 -c 'import json,sys
try:
    errors=json.load(sys.stdin).get("errors") or []
    print(errors[0].get("code","") if errors else "")
except Exception:
    print("")'
}

curl_json() {
  curl -fsS -H 'Content-Type: application/json' "$@"
}

. scripts/dev/lib/lab-auth.sh

curl_bearer() {
  local token="$1"
  shift
  printf 'Authorization: Bearer %s\n' "$token" | curl -fsS -H 'Content-Type: application/json' --header @- "$@"
}

wait_for_manager() {
  local i
  for i in $(seq 1 60); do
    curl -fsS "$MANAGER_URL/readyz" >/dev/null 2>&1 && return 0
    sleep 1
  done
  fail "Manager API did not become ready at $MANAGER_URL"
}

bootstrap_and_login() {
  local tmp status login_json token
  tmp="$(mktemp)"
  status="$(lab_auth_json bootstrap "Lab Admin" | curl -sS -o "$tmp" -w '%{http_code}' -H 'Content-Type: application/json' \
    -H "Idempotency-Key: fullstack-bootstrap-$(date +%s%N)" \
    -X POST "$MANAGER_URL/api/v1/auth/bootstrap" \
    --data-binary @-)"
  if [ "$status" != "201" ]; then
    if [ "$status" != "409" ] || [ "$(cat "$tmp" | json_error_code)" != "BOOTSTRAP_DISABLED" ]; then
      cat "$tmp" >&2
      rm -f "$tmp"
      fail "bootstrap failed with HTTP $status"
    fi
  fi
  rm -f "$tmp"
  login_json="$(lab_auth_json login | curl_json -X POST "$MANAGER_URL/api/v1/auth/login" --data-binary @-)"
  token="$(printf '%s' "$login_json" | json_data_field token)"
  [ -n "$token" ] || fail "login did not return token"
  printf '%s\n' "$token"
}

require_tool docker
require_tool curl
require_tool python3
require_tool npm

info "starting lab"
compose up -d >/dev/null
wait_for_manager

TOKEN="$(bootstrap_and_login)"
info "checking frontend data endpoints"
for path in \
  /api/v1/auth/me \
  /api/v1/ops/status \
  /api/v1/zones \
  /api/v1/records/search \
  /api/v1/nodes \
  /api/v1/topology \
  /api/v1/change-requests; do
  curl_bearer "$TOKEN" "$MANAGER_URL$path" >/dev/null
done

info "building frontend in API mode"
(
  cd hexdns-console
  # API-mode browser requests are same-origin and are served by the console
  # BFF. The Manager URL remains a server-side deployment setting.
  VITE_HEXDNS_API_MODE=api \
  VITE_HEXDNS_API_BASE_URL=/ \
  VITE_HEXDNS_USE_MOCKS=false \
  npm run build
)

info "PASS"
