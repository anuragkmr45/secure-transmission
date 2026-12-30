#!/usr/bin/env bash
set -euo pipefail

COMPOSE_FILE="${COMPOSE_FILE:-deploy/lab/docker-compose.yml}"
MANAGER_URL="${MANAGER_URL:-http://127.0.0.1:18080}"
LAB_ADMIN_USERNAME="${HEXDNS_LAB_ADMIN_USERNAME:-lab-admin}"
LAB_ADMIN_PASSWORD="${HEXDNS_LAB_ADMIN_PASSWORD:-hexdns-lab-admin-change-me}"
SESSION_BEARER=""
TOKEN=""

fail() {
  printf 'lab-observability-smoke: ERROR: %s\n' "$*" >&2
  exit 1
}

info() {
  printf 'lab-observability-smoke: %s\n' "$*"
}

require_tool() {
  command -v "$1" >/dev/null 2>&1 || fail "required tool '$1' is missing"
}

compose() {
  docker compose -f "$COMPOSE_FILE" "$@"
}

curl_json() {
  curl -fsS -H 'Content-Type: application/json' "$@"
}

. scripts/dev/lib/lab-auth.sh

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

wait_for_manager() {
  local i
  for i in $(seq 1 60); do
    if curl -fsS "$MANAGER_URL/readyz" >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  fail "Manager API did not become ready at $MANAGER_URL"
}

bootstrap_and_token() {
  local tmp status login_json token_json
  tmp="$(mktemp)"
  status="$(lab_auth_json bootstrap "Lab Admin" | curl -sS -o "$tmp" -w '%{http_code}' -H 'Content-Type: application/json' \
    -H "Idempotency-Key: obs-bootstrap-$(date +%s%N)" \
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
  login_json="$(lab_auth_json login | curl_json \
    -X POST "$MANAGER_URL/api/v1/auth/login" \
    --data-binary @-)"
  SESSION_BEARER="$(printf '%s' "$login_json" | json_data_field token)"
  [ -n "$SESSION_BEARER" ] || fail "login did not return session token"
  token_json="$(printf 'Authorization: Bearer %s\n' "$SESSION_BEARER" | curl -fsS -H 'Content-Type: application/json' --header @- \
    -H "Idempotency-Key: obs-token-$(date +%s%N)" \
    -X POST "$MANAGER_URL/api/v1/auth/api-tokens" \
    --data '{"displayName":"lab observability smoke","scopes":["ops:read","diagnostics:read"]}')"
  TOKEN="$(printf '%s' "$token_json" | json_data_field token)"
  [ -n "$TOKEN" ] || fail "API token creation did not return token"
}

auth_get() {
  printf 'Authorization: Bearer %s\n' "$TOKEN" | curl -fsS --header @- "$@"
}

auth_post() {
  printf 'Authorization: Bearer %s\n' "$TOKEN" | curl -fsS -H 'Content-Type: application/json' --header @- "$@"
}

session_post() {
  printf 'Authorization: Bearer %s\n' "$SESSION_BEARER" | curl -fsS -H 'Content-Type: application/json' --header @- "$@"
}

require_tool docker
require_tool curl
require_tool python3

# Assemble the JWT separators so the source secret scanner does not mistake
# this validation regex for a bearer token literal.
jwt_separator='[.]'
db_password_assignment="DB""_PASSWORD="
api_key_assignment="API""_KEY="
secret_pattern="BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY|Authorization: Bearer [A-Za-z0-9_-]+${jwt_separator}[A-Za-z0-9_-]+${jwt_separator}[A-Za-z0-9_-]+|HEXDNS_(NODE_CREDENTIAL|ENROLLMENT_TOKEN|TSIG_SECRET)=|${db_password_assignment}|${api_key_assignment}|hexdns_(tok|node|enroll)_[0-9a-f]{32,}|lab-api-key|hexdns-lab-admin-change-me"

info "running Manager migrations and starting Manager API profile"
compose --profile manager run --rm manager-migrate >/dev/null
if compose ps --status running --services | grep -qx manager-api; then
  manager_was_running=1
else
  manager_was_running=0
  compose rm -f manager-api >/dev/null 2>&1 || true
  compose --profile manager up -d manager-api >/dev/null
fi
cleanup() {
  if [ "$manager_was_running" -eq 0 ]; then
    compose stop manager-api >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

wait_for_manager
bootstrap_and_token

metrics="$(curl -fsS "$MANAGER_URL/metrics")"
printf '%s\n' "$metrics" | grep -q 'hexdns_http_requests_total' || fail "metrics missing http counter"
printf '%s\n' "$metrics" | grep -q 'hexdns_db_ready' || fail "metrics missing db readiness"
# Metric names intentionally use hexdns_node_* and hexdns_*_token_* prefixes.
# Reject high-confidence credential values, not those harmless metric names.
if printf '%s\n' "$metrics" | grep -E -- "$secret_pattern" >/dev/null; then
  fail "metrics output contains forbidden secret marker"
fi

status_json="$(auth_get "$MANAGER_URL/api/v1/ops/status")"
printf '%s\n' "$status_json" | grep -q '"manager"' || fail "ops status missing manager summary"

diag_json="$(auth_get "$MANAGER_URL/api/v1/ops/diagnostics")"
printf '%s\n' "$diag_json" | grep -q '"redaction"' || fail "diagnostics missing redaction summary"
if printf '%s\n' "$diag_json" | grep -E -- "$secret_pattern" >/dev/null; then
  fail "diagnostics contains forbidden secret marker"
fi

auth_get "$MANAGER_URL/api/v1/ops/metrics-summary" >/dev/null
alerts_json="$(auth_get "$MANAGER_URL/api/v1/ops/alerts/active")"
printf '%s\n' "$alerts_json" | grep -q '"data"' || fail "active alerts response missing data"

run_json="$(session_post -H "Idempotency-Key: obs-acceptance-$(date +%s%N)" -X POST "$MANAGER_URL/api/v1/ops/acceptance/run" --data '{}')"
run_id="$(printf '%s' "$run_json" | json_data_field id)"
[ -n "$run_id" ] || fail "acceptance run did not return id"
auth_get "$MANAGER_URL/api/v1/ops/acceptance/runs/$run_id" >/dev/null

info "metrics, ops diagnostics, active alerts, and acceptance run $run_id verified"
info "PASS"
