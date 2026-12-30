#!/usr/bin/env bash
set -euo pipefail

COMPOSE_FILE="${COMPOSE_FILE:-deploy/lab/docker-compose.yml}"
MANAGER_URL="${MANAGER_URL:-http://127.0.0.1:18080}"
LAB_ADMIN_USERNAME="${HEXDNS_LAB_ADMIN_USERNAME:-lab-admin}"
LAB_ADMIN_PASSWORD="${HEXDNS_LAB_ADMIN_PASSWORD:-hexdns-lab-admin-change-me}"
SESSION_BEARER=""

fail() { printf 'compliance-smoke: ERROR: %s\n' "$*" >&2; exit 1; }
compose() { docker compose -f "$COMPOSE_FILE" "$@"; }
curl_json() { curl -fsS -H 'Content-Type: application/json' "$@"; }
. scripts/dev/lib/lab-auth.sh
json_data_field() { python3 -c 'import json,sys; data=json.load(sys.stdin).get("data") or {}; print(data.get(sys.argv[1], ""))' "$1"; }
json_error_code() { python3 -c 'import json,sys; errors=(json.load(sys.stdin).get("errors") or []); print(errors[0].get("code","") if errors else "")' 2>/dev/null || true; }

wait_for_manager() {
  for _ in $(seq 1 60); do
    curl -fsS "$MANAGER_URL/readyz" >/dev/null 2>&1 && return 0
    sleep 1
  done
  fail "Manager API did not become ready"
}

login() {
  local tmp status login_json
  tmp="$(mktemp)"
  status="$(lab_auth_json bootstrap "Lab Admin" | curl -sS -o "$tmp" -w '%{http_code}' -H 'Content-Type: application/json' \
    -H "Idempotency-Key: compliance-bootstrap-$(date +%s%N)" \
    -X POST "$MANAGER_URL/api/v1/auth/bootstrap" \
    --data-binary @-)"
  if [ "$status" != "201" ] && { [ "$status" != "409" ] || [ "$(cat "$tmp" | json_error_code)" != "BOOTSTRAP_DISABLED" ]; }; then
    cat "$tmp" >&2
    rm -f "$tmp"
    fail "bootstrap failed with HTTP $status"
  fi
  rm -f "$tmp"
  login_json="$(lab_auth_json login | curl_json -X POST "$MANAGER_URL/api/v1/auth/login" --data-binary @-)"
  SESSION_BEARER="$(printf '%s' "$login_json" | json_data_field token)"
  [ -n "$SESSION_BEARER" ] || fail "login did not return token"
}

command -v docker >/dev/null 2>&1 || fail "docker is missing"
command -v curl >/dev/null 2>&1 || fail "curl is missing"
command -v python3 >/dev/null 2>&1 || fail "python3 is missing"

compose --profile manager run --rm manager-migrate >/dev/null
compose rm -f -s manager-api >/dev/null 2>&1 || true
compose --profile manager up -d manager-api >/dev/null
wait_for_manager
login

summary_json="$(curl_json_bearer "$SESSION_BEARER" "$MANAGER_URL/api/v1/security/compliance/summary")"
printf '%s' "$summary_json" | grep -q '"passwordPolicy"' || fail "compliance summary missing passwordPolicy"
printf '%s' "$summary_json" | grep -q '"auditIntegrity"' || fail "compliance summary missing auditIntegrity"
printf '%s' "$summary_json" | grep -q "$LAB_ADMIN_PASSWORD" && fail "compliance summary leaked lab password"

report_json="$(curl_json_bearer "$SESSION_BEARER" \
  -X POST "$MANAGER_URL/api/v1/security/compliance/report" \
  -H "Idempotency-Key: compliance-report-$(date +%s%N)" \
  --data '{}')"
printf '%s' "$report_json" | grep -q '"backupEncryption"' || fail "compliance report missing backupEncryption"
printf '%s' "$report_json" | grep -q "$LAB_ADMIN_PASSWORD" && fail "compliance report leaked lab password"

printf 'compliance-smoke: PASS\n'
