#!/usr/bin/env bash
set -euo pipefail

COMPOSE_FILE="${COMPOSE_FILE:-deploy/lab/docker-compose.yml}"
MANAGER_URL="${MANAGER_URL:-http://127.0.0.1:18080}"
LAB_ADMIN_USERNAME="${HEXDNS_LAB_ADMIN_USERNAME:-lab-admin}"
LAB_ADMIN_PASSWORD="${HEXDNS_LAB_ADMIN_PASSWORD:-hexdns-lab-admin-change-me}"
RUN_EPOCH="$(date +%s)"
PROJECT_NAME="hexdns_security_${RUN_EPOCH}_$$"
SESSION_BEARER=""
RESOURCES_STARTED=0

fail() { printf 'security-hardening-smoke: ERROR: %s\n' "$*" >&2; exit 1; }
info() { printf 'security-hardening-smoke: %s\n' "$*"; }
require_tool() { command -v "$1" >/dev/null 2>&1 || fail "required tool '$1' is missing"; }
compose() { docker compose --project-name "$PROJECT_NAME" -f "$COMPOSE_FILE" "$@"; }
curl_json() { curl -fsS -H 'Content-Type: application/json' "$@"; }
. scripts/dev/lib/lab-auth.sh
json_data_field() { python3 -c 'import json,sys; data=json.load(sys.stdin).get("data") or {}; print(data.get(sys.argv[1], ""))' "$1"; }
json_data_api_token_field() { python3 -c 'import json,sys; data=json.load(sys.stdin).get("data") or {}; token=data.get("apiToken") or {}; print(token.get(sys.argv[1], ""))' "$1"; }
json_error_code() { python3 -c 'import json,sys; errors=(json.load(sys.stdin).get("errors") or []); print(errors[0].get("code","") if errors else "")' 2>/dev/null || true; }

remove_project_resources() {
  local resource
  while IFS= read -r resource; do
    [ -n "$resource" ] && docker rm -f "$resource" >/dev/null 2>&1 || true
  done < <(docker ps -aq --filter "label=com.docker.compose.project=$PROJECT_NAME")
  while IFS= read -r resource; do
    [ -n "$resource" ] && docker volume rm "$resource" >/dev/null 2>&1 || true
  done < <(docker volume ls -q --filter "label=com.docker.compose.project=$PROJECT_NAME")
  while IFS= read -r resource; do
    [ -n "$resource" ] && docker network rm "$resource" >/dev/null 2>&1 || true
  done < <(docker network ls -q --filter "label=com.docker.compose.project=$PROJECT_NAME")
}

cleanup() {
  local status=$?
  trap - EXIT INT TERM
  if [ "$RESOURCES_STARTED" -eq 1 ]; then
    compose down --volumes --remove-orphans --timeout 20 >/dev/null 2>&1 || true
    remove_project_resources
    scripts/ci/verify-project-cleanup.sh "$PROJECT_NAME" >/dev/null 2>&1 || status=1
  fi
  exit "$status"
}
trap cleanup EXIT INT TERM

wait_for_manager() {
  for _ in $(seq 1 60); do
    curl -fsS "$MANAGER_URL/readyz" >/dev/null 2>&1 && return 0
    sleep 1
  done
  fail "Manager API did not become ready"
}

manager_bootstrap_login() {
  local tmp status login_json
  tmp="$(mktemp)"
  status="$(lab_auth_json bootstrap "Lab Admin" | curl -sS -o "$tmp" -w '%{http_code}' -H 'Content-Type: application/json' \
    -H "Idempotency-Key: security-bootstrap-$(date +%s%N)" \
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
  [ -n "$SESSION_BEARER" ] || fail "login did not return a bearer token"
}

require_tool docker
require_tool curl
require_tool python3

[ -z "${COMPOSE_PROJECT_NAME:-}" ] || fail "ambient COMPOSE_PROJECT_NAME is forbidden"

RESOURCES_STARTED=1
compose --profile manager run --rm manager-migrate >/dev/null
compose rm -f -s manager-api >/dev/null 2>&1 || true
compose --profile manager up -d manager-api >/dev/null
wait_for_manager
manager_bootstrap_login

policy_json="$(curl_json_bearer "$SESSION_BEARER" "$MANAGER_URL/api/v1/security/password-policy")"
printf '%s' "$policy_json" | grep -q '"minLength"' || fail "password policy missing minLength"

token_json="$(curl_json_bearer "$SESSION_BEARER" \
  -X POST "$MANAGER_URL/api/v1/auth/api-tokens" \
  -H "Idempotency-Key: security-token-create-$(date +%s%N)" \
  --data '{"displayName":"security smoke token","scopes":["zones:read"]}')"
token_id="$(printf '%s' "$token_json" | json_data_api_token_field id)"
[ -n "$token_id" ] || fail "API token create did not return id"
printf '%s' "$token_json" | grep -q '"tokenHash"' && fail "API token response exposed token hash"

rotate_json="$(curl_json_bearer "$SESSION_BEARER" \
  -X POST "$MANAGER_URL/api/v1/auth/api-tokens/$token_id/rotate" \
  -H "Idempotency-Key: security-token-rotate-$(date +%s%N)" \
  --data '{}')"
printf '%s' "$rotate_json" | grep -q '"tokenPrefix"' || fail "API token rotation did not return token metadata"
printf '%s' "$rotate_json" | grep -q '"tokenHash"' && fail "API token rotation exposed token hash"

sessions_json="$(curl_json_bearer "$SESSION_BEARER" "$MANAGER_URL/api/v1/security/sessions")"
printf '%s' "$sessions_json" | grep -q '"tokenHash"' && fail "session list exposed token hash"

break_json="$(curl_json_bearer "$SESSION_BEARER" "$MANAGER_URL/api/v1/security/break-glass/status")"
printf '%s' "$break_json" | grep -q '"enabled":false' || fail "break-glass should be disabled by default"

report_json="$(curl_json_bearer "$SESSION_BEARER" "$MANAGER_URL/api/v1/security/api-token-report")"
printf '%s' "$report_json" | grep -q '"total"' || fail "API token report missing total"

info "password policy, session listing, token rotation, and break-glass default verified"
printf 'security-hardening-smoke: PASS\n'
