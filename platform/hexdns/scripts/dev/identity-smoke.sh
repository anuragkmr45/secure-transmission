#!/usr/bin/env bash
set -euo pipefail

COMPOSE_FILE="${COMPOSE_FILE:-deploy/lab/docker-compose.yml}"
MANAGER_URL="${MANAGER_URL:-http://127.0.0.1:18080}"
LAB_ADMIN_USERNAME="${HEXDNS_LAB_ADMIN_USERNAME:-lab-admin}"
LAB_ADMIN_PASSWORD="${HEXDNS_LAB_ADMIN_PASSWORD:-hexdns-lab-admin-change-me}"
SESSION_BEARER=""

fail() { printf 'identity-smoke: ERROR: %s\n' "$*" >&2; exit 1; }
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
    -H "Idempotency-Key: identity-bootstrap-$(date +%s%N)" \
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

providers_json="$(curl_json_bearer "$SESSION_BEARER" "$MANAGER_URL/api/v1/security/identity/providers")"
printf '%s' "$providers_json" | grep -q '"type":"local"' || fail "local provider missing"
printf '%s' "$providers_json" | grep -q '"type":"ldap"' || fail "ldap provider placeholder missing"
printf '%s' "$providers_json" | grep -qi '"enabled":false' || fail "external providers should be disabled by default"

create_json="$(curl_json_bearer "$SESSION_BEARER" \
  -X POST "$MANAGER_URL/api/v1/security/identity/providers" \
  -H "Idempotency-Key: identity-provider-$(date +%s%N)" \
  --data '{"type":"ldap","name":"Corp LDAP","ldapUrl":"ldap://ldap.corp.internal","bindDn":"cn=hexdns,dc=corp,dc=internal","bindPassword":"do-not-print","groupMappings":[{"externalGroup":"dns-admins","role":"DNS Admin"}]}')"
printf '%s' "$create_json" | grep -q '"status":"disabled"' || fail "LDAP provider should remain disabled when LDAP flag is false"
printf '%s' "$create_json" | grep -q 'do-not-print' && fail "identity provider response leaked bind password"

validate_json="$(curl_json_bearer "$SESSION_BEARER" \
  -X POST "$MANAGER_URL/api/v1/security/identity/group-mapping/validate" \
  --data '{"mappings":[{"externalGroup":"dns-admins","role":"DNS Admin"}]}')"
printf '%s' "$validate_json" | grep -q '"valid":true' || fail "group mapping validation failed"

compliance_json="$(curl_json_bearer "$SESSION_BEARER" "$MANAGER_URL/api/v1/security/compliance/summary")"
printf '%s' "$compliance_json" | grep -q '"activeProvider":"local"' || fail "compliance summary missing local identity provider"
printf '%s' "$compliance_json" | grep -q '"mfa"' || fail "compliance summary missing MFA policy"

printf 'identity-smoke: PASS\n'
