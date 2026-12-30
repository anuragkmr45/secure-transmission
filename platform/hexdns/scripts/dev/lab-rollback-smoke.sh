#!/usr/bin/env bash
set -euo pipefail

COMPOSE_FILE="${COMPOSE_FILE:-deploy/lab/docker-compose.yml}"
DNSDIST_PORT="${DNSDIST_PORT:-5302}"
PDNS_PORT="${PDNS_PORT:-5300}"
MANAGER_URL="${MANAGER_URL:-http://127.0.0.1:18080}"
ZONE_NAME="${ZONE_NAME:-corp.internal}"
ZONE_BASE="${ZONE_NAME%.}"
ZONE_FQDN="$ZONE_BASE."
ROLLBACK_RECORD="${ROLLBACK_RECORD:-slice7-rollback-$(date +%s)}"
ROLLBACK_FQDN="$ROLLBACK_RECORD.$ZONE_FQDN"
ROLLBACK_IP="${ROLLBACK_IP:-10.20.4.101}"
LAB_ADMIN_USERNAME="${HEXDNS_LAB_ADMIN_USERNAME:-lab-admin}"
LAB_ADMIN_PASSWORD="${HEXDNS_LAB_ADMIN_PASSWORD:-hexdns-lab-admin-change-me}"
SESSION_BEARER=""
REQUESTER_BEARER=""
APPROVER_BEARER=""

fail() {
  printf 'lab-rollback-smoke: ERROR: %s\n' "$*" >&2
  exit 1
}

info() {
  printf 'lab-rollback-smoke: %s\n' "$*"
}

require_tool() {
  if ! command -v "$1" >/dev/null 2>&1; then
    fail "required tool '$1' is missing. Install it locally before running this smoke test."
  fi
}

compose() {
  docker compose -f "$COMPOSE_FILE" "$@"
}

require_running() {
  local service="$1"
  if ! compose ps --status running --services | grep -qx "$service"; then
    fail "Compose service '$service' is not running. Run 'make lab-up' first and inspect 'make lab-logs' on failure."
  fi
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

json_find_zone_id() {
  local zone="$1"
  python3 -c 'import json,sys
zone=sys.argv[1].rstrip(".")
for item in json.load(sys.stdin).get("data") or []:
    if str(item.get("name","")).rstrip(".") == zone:
        print(item.get("id",""))
        break' "$zone"
}

json_has_zone_name() {
  local zone="$1"
  python3 -c 'import json,sys
zone=sys.argv[1].rstrip(".")
for item in json.load(sys.stdin).get("data") or []:
    if str(item.get("name","")).rstrip(".") == zone:
        print("true")
        break
else:
    print("false")' "$zone"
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

manager_bootstrap_login_and_token() {
  local bootstrap_tmp bootstrap_status login_json token_json
  bootstrap_tmp="$(mktemp)"
  bootstrap_status="$(lab_auth_json bootstrap "Lab Admin" | curl -sS -o "$bootstrap_tmp" -w '%{http_code}' -H 'Content-Type: application/json' \
    -H "Idempotency-Key: lab-rollback-bootstrap-$(date +%s%N)" \
    -X POST "$MANAGER_URL/api/v1/auth/bootstrap" \
    --data-binary @-)"
  if [ "$bootstrap_status" != "201" ]; then
    if [ "$bootstrap_status" != "409" ] || [ "$(cat "$bootstrap_tmp" | json_error_code)" != "BOOTSTRAP_DISABLED" ]; then
      printf 'Bootstrap response:\n%s\n' "$(cat "$bootstrap_tmp")" >&2
      rm -f "$bootstrap_tmp"
      fail "Manager bootstrap failed with HTTP $bootstrap_status"
    fi
  fi
  rm -f "$bootstrap_tmp"

  login_json="$(lab_auth_json login | curl_json \
    -X POST "$MANAGER_URL/api/v1/auth/login" \
    --data-binary @-)"
  SESSION_BEARER="$(printf '%s' "$login_json" | json_data_field token)"
  if [ -z "$SESSION_BEARER" ]; then
    fail "Manager login did not return a bearer token. If this lab DB already has a different admin password, set HEXDNS_LAB_ADMIN_PASSWORD."
  fi

  token_json="$(curl_json_bearer "$SESSION_BEARER" \
    -X POST "$MANAGER_URL/api/v1/auth/api-tokens" \
    -H "Idempotency-Key: lab-rollback-api-token-$(date +%s%N)" \
    --data '{"displayName":"lab rollback smoke","scopes":["zones:read","zones:write","records:read","records:write","requests:read","requests:write","approvals:approve","dns:apply","dns:export"]}')"
  REQUESTER_BEARER="$(printf '%s' "$token_json" | json_data_field token)"
  if [ -z "$REQUESTER_BEARER" ]; then
    fail "Manager API token creation did not return a bearer token"
  fi
}

manager_lab_approver_token() {
  local token_parts raw_token token_hash token_prefix sql
  token_parts="$(python3 -c 'import hashlib,secrets; raw="hexdns_tok_"+secrets.token_hex(32); print(raw, hashlib.sha256(raw.encode()).hexdigest(), "hexdns_tok_"+raw.split("_")[-1][:10])')"
  raw_token="$(printf '%s' "$token_parts" | awk '{print $1}')"
  token_hash="$(printf '%s' "$token_parts" | awk '{print $2}')"
  token_prefix="$(printf '%s' "$token_parts" | awk '{print $3}')"
  sql="WITH u AS (
      INSERT INTO users (username, display_name, status)
      VALUES ('lab-rollback-approver', 'Lab Rollback Approver', 'active')
      ON CONFLICT (username) DO UPDATE SET display_name = EXCLUDED.display_name
      RETURNING id
    ), r AS (
      SELECT id FROM roles WHERE name = 'DNS Admin'
    ), ur AS (
      INSERT INTO user_roles (user_id, role_id)
      SELECT u.id, r.id FROM u, r
      ON CONFLICT DO NOTHING
    )
    INSERT INTO api_tokens (token_hash, token_prefix, display_name, owner_user_id, scopes)
    SELECT '$token_hash', '$token_prefix', 'lab rollback approver token', u.id,
      ARRAY['requests:read','requests:write','approvals:approve','dns:apply','dns:export','zones:read','records:read']::text[]
    FROM u
    ON CONFLICT (token_hash) DO NOTHING;"
  compose exec -T manager-db psql -U hexdns -d hexdns_manager -v ON_ERROR_STOP=1 -qAt -c "$sql" >/dev/null
  APPROVER_BEARER="$raw_token"
}

ensure_manager_zone() {
  local zones_json zone_id create_json
  zones_json="$(curl_json_bearer "$REQUESTER_BEARER" "$MANAGER_URL/api/v1/zones")"
  zone_id="$(printf '%s' "$zones_json" | json_find_zone_id "$ZONE_BASE")"
  if [ -n "$zone_id" ]; then
    printf '%s' "$zone_id"
    return 0
  fi

  create_json="$(curl_json_bearer "$REQUESTER_BEARER" \
    -X POST "$MANAGER_URL/api/v1/zones" \
    -H "Idempotency-Key: lab-rollback-zone-$(date +%s%N)" \
    --data "$(python3 - "$ZONE_BASE" <<'PY'
import json
import sys

print(json.dumps({
    "name": sys.argv[1],
    "type": "primary",
    "defaultTtl": 300,
    "owner": "lab-rollback",
}))
PY
)")"
  printf '%s' "$create_json" | json_data_field id
}

create_change_request() {
  local zone_id="$1"
  local body response
  body="$(cat <<JSON
{"title":"Add $ROLLBACK_FQDN A","description":"Slice 7 rollback smoke","reason":"lab rollback proof","zoneId":"$zone_id","items":[{"operation":"upsert_record","zoneId":"$zone_id","record":{"name":"$ROLLBACK_RECORD","type":"A","ttl":60,"value":"$ROLLBACK_IP","owner":"lab-rollback"}}]}
JSON
)"
  response="$(curl_json_bearer "$REQUESTER_BEARER" \
    -X POST "$MANAGER_URL/api/v1/change-requests" \
    -H "Idempotency-Key: lab-rollback-create-$(date +%s%N)" \
    --data "$body")"
  printf '%s' "$response" | json_data_field id
}

change_action() {
  local bearer="$1"
  local method_path="$2"
  local idem="$3"
  shift 3
  curl_json_bearer "$bearer" \
    -X POST "$MANAGER_URL$method_path" \
    -H "Idempotency-Key: $idem" \
    "$@"
}

apply_dns_action() {
  local payload="$1"
  curl_json_bearer "$REQUESTER_BEARER" \
    -X POST "$MANAGER_URL/api/v1/dns/apply" \
    -H "Idempotency-Key: lab-rollback-apply-$(date +%s%N)" \
    --data "$payload" >/dev/null
}

ensure_provider_zone() {
  local zone_id="$1"
  local provider_zones provider_has_zone
  provider_zones="$(curl_json_bearer "$REQUESTER_BEARER" "$MANAGER_URL/api/v1/dns/provider/zones")"
  provider_has_zone="$(printf '%s' "$provider_zones" | json_has_zone_name "$ZONE_BASE")"
  if [ "$provider_has_zone" = "true" ]; then
    return 0
  fi
  apply_dns_action "{\"operation\":\"create_zone\",\"zoneId\":\"$zone_id\",\"reason\":\"Slice 7 rollback smoke publish zone\"}"
}

dig_short_at() {
  local port="$1"
  local name="$2"
  local record_type="$3"
  dig @"127.0.0.1" -p "$port" "$name" "$record_type" +time=2 +tries=1 +short
}

expect_present() {
  local label="$1"
  local port="$2"
  local name="$3"
  local expected="$4"
  local output
  output="$(dig_short_at "$port" "$name" A)"
  if ! printf '%s\n' "$output" | grep -Fxq "$expected"; then
    printf 'Command output for %s:\n%s\n' "$label" "$output" >&2
    fail "$label did not return expected '$expected'"
  fi
  printf '%s\n%s\n' "$label" "$output"
}

expect_absent_direct_pdns() {
  local name="$1"
  local output
  output="$(dig_short_at "$PDNS_PORT" "$name" A || true)"
  if printf '%s\n' "$output" | grep -Fxq "$ROLLBACK_IP"; then
    printf 'Command output for direct PowerDNS deletion proof:\n%s\n' "$output" >&2
    fail "direct PowerDNS still returns rollback record after rollback"
  fi
  printf 'direct PowerDNS deletion proof\n%s\n' "$output"
}

ensure_external_blocked() {
  local output
  output="$(dig @"127.0.0.1" -p "$DNSDIST_PORT" example.com A +time=2 +tries=1 +comments +answer || true)"
  if printf '%s\n' "$output" | awk '$1 ~ /^example\.com\.$/ && $4 == "A" { found = 1 } END { exit found ? 0 : 1 }'; then
    printf 'Command output for external recursion check:\n%s\n' "$output" >&2
    fail "dnsdist/Unbound returned public A records for example.com"
  fi
  if ! printf '%s\n' "$output" | grep -Eq 'status: (REFUSED|SERVFAIL|NXDOMAIN)'; then
    printf 'Command output for external recursion check:\n%s\n' "$output" >&2
    fail "example.com was not publicly resolved, but the DNS status was not an expected blocked/refused status"
  fi
  printf 'external recursion blocked\n%s\n' "$output"
}

require_tool docker
require_tool dig
require_tool curl
require_tool python3

for service in manager-db pdns-db pdns-auth unbound dnsdist; do
  require_running "$service"
done

info "running Manager migrations and starting Manager API profile"
compose --profile manager run --rm manager-migrate >/dev/null

manager_was_running=0
if compose ps --status running --services | grep -qx manager-api; then
  manager_was_running=1
else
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
manager_bootstrap_login_and_token
manager_lab_approver_token

zone_id="$(ensure_manager_zone)"
if [ -z "$zone_id" ]; then
  fail "could not find or create Manager desired-state zone for $ZONE_FQDN"
fi
ensure_provider_zone "$zone_id"

change_request_id="$(create_change_request "$zone_id")"
if [ -z "$change_request_id" ]; then
  fail "change request create did not return an id"
fi
info "created change request $change_request_id"

change_action "$REQUESTER_BEARER" "/api/v1/change-requests/$change_request_id/submit" "lab-rollback-submit-$(date +%s%N)" >/dev/null
change_action "$APPROVER_BEARER" "/api/v1/change-requests/$change_request_id/approve" "lab-rollback-approve-$(date +%s%N)" --data '{"note":"lab rollback smoke approval"}' >/dev/null
change_action "$REQUESTER_BEARER" "/api/v1/change-requests/$change_request_id/execute" "lab-rollback-execute-$(date +%s%N)" >/dev/null

fqdn="$ROLLBACK_FQDN"
expect_present "dnsdist UDP A $fqdn after workflow execute" "$DNSDIST_PORT" "$fqdn" "$ROLLBACK_IP"

change_action "$REQUESTER_BEARER" "/api/v1/change-requests/$change_request_id/rollback" "lab-rollback-run-$(date +%s%N)" >/dev/null
expect_absent_direct_pdns "$fqdn"

dnsdist_after="$(dig_short_at "$DNSDIST_PORT" "$fqdn" A || true)"
if printf '%s\n' "$dnsdist_after" | grep -Fxq "$ROLLBACK_IP"; then
  info "dnsdist still has cached positive answer after rollback; direct PowerDNS deletion proof above is authoritative for this smoke"
else
  printf 'dnsdist deletion proof\n%s\n' "$dnsdist_after"
fi

ensure_external_blocked

info "PASS"
