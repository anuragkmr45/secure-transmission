#!/usr/bin/env bash
set -euo pipefail

COMPOSE_FILE="${COMPOSE_FILE:-deploy/lab/docker-compose.yml}"
PDNS_PORT="${PDNS_PORT:-5300}"
UNBOUND_PORT="${UNBOUND_PORT:-5301}"
DNSDIST_PORT="${DNSDIST_PORT:-5302}"
MANAGER_URL="${MANAGER_URL:-http://127.0.0.1:18080}"
ZONE_NAME="${ZONE_NAME:-corp.internal}"
ZONE_BASE="${ZONE_NAME%.}"
ZONE_FQDN="$ZONE_BASE."
SMOKE_RECORD="${SMOKE_RECORD:-slice4-smoke-$(date +%s)}"
SMOKE_FQDN="$SMOKE_RECORD.$ZONE_FQDN"
SMOKE_IP="${SMOKE_IP:-10.20.4.99}"
LAB_ADMIN_USERNAME="${HEXDNS_LAB_ADMIN_USERNAME:-lab-admin}"
LAB_ADMIN_PASSWORD="${HEXDNS_LAB_ADMIN_PASSWORD:-hexdns-lab-admin-change-me}"
MANAGER_BEARER=""

fail() {
  printf 'lab-dns-smoke: ERROR: %s\n' "$*" >&2
  exit 1
}

info() {
  printf 'lab-dns-smoke: %s\n' "$*"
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

dig_short() {
  local port="$1"
  local name="$2"
  local record_type="$3"
  shift 3
  dig @"127.0.0.1" -p "$port" "$name" "$record_type" +time=2 +tries=1 +short "$@"
}

expect_dig_contains() {
  local label="$1"
  local port="$2"
  local name="$3"
  local record_type="$4"
  local expected="$5"
  shift 5
  local output i
  for i in $(seq 1 "${DIG_WAIT_ATTEMPTS:-10}"); do
    output="$(dig_short "$port" "$name" "$record_type" "$@" || true)"
    if printf '%s\n' "$output" | grep -Fxq "$expected"; then
      printf '%s\n%s\n' "$label" "$output"
      return 0
    fi
    sleep 1
  done
  printf 'Command output for %s:\n%s\n' "$label" "$output" >&2
  fail "$label did not return expected '$expected'"
}

expect_dig_nonempty() {
  local label="$1"
  local port="$2"
  local name="$3"
  local record_type="$4"
  local output i
  for i in $(seq 1 "${DIG_WAIT_ATTEMPTS:-10}"); do
    output="$(dig_short "$port" "$name" "$record_type" || true)"
    if [ -n "$output" ]; then
      printf '%s\n%s\n' "$label" "$output"
      return 0
    fi
    sleep 1
  done
  fail "$label returned no answer"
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

json_data_field() {
  local field="$1"
  python3 -c 'import json,sys; data=json.load(sys.stdin).get("data") or {}; print(data.get(sys.argv[1], ""))' "$field"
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

json_find_record_id() {
  local name="$1"
  local record_type="$2"
  local value="$3"
  python3 -c 'import json,sys
name, record_type, value = sys.argv[1:4]
for item in json.load(sys.stdin).get("data") or []:
    if item.get("name") == name and item.get("type") == record_type and item.get("value") == value and item.get("status") != "disabled":
        print(item.get("id",""))
        break' "$name" "$record_type" "$value"
}

curl_json() {
  curl -fsS -H 'Content-Type: application/json' "$@"
}

. scripts/dev/lib/lab-auth.sh

curl_json_auth() {
  printf 'Authorization: Bearer %s\n' "$MANAGER_BEARER" | curl -fsS -H 'Content-Type: application/json' --header @- "$@"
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

json_error_code() {
  python3 -c 'import json,sys
try:
    errors=json.load(sys.stdin).get("errors") or []
    print(errors[0].get("code","") if errors else "")
except Exception:
    print("")'
}

manager_bootstrap_and_login() {
  local bootstrap_tmp bootstrap_status login_json session_token
  bootstrap_tmp="$(mktemp)"
  bootstrap_status="$(lab_auth_json bootstrap "Lab Admin" | curl -sS -o "$bootstrap_tmp" -w '%{http_code}' -H 'Content-Type: application/json' \
    -H "Idempotency-Key: lab-bootstrap-$(date +%s%N)" \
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
  session_token="$(printf '%s' "$login_json" | json_data_field token)"
  if [ -z "$session_token" ]; then
    fail "Manager login did not return a bearer token. If this lab DB already has a different admin password, set HEXDNS_LAB_ADMIN_PASSWORD."
  fi
  MANAGER_BEARER="$session_token"
}

create_manager_zone() {
  local create_json
  create_json="$(curl_json_auth \
    -X POST "$MANAGER_URL/api/v1/zones" \
    -H "Idempotency-Key: lab-smoke-zone-$(date +%s%N)" \
    --data "$(python3 - "$ZONE_BASE" <<'PY'
import json
import sys

print(json.dumps({
    "name": sys.argv[1],
    "type": "primary",
    "defaultTtl": 300,
    "owner": "lab-smoke",
}))
PY
)")"
  printf '%s' "$create_json" | json_data_field id
}

ensure_manager_record() {
  local zone_id="$1"
  local name="$2"
  local value="$3"
  local records_json record_id create_json
  records_json="$(curl_json_auth "$MANAGER_URL/api/v1/zones/$zone_id/records")"
  record_id="$(printf '%s' "$records_json" | json_find_record_id "$name" A "$value")"
  if [ -n "$record_id" ]; then
    printf '%s' "$record_id"
    return 0
  fi

  create_json="$(curl_json_auth \
    -X POST "$MANAGER_URL/api/v1/zones/$zone_id/records" \
    -H "Idempotency-Key: lab-smoke-record-$(date +%s%N)" \
    --data "$(python3 - "$name" "$value" <<'PY'
import json
import sys

print(json.dumps({
    "name": sys.argv[1],
    "type": "A",
    "ttl": 300,
    "value": sys.argv[2],
    "owner": "lab-smoke",
}))
PY
)")"
  printf '%s' "$create_json" | json_data_field id
}

apply_dns_action() {
  local payload="$1"
  curl_json_auth \
    -X POST "$MANAGER_URL/api/v1/dns/apply" \
    -H "Idempotency-Key: lab-smoke-apply-$(date +%s%N)" \
    --data "$payload" >/dev/null
}

require_tool docker
require_tool dig
require_tool curl
require_tool python3

for service in manager-db pdns-db pdns-auth unbound dnsdist; do
  require_running "$service"
done

info "running Manager-first PowerDNS provider proof"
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
manager_bootstrap_and_login

provider_health="$(curl_json_auth "$MANAGER_URL/api/v1/dns/provider/health")"
if ! printf '%s' "$provider_health" | grep -q '"status":"healthy"'; then
  printf 'Provider health response:\n%s\n' "$provider_health" >&2
  fail "Manager PowerDNS provider health check is not healthy"
fi

provider_zones="$(curl_json_auth "$MANAGER_URL/api/v1/dns/provider/zones")"
provider_had_zone="$(printf '%s' "$provider_zones" | json_has_zone_name "$ZONE_BASE")"
zones_json="$(curl_json_auth "$MANAGER_URL/api/v1/zones")"
zone_id="$(printf '%s' "$zones_json" | json_find_zone_id "$ZONE_BASE")"

if [ -z "$zone_id" ] && [ "$provider_had_zone" = "true" ]; then
  printf 'Provider zones response:\n%s\n' "$provider_zones" >&2
  fail "PowerDNS already has unmanaged $ZONE_FQDN but Manager does not; reset the lab volumes or import/reconcile before running UI-first QA"
fi

if [ -z "$zone_id" ]; then
  zone_id="$(create_manager_zone)"
fi
if [ -z "$zone_id" ]; then
  fail "could not find or create Manager desired-state zone for $ZONE_FQDN"
fi

if [ "$provider_had_zone" != "true" ]; then
  apply_dns_action "{\"operation\":\"create_zone\",\"zoneId\":\"$zone_id\",\"reason\":\"Slice 4 lab smoke publish zone\"}"
fi

provider_zones="$(curl_json_auth "$MANAGER_URL/api/v1/dns/provider/zones")"
if [ "$(printf '%s' "$provider_zones" | json_has_zone_name "$ZONE_BASE")" != "true" ]; then
  printf 'Provider zones response:\n%s\n' "$provider_zones" >&2
  fail "Manager PowerDNS provider did not list $ZONE_FQDN after Manager create_zone publish"
fi

repo_record_id="$(ensure_manager_record "$zone_id" repo 10.20.4.11)"
git_record_id="$(ensure_manager_record "$zone_id" git 10.20.4.12)"
if [ -z "$repo_record_id" ] || [ -z "$git_record_id" ]; then
  fail "could not create Manager desired-state baseline records"
fi
apply_dns_action "{\"operation\":\"upsert_record_set\",\"recordId\":\"$repo_record_id\",\"reason\":\"Slice 4 lab smoke publish repo record\"}"
apply_dns_action "{\"operation\":\"upsert_record_set\",\"recordId\":\"$git_record_id\",\"reason\":\"Slice 4 lab smoke publish git record\"}"

info "checking PowerDNS Authoritative directly on 127.0.0.1:$PDNS_PORT"
expect_dig_nonempty "PowerDNS SOA $ZONE_FQDN" "$PDNS_PORT" "$ZONE_FQDN" SOA
expect_dig_contains "PowerDNS A repo.$ZONE_FQDN" "$PDNS_PORT" "repo.$ZONE_FQDN" A 10.20.4.11
expect_dig_contains "PowerDNS A git.$ZONE_FQDN" "$PDNS_PORT" "git.$ZONE_FQDN" A 10.20.4.12

info "checking Unbound stub path on 127.0.0.1:$UNBOUND_PORT"
expect_dig_contains "Unbound A repo.$ZONE_FQDN" "$UNBOUND_PORT" "repo.$ZONE_FQDN" A 10.20.4.11
expect_dig_contains "Unbound A git.$ZONE_FQDN" "$UNBOUND_PORT" "git.$ZONE_FQDN" A 10.20.4.12

info "checking dnsdist full path on 127.0.0.1:$DNSDIST_PORT"
expect_dig_contains "dnsdist UDP A repo.$ZONE_FQDN" "$DNSDIST_PORT" "repo.$ZONE_FQDN" A 10.20.4.11
expect_dig_contains "dnsdist UDP A git.$ZONE_FQDN" "$DNSDIST_PORT" "git.$ZONE_FQDN" A 10.20.4.12
expect_dig_contains "dnsdist TCP A repo.$ZONE_FQDN" "$DNSDIST_PORT" "repo.$ZONE_FQDN" A 10.20.4.11 +tcp
ensure_external_blocked

record_id="$(ensure_manager_record "$zone_id" "$SMOKE_RECORD" "$SMOKE_IP")"
if [ -z "$record_id" ]; then
  fail "could not find or create Manager desired-state smoke record"
fi

curl_json_auth "$MANAGER_URL/api/v1/zones/$zone_id/engine/export" >/dev/null
apply_dns_action "{\"operation\":\"upsert_record_set\",\"recordId\":\"$record_id\",\"reason\":\"Slice 4 lab smoke upsert\"}"

expect_dig_contains "dnsdist UDP A $SMOKE_FQDN after Manager apply" "$DNSDIST_PORT" "$SMOKE_FQDN" A "$SMOKE_IP"

apply_dns_action "{\"operation\":\"delete_record_set\",\"recordId\":\"$record_id\",\"reason\":\"Slice 4 lab smoke cleanup\"}"
post_delete="$(dig_short "$PDNS_PORT" "$SMOKE_FQDN" A || true)"
if printf '%s\n' "$post_delete" | grep -Fxq "$SMOKE_IP"; then
  printf 'Command output after delete:\n%s\n' "$post_delete" >&2
  fail "smoke record still exists in PowerDNS after provider delete"
fi
info "PowerDNS provider delete confirmed directly against authoritative server; resolver caches may retain prior answers until TTL expiry."

curl_json_auth \
  -X DELETE "$MANAGER_URL/api/v1/records/$record_id" \
  -H "Idempotency-Key: lab-smoke-soft-delete-$(date +%s%N)" >/dev/null

info "PASS"
