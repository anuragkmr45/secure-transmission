#!/usr/bin/env bash
set -euo pipefail

COMPOSE_FILE="${COMPOSE_FILE:-deploy/lab/docker-compose.yml}"
LAB_HA_CALLER="lab-ha-smoke"
MANAGER_URL="${MANAGER_URL:-http://127.0.0.1:18080}"
LAB_ADMIN_USERNAME="${HEXDNS_LAB_ADMIN_USERNAME:-lab-admin}"
LAB_ADMIN_PASSWORD="${HEXDNS_LAB_ADMIN_PASSWORD:-hexdns-lab-admin-change-me}"

fail() { printf 'lab-ha-smoke: ERROR: %s\n' "$*" >&2; exit 1; }
info() { printf 'lab-ha-smoke: %s\n' "$*"; }
require_tool() { command -v "$1" >/dev/null 2>&1 || fail "required tool '$1' is missing"; }
compose() { docker compose -f "$COMPOSE_FILE" "$@"; }
curl_json() { curl -fsS -H 'Content-Type: application/json' "$@"; }

# shellcheck source=lib/lab-ha-transfer.sh
. "$(dirname "$0")/lib/lab-ha-transfer.sh"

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

dig_short() {
  local port="$1" name="$2" rrtype="$3"
  shift 3
  dig @"127.0.0.1" -p "$port" "$name" "$rrtype" +time=2 +tries=1 +short "$@"
}

expect_answer() {
  local label="$1" port="$2" name="$3" rrtype="$4" expected="$5"
  shift 5
  local out
  out="$(dig_short "$port" "$name" "$rrtype" "$@")"
  if ! printf '%s\n' "$out" | grep -Fxq "$expected"; then
    printf '%s\n%s\n' "$label output:" "$out" >&2
    fail "$label did not return expected $expected"
  fi
  printf '%s\n%s\n' "$label" "$out"
}

expect_external_blocked() {
  local port="$1" out
  out="$(dig @"127.0.0.1" -p "$port" example.com A +time=2 +tries=1 +comments +answer || true)"
  if printf '%s\n' "$out" | awk '$1 ~ /^example\.com\.$/ && $4 == "A" { found = 1 } END { exit found ? 0 : 1 }'; then
    printf '%s\n' "$out" >&2
    fail "example.com returned public A data on port $port"
  fi
  printf '%s\n' "$out" | grep -Eq 'status: (REFUSED|SERVFAIL|NXDOMAIN)' || {
    printf '%s\n' "$out" >&2
    fail "example.com was not refused/blocked on port $port"
  }
}

wait_for_manager() {
  local i
  for i in $(seq 1 60); do
    curl -fsS "$MANAGER_URL/readyz" >/dev/null 2>&1 && return 0
    sleep 1
  done
  fail "Manager API did not become ready"
}

bootstrap_login() {
  local tmp status login_json token
  tmp="$(mktemp)"
  status="$(lab_auth_json bootstrap "Lab Admin" | curl -sS -o "$tmp" -w '%{http_code}' -H 'Content-Type: application/json' \
    -H "Idempotency-Key: ha-bootstrap-$(date +%s%N)" \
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
  printf '%s' "$token"
}

api_post_allow_conflict() {
  local token="$1" path="$2" key="$3" body="$4" tmp status
  tmp="$(mktemp)"
  status="$(printf 'Authorization: Bearer %s\n' "$token" | curl -sS -o "$tmp" -w '%{http_code}' -H 'Content-Type: application/json' \
    --header @- \
    -H "Idempotency-Key: $key" \
    -X POST "$MANAGER_URL$path" \
    --data "$body")"
  if [ "$status" != "200" ] && [ "$status" != "201" ] && [ "$status" != "409" ]; then
    cat "$tmp" >&2
    rm -f "$tmp"
    fail "POST $path failed with HTTP $status"
  fi
  rm -f "$tmp"
}

seed_topology() {
  local token="$1" suffix
  suffix="$(date +%s%N)"
  api_post_allow_conflict "$token" "/api/v1/topology/sites" "ha-site-dc1-$suffix" \
    '{"name":"DC1","code":"DC1","location":"Lab Site A","networkCidrs":["10.20.0.0/16"],"status":"active","production":true}'
  api_post_allow_conflict "$token" "/api/v1/topology/sites" "ha-site-dc2-$suffix" \
    '{"name":"DC2","code":"DC2","location":"Lab Site B","networkCidrs":["10.30.0.0/16"],"status":"active","production":true}'
  api_post_allow_conflict "$token" "/api/v1/topology/resolver-pools" "ha-resolver-dc1-$suffix" \
    '{"name":"dc1-resolvers","site":"DC1","members":[{"nodeId":"lab-ha-unbound-site-a","address":"172.28.53.52:53","priority":10,"status":"healthy"}],"authServers":["172.28.53.50:53","172.28.53.51:53","172.28.53.56:53"],"trustedCidrs":["10.20.0.0/16"],"strictAirgap":true,"status":"healthy"}'
  api_post_allow_conflict "$token" "/api/v1/topology/edge-pools" "ha-edge-dc1-$suffix" \
    '{"name":"dc1-edges","site":"DC1","members":[{"nodeId":"lab-ha-dnsdist-site-a","address":"172.28.53.54:53","priority":10,"status":"healthy"}],"resolverPoolId":"dc1-resolvers","backends":["172.28.53.52:53","172.28.53.53:53"],"status":"healthy"}'
}

require_tool docker
require_tool dig
require_tool curl
require_tool python3

info "starting HA lab profile"
lab_ha_prepare_transfer
compose --profile ha up -d ha-unbound-site-a ha-unbound-site-b ha-dnsdist-site-a ha-dnsdist-site-b >/dev/null
sleep 3

expect_answer "site A dnsdist UDP repo.corp.internal." 1153 repo.corp.internal. A 10.20.4.11
expect_answer "site A dnsdist TCP repo.corp.internal." 1153 repo.corp.internal. A 10.20.4.11 +tcp
expect_answer "site B dnsdist UDP repo.corp.internal." 1253 repo.corp.internal. A 10.20.4.11
expect_answer "site B dnsdist TCP repo.corp.internal." 1253 repo.corp.internal. A 10.20.4.11 +tcp
expect_external_blocked 1153
expect_external_blocked 1253

info "checking Manager topology health endpoint"
compose --profile manager run --rm manager-migrate >/dev/null
compose rm -f manager-api >/dev/null 2>&1 || true
compose --profile manager up -d manager-api >/dev/null
wait_for_manager
TOKEN="$(bootstrap_login)"
seed_topology "$TOKEN"
health_json="$(printf 'Authorization: Bearer %s\n' "$TOKEN" | curl -fsS --header @- "$MANAGER_URL/api/v1/topology/health")"
printf '%s\n' "$health_json" | grep -q '"siteCode":"DC1"' || fail "topology health missing DC1"
replication_json="$(printf 'Authorization: Bearer %s\n' "$TOKEN" | curl -fsS -H 'Content-Type: application/json' \
  --header @- \
  -H "Idempotency-Key: ha-replication-check-$(date +%s%N)" \
  -X POST "$MANAGER_URL/api/v1/zones/corp-internal/replication-status/check" \
  --data '{"zoneName":"corp.internal.","sourceAddress":"172.28.53.50:53","targetAddress":"172.28.53.51:53","sourceNodeId":"pdns-auth-ha-primary","targetNodeId":"pdns-auth-ha-secondary","transferMode":"axfr","tsigRequired":true,"tsigValidated":true}')"
printf '%s\n' "$replication_json" | grep -q '"status":"healthy"' || {
  printf '%s\n' "$replication_json" >&2
  fail "replication status check did not return healthy"
}
replication_2_json="$(printf 'Authorization: Bearer %s\n' "$TOKEN" | curl -fsS -H 'Content-Type: application/json' \
  --header @- \
  -H "Idempotency-Key: ha-replication-check-secondary-2-$(date +%s%N)" \
  -X POST "$MANAGER_URL/api/v1/zones/corp-internal/replication-status/check" \
  --data '{"zoneName":"corp.internal.","sourceAddress":"172.28.53.50:53","targetAddress":"172.28.53.56:53","sourceNodeId":"pdns-auth-ha-primary","targetNodeId":"pdns-auth-ha-secondary-2","transferMode":"axfr","tsigRequired":true,"tsigValidated":true}')"
printf '%s\n' "$replication_2_json" | grep -q '"status":"healthy"' || {
  printf '%s\n' "$replication_2_json" >&2
  fail "secondary-2 replication status check did not return healthy"
}

info "site A and site B HA DNS paths passed; topology health and replication status endpoints responded"
info "PASS"
