#!/usr/bin/env bash
set -euo pipefail

COMPOSE_FILE="${COMPOSE_FILE:-deploy/lab/docker-compose.yml}"
LAB_HA_CALLER="lab-zone-replication-smoke"

fail() { printf 'lab-zone-replication-smoke: ERROR: %s\n' "$*" >&2; exit 1; }
info() { printf 'lab-zone-replication-smoke: %s\n' "$*"; }
require_tool() { command -v "$1" >/dev/null 2>&1 || fail "required tool '$1' is missing"; }

# shellcheck source=lib/lab-ha-transfer.sh
. "$(dirname "$0")/lib/lab-ha-transfer.sh"

soa_serial() {
  local port="$1" out
  out="$(dig @"127.0.0.1" -p "$port" corp.internal. SOA +time=2 +tries=1 +short)"
  [ -n "$out" ] || return 1
  printf '%s\n' "$out" | awk '{print $3}'
}

expect_record() {
  local label="$1" port="$2" name="$3" rrtype="$4" expected="$5"
  shift 5
  local out
  out="$(dig @"127.0.0.1" -p "$port" "$name" "$rrtype" +time=2 +tries=1 +short "$@")"
  if ! printf '%s\n' "$out" | grep -Fxq "$expected"; then
    printf '%s\n%s\n' "$label output:" "$out" >&2
    fail "$label did not return expected $expected"
  fi
  printf '%s\n%s\n' "$label" "$out"
}

pdns_patch_primary() {
  local payload="$1"
  curl -fsS -X PATCH \
    -H "X-API-Key: $LAB_HA_POWERDNS_API_KEY" \
    -H "Content-Type: application/json" \
    "$LAB_HA_PRIMARY_API/api/v1/servers/localhost/zones/corp.internal." \
    --data "$payload" >/dev/null
}

expect_secondary_api_not_exposed() {
  local payload="$1" header_file body_file status
  header_file="$(mktemp "$(lab_ha_work_dir)/secondary-patch-header.XXXXXX")"
  body_file="$(mktemp "$(lab_ha_work_dir)/secondary-patch-body.XXXXXX")"
  chmod 600 "$header_file" "$body_file" 2>/dev/null || true
  printf 'X-API-Key: %s\n' "$LAB_HA_POWERDNS_API_KEY" >"$header_file"
  printf '%s' "$payload" >"$body_file"
  status="$(curl -sS -o /dev/null -w '%{http_code}' -X PATCH \
    --header "@$header_file" \
    -H "Content-Type: application/json" \
    "http://127.0.0.1:1281/api/v1/servers/localhost/zones/corp.internal." \
    --data-binary "@$body_file" 2>/dev/null || true)"
  rm -f "$header_file" "$body_file"
  case "$status" in
    2*) fail "secondary PowerDNS accepted RRset mutation with HTTP $status" ;;
  esac
  info "secondary PowerDNS mutation API is not exposed on host port 1281 (curl status $status)"
}

require_tool docker
require_tool dig
require_tool curl
require_tool python3

lab_ha_prepare_transfer

primary_serial="$(soa_serial 1155 || true)"
secondary_serial="$(soa_serial 1255 || true)"
secondary_2_serial="$(soa_serial 1355 || true)"
[ -n "$primary_serial" ] || fail "primary authoritative did not return SOA"
[ -n "$secondary_serial" ] || fail "secondary authoritative did not return SOA after AXFR"
[ -n "$secondary_2_serial" ] || fail "secondary-2 authoritative did not return SOA after AXFR"
[ "$primary_serial" = "$secondary_serial" ] || fail "initial SOA serial mismatch primary=$primary_serial secondary=$secondary_serial"
[ "$primary_serial" = "$secondary_2_serial" ] || fail "initial SOA serial mismatch primary=$primary_serial secondary-2=$secondary_2_serial"

record_name="slice15-transfer-$(date +%s).corp.internal."
next_serial="$((primary_serial + 1))"
payload="$(python3 - "$record_name" "$next_serial" <<'PY'
import json, sys
record_name = sys.argv[1]
serial = sys.argv[2]
zone = "corp.internal."
soa = f"ns1.corp.internal. hostmaster.corp.internal. {serial} 7200 3600 1209600 3600"
print(json.dumps({
    "rrsets": [
        {"name": zone, "type": "SOA", "ttl": 3600, "changetype": "REPLACE", "records": [{"content": soa, "disabled": False}]},
        {"name": record_name, "type": "A", "ttl": 300, "changetype": "REPLACE", "records": [{"content": "10.20.4.99", "disabled": False}]},
    ]
}))
PY
)"

pdns_patch_primary "$payload"
lab_ha_notify_primary
lab_ha_trigger_transfer
lab_ha_wait_for_secondary_record "$record_name" A 10.20.4.99 >/dev/null

updated_secondary_serial="$(soa_serial 1255 || true)"
[ "$updated_secondary_serial" = "$next_serial" ] || fail "secondary serial did not update through transfer expected=$next_serial actual=$updated_secondary_serial"
updated_secondary_2_serial="$(soa_serial 1355 || true)"
[ "$updated_secondary_2_serial" = "$next_serial" ] || fail "secondary-2 serial did not update through transfer expected=$next_serial actual=$updated_secondary_2_serial"

reject_payload="$(python3 - "$record_name" "$((next_serial + 1))" <<'PY'
import json, sys
record_name = sys.argv[1]
serial = sys.argv[2]
zone = "corp.internal."
soa = f"ns1.corp.internal. hostmaster.corp.internal. {serial} 7200 3600 1209600 3600"
print(json.dumps({
    "rrsets": [
        {"name": zone, "type": "SOA", "ttl": 3600, "changetype": "REPLACE", "records": [{"content": soa, "disabled": False}]},
        {"name": record_name, "type": "A", "ttl": 300, "changetype": "REPLACE", "records": [{"content": "10.20.4.88", "disabled": False}]},
    ]
}))
PY
)"
expect_secondary_api_not_exposed "$reject_payload"
expect_record "auth secondary UDP after rejected mutation $record_name" 1255 "$record_name" A 10.20.4.99
expect_record "auth secondary-2 UDP after rejected mutation $record_name" 1355 "$record_name" A 10.20.4.99

lab_ha_compose --profile ha up -d ha-unbound-site-a ha-unbound-site-b ha-dnsdist-site-a ha-dnsdist-site-b >/dev/null
sleep 3

expect_record "hidden primary UDP $record_name" 1155 "$record_name" A 10.20.4.99
expect_record "auth secondary UDP $record_name" 1255 "$record_name" A 10.20.4.99
expect_record "auth secondary-2 UDP $record_name" 1355 "$record_name" A 10.20.4.99
expect_record "site A resolver UDP $record_name" 1154 "$record_name" A 10.20.4.99
expect_record "site B resolver UDP $record_name" 1254 "$record_name" A 10.20.4.99
expect_record "site A gateway UDP $record_name" 1153 "$record_name" A 10.20.4.99
expect_record "site A gateway TCP $record_name" 1153 "$record_name" A 10.20.4.99 +tcp
expect_record "site B gateway UDP $record_name" 1253 "$record_name" A 10.20.4.99
expect_record "site B gateway TCP $record_name" 1253 "$record_name" A 10.20.4.99 +tcp

info "initial AXFR serial matched at $primary_serial"
info "primary update $record_name A 10.20.4.99 replicated to both secondaries with SOA serial $updated_secondary_serial"
info "updated record answered through hidden primary, both secondaries, both site resolvers, and both dnsdist gateway paths"
info "replication proof is transfer-based and lab-scoped: secondary DBs start without zone records and receive them via PowerDNS AXFR; this is not independent observer or production VIP evidence"
info "PASS"
