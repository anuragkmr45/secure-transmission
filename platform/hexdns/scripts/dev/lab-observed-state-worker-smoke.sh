#!/usr/bin/env bash
set -euo pipefail

COMPOSE_FILE="${COMPOSE_FILE:-deploy/lab/docker-compose.yml}"
MANAGER_URL="${MANAGER_URL:-http://127.0.0.1:18080}"
LAB_HA_CALLER="lab-observed-state-worker-smoke"
LAB_ADMIN_USERNAME="${HEXDNS_LAB_ADMIN_USERNAME:-lab-admin}"
LAB_ADMIN_PASSWORD="${HEXDNS_LAB_ADMIN_PASSWORD:-hexdns-lab-admin-change-me}"
LAB_OBSERVED_STATE_RECORD_IP="${LAB_OBSERVED_STATE_RECORD_IP:-10.20.4.98}"
LAB_OBSERVED_STATE_RECORD_TTL="${LAB_OBSERVED_STATE_RECORD_TTL:-300}"
LAB_OBSERVED_STATE_WORKER_EXPECT_FAILURE="${LAB_OBSERVED_STATE_WORKER_EXPECT_FAILURE:-false}"
SESSION_BEARER=""

fail() { printf 'lab-observed-state-worker-smoke: ERROR: %s\n' "$*" >&2; exit 1; }
info() { printf 'lab-observed-state-worker-smoke: %s\n' "$*"; }
require_tool() { command -v "$1" >/dev/null 2>&1 || fail "required tool '$1' is missing"; }

# shellcheck source=lib/lab-auth.sh
. "$(dirname "$0")/lib/lab-auth.sh"
# shellcheck source=lib/lab-ha-transfer.sh
. "$(dirname "$0")/lib/lab-ha-transfer.sh"

compose() {
  docker compose -f "$COMPOSE_FILE" "$@"
}

curl_json() {
  curl -fsS -H 'Content-Type: application/json' "$@"
}

json_error_code() {
  python3 -c 'import json,sys
try:
    errors=json.load(sys.stdin).get("errors") or []
    print(errors[0].get("code","") if errors else "")
except Exception:
    print("")'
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

soa_serial() {
  local port="$1" out
  out="$(dig @"127.0.0.1" -p "$port" "$LAB_HA_ZONE" SOA +time=2 +tries=1 +short)"
  [ -n "$out" ] || return 1
  printf '%s\n' "$out" | awk '{print $3}'
}

pdns_patch_primary() {
  local payload="$1"
  lab_ha_api PATCH "$LAB_HA_PRIMARY_API/api/v1/servers/localhost/zones/${LAB_HA_ZONE}" "$payload"
}

wait_for_manager() {
  local i
  for i in $(seq 1 90); do
    if curl -fsS "$MANAGER_URL/readyz" >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  fail "Manager API did not become ready at $MANAGER_URL"
}

manager_bootstrap_login() {
  local bootstrap_tmp bootstrap_status login_json
  bootstrap_tmp="$(mktemp)"
  bootstrap_status="$(lab_auth_json bootstrap "Lab Observed State Admin" | curl -sS -o "$bootstrap_tmp" -w '%{http_code}' -H 'Content-Type: application/json' \
    -H "Idempotency-Key: lab-observed-state-worker-bootstrap-$(date +%s%N)" \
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
  [ -n "$SESSION_BEARER" ] || fail "Manager login did not return a bearer token"
}

ensure_manager_zone() {
  local zones_json zone_id create_json zone_name
  zone_name="${LAB_HA_ZONE%.}"
  zones_json="$(curl_json_bearer "$SESSION_BEARER" "$MANAGER_URL/api/v1/zones")"
  zone_id="$(printf '%s' "$zones_json" | json_find_zone_id "$zone_name")"
  if [ -n "$zone_id" ]; then
    printf '%s' "$zone_id"
    return 0
  fi
  create_json="$(curl_json_bearer "$SESSION_BEARER" \
    -X POST "$MANAGER_URL/api/v1/zones" \
    -H "Idempotency-Key: lab-observed-state-worker-zone-$(date +%s%N)" \
    --data "{\"name\":\"$zone_name\",\"type\":\"primary\",\"defaultTtl\":$LAB_OBSERVED_STATE_RECORD_TTL,\"owner\":\"lab-observed-state-worker\"}")"
  printf '%s' "$create_json" | json_data_field id
}

write_primary_record() {
  local record_name="$1" next_serial="$2" payload
  payload="$(python3 - "$record_name" "$next_serial" "$LAB_OBSERVED_STATE_RECORD_IP" "$LAB_OBSERVED_STATE_RECORD_TTL" <<'PY'
import json
import sys

record_name, serial, address, ttl = sys.argv[1:5]
zone = "corp.internal."
soa = f"ns1.corp.internal. hostmaster.corp.internal. {serial} 7200 3600 1209600 3600"
print(json.dumps({
    "rrsets": [
        {"name": zone, "type": "SOA", "ttl": 3600, "changetype": "REPLACE", "records": [{"content": soa, "disabled": False}]},
        {"name": record_name, "type": "A", "ttl": int(ttl), "changetype": "REPLACE", "records": [{"content": address, "disabled": False}]},
    ]
}))
PY
)"
  pdns_patch_primary "$payload"
  lab_ha_notify_primary
  lab_ha_trigger_transfer
  lab_ha_wait_for_secondary_record "$record_name" A "$LAB_OBSERVED_STATE_RECORD_IP" >/dev/null
}

start_manager_without_worker() {
  info "running Manager migrations"
  compose --profile manager run --rm manager-migrate >/dev/null
  info "starting Manager API without observed-state worker for zone setup"
  compose --profile manager up -d --force-recreate manager-api >/dev/null
  wait_for_manager
}

restart_manager_with_worker() {
  local zone_id="$1" fqdn="$2" targets watches
  targets="hidden-primary,hidden_primary,pdns-auth-ha-primary,53,udp;secondary-1,secondary,pdns-auth-ha-secondary,53,udp;secondary-2,secondary,pdns-auth-ha-secondary-2,53,udp;site-a-authoritative-vip,authoritative_vip,ha-dnsdist-site-a,53,udp;site-b-authoritative-vip,authoritative_vip,ha-dnsdist-site-b,53,udp;site-a-resolver,recursive_resolver,ha-unbound-site-a,53,udp;site-b-resolver,recursive_resolver,ha-unbound-site-b,53,udp"
  if [ "$LAB_OBSERVED_STATE_WORKER_EXPECT_FAILURE" = "true" ]; then
    targets="${targets};site-a-authoritative-vip-failed,authoritative_vip,127.0.0.1,9,tcp"
  fi
  watches="${zone_id}|${LAB_HA_ZONE}|${fqdn}|A|${LAB_OBSERVED_STATE_RECORD_IP}|${LAB_OBSERVED_STATE_RECORD_TTL}"
  info "restarting Manager API with observed-state worker enabled"
  env \
    HEXDNS_ENABLE_OBSERVED_STATE_WORKER=true \
    HEXDNS_OBSERVED_STATE_POLL_INTERVAL_MS=60000 \
    HEXDNS_OBSERVED_STATE_TIMEOUT_MS=2000 \
    HEXDNS_OBSERVED_STATE_PROBE_TARGETS="$targets" \
    HEXDNS_OBSERVED_STATE_WATCHES="$watches" \
    docker compose -f "$COMPOSE_FILE" --profile manager up -d --force-recreate --no-deps manager-api >/dev/null
  wait_for_manager
}

wait_for_worker_artifact() {
  local zone_id="$1" fqdn="$2" output_path="$3" i response response_path status
  response_path="$work_dir/worker-observed-state-response.json"
  for i in $(seq 1 60); do
    response="$(curl_json_bearer "$SESSION_BEARER" "$MANAGER_URL/api/v1/zones/$zone_id/observed-state" 2>/dev/null || true)"
    if [ -n "$response" ]; then
      printf '%s\n' "$response" >"$response_path"
      status="$(python3 - "$response_path" "$fqdn" "$LAB_OBSERVED_STATE_RECORD_IP" "$LAB_OBSERVED_STATE_WORKER_EXPECT_FAILURE" <<'PY'
import json
import sys

path, fqdn, expected, expect_failure = sys.argv[1:5]
try:
    with open(path, encoding="utf-8") as handle:
        data = (json.load(handle).get("data") or {})
except Exception:
    print("pending")
    raise SystemExit
artifact = data.get("artifact") or {}
observations = artifact.get("observations") or []
sources = {item.get("observationSource") for item in observations}
failed_sources = {item.get("observationSource") for item in artifact.get("failedObservations") or []}
required = {
    "hidden-primary",
    "secondary-1",
    "secondary-2",
    "site-a-authoritative-vip",
    "site-b-authoritative-vip",
    "site-a-resolver",
    "site-b-resolver",
}
if artifact.get("schemaVersion") != "hexdns-observed-state-v1":
    print("pending")
elif data.get("fqdn") != fqdn or artifact.get("fqdn") != fqdn:
    print("pending")
elif artifact.get("expectedRRset") != [expected]:
    print("pending")
elif expect_failure == "true" and artifact.get("convergenceState") != "RRSET_OBSERVATION_INCOMPLETE":
    print("pending")
elif expect_failure != "true" and artifact.get("convergenceState") != "RRSET_CONVERGED":
    print("pending")
elif artifact.get("driftState") not in {"NO_DRIFT", "SOA_SERIAL_DIVERGED"}:
    print("pending")
elif expect_failure == "true" and artifact.get("dnsdistVipResult") != "VIP_OBSERVATION_FAILED":
    print("pending")
elif expect_failure == "true" and "site-a-authoritative-vip-failed" not in failed_sources:
    print("pending")
elif expect_failure != "true" and artifact.get("failedObservations"):
    print("pending")
elif not required.issubset(sources):
    print("pending")
elif any(item.get("completeObservedRRset") != [expected] for item in observations):
    print("pending")
else:
    print("ready")
PY
)"
      if [ "$status" = "ready" ]; then
        mv "$response_path" "$output_path"
        return 0
      fi
    fi
    sleep 1
  done
  compose logs --no-color --tail=120 manager-api >&2 || true
  fail "observed-state worker did not persist the expected DNS-observed artifact"
}

verify_worker_history() {
  local zone_id="$1" latest_path="$2" history_path="$3" response
  response="$(curl_json_bearer "$SESSION_BEARER" "$MANAGER_URL/api/v1/zones/$zone_id/observed-state/history")"
  printf '%s\n' "$response" >"$history_path"
  python3 - "$latest_path" "$history_path" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as handle:
    latest = json.load(handle)["data"]
with open(sys.argv[2], encoding="utf-8") as handle:
    history = json.load(handle).get("data") or []
if not history:
    raise SystemExit("observed-state history response was empty")
first = history[0]
if first.get("id") != latest.get("id"):
    raise SystemExit("observed-state history newest entry did not match latest artifact")
if first.get("zoneId") != latest.get("zoneId") or first.get("fqdn") != latest.get("fqdn"):
    raise SystemExit("observed-state history newest entry had the wrong zone or fqdn")
if (first.get("artifact") or {}).get("schemaVersion") != "hexdns-observed-state-v1":
    raise SystemExit("observed-state history newest entry had the wrong artifact schema")
PY
}

require_tool docker
require_tool curl
require_tool dig
require_tool python3

case "$LAB_OBSERVED_STATE_WORKER_EXPECT_FAILURE" in
  true) default_work_dir=".hexdns-lab/observed-state-worker-failure" ;;
  false) default_work_dir=".hexdns-lab/observed-state-worker" ;;
  *) fail "LAB_OBSERVED_STATE_WORKER_EXPECT_FAILURE must be true or false" ;;
esac
work_dir="${LAB_OBSERVED_STATE_WORKER_DIR:-$default_work_dir}"
mkdir -p "$work_dir"
chmod 700 "$work_dir" 2>/dev/null || true
output_path="$work_dir/worker-observed-state.json"
history_output_path="$work_dir/worker-observed-state-history.json"

manager_was_running=1
if ! compose ps --status running --services | grep -qx manager-api; then
  manager_was_running=0
fi
cleanup() {
  if [ "$manager_was_running" -eq 0 ]; then
    compose stop manager-api >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

lab_ha_prepare_transfer
primary_serial="$(soa_serial 1155 || true)"
[ -n "$primary_serial" ] || fail "primary authoritative did not return SOA"
record_name="observed-worker-$(date +%s).corp.internal."
next_serial="$((primary_serial + 1))"
write_primary_record "$record_name" "$next_serial"
lab_ha_compose --profile ha up -d ha-unbound-site-a ha-unbound-site-b ha-dnsdist-site-a ha-dnsdist-site-b >/dev/null
sleep 3

start_manager_without_worker
manager_bootstrap_login
zone_id="$(ensure_manager_zone)"
[ -n "$zone_id" ] || fail "could not create Manager zone for ${LAB_HA_ZONE%.}"
restart_manager_with_worker "$zone_id" "$record_name"
wait_for_worker_artifact "$zone_id" "$record_name" "$output_path"
verify_worker_history "$zone_id" "$output_path" "$history_output_path"

python3 - "$output_path" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as handle:
    data = json.load(handle)["data"]
artifact = data["artifact"]
summary = {
    "schemaVersion": artifact["schemaVersion"],
    "zoneId": data["zoneId"],
    "fqdn": data["fqdn"],
    "recordType": data["recordType"],
    "convergenceState": data["convergenceState"],
    "driftState": data["driftState"],
    "dnsdistVipResult": data["dnsdistVipResult"],
    "resolverResult": data["resolverResult"],
    "sources": [item["observationSource"] for item in artifact["observations"]],
    "failedSources": [item["observationSource"] for item in artifact.get("failedObservations") or []],
}
print(json.dumps(summary, indent=2, sort_keys=True))
PY

info "worker observed-state evidence written to $output_path"
info "worker observed-state history evidence written to $history_output_path"
if [ "$LAB_OBSERVED_STATE_WORKER_EXPECT_FAILURE" = "true" ]; then
  info "proof is Manager-worker persisted failed-target observation; it is lab-scoped and not production VIP/no-drift evidence"
else
  info "proof is Manager-worker persisted DNS observation; it is lab-scoped and not production VIP/no-drift evidence"
fi
info "PASS"
