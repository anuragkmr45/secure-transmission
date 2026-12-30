#!/usr/bin/env bash
set -euo pipefail

COMPOSE_FILE="${COMPOSE_FILE:-deploy/lab/docker-compose.yml}"
GO_IMAGE="${GO_IMAGE:-golang:1.22-alpine}"
export HEXDNS_ZONE_WRITER_LIVE_POWERDNS_API_URL="${HEXDNS_ZONE_WRITER_LIVE_POWERDNS_API_URL:-http://127.0.0.1:8081}"
export HEXDNS_ZONE_WRITER_LIVE_POWERDNS_DNS_ADDR="${HEXDNS_ZONE_WRITER_LIVE_POWERDNS_DNS_ADDR:-127.0.0.1:53}"
work_dir="${LAB_ZONE_WRITER_LIVE_WORK_DIR:-.hexdns-lab/zone-writer-live}"
mkdir -p "$work_dir"
chmod 700 "$work_dir" 2>/dev/null || true
export HEXDNS_ZONE_WRITER_LIVE_STALE_OBSERVATION_PATH="${HEXDNS_ZONE_WRITER_LIVE_STALE_OBSERVATION_PATH:-$work_dir/stale-writer-observation.json}"
export HEXDNS_ZONE_WRITER_LIVE_FORWARD_RECOVERY_PATH="${HEXDNS_ZONE_WRITER_LIVE_FORWARD_RECOVERY_PATH:-$work_dir/forward-recovery-observation.json}"
export HEXDNS_ZONE_WRITER_LIVE_REQUIRED_METADATA_UNSUPPORTED_PATH="${HEXDNS_ZONE_WRITER_LIVE_REQUIRED_METADATA_UNSUPPORTED_PATH:-$work_dir/required-metadata-unsupported-observation.json}"
lab_key_env='HEXDNS_LAB_POWERDNS_API_'"KEY"
writer_key_env='HEXDNS_ZONE_WRITER_LIVE_POWERDNS_API_'"KEY"
export "$lab_key_env=${!lab_key_env:-lab-api-key}"
export "$writer_key_env=${!writer_key_env:-${!lab_key_env}}"

fail() {
  printf 'lab-zone-writer-live-smoke: ERROR: %s\n' "$*" >&2
  exit 1
}

info() {
  printf 'lab-zone-writer-live-smoke: %s\n' "$*"
}

require_tool() {
  if ! command -v "$1" >/dev/null 2>&1; then
    fail "required tool '$1' is missing"
  fi
}

compose() {
  docker compose -f "$COMPOSE_FILE" "$@"
}

service_running() {
  compose ps --status running --services | grep -qx "$1"
}

require_tool docker

pdns_db_started=0
pdns_auth_started=0
if ! service_running pdns-db; then
  pdns_db_started=1
fi
if ! service_running pdns-auth; then
  pdns_auth_started=1
fi

compose up -d pdns-db pdns-auth >/dev/null

cleanup() {
  if [ "$pdns_auth_started" -eq 1 ]; then
    compose stop pdns-auth >/dev/null 2>&1 || true
  fi
  if [ "$pdns_db_started" -eq 1 ]; then
    compose stop pdns-db >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

pdns_container="$(compose ps -q pdns-auth)"
if [ -z "$pdns_container" ]; then
  fail "pdns-auth container is not available"
fi

info "waiting for PowerDNS API"
docker run --rm \
  --network "container:$pdns_container" \
  -e HEXDNS_LAB_POWERDNS_API_KEY \
  "$GO_IMAGE" \
  sh -euc 'for i in $(seq 1 30); do wget -q -O- --header "X-API-Key: $HEXDNS_LAB_POWERDNS_API_KEY" http://127.0.0.1:8081/api/v1/servers/localhost >/dev/null 2>&1 && exit 0; sleep 1; done; exit 1' \
  || fail "PowerDNS API did not become ready"

info "running live PowerDNS writer test"
docker run --rm \
  --network "container:$pdns_container" \
  -e HEXDNS_ZONE_WRITER_LIVE_POWERDNS_API_URL \
  -e HEXDNS_ZONE_WRITER_LIVE_POWERDNS_API_KEY \
  -e HEXDNS_ZONE_WRITER_LIVE_POWERDNS_DNS_ADDR \
  -e HEXDNS_ZONE_WRITER_LIVE_STALE_OBSERVATION_PATH=/workspace/"$HEXDNS_ZONE_WRITER_LIVE_STALE_OBSERVATION_PATH" \
  -e HEXDNS_ZONE_WRITER_LIVE_FORWARD_RECOVERY_PATH=/workspace/"$HEXDNS_ZONE_WRITER_LIVE_FORWARD_RECOVERY_PATH" \
  -e HEXDNS_ZONE_WRITER_LIVE_REQUIRED_METADATA_UNSUPPORTED_PATH=/workspace/"$HEXDNS_ZONE_WRITER_LIVE_REQUIRED_METADATA_UNSUPPORTED_PATH" \
  -v "$PWD":/workspace \
  -w /workspace/services/agent \
  "$GO_IMAGE" \
  go test ./cmd/hexdns-zone-writer -run 'TestZoneWriterLivePowerDNSRuntime' -count=1 -v

python3 - "$HEXDNS_ZONE_WRITER_LIVE_REQUIRED_METADATA_UNSUPPORTED_PATH" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as handle:
    evidence = json.load(handle)
if evidence.get("schemaVersion") != "hexdns-live-writer-required-metadata-unsupported-v1":
    raise SystemExit("unexpected required-metadata unsupported schema")
if evidence.get("rejectionResult") != "REJECTED_BEFORE_SERVING_STATE_CHANGE":
    raise SystemExit("required metadata unsupported case was not rejected before mutation")
if evidence.get("authorityMetadataRequired") is not True:
    raise SystemExit("required metadata unsupported evidence did not require native metadata")
if evidence.get("powerDNSMetadataStatus") != 422:
    raise SystemExit("required metadata unsupported case did not record HTTP 422")
if "Unsupported metadata kind" not in (evidence.get("powerDNSMetadataError") or ""):
    raise SystemExit("required metadata unsupported case did not record PowerDNS metadata-kind failure")
if evidence.get("observedA") != []:
    raise SystemExit("required metadata unsupported case served an A answer after rejection")
if evidence.get("observedTXT") != []:
    raise SystemExit("required metadata unsupported case served a TXT answer after rejection")
if evidence.get("expectedSOASerial") not in (evidence.get("observedSOASerials") or []):
    raise SystemExit("required metadata unsupported case did not preserve the SOA serial")
print(json.dumps({
    "schemaVersion": evidence["schemaVersion"],
    "zone": evidence["zone"],
    "rejectionResult": evidence["rejectionResult"],
    "powerDNSMetadataStatus": evidence["powerDNSMetadataStatus"],
    "observedSOASerials": evidence["observedSOASerials"],
}, indent=2, sort_keys=True))
PY

python3 - "$HEXDNS_ZONE_WRITER_LIVE_STALE_OBSERVATION_PATH" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as handle:
    evidence = json.load(handle)
if evidence.get("schemaVersion") != "hexdns-live-writer-stale-observation-v1":
    raise SystemExit("unexpected stale observation schema")
if evidence.get("staleWriterResult") != "REJECTED_BEFORE_SERVING_STATE_CHANGE":
    raise SystemExit("stale writer result was not rejected")
if evidence.get("authorityMetadataRequired") is not False:
    raise SystemExit("stale observation unexpectedly required native PowerDNS authority metadata")
observed_a = sorted(evidence.get("observedA") or [])
if observed_a != ["10.20.30.40", "10.20.30.41"]:
    raise SystemExit(f"unexpected observed A answers after stale rejection: {observed_a}")
if evidence.get("rejectedValue") in observed_a:
    raise SystemExit("rejected stale value was served after rejection")
if evidence.get("observedTXT") != ["token-value"]:
    raise SystemExit("TXT RRset changed after stale rejection")
if evidence.get("expectedSOASerial") not in (evidence.get("observedSOASerials") or []):
    raise SystemExit("expected SOA serial was not observed after stale rejection")
print(json.dumps({
    "schemaVersion": evidence["schemaVersion"],
    "zone": evidence["zone"],
    "staleWriterResult": evidence["staleWriterResult"],
    "observedA": observed_a,
    "observedSOASerials": evidence["observedSOASerials"],
}, indent=2, sort_keys=True))
PY

python3 - "$HEXDNS_ZONE_WRITER_LIVE_FORWARD_RECOVERY_PATH" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as handle:
    evidence = json.load(handle)
if evidence.get("schemaVersion") != "hexdns-live-writer-forward-recovery-v1":
    raise SystemExit("unexpected forward recovery schema")
if evidence.get("forwardRecoveryResult") != "RECOVERED_BY_OBSERVATION_WITHOUT_GATEWAY_MUTATION":
    raise SystemExit("forward recovery did not report read-only observation")
if evidence.get("authorityMetadataRequired") is not False:
    raise SystemExit("forward recovery observation unexpectedly required native PowerDNS authority metadata")
if evidence.get("replaceCallsAfterRecovery") != evidence.get("replaceCallsBeforeRecovery"):
    raise SystemExit("forward recovery performed a backend replace")
if evidence.get("readCallsAfterRecovery") != evidence.get("readCallsBeforeRecovery") + 1:
    raise SystemExit("forward recovery did not perform exactly one backend read")
observed_a = sorted(evidence.get("observedA") or [])
if observed_a != ["10.20.30.42", "10.20.30.43"]:
    raise SystemExit(f"unexpected forward observed A answers: {observed_a}")
if evidence.get("observedTXT") != ["forward-token-value"]:
    raise SystemExit("forward TXT RRset was not observed")
if evidence.get("recoveredSOASerial") not in (evidence.get("observedSOASerials") or []):
    raise SystemExit("recovered SOA serial was not observed")
print(json.dumps({
    "schemaVersion": evidence["schemaVersion"],
    "zone": evidence["zone"],
    "forwardRecoveryResult": evidence["forwardRecoveryResult"],
    "observedA": observed_a,
    "observedSOASerials": evidence["observedSOASerials"],
}, indent=2, sort_keys=True))
PY

info "live stale-writer DNS observation written to $HEXDNS_ZONE_WRITER_LIVE_STALE_OBSERVATION_PATH"
info "live forward-recovery DNS observation written to $HEXDNS_ZONE_WRITER_LIVE_FORWARD_RECOVERY_PATH"
info "live required-metadata unsupported observation written to $HEXDNS_ZONE_WRITER_LIVE_REQUIRED_METADATA_UNSUPPORTED_PATH"
info "PASS"
