#!/usr/bin/env bash
set -euo pipefail

COMPOSE_FILE="${COMPOSE_FILE:-deploy/lab/docker-compose.yml}"
LAB_HA_CALLER="lab-observed-state-smoke"
LAB_OBSERVED_STATE_RECORD_IP="${LAB_OBSERVED_STATE_RECORD_IP:-10.20.4.99}"
LAB_OBSERVED_STATE_RECORD_TTL="${LAB_OBSERVED_STATE_RECORD_TTL:-300}"

fail() { printf 'lab-observed-state-smoke: ERROR: %s\n' "$*" >&2; exit 1; }
info() { printf 'lab-observed-state-smoke: %s\n' "$*"; }
require_tool() { command -v "$1" >/dev/null 2>&1 || fail "required tool '$1' is missing"; }

# shellcheck source=lib/lab-ha-transfer.sh
. "$(dirname "$0")/lib/lab-ha-transfer.sh"

observer_work_dir() {
  local dir="${LAB_OBSERVED_STATE_WORK_DIR:-.hexdns-lab/observed-state}"
  mkdir -p "$dir"
  chmod 700 "$dir" 2>/dev/null || true
  printf '%s\n' "$dir"
}

observer_output_path() {
  if [ -n "${LAB_OBSERVED_STATE_OUTPUT:-}" ]; then
    printf '%s\n' "$LAB_OBSERVED_STATE_OUTPUT"
    return 0
  fi
  printf '%s/observed-state.json\n' "$(observer_work_dir)"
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

require_tool docker
require_tool dig
require_tool curl
require_tool python3

lab_ha_prepare_transfer

primary_serial="$(soa_serial 1155 || true)"
[ -n "$primary_serial" ] || fail "primary authoritative did not return SOA"

record_name="observed-state-$(date +%s).corp.internal."
next_serial="$((primary_serial + 1))"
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

updated_secondary_serial="$(soa_serial 1255 || true)"
[ "$updated_secondary_serial" = "$next_serial" ] || fail "secondary serial did not update through transfer expected=$next_serial actual=$updated_secondary_serial"
updated_secondary_2_serial="$(soa_serial 1355 || true)"
[ "$updated_secondary_2_serial" = "$next_serial" ] || fail "secondary-2 serial did not update through transfer expected=$next_serial actual=$updated_secondary_2_serial"

lab_ha_compose --profile ha up -d ha-unbound-site-a ha-unbound-site-b ha-dnsdist-site-a ha-dnsdist-site-b >/dev/null
sleep 3

output_path="$(observer_output_path)"
python3 - "$output_path" "$record_name" "$LAB_OBSERVED_STATE_RECORD_IP" "$LAB_OBSERVED_STATE_RECORD_TTL" "$next_serial" <<'PY'
import hashlib
import json
import re
import subprocess
import sys
from datetime import datetime, timezone

output_path, fqdn, expected_ip, expected_ttl, expected_serial = sys.argv[1:6]
expected_ttl = int(expected_ttl)

sources = [
    {"source": "hidden-primary", "role": "hidden_primary", "port": 1155, "protocol": "udp", "kind": "authoritative"},
    {"source": "secondary-1", "role": "secondary", "port": 1255, "protocol": "udp", "kind": "authoritative"},
    {"source": "secondary-2", "role": "secondary", "port": 1355, "protocol": "udp", "kind": "authoritative"},
    {"source": "site-a-authoritative-vip-udp", "role": "authoritative_vip", "port": 1153, "protocol": "udp", "kind": "dnsdist_vip"},
    {"source": "site-a-authoritative-vip-tcp", "role": "authoritative_vip", "port": 1153, "protocol": "tcp", "kind": "dnsdist_vip"},
    {"source": "site-b-authoritative-vip-udp", "role": "authoritative_vip", "port": 1253, "protocol": "udp", "kind": "dnsdist_vip"},
    {"source": "site-b-authoritative-vip-tcp", "role": "authoritative_vip", "port": 1253, "protocol": "tcp", "kind": "dnsdist_vip"},
    {"source": "site-a-resolver", "role": "recursive_resolver", "port": 1154, "protocol": "udp", "kind": "resolver"},
    {"source": "site-b-resolver", "role": "recursive_resolver", "port": 1254, "protocol": "udp", "kind": "resolver"},
]

def digest_document(document):
    encoded = json.dumps(document, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()

def run_dig(port, protocol, name, rrtype):
    command = [
        "dig",
        "@127.0.0.1",
        "-p",
        str(port),
        name,
        rrtype,
        "+time=2",
        "+tries=1",
        "+comments",
        "+answer",
    ]
    if protocol == "tcp":
        command.append("+tcp")
    result = subprocess.run(command, check=False, text=True, capture_output=True)
    output = (result.stdout or "") + (result.stderr or "")
    status = "UNKNOWN"
    match = re.search(r"status:\s*([A-Z]+)", output)
    if match:
        status = match.group(1)
    answers = []
    ttl = None
    for line in output.splitlines():
        if not line or line.startswith(";"):
            continue
        fields = line.split()
        if len(fields) < 5:
            continue
        if fields[0].lower() != name.lower() or fields[2].upper() != "IN" or fields[3].upper() != rrtype:
            continue
        ttl = int(fields[1])
        answers.append(" ".join(fields[4:]))
    return status, sorted(answers), ttl, output

def query_source(source):
    observed_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    rcode, answers, ttl, raw_answer = run_dig(source["port"], source["protocol"], fqdn, "A")
    soa_rcode, soa_answers, _, raw_soa = run_dig(source["port"], source["protocol"], "corp.internal.", "SOA")
    soa_serial = ""
    if soa_answers:
        soa_parts = soa_answers[0].split()
        if len(soa_parts) >= 3:
            soa_serial = soa_parts[2]

    rrset_document = {
        "schemaVersion": "hexdns-observed-rrset-v1",
        "zone": "corp.internal.",
        "fqdn": fqdn,
        "recordType": "A",
        "ttl": ttl,
        "values": answers,
        "observationSource": source["source"],
    }
    rrset_digest = digest_document(rrset_document)
    source_zone_digest = digest_document({
        "schemaVersion": "hexdns-observed-source-zone-v1",
        "zone": "corp.internal.",
        "observationSource": source["source"],
        "rrsetDigest": rrset_digest,
        "soaSerial": soa_serial,
    })
    matched = rcode == "NOERROR" and answers == [expected_ip] and ttl is not None and 0 < ttl <= expected_ttl
    serial_matched = soa_rcode == "NOERROR" and soa_serial == expected_serial
    if not matched:
        drift_state = "RRSET_DRIFT"
    elif serial_matched:
        drift_state = "NONE"
    else:
        drift_state = "SOA_SERIAL_DIVERGED"

    return {
        "observationSource": source["source"],
        "role": source["role"],
        "server": "127.0.0.1",
        "port": source["port"],
        "protocol": source["protocol"],
        "zoneId": "lab:corp.internal.",
        "zone": "corp.internal.",
        "fqdn": fqdn,
        "recordType": "A",
        "rcode": rcode,
        "completeObservedRRset": answers,
        "observedTTL": ttl,
        "rrsetDigest": rrset_digest,
        "zoneDigest": source_zone_digest,
        "soaSerial": soa_serial,
        "rrsetState": "MATCHED" if matched else "MISMATCHED",
        "desiredGeneration": f"lab-soa-{expected_serial}",
        "bestKnownObservedGeneration": f"soa:{soa_serial}" if soa_serial else "",
        "observationTimestamp": observed_at,
        "convergenceState": "MATCHED" if matched else "MISMATCHED",
        "driftState": drift_state,
        "soaSerialState": "MATCHED" if serial_matched else "MISMATCHED",
        "dnssecState": "NOT_CHECKED",
        "secondaryTransferState": "MATCHED" if source["role"] != "secondary" or serial_matched else "MISMATCHED",
        "dnsdistVipResult": "MATCHED" if source["kind"] != "dnsdist_vip" or matched else "MISMATCHED",
        "resolverResult": "MATCHED" if source["kind"] != "resolver" or matched else "MISMATCHED",
        "rawAnswerLineCount": len(raw_answer.splitlines()),
        "rawSOALineCount": len(raw_soa.splitlines()),
    }

observations = [query_source(source) for source in sources]
failures = [
    item
    for item in observations
    if item["rrsetState"] != "MATCHED"
    or (item["role"] in ("hidden_primary", "secondary") and item["soaSerialState"] != "MATCHED")
]
if failures:
    print(json.dumps({"failures": failures}, indent=2, sort_keys=True), file=sys.stderr)
    raise SystemExit("one or more observation sources did not match the transferred RRset")

serial_diverged = any(item["soaSerialState"] != "MATCHED" for item in observations)
vip_serial_diverged = any(
    item["role"] == "authoritative_vip" and item["soaSerialState"] != "MATCHED"
    for item in observations
)
resolver_serial_diverged = any(
    item["role"] == "recursive_resolver" and item["soaSerialState"] != "MATCHED"
    for item in observations
)

zone_digest = digest_document({
    "schemaVersion": "hexdns-observed-zone-v1",
    "zone": "corp.internal.",
    "fqdn": fqdn,
    "recordType": "A",
    "sources": [
        {
            "source": item["observationSource"],
            "rrsetDigest": item["rrsetDigest"],
            "soaSerial": item["soaSerial"],
        }
        for item in observations
    ],
})

artifact = {
    "schemaVersion": "hexdns-observed-state-v1",
    "zoneId": "lab:corp.internal.",
    "zone": "corp.internal.",
    "fqdn": fqdn,
    "recordType": "A",
    "expectedRRset": [expected_ip],
    "expectedTTL": expected_ttl,
    "observedTTL": {
        "min": min(item["observedTTL"] for item in observations if item["observedTTL"] is not None),
        "max": max(item["observedTTL"] for item in observations if item["observedTTL"] is not None),
    },
    "rrsetDigest": digest_document({
        "schemaVersion": "hexdns-observed-expected-rrset-v1",
        "zone": "corp.internal.",
        "fqdn": fqdn,
        "recordType": "A",
        "ttl": expected_ttl,
        "values": [expected_ip],
    }),
    "zoneDigest": zone_digest,
    "soaSerial": expected_serial,
    "desiredGeneration": f"lab-soa-{expected_serial}",
    "bestKnownObservedGeneration": f"soa:{expected_serial}",
    "observationTimestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    "convergenceState": "RRSET_CONVERGED_SERIAL_DIVERGED" if serial_diverged else "CONVERGED",
    "driftState": "SOA_SERIAL_DIVERGED" if serial_diverged else "NONE",
    "dnssecState": "NOT_CHECKED",
    "secondaryTransferState": "CONVERGED",
    "dnsdistVipResult": "MATCHED_RRSET_SERIAL_DIVERGED" if vip_serial_diverged else "MATCHED",
    "resolverResult": "MATCHED_RRSET_SERIAL_DIVERGED" if resolver_serial_diverged else "MATCHED",
    "observations": observations,
}

with open(output_path, "w", encoding="utf-8") as handle:
    json.dump(artifact, handle, indent=2, sort_keys=True)
    handle.write("\n")
PY

python3 - "$output_path" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as handle:
    artifact = json.load(handle)
if artifact["schemaVersion"] != "hexdns-observed-state-v1":
    raise SystemExit("unexpected observed-state schema")
if artifact["convergenceState"] not in {"CONVERGED", "RRSET_CONVERGED_SERIAL_DIVERGED"}:
    raise SystemExit("observed RRset did not converge")
if artifact["driftState"] not in {"NONE", "SOA_SERIAL_DIVERGED"}:
    raise SystemExit("observed state contains RRset drift")
if len(artifact["observations"]) < 9:
    raise SystemExit("observed state did not include every lab source")
required_fields = {
    "zoneId",
    "fqdn",
    "recordType",
    "completeObservedRRset",
    "observedTTL",
    "rrsetDigest",
    "zoneDigest",
    "soaSerial",
    "rrsetState",
    "observationSource",
    "desiredGeneration",
    "bestKnownObservedGeneration",
    "observationTimestamp",
    "convergenceState",
    "driftState",
    "dnssecState",
    "secondaryTransferState",
    "dnsdistVipResult",
    "resolverResult",
}
for observation in artifact["observations"]:
    missing = sorted(required_fields - observation.keys())
    if missing:
        raise SystemExit(f"observation {observation.get('observationSource')} missing fields {missing}")
print(json.dumps({
    "schemaVersion": artifact["schemaVersion"],
    "fqdn": artifact["fqdn"],
    "soaSerial": artifact["soaSerial"],
    "convergenceState": artifact["convergenceState"],
    "driftState": artifact["driftState"],
    "sources": [item["observationSource"] for item in artifact["observations"]],
}, indent=2, sort_keys=True))
PY

info "canonical observed-state artifact written to $output_path"
info "observed-state proof is DNS-query based and lab-scoped; it is not Manager/provider read-back or production observer evidence"
info "PASS"
