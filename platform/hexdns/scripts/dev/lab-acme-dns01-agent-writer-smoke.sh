#!/usr/bin/env bash
set -euo pipefail
umask 077

COMPOSE_FILE="${COMPOSE_FILE:-deploy/lab/docker-compose.yml}"
COMPOSE_TLS_FILE="${COMPOSE_TLS_FILE:-deploy/lab/docker-compose.l3-tls.yml}"
MANAGER_URL="${MANAGER_URL:-https://127.0.0.1:18443}"
HEXDNS_LAB_NETWORK="${HEXDNS_LAB_NETWORK:-${COMPOSE_PROJECT_NAME:-lab}_lab}"
LAB_ADMIN_USERNAME="${HEXDNS_LAB_ADMIN_USERNAME:-lab-admin}"
LAB_ADMIN_PASSWORD="${HEXDNS_LAB_ADMIN_PASSWORD:-hexdns-lab-admin-change-me}"
GO_IMAGE="${GO_IMAGE:-golang:1.22-alpine}"
powerdns_lab_secret_env=HEXDNS_LAB_POWERDNS_API_KEY
powerdns_writer_secret_env=HEXDNS_POWERDNS_API_KEY
zone_writer_inline_secret_env=HEXDNS_ZONE_WRITER_ALLOW_INLINE_API_KEY
export "$powerdns_lab_secret_env=${!powerdns_lab_secret_env:-lab-api-key}"
export "$powerdns_writer_secret_env=${!powerdns_lab_secret_env}"
export "$zone_writer_inline_secret_env=true"
PDNS_PORT="${PDNS_PORT:-5300}"
ACME_DNS01_HA_MODE="${HEXDNS_LAB_ACME_DNS01_HA:-false}"
AGENT_RUN_TIMEOUT_SECONDS="${AGENT_RUN_TIMEOUT_SECONDS:-240}"
PRODUCT_VERSION=""
SESSION_BEARER=""
ACME_BEARER=""
HEXSHIELD_BEARER=""
ACME_DNS01_INTENT_ID=""
RUN_ID="${HEXDNS_LAB_ACME_DNS01_RUN_ID:-$(date +%s)}"
WRITER_CONTAINER_NAME="${WRITER_CONTAINER_NAME:-hexdns-acme-dns01-zone-writer-$RUN_ID}"
WRITER_SOCKET_VOLUME="${WRITER_SOCKET_VOLUME:-hexdns-acme-dns01-zone-writer-socket-$RUN_ID}"
WRITER_STATE_VOLUME="${WRITER_STATE_VOLUME:-hexdns-acme-dns01-zone-writer-state-$RUN_ID}"
ZONE_NAME="${ZONE_NAME:-acme-agent-$RUN_ID.corp.internal}"
ZONE_FQDN="$(printf '%s.' "${ZONE_NAME%.}")"
CHALLENGE_HOST="${CHALLENGE_HOST:-app}"
CHALLENGE_FQDN="_acme-challenge.$CHALLENGE_HOST.$ZONE_FQDN"
CHALLENGE_VALUE="${CHALLENGE_VALUE:-ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopq}"
ACME_DNS01_TTL="${ACME_DNS01_TTL:-30}"
AGENT_HOSTNAME="${AGENT_HOSTNAME:-lab-acme-agent-$RUN_ID}"
PRESENT_CONFIG_VERSION="${PRESENT_CONFIG_VERSION:-acme-dns01-agent-present-$RUN_ID}"
CLEANUP_CONFIG_VERSION="${CLEANUP_CONFIG_VERSION:-acme-dns01-agent-cleanup-$RUN_ID}"
EVIDENCE_DIR="${EVIDENCE_DIR:-.hexdns-lab/acme-dns01-agent-writer}"
OBSERVATION_PATH="${OBSERVATION_PATH:-$EVIDENCE_DIR/smoke-observation.json}"
KEEP_LAB_RUNNING="${KEEP_LAB_RUNNING:-false}"
HEXDNS_LAB_HANDOFF_ENV="${HEXDNS_LAB_HANDOFF_ENV:-}"
PDNS_AUTH_SERVICE="pdns-auth"
POWERDNS_API_URL="http://pdns-auth:8081"
ACME_AUTHORITATIVE_SERVER="pdns-auth"
HA_PRESENT_SECONDARY_TXT=""
HA_PRESENT_SECONDARY_2_TXT=""
HA_PRESENT_SITE_A_GATEWAY_TXT=""
HA_PRESENT_SITE_B_GATEWAY_TXT=""
HA_CLEANUP_SECONDARY_ABSENT="false"
HA_CLEANUP_SECONDARY_2_ABSENT="false"
HA_CLEANUP_SITE_A_GATEWAY_ABSENT="false"
HA_CLEANUP_SITE_B_GATEWAY_ABSENT="false"
HA_TRANSFER_MODE=""
HA_GATEWAY_CLEANUP_OBSERVATION=""
HA_PRESENT_OBSERVED_STATE_ID=""
HA_PRESENT_OBSERVED_STATE_HISTORY_MATCHED="false"
HA_CLEANUP_OBSERVED_STATE_ID=""
HA_CLEANUP_OBSERVED_STATE_HISTORY_MATCHED="false"
HEXSHIELD_APP_RECORD_MODE="${HEXDNS_LAB_HEXSHIELD_APP_RECORD:-false}"
HEXSHIELD_HOST="${HEXSHIELD_HOST:-hexshield-app}"
HEXSHIELD_FQDN="$HEXSHIELD_HOST.$ZONE_FQDN"
HEXSHIELD_TTL="${HEXSHIELD_TTL:-60}"
HEXSHIELD_GATEWAY_ID="${HEXSHIELD_GATEWAY_ID:-gw-prod-edge-1}"
HEXSHIELD_A_VALUE_1="${HEXSHIELD_A_VALUE_1:-10.20.60.81}"
HEXSHIELD_A_VALUE_2="${HEXSHIELD_A_VALUE_2:-10.20.60.82}"
HEXSHIELD_CHANGE_ID=""
HEXSHIELD_DELIVERY_STATUS=""
HEXSHIELD_AGENT_STATUS=""
HEXSHIELD_APPLIED_STATUS=""
HEXSHIELD_WRITER_STATUS=""
HEXSHIELD_WRITER_SERIAL=""
HEXSHIELD_HIDDEN_PRIMARY_A=""
HEXSHIELD_SECONDARY_1_A=""
HEXSHIELD_SECONDARY_2_A=""
HEXSHIELD_SITE_A_GATEWAY_A=""
HEXSHIELD_SITE_B_GATEWAY_A=""
HEXSHIELD_OBSERVED_STATE_ID=""
HEXSHIELD_AUTHORITATIVE_VERIFICATION=""
HEXSHIELD_RETAINED_BINDING_READBACK="false"
HEXSHIELD_FILTERLESS_AUTHORITATIVE_VERIFICATION="false"

if [ "$ACME_DNS01_HA_MODE" = "true" ]; then
  PDNS_PORT="${HEXDNS_LAB_ACME_DNS01_HA_PRIMARY_PORT:-1155}"
  PDNS_AUTH_SERVICE="pdns-auth-ha-primary"
  POWERDNS_API_URL="http://pdns-auth-ha-primary:8081"
  ACME_AUTHORITATIVE_SERVER="pdns-auth-ha-secondary"
  if [ "${EVIDENCE_DIR:-.hexdns-lab/acme-dns01-agent-writer}" = ".hexdns-lab/acme-dns01-agent-writer" ]; then
    EVIDENCE_DIR=".hexdns-lab/acme-dns01-agent-writer-ha"
    OBSERVATION_PATH="$EVIDENCE_DIR/smoke-observation.json"
  fi
  export LAB_HA_ZONE="$ZONE_FQDN"
  LAB_HA_CALLER="lab-acme-dns01-agent-writer-smoke"
  # shellcheck source=lib/lab-ha-transfer.sh
  . "$(dirname "$0")/lib/lab-ha-transfer.sh"
fi

fail() {
  printf 'lab-acme-dns01-agent-writer-smoke: ERROR: %s\n' "$*" >&2
  exit 1
}

info() {
  printf 'lab-acme-dns01-agent-writer-smoke: %s\n' "$*"
}

require_tool() {
  if ! command -v "$1" >/dev/null 2>&1; then
    fail "required tool '$1' is missing"
  fi
}

compose() {
  docker compose -f "$COMPOSE_FILE" -f "$COMPOSE_TLS_FILE" "$@"
}

service_running() {
  compose ps --status running --services | grep -qx "$1"
}

curl_json() {
  curl -fsS "${CURL_MANAGER_ARGS[@]}" -H 'Content-Type: application/json' "$@"
}

curl_json_bearer() {
  local bearer="$1"
  shift
  printf 'Authorization: Bearer %s\n' "$bearer" \
    | curl -fsS "${CURL_MANAGER_ARGS[@]}" -H 'Content-Type: application/json' --header @- "$@"
}

post_json_bearer() {
  local bearer="$1"
  local url="$2"
  local idempotency_key="$3"
  local payload_file="$4"
  shift 4
  local response_file status expected
  response_file="$(mktemp "$tmpdir/http-response.XXXXXX")"
  status="$(printf 'Authorization: Bearer %s\n' "$bearer" \
    | curl -sS "${CURL_MANAGER_ARGS[@]}" -o "$response_file" -w '%{http_code}' \
      -H 'Content-Type: application/json' --header @- \
      -H "Idempotency-Key: $idempotency_key" \
      -X POST "$url" \
      --data-binary @"$payload_file")"
  for expected in "$@"; do
    if [ "$status" = "$expected" ]; then
      cat "$response_file"
      return 0
    fi
  done
  printf 'HTTP %s response from %s:\n%s\n' "$status" "$url" "$(cat "$response_file")" >&2
  fail "unexpected HTTP status $status"
}

json_data_field() {
  local field="$1"
  python3 -c 'import json,sys; data=json.load(sys.stdin).get("data") or {}; print(data.get(sys.argv[1], ""))' "$field"
}

json_bool_field() {
  local field="$1"
  python3 -c 'import json,sys; data=json.load(sys.stdin).get("data") or {}; value=data.get(sys.argv[1]); print("true" if value is True else "false" if value is False else "")' "$field"
}

json_error_code() {
  python3 -c 'import json,sys
try:
    errors=json.load(sys.stdin).get("errors") or []
    print(errors[0].get("code","") if errors else "")
except Exception:
    print("")'
}

manager_db_query() {
  compose exec -T manager-db psql -X -qAt -v ON_ERROR_STOP=1 -U hexdns -d hexdns_manager "$@"
}

write_auth_payloads() {
  local bootstrap_body_file="$1"
  local login_body_file="$2"
  {
    printf '%s\0' "$LAB_ADMIN_USERNAME"
    printf '%s\0' "$LAB_ADMIN_PASSWORD"
  } | python3 -c '
import json
import sys

parts = sys.stdin.buffer.read().split(b"\0")
username = parts[0].decode("utf-8")
password = parts[1].decode("utf-8")
bootstrap_path, login_path = sys.argv[1], sys.argv[2]
with open(bootstrap_path, "w", encoding="utf-8") as handle:
    json.dump({"username": username, "password": password, "displayName": "Lab Admin"}, handle, separators=(",", ":"))
with open(login_path, "w", encoding="utf-8") as handle:
    json.dump({"username": username, "password": password}, handle, separators=(",", ":"))
' "$bootstrap_body_file" "$login_body_file"
  chmod 0600 "$bootstrap_body_file" "$login_body_file"
}

write_json_payload() {
  local output="$1"
  local kind="$2"
  shift 2
  python3 - "$output" "$kind" "$@" <<'PY'
import json
import sys
from datetime import datetime, timedelta, timezone

path, kind, *args = sys.argv[1:]
if kind == "zone":
    zone_name, = args
    payload = {"name": zone_name.rstrip("."), "type": "primary", "defaultTtl": 300, "owner": "lab-acme-dns01-agent-writer"}
elif kind == "api-token":
    zone_fqdn, = args
    payload = {
        "displayName": "lab acme dns01 agent writer",
        "scopes": [
            "dns01:read",
            "dns01:present",
            "dns01:cleanup",
            "dns01:check",
            f"dns01:zone:{zone_fqdn}",
        ],
    }
elif kind == "hexshield-api-token":
    zone_fqdn, fqdn, gateway_id, value_1, value_2, ttl = args
    payload = {
        "displayName": "lab hexshield application record agent writer",
        "scopes": [
            "hexshield:read",
            "hexshield:application_records:write",
            f"hexshield:zone:{zone_fqdn}",
            "hexshield:environment:prod",
            "hexshield:site:dc1",
            "hexshield:application:checkout",
            f"hexshield:fqdn:{fqdn}",
            "hexshield:record-type:A",
            f"hexshield:gateway:{gateway_id}",
            f"hexshield:gateway-value:A:{value_1}",
            f"hexshield:gateway-value:A:{value_2}",
            f"hexshield:max-ttl:{ttl}",
        ],
    }
elif kind == "change-set":
    generation, zone_hash, zone_fqdn = args
    serial = "2026072500"
    payload = {
        "schemaVersion": "hexdns-zone-change-set-v1",
        "canonicalizerVersion": "hexdns-dns-v1",
        "expectedZoneGeneration": int(generation),
        "expectedDesiredZoneHash": zone_hash,
        "operations": [
            {
                "action": "replace",
                "name": "@",
                "type": "SOA",
                "ttl": 300,
                "values": [f"ns1.{zone_fqdn} hostmaster.{zone_fqdn} {serial} 3600 600 86400 300"],
            },
            {"action": "replace", "name": "@", "type": "NS", "ttl": 300, "values": [f"ns1.{zone_fqdn}"]},
            {"action": "replace", "name": "www", "type": "A", "ttl": 300, "values": ["10.20.30.50"]},
        ],
    }
elif kind == "enrollment-token":
    payload = {"allowedRoles": ["auth-primary"], "allowedSite": "DC1"}
elif kind == "agent-config":
    hostname, enrollment_token = args
    payload = {
        "hostname": hostname,
        "site": "DC1",
        "roles": ["auth-primary"],
        "managerUrl": "https://manager-api:8443",
        "stateDir": "/agent-state/state",
        "enrollmentToken": enrollment_token,
        "authMode": "mtls",
        "requireMTLS": True,
        "caCertPath": "/agent-state/tls-ca.crt",
        "allowApply": True,
        "verifyDesiredStateSignature": True,
        "desiredStateSigningPublicKeyFile": "/agent-state/desired-state.pub",
        "desiredStateExpiryEnforced": True,
        "requireZoneDeliveryFences": True,
        "zoneWriterEnabled": True,
        "zoneWriterSocketPath": "/run/hexdns-zone-writer/writer.sock",
        "healthGateEnabled": True,
        "allowServiceReload": False,
        "requireDNSProbeSuccess": False,
    }
elif kind == "present":
    zone_fqdn, challenge_host, challenge_fqdn, challenge_value, ttl = args
    payload = {
        "zone": zone_fqdn,
        "fqdn": f"{challenge_host}.{zone_fqdn}",
        "challenge_fqdn": challenge_fqdn,
        "value": challenge_value,
        "ttl": int(ttl),
    }
elif kind == "cleanup":
    zone_fqdn, challenge_fqdn, challenge_value = args
    payload = {"zone": zone_fqdn, "challenge_fqdn": challenge_fqdn, "value": challenge_value}
elif kind == "check":
    zone_fqdn, challenge_fqdn, challenge_value = args
    payload = {"zone": zone_fqdn, "challenge_fqdn": challenge_fqdn, "expected_value": challenge_value, "timeout_seconds": 5}
elif kind == "hexshield-application-record":
    zone_fqdn, fqdn, gateway_id, value_1, value_2, ttl = args
    payload = {
        "serviceIdentity": "hexshield-prod",
        "applicationId": "checkout",
        "applicationGeneration": "42",
        "applicationOwner": "payments-team",
        "environment": "prod",
        "site": "dc1",
        "namespace": "payments",
        "zone": zone_fqdn,
        "fqdn": fqdn,
        "recordType": "A",
        "values": [value_2, value_1],
        "gatewayClusterId": gateway_id,
        "approvedGatewayVIPs": [value_1, value_2],
        "ttl": int(ttl),
        "correlationId": "lab-hexshield-agent-writer",
        "requestExpiresAt": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat().replace("+00:00", "Z"),
        "approvalContext": {
            "approvalId": "lab-hexshield-approval",
            "approvedBy": "hexshield-policy",
        },
    }
elif kind == "desired":
    config_version, zone_fqdn = args
    payload = {
        "configVersion": config_version,
        "roles": ["auth-primary"],
        "site": "DC1",
        "internalZones": [zone_fqdn],
        "trustedCidrs": ["10.0.0.0/8"],
        "authServers": ["172.28.53.10@53"],
        "strictAirgap": True,
    }
elif kind == "dns-apply-zone":
    zone_id, = args
    payload = {"operation": "create_zone", "zoneId": zone_id, "reason": "lab setup for fenced Agent ACME DNS-01 writer smoke"}
else:
    raise SystemExit(f"unsupported payload kind {kind}")
with open(path, "w", encoding="utf-8") as handle:
    json.dump(payload, handle, separators=(",", ":"))
PY
  chmod 0600 "$output"
}

wait_for_manager() {
  local i
  for i in $(seq 1 90); do
    if curl -fsS "${CURL_MANAGER_ARGS[@]}" "$MANAGER_URL/readyz" >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  fail "Manager API did not become ready at $MANAGER_URL"
}

wait_for_powerdns_api() {
  local pdns_container
  pdns_container="$(compose ps -q "$PDNS_AUTH_SERVICE")"
  if [ -z "$pdns_container" ]; then
    fail "$PDNS_AUTH_SERVICE container is not available"
  fi
  docker run --rm --network "container:$pdns_container" -e "$powerdns_lab_secret_env" "$GO_IMAGE" \
    sh -euc 'for i in $(seq 1 45); do wget -q -O- --header "X-API-Key: $HEXDNS_LAB_POWERDNS_API_KEY" http://127.0.0.1:8081/api/v1/servers/localhost >/dev/null 2>&1 && exit 0; sleep 1; done; exit 1' \
    || fail "PowerDNS API did not become ready"
}

manager_bootstrap_login() {
  local bootstrap_body_file bootstrap_tmp bootstrap_status login_body_file login_json
  bootstrap_body_file="$tmpdir/bootstrap-body.json"
  login_body_file="$tmpdir/login-body.json"
  write_auth_payloads "$bootstrap_body_file" "$login_body_file"
  bootstrap_tmp="$(mktemp "$tmpdir/bootstrap-response.XXXXXX")"
  bootstrap_status="$(curl -sS "${CURL_MANAGER_ARGS[@]}" -o "$bootstrap_tmp" -w '%{http_code}' -H 'Content-Type: application/json' \
    -H "Idempotency-Key: lab-acme-agent-bootstrap-$RUN_ID" \
    -X POST "$MANAGER_URL/api/v1/auth/bootstrap" \
    --data-binary @"$bootstrap_body_file")"
  if [ "$bootstrap_status" != "201" ]; then
    if [ "$bootstrap_status" != "409" ] || [ "$(cat "$bootstrap_tmp" | json_error_code)" != "BOOTSTRAP_DISABLED" ]; then
      printf 'Bootstrap response:\n%s\n' "$(cat "$bootstrap_tmp")" >&2
      rm -f "$bootstrap_tmp"
      fail "Manager bootstrap failed with HTTP $bootstrap_status"
    fi
  fi
  rm -f "$bootstrap_tmp"

  login_json="$(curl_json -X POST "$MANAGER_URL/api/v1/auth/login" --data-binary @"$login_body_file")"
  SESSION_BEARER="$(printf '%s' "$login_json" | json_data_field token)"
  if [ -z "$SESSION_BEARER" ]; then
    fail "Manager login did not return a bearer token"
  fi
}

agent_run() {
  local -a command=(docker run --rm --pull never)
  command+=( \
    --network "$HEXDNS_LAB_NETWORK" \
    --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    --pids-limit 256 --memory 2g --cpus 2 --user "$(id -u):$(id -g)" \
    --tmpfs /tmp:rw,exec,nosuid,nodev,size=1g,mode=1777 \
    --env HOME=/tmp --env GOCACHE=/tmp/go-build --env GOMODCACHE=/tmp/go-mod \
    --mount "type=bind,src=$PWD,dst=/workspace,readonly" \
    --mount "type=bind,src=$tmpdir/agent,dst=/agent-state" \
    --mount "type=volume,src=$WRITER_SOCKET_VOLUME,dst=/run/hexdns-zone-writer,readonly" \
    -w /workspace/services/agent \
    "$GO_IMAGE" go run -trimpath -ldflags "-X main.buildVersion=$PRODUCT_VERSION" ./cmd/hexdns-agent "$@")
  python3 - "$AGENT_RUN_TIMEOUT_SECONDS" "${command[@]}" <<'PY'
import subprocess
import sys

try:
    timeout = float(sys.argv[1])
    if not 0 < timeout <= 900:
        raise ValueError
    result = subprocess.run(sys.argv[2:], timeout=timeout, check=False)
except (subprocess.TimeoutExpired, ValueError):
    print("lab-acme-dns01-agent-writer-smoke: Agent command timed out or timeout is invalid", file=sys.stderr)
    raise SystemExit(124)
raise SystemExit(result.returncode)
PY
}

init_zone_writer_volumes() {
  docker volume create "$WRITER_SOCKET_VOLUME" >/dev/null
  docker volume create "$WRITER_STATE_VOLUME" >/dev/null
  docker run --rm --pull never --user 0:0 \
    --env LAB_UID="$(id -u)" --env LAB_GID="$(id -g)" \
    --mount "type=volume,src=$WRITER_SOCKET_VOLUME,dst=/run/hexdns-zone-writer" \
    --mount "type=volume,src=$WRITER_STATE_VOLUME,dst=/writer-state" \
    "$GO_IMAGE" sh -euc '
      rm -f /run/hexdns-zone-writer/writer.sock
      chown "$LAB_UID:$LAB_GID" /run/hexdns-zone-writer /writer-state
      chmod 0700 /run/hexdns-zone-writer /writer-state
    '
}

zone_writer_socket_ready() {
  docker run --rm --pull never \
    --mount "type=volume,src=$WRITER_SOCKET_VOLUME,dst=/run/hexdns-zone-writer,readonly" \
    "$GO_IMAGE" sh -euc 'test -S /run/hexdns-zone-writer/writer.sock' >/dev/null 2>&1
}

start_zone_writer() {
  docker rm -f "$WRITER_CONTAINER_NAME" >/dev/null 2>&1 || true
  init_zone_writer_volumes
  docker run -d --pull never --name "$WRITER_CONTAINER_NAME" \
    --network "$HEXDNS_LAB_NETWORK" \
    --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    --pids-limit 256 --memory 2g --cpus 2 --user "$(id -u):$(id -g)" \
    --tmpfs /tmp:rw,exec,nosuid,nodev,size=1g,mode=1777 \
    --env HOME=/tmp --env GOCACHE=/tmp/go-build --env GOMODCACHE=/tmp/go-mod \
    --env HEXDNS_ZONE_WRITER_SOCKET_PATH=/run/hexdns-zone-writer/writer.sock \
    --env HEXDNS_ZONE_WRITER_FENCE_STATE_PATH=/writer-state/fence-state.json \
    --env "HEXDNS_POWERDNS_API_URL=$POWERDNS_API_URL" \
    --env "$powerdns_writer_secret_env" \
    --env "$zone_writer_inline_secret_env" \
    --env HEXDNS_ZONE_WRITER_ALLOW_HTTP=true \
    --env HEXDNS_ZONE_WRITER_POWERDNS_AUTHORITY_MARKER=true \
    --mount "type=bind,src=$PWD,dst=/workspace,readonly" \
    --mount "type=volume,src=$WRITER_SOCKET_VOLUME,dst=/run/hexdns-zone-writer" \
    --mount "type=volume,src=$WRITER_STATE_VOLUME,dst=/writer-state" \
    -w /workspace/services/agent \
    "$GO_IMAGE" go run -trimpath -ldflags "-X main.buildVersion=$PRODUCT_VERSION" ./cmd/hexdns-zone-writer >/dev/null
  local i
  for i in $(seq 1 60); do
    if zone_writer_socket_ready; then
      return 0
    fi
    if ! docker ps --format '{{.Names}}' | grep -qx "$WRITER_CONTAINER_NAME"; then
      docker logs "$WRITER_CONTAINER_NAME" >&2 || true
      fail "zone writer container exited before opening its socket"
    fi
    sleep 1
  done
  docker logs "$WRITER_CONTAINER_NAME" >&2 || true
  fail "zone writer did not open its Unix socket"
}

dig_txt_values() {
  local name="$1"
  local port="${2:-$PDNS_PORT}"
  dig @"127.0.0.1" -p "$port" "$name" TXT +time=2 +tries=1 +short \
    | sed -e 's/^"//' -e 's/"$//' -e 's/" "//g' \
    | sort
}

expect_txt_exact() {
  local name="$1"
  local expected="$2"
  local port="${3:-$PDNS_PORT}"
  local label="${4:-authoritative TXT}"
  local output i
  for i in $(seq 1 20); do
    output="$(dig_txt_values "$name" "$port" || true)"
    if [ "$output" = "$expected" ]; then
      printf '%s' "$output"
      return 0
    fi
    sleep 1
  done
  printf '%s output for %s on port %s:\n%s\n' "$label" "$name" "$port" "$output" >&2
  fail "$label did not match expected TXT value"
}

expect_txt_absent() {
  local name="$1"
  local port="${2:-$PDNS_PORT}"
  local label="${3:-authoritative TXT}"
  local attempts="${4:-20}"
  local output i
  for i in $(seq 1 "$attempts"); do
    output="$(dig_txt_values "$name" "$port" || true)"
    if [ -z "$output" ]; then
      return 0
    fi
    sleep 1
  done
  printf '%s output for %s on port %s after cleanup:\n%s\n' "$label" "$name" "$port" "$output" >&2
  fail "$label TXT value remained after cleanup"
}

dig_a_values() {
  local name="$1"
  local port="${2:-$PDNS_PORT}"
  dig @"127.0.0.1" -p "$port" "$name" A +time=2 +tries=1 +short | sort
}

expect_a_exact() {
  local name="$1"
  local expected="$2"
  local port="${3:-$PDNS_PORT}"
  local label="${4:-authoritative A}"
  local output i
  for i in $(seq 1 30); do
    output="$(dig_a_values "$name" "$port" || true)"
    if [ "$output" = "$expected" ]; then
      printf '%s' "$output"
      return 0
    fi
    sleep 1
  done
  printf '%s output for %s on port %s:\n%s\n' "$label" "$name" "$port" "$output" >&2
  fail "$label did not match expected A RRset"
}

ha_sql_quote() {
  python3 -c 'import sys; print(sys.argv[1].replace("'"'"'", "'"'"''"'"'"))' "$1"
}

ha_prepare_dynamic_zone_transfer() {
  [ "$ACME_DNS01_HA_MODE" = "true" ] || return 0
  local zone_sql
  zone_sql="$(ha_sql_quote "${ZONE_FQDN%.}")"
  for secondary_db in pdns-ha-secondary-db pdns-ha-secondary-2-db; do
    lab_ha_psql "$secondary_db" pdns_secondary "
    INSERT INTO domains (name, type, master)
    VALUES ('$zone_sql', 'SLAVE', '172.28.53.50')
    ON CONFLICT (name) DO UPDATE SET type = 'SLAVE', master = '172.28.53.50';"
  done
  lab_ha_configure_tsig
  if ! service_running pdns-auth-ha-secondary; then
    compose --profile ha up -d pdns-auth-ha-secondary >/dev/null
  fi
  if ! service_running pdns-auth-ha-secondary-2; then
    compose --profile ha up -d pdns-auth-ha-secondary-2 >/dev/null
  fi
  lab_ha_wait_for_secondary_control
  lab_ha_rediscover_secondaries
}

ha_wait_for_secondary_serial() {
  local expected_serial="$1" secondary_db i observed
  for secondary_db in pdns-ha-secondary-db pdns-ha-secondary-2-db; do
    observed=""
    for i in $(seq 1 60); do
      observed="$(compose exec -T "$secondary_db" psql -X -qAt -v ON_ERROR_STOP=1 -U pdns -d pdns_secondary -v "zone=${ZONE_FQDN%.}" <<'SQL'
SELECT COALESCE(substring(content from ' ([0-9]+) 3600 600 86400 300$'), '')
FROM records
WHERE domain_id = (SELECT id FROM domains WHERE name = :'zone')
  AND type = 'SOA'
ORDER BY id DESC
LIMIT 1;
SQL
)" || observed=""
      if [ "$observed" = "$expected_serial" ]; then
        break
      fi
      sleep 1
    done
    if [ "$observed" != "$expected_serial" ]; then
      fail "$secondary_db did not receive SOA serial $expected_serial through AXFR"
    fi
  done
}

ha_wait_for_secondary_authoritative_serial() {
  local expected_serial="$1" port i observed
  for port in 1255 1355; do
    observed=""
    for i in $(seq 1 60); do
      observed="$(dig @"127.0.0.1" -p "$port" "$ZONE_FQDN" SOA +time=2 +tries=1 +short | awk '{print $3}' || true)"
      if [ "$observed" = "$expected_serial" ]; then
        break
      fi
      sleep 1
    done
    if [ "$observed" != "$expected_serial" ]; then
      fail "secondary authoritative on port $port did not serve SOA serial $expected_serial after AXFR"
    fi
  done
}

ha_notify_transfer_dns01_state() {
  local expected_serial="$1"
  [ "$ACME_DNS01_HA_MODE" = "true" ] || return 0
  ha_prepare_dynamic_zone_transfer
  if ! lab_ha_api PUT "$LAB_HA_PRIMARY_API/api/v1/servers/localhost/zones/${LAB_HA_ZONE}/notify"; then
    fail "PowerDNS primary notify API failed for $ZONE_FQDN"
  fi
  ha_wait_for_secondary_serial "$expected_serial"
  ha_wait_for_secondary_authoritative_serial "$expected_serial"
  HA_TRANSFER_MODE="primary-notify-api-secondary-axfr"
}

ha_start_gateway_path() {
  [ "$ACME_DNS01_HA_MODE" = "true" ] || return 0
  compose --profile ha up -d ha-unbound-site-a ha-unbound-site-b ha-dnsdist-site-a ha-dnsdist-site-b ha-auth-dnsdist-site-a ha-auth-dnsdist-site-b >/dev/null
  sleep 3
}

ha_record_observed_state() {
  [ "$ACME_DNS01_HA_MODE" = "true" ] || return 0
  local phase expected_value expected_ttl expected_serial artifact_path response_path history_path observed_id
  phase="$1"
  expected_value="$2"
  expected_ttl="$3"
  expected_serial="$4"
  artifact_path="$EVIDENCE_DIR/observed-state-$phase-artifact.json"
  response_path="$EVIDENCE_DIR/observed-state-$phase-response.json"
  history_path="$EVIDENCE_DIR/observed-state-$phase-history.json"
  python3 - "$artifact_path" "$zone_id" "$ZONE_FQDN" "$CHALLENGE_FQDN" "$expected_value" "$expected_ttl" "$expected_serial" "$phase" <<'PY'
import hashlib
import json
import re
import subprocess
import sys
from datetime import datetime, timezone

output_path, zone_id, zone, fqdn, expected_txt, expected_ttl, expected_serial, phase = sys.argv[1:9]
expected_ttl = int(expected_ttl)
expected_values = [] if phase == "cleanup" else [expected_txt]

sources = [
    {"source": "hidden-primary", "role": "hidden_primary", "port": 1155, "protocol": "udp", "kind": "authoritative"},
    {"source": "secondary-1", "role": "secondary", "port": 1255, "protocol": "udp", "kind": "authoritative"},
    {"source": "secondary-2", "role": "secondary", "port": 1355, "protocol": "udp", "kind": "authoritative"},
    {"source": "site-a-authoritative-vip-udp", "role": "authoritative_vip", "port": 1156, "protocol": "udp", "kind": "dnsdist_vip"},
    {"source": "site-a-authoritative-vip-tcp", "role": "authoritative_vip", "port": 1156, "protocol": "tcp", "kind": "dnsdist_vip"},
    {"source": "site-b-authoritative-vip-udp", "role": "authoritative_vip", "port": 1256, "protocol": "udp", "kind": "dnsdist_vip"},
    {"source": "site-b-authoritative-vip-tcp", "role": "authoritative_vip", "port": 1256, "protocol": "tcp", "kind": "dnsdist_vip"},
]

def digest_document(document):
    encoded = json.dumps(document, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()

def canonical_record_name(zone, fqdn):
    zone = zone.lower().rstrip(".") + "."
    fqdn = fqdn.lower().rstrip(".") + "."
    if fqdn == zone:
        return "@"
    suffix = "." + zone
    if not fqdn.endswith(suffix):
        raise SystemExit(f"{fqdn} is not inside {zone}")
    return fqdn[:-len(suffix)]

def canonical_rrset_digest(zone, fqdn, rrtype, ttl, values):
    document = {
        "canonicalizerVersion": "hexdns-dns-v1",
        "name": canonical_record_name(zone, fqdn),
        "type": rrtype,
        "ttl": ttl,
        "values": sorted(values),
    }
    encoded = json.dumps(document, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()

def normalize_txt(value):
    value = value.strip()
    value = value.replace('" "', "")
    if value.startswith('"') and value.endswith('"') and len(value) >= 2:
        value = value[1:-1]
    return value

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
        rdata = " ".join(fields[4:])
        answers.append(normalize_txt(rdata) if rrtype == "TXT" else rdata)
    return status, sorted(answers), ttl, output

def query_source(source):
    observed_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    rcode, answers, ttl, _ = run_dig(source["port"], source["protocol"], fqdn, "TXT")
    soa_rcode, soa_answers, _, _ = run_dig(source["port"], source["protocol"], zone, "SOA")
    soa_serial = ""
    if soa_answers:
        soa_parts = soa_answers[0].split()
        if len(soa_parts) >= 3:
            soa_serial = soa_parts[2]
    observed_ttl = ttl if ttl is not None else 0
    digest_ttl = expected_ttl if answers else 0
    rrset_digest = canonical_rrset_digest(zone, fqdn, "TXT", digest_ttl, answers)
    source_zone_digest = digest_document({
        "schemaVersion": "hexdns-observed-source-zone-v1",
        "zone": zone,
        "observationSource": source["source"],
        "rrsetDigest": rrset_digest,
        "soaSerial": soa_serial,
    })
    if expected_values:
        matched = rcode == "NOERROR" and answers == expected_values and ttl is not None and 0 < ttl <= expected_ttl
    else:
        matched = rcode in ("NOERROR", "NXDOMAIN") and answers == [] and ttl is None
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
        "zoneId": zone_id,
        "zone": zone,
        "fqdn": fqdn,
        "recordType": "TXT",
        "rcode": rcode,
        "completeObservedRRset": answers,
        "observedTTL": observed_ttl,
        "rrsetDigest": rrset_digest,
        "zoneDigest": source_zone_digest,
        "soaSerial": soa_serial,
        "rrsetState": "MATCHED" if matched else "MISMATCHED",
        "desiredGeneration": f"soa:{expected_serial}",
        "bestKnownObservedGeneration": f"soa:{soa_serial}" if soa_serial else "",
        "observationTimestamp": observed_at,
        "convergenceState": "MATCHED" if matched else "MISMATCHED",
        "driftState": drift_state,
        "soaSerialState": "MATCHED" if serial_matched else "MISMATCHED",
        "dnssecState": "NOT_CHECKED",
        "secondaryTransferState": "MATCHED" if source["role"] != "secondary" or serial_matched else "MISMATCHED",
        "dnsdistVipResult": "MATCHED" if source["kind"] != "dnsdist_vip" or matched else "MISMATCHED",
        "resolverResult": "NOT_APPLICABLE",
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
    raise SystemExit("one or more observation sources did not match the ACME TXT RRset")

serial_diverged = any(item["soaSerialState"] != "MATCHED" for item in observations)
vip_serial_diverged = any(
    item["role"] == "authoritative_vip" and item["soaSerialState"] != "MATCHED"
    for item in observations
)
zone_digest = digest_document({
    "schemaVersion": "hexdns-observed-zone-v1",
    "zone": zone,
    "fqdn": fqdn,
    "recordType": "TXT",
    "sources": [
        {"source": item["observationSource"], "rrsetDigest": item["rrsetDigest"], "soaSerial": item["soaSerial"]}
        for item in observations
    ],
})
artifact = {
    "schemaVersion": "hexdns-observed-state-v1",
    "zoneId": zone_id,
    "zone": zone,
    "fqdn": fqdn,
    "recordType": "TXT",
    "expectedRRset": expected_values,
    "expectedTTL": expected_ttl,
    "observedTTL": {item["observationSource"]: item["observedTTL"] for item in observations},
    "rrsetDigest": canonical_rrset_digest(zone, fqdn, "TXT", expected_ttl if expected_values else 0, expected_values),
    "zoneDigest": zone_digest,
    "soaSerial": expected_serial,
    "desiredGeneration": f"soa:{expected_serial}",
    "bestKnownObservedGeneration": f"soa:{expected_serial}",
    "observationTimestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    "convergenceState": "RRSET_CONVERGED_SERIAL_DIVERGED" if serial_diverged else "CONVERGED",
    "driftState": "SOA_SERIAL_DIVERGED" if serial_diverged else "NONE",
    "dnssecState": "NOT_CHECKED",
    "secondaryTransferState": "CONVERGED",
    "dnsdistVipResult": "MATCHED_RRSET_SERIAL_DIVERGED" if vip_serial_diverged else "MATCHED",
    "resolverResult": "NOT_CHECKED",
    "observations": observations,
}
with open(output_path, "w", encoding="utf-8") as handle:
    json.dump(artifact, handle, indent=2, sort_keys=True)
    handle.write("\n")
PY
  post_json_bearer "$SESSION_BEARER" \
    "$MANAGER_URL/api/v1/zones/$zone_id/observed-state" \
    "lab-acme-agent-observed-state-$phase-$RUN_ID" \
    "$artifact_path" \
    201 >"$response_path"
  observed_id="$(python3 -c 'import json,sys; print((json.load(open(sys.argv[1])).get("data") or {}).get("id",""))' "$response_path")"
  if [ -z "$observed_id" ]; then
    fail "observed-state $phase response did not return an id"
  fi
  curl_json_bearer "$SESSION_BEARER" "$MANAGER_URL/api/v1/zones/$zone_id/observed-state/history" >"$history_path"
  python3 - "$response_path" "$history_path" "$CHALLENGE_FQDN" "$expected_value" "$phase" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as handle:
    latest = json.load(handle)["data"]
with open(sys.argv[2], encoding="utf-8") as handle:
    history = json.load(handle).get("data") or []
fqdn = sys.argv[3]
expected = [] if sys.argv[5] == "cleanup" else [sys.argv[4]]
if not history:
    raise SystemExit("observed-state history response was empty")
first = history[0]
artifact = first.get("artifact") or {}
if first.get("id") != latest.get("id"):
    raise SystemExit("observed-state history newest entry did not match recorded artifact")
if first.get("fqdn") != fqdn or artifact.get("fqdn") != fqdn:
    raise SystemExit("observed-state history newest entry had the wrong fqdn")
artifact_expected = artifact.get("expectedRRset") or []
if artifact.get("recordType") != "TXT" or artifact_expected != expected:
    raise SystemExit("observed-state history newest artifact did not retain the ACME TXT RRset")
if expected == [] and any((item.get("completeObservedRRset") or []) != [] or item.get("observedTTL") != 0 for item in artifact.get("observations") or []):
    raise SystemExit("observed-state history newest cleanup artifact did not retain empty RRset observations")
sources = {item.get("observationSource") for item in artifact.get("observations") or []}
required = {
    "hidden-primary",
    "secondary-1",
    "secondary-2",
    "site-a-authoritative-vip-udp",
    "site-a-authoritative-vip-tcp",
    "site-b-authoritative-vip-udp",
    "site-b-authoritative-vip-tcp",
}
if not required.issubset(sources):
    raise SystemExit("observed-state history newest artifact is missing ACME DNS sources")
PY
  case "$phase" in
    present)
      HA_PRESENT_OBSERVED_STATE_ID="$observed_id"
      HA_PRESENT_OBSERVED_STATE_HISTORY_MATCHED="true"
      ;;
    cleanup)
      HA_CLEANUP_OBSERVED_STATE_ID="$observed_id"
      HA_CLEANUP_OBSERVED_STATE_HISTORY_MATCHED="true"
      ;;
    *)
      fail "unknown observed-state phase $phase"
      ;;
  esac
}

ha_record_hexshield_observed_state() {
  [ "$ACME_DNS01_HA_MODE" = "true" ] || return 0
  local artifact_path response_path verification_path observed_id expected_values
  artifact_path="$EVIDENCE_DIR/hexshield-observed-state-artifact.json"
  response_path="$EVIDENCE_DIR/hexshield-observed-state-response.json"
  verification_path="$EVIDENCE_DIR/hexshield-authoritative-verification.json"
  expected_values="$(printf '%s\n%s' "$HEXSHIELD_A_VALUE_1" "$HEXSHIELD_A_VALUE_2" | sort | paste -sd ',' -)"
  python3 - "$artifact_path" "$zone_id" "$ZONE_FQDN" "$HEXSHIELD_FQDN" "$expected_values" "$HEXSHIELD_TTL" "$HEXSHIELD_WRITER_SERIAL" <<'PY'
import hashlib
import json
import re
import subprocess
import sys
from datetime import datetime, timezone

output_path, zone_id, zone, fqdn, expected_csv, expected_ttl, expected_serial = sys.argv[1:8]
expected_values = sorted([value for value in expected_csv.split(",") if value])
expected_ttl = int(expected_ttl)

sources = [
    {"source": "hidden-primary", "role": "hidden_primary", "port": 1155, "protocol": "udp", "kind": "authoritative"},
    {"source": "secondary-1", "role": "secondary", "port": 1255, "protocol": "udp", "kind": "authoritative"},
    {"source": "secondary-2", "role": "secondary", "port": 1355, "protocol": "udp", "kind": "authoritative"},
    {"source": "site-a-authoritative-vip-udp", "role": "authoritative_vip", "port": 1156, "protocol": "udp", "kind": "dnsdist_vip"},
    {"source": "site-a-authoritative-vip-tcp", "role": "authoritative_vip", "port": 1156, "protocol": "tcp", "kind": "dnsdist_vip"},
    {"source": "site-b-authoritative-vip-udp", "role": "authoritative_vip", "port": 1256, "protocol": "udp", "kind": "dnsdist_vip"},
    {"source": "site-b-authoritative-vip-tcp", "role": "authoritative_vip", "port": 1256, "protocol": "tcp", "kind": "dnsdist_vip"},
]

def digest_document(document):
    encoded = json.dumps(document, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()

def canonical_record_name(zone, fqdn):
    zone = zone.lower().rstrip(".") + "."
    fqdn = fqdn.lower().rstrip(".") + "."
    if fqdn == zone:
        return "@"
    suffix = "." + zone
    if not fqdn.endswith(suffix):
        raise SystemExit(f"{fqdn} is not inside {zone}")
    return fqdn[:-len(suffix)]

def canonical_rrset_digest(zone, fqdn, rrtype, ttl, values):
    document = {
        "canonicalizerVersion": "hexdns-dns-v1",
        "name": canonical_record_name(zone, fqdn),
        "type": rrtype,
        "ttl": ttl,
        "values": sorted(values),
    }
    encoded = json.dumps(document, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()

def run_dig(port, protocol, name, rrtype):
    command = ["dig", "@127.0.0.1", "-p", str(port), name, rrtype, "+time=2", "+tries=1", "+comments", "+answer"]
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
    return status, sorted(answers), ttl

def query_source(source):
    observed_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    rcode, answers, ttl = run_dig(source["port"], source["protocol"], fqdn, "A")
    soa_rcode, soa_answers, _ = run_dig(source["port"], source["protocol"], zone, "SOA")
    soa_serial = ""
    if soa_answers:
        parts = soa_answers[0].split()
        if len(parts) >= 3:
            soa_serial = parts[2]
    observed_ttl = ttl if ttl is not None else 0
    rrset_digest = canonical_rrset_digest(zone, fqdn, "A", expected_ttl, answers) if answers else digest_document({
        "schemaVersion": "hexdns-observed-empty-rrset-v1",
        "zone": zone,
        "fqdn": fqdn,
        "recordType": "A",
        "observationSource": source["source"],
    })
    source_zone_digest = digest_document({
        "schemaVersion": "hexdns-observed-source-zone-v1",
        "zone": zone,
        "observationSource": source["source"],
        "rrsetDigest": rrset_digest,
        "soaSerial": soa_serial,
    })
    matched = rcode == "NOERROR" and answers == expected_values and ttl is not None and 0 < ttl <= expected_ttl
    serial_matched = soa_rcode == "NOERROR" and soa_serial == expected_serial
    return {
        "observationSource": source["source"],
        "role": source["role"],
        "server": "127.0.0.1",
        "port": source["port"],
        "protocol": source["protocol"],
        "zoneId": zone_id,
        "zone": zone,
        "fqdn": fqdn,
        "recordType": "A",
        "rcode": rcode,
        "completeObservedRRset": answers,
        "observedTTL": observed_ttl,
        "rrsetDigest": rrset_digest,
        "zoneDigest": source_zone_digest,
        "soaSerial": soa_serial,
        "rrsetState": "MATCHED" if matched else "MISMATCHED",
        "desiredGeneration": f"soa:{expected_serial}",
        "bestKnownObservedGeneration": f"soa:{soa_serial}" if soa_serial else "",
        "observationTimestamp": observed_at,
        "convergenceState": "MATCHED" if matched else "MISMATCHED",
        "driftState": "NONE" if matched and serial_matched else "SOA_SERIAL_DIVERGED" if matched else "RRSET_DRIFT",
        "soaSerialState": "MATCHED" if serial_matched else "MISMATCHED",
        "dnssecState": "NOT_CHECKED",
        "secondaryTransferState": "MATCHED" if source["role"] != "secondary" or serial_matched else "MISMATCHED",
        "dnsdistVipResult": "MATCHED" if source["kind"] != "dnsdist_vip" or matched else "MISMATCHED",
        "resolverResult": "NOT_APPLICABLE",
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
    raise SystemExit("one or more observation sources did not match the HexShield A RRset")

serial_diverged = any(item["soaSerialState"] != "MATCHED" for item in observations)
vip_serial_diverged = any(item["role"] == "authoritative_vip" and item["soaSerialState"] != "MATCHED" for item in observations)
artifact = {
    "schemaVersion": "hexdns-observed-state-v1",
    "zoneId": zone_id,
    "zone": zone,
    "fqdn": fqdn,
    "recordType": "A",
    "expectedRRset": expected_values,
    "expectedTTL": expected_ttl,
    "observedTTL": {item["observationSource"]: item["observedTTL"] for item in observations},
    "rrsetDigest": canonical_rrset_digest(zone, fqdn, "A", expected_ttl, expected_values),
    "zoneDigest": digest_document({
        "schemaVersion": "hexdns-observed-zone-v1",
        "zone": zone,
        "fqdn": fqdn,
        "recordType": "A",
        "sources": [{"source": item["observationSource"], "rrsetDigest": item["rrsetDigest"], "soaSerial": item["soaSerial"]} for item in observations],
    }),
    "soaSerial": expected_serial,
    "desiredGeneration": f"soa:{expected_serial}",
    "bestKnownObservedGeneration": f"soa:{expected_serial}",
    "observationTimestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    "convergenceState": "RRSET_CONVERGED_SERIAL_DIVERGED" if serial_diverged else "CONVERGED",
    "driftState": "SOA_SERIAL_DIVERGED" if serial_diverged else "NONE",
    "dnssecState": "NOT_CHECKED",
    "secondaryTransferState": "CONVERGED",
    "dnsdistVipResult": "MATCHED_RRSET_SERIAL_DIVERGED" if vip_serial_diverged else "MATCHED",
    "resolverResult": "NOT_CHECKED",
    "observations": observations,
}
with open(output_path, "w", encoding="utf-8") as handle:
    json.dump(artifact, handle, indent=2, sort_keys=True)
    handle.write("\n")
PY
  post_json_bearer "$SESSION_BEARER" \
    "$MANAGER_URL/api/v1/zones/$zone_id/observed-state" \
    "lab-hexshield-agent-observed-state-$RUN_ID" \
    "$artifact_path" \
    201 >"$response_path"
  observed_id="$(python3 -c 'import json,sys; print((json.load(open(sys.argv[1])).get("data") or {}).get("id",""))' "$response_path")"
  if [ -z "$observed_id" ]; then
    fail "HexShield observed-state response did not return an id"
  fi
  HEXSHIELD_OBSERVED_STATE_ID="$observed_id"
  curl_json_bearer "$HEXSHIELD_BEARER" "$MANAGER_URL/api/v1/integrations/hexshield/application-records/$HEXSHIELD_CHANGE_ID/authoritative-verification" >"$verification_path"
  HEXSHIELD_AUTHORITATIVE_VERIFICATION="$(python3 -c 'import json,sys; print((json.load(open(sys.argv[1])).get("data") or {}).get("authoritativeVerification",""))' "$verification_path")"
  if [ "$HEXSHIELD_AUTHORITATIVE_VERIFICATION" != "observed" ] && [ "$HEXSHIELD_AUTHORITATIVE_VERIFICATION" != "mismatch" ]; then
    printf 'HexShield authoritative verification response:\n%s\n' "$(cat "$verification_path")" >&2
    fail "HexShield authoritative verification did not return independent observed-state evidence"
  fi
  HEXSHIELD_FILTERLESS_AUTHORITATIVE_VERIFICATION="true"
}

assert_no_value_leak() {
  local label="$1"
  local body="$2"
  if printf '%s' "$body" | grep -Fq "$CHALLENGE_VALUE"; then
    printf '%s response:\n%s\n' "$label" "$body" >&2
    fail "$label response leaked the raw ACME DNS-01 challenge value"
  fi
}

sanitize_acme_evidence_files() {
  python3 - "$CHALLENGE_VALUE" "$@" <<'PY'
import hashlib
import json
import sys

challenge, *paths = sys.argv[1:]
if not challenge:
    raise SystemExit("missing ACME DNS-01 challenge value for evidence redaction")
placeholder = f"<redacted-acme-dns01-txt:sha256={hashlib.sha256(challenge.encode('utf-8')).hexdigest()}:length={len(challenge)}>"

def redact(value):
    if isinstance(value, str):
        return placeholder if value == challenge else value
    if isinstance(value, list):
        return [redact(item) for item in value]
    if isinstance(value, dict):
        return {key: redact(item) for key, item in value.items()}
    return value

for path in paths:
    with open(path, encoding="utf-8") as handle:
        document = json.load(handle)
    redacted = redact(document)
    if isinstance(redacted, dict):
        redacted.setdefault("acmeTxtRedaction", {
            "status": "redacted",
            "sha256": hashlib.sha256(challenge.encode("utf-8")).hexdigest(),
            "length": len(challenge),
        })
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(redacted, handle, indent=2, sort_keys=True)
        handle.write("\n")
PY
}

write_hexshield_handoff_env() {
  [ -n "$HEXDNS_LAB_HANDOFF_ENV" ] || return 0
  [ "$HEXSHIELD_APP_RECORD_MODE" = "true" ] || return 0
  python3 - "$HEXDNS_LAB_HANDOFF_ENV" \
    "$MANAGER_URL" "$tmpdir/tls/ca.crt" "$tmpdir/acme-dns01-scoped-token" "$tmpdir/hexshield-scoped-token" \
    "$ZONE_FQDN" "$HEXSHIELD_FQDN" "$HEXSHIELD_A_VALUE_1,$HEXSHIELD_A_VALUE_2" \
    "$HEXSHIELD_TTL" "$HEXSHIELD_GATEWAY_ID" "$HEXSHIELD_CHANGE_ID" "$ACME_DNS01_INTENT_ID" <<'PY'
import shlex
import sys

(
    path,
    manager_url,
    ca_file,
    dns01_token_file,
    token_file,
    zone,
    fqdn,
    values,
    ttl,
    gateway_id,
    change_id,
    dns01_intent_id,
) = sys.argv[1:]

entries = {
    "HEXDNS_LIVE_TESTS_ENABLED": "true",
    "HEXDNS_LIVE_TEST_DOMAIN": fqdn,
    "HEXDNS_MANAGER_API_URL": manager_url,
    "HEXDNS_MANAGER_CA_FILE": ca_file,
    "HEXDNS_SCOPED_TOKEN_FILE": token_file,
    "HEXDNS_DNS01_SCOPED_TOKEN_FILE": dns01_token_file,
    "HEXDNS_APPLICATION_RECORD_SCOPED_TOKEN_FILE": token_file,
    "HEXDNS_SCOPES": "dns01,hexshield:read,hexshield:application_records:write",
    "HEXDNS_DNS01_ZONE": zone,
    "HEXDNS_DNS01_FQDN": fqdn,
    "HEXDNS_DNS01_CHALLENGE_FQDN": "_acme-challenge." + fqdn.rstrip(".") + ".",
    "HEXDNS_DNS01_INTENT_ID": dns01_intent_id,
    "HEXDNS_APPLICATION_RECORDS_ENABLED": "true",
    "HEXDNS_APPLICATION_RECORD_CONTRACT_VERSION": "hexdns-hexshield-application-record-v1",
    "HEXDNS_APPLICATION_RECORD_ZONE": zone,
    "HEXDNS_APPLICATION_RECORD_FQDN": fqdn,
    "HEXDNS_APPLICATION_RECORD_VALUES": values,
    "HEXDNS_APPROVED_GATEWAY_VIPS": values,
    "HEXDNS_APPLICATION_RECORD_TTL": ttl,
    "HEXDNS_GATEWAY_CLUSTER_ID": gateway_id,
    "HEXDNS_APPLICATION_ID": "checkout",
    "HEXDNS_APPLICATION_GENERATION": "42",
    "HEXDNS_APPLICATION_OWNER": "payments-team",
    "HEXDNS_APPLICATION_ENVIRONMENT": "prod",
    "HEXDNS_APPLICATION_SITE": "dc1",
    "HEXDNS_APPLICATION_RECORD_CHANGE_ID": change_id,
}
with open(path, "w", encoding="utf-8") as handle:
    handle.write("# Source this file only in the disposable local lab that created it.\n")
    handle.write("# It contains no raw token value; token custody remains in HEXDNS_SCOPED_TOKEN_FILE.\n")
    for key, value in entries.items():
        handle.write(f"export {key}={shlex.quote(value)}\n")
PY
  chmod 0600 "$HEXDNS_LAB_HANDOFF_ENV"
  info "HexShield live-gate handoff written to $HEXDNS_LAB_HANDOFF_ENV"
}

latest_writer_status() {
  manager_db_query -v "node_id=$node_id" <<'SQL'
SELECT COALESCE(result->'zoneWriter'->>'status', '')
FROM node_config_applies
WHERE node_id = :'node_id'::uuid
ORDER BY created_at DESC
LIMIT 1;
SQL
}

latest_writer_serial() {
  manager_db_query -v "node_id=$node_id" <<'SQL'
SELECT COALESCE(result->'zoneWriter'->'results'->0->>'observedSoaSerial', '')
FROM node_config_applies
WHERE node_id = :'node_id'::uuid
ORDER BY created_at DESC
LIMIT 1;
SQL
}

require_tool docker
require_tool curl
require_tool dig
require_tool openssl
require_tool python3

case "$WRITER_CONTAINER_NAME" in ''|*[!A-Za-z0-9_.-]*) fail "WRITER_CONTAINER_NAME contains forbidden characters" ;; esac
case "$WRITER_SOCKET_VOLUME" in ''|*[!A-Za-z0-9_.-]*) fail "WRITER_SOCKET_VOLUME contains forbidden characters" ;; esac
case "$WRITER_STATE_VOLUME" in ''|*[!A-Za-z0-9_.-]*) fail "WRITER_STATE_VOLUME contains forbidden characters" ;; esac
case "$CHALLENGE_VALUE" in *[!A-Za-z0-9_-]*) fail "CHALLENGE_VALUE must be base64url-like" ;; esac
if [ "${#CHALLENGE_VALUE}" -ne 43 ]; then
  fail "CHALLENGE_VALUE must be exactly 43 characters"
fi
case "$ACME_DNS01_TTL" in ''|*[!0-9]*) fail "ACME_DNS01_TTL must be an integer" ;; esac
if [ "$ACME_DNS01_TTL" -lt 30 ] || [ "$ACME_DNS01_TTL" -gt 300 ]; then
  fail "ACME_DNS01_TTL must be between 30 and 300"
fi
if ! PRODUCT_VERSION="$(python3 scripts/release/product_version.py)"; then
  fail "canonical product version is invalid"
fi

mkdir -p "$EVIDENCE_DIR"
chmod 700 "$EVIDENCE_DIR" 2>/dev/null || true
tmpdir="$(mktemp -d)"
mkdir -p "$tmpdir/agent"
CURL_MANAGER_ARGS=(--cacert "$tmpdir/tls/ca.crt")

manager_db_started=0
pdns_db_started=0
pdns_auth_started=0
if ! service_running manager-db; then manager_db_started=1; fi
if [ "$ACME_DNS01_HA_MODE" != "true" ]; then
  if ! service_running pdns-db; then pdns_db_started=1; fi
  if ! service_running pdns-auth; then pdns_auth_started=1; fi
fi

cleanup() {
  if [ "$KEEP_LAB_RUNNING" = "true" ]; then
    info "KEEP_LAB_RUNNING=true; preserving lab containers and tempdir $tmpdir"
    return
  fi
  docker rm -f "$WRITER_CONTAINER_NAME" >/dev/null 2>&1 || true
  docker volume rm "$WRITER_SOCKET_VOLUME" "$WRITER_STATE_VOLUME" >/dev/null 2>&1 || true
  compose stop manager-api >/dev/null 2>&1 || true
  if [ "$ACME_DNS01_HA_MODE" = "true" ]; then
    compose --profile ha stop ha-auth-dnsdist-site-b ha-auth-dnsdist-site-a ha-dnsdist-site-a ha-dnsdist-site-b ha-unbound-site-a ha-unbound-site-b pdns-auth-ha-secondary-2 pdns-auth-ha-secondary pdns-auth-ha-primary pdns-ha-secondary-2-db pdns-ha-secondary-db pdns-ha-primary-db >/dev/null 2>&1 || true
    compose stop pdns-auth pdns-db >/dev/null 2>&1 || true
  else
    if [ "$pdns_auth_started" -eq 1 ]; then compose stop pdns-auth >/dev/null 2>&1 || true; fi
    if [ "$pdns_db_started" -eq 1 ]; then compose stop pdns-db >/dev/null 2>&1 || true; fi
  fi
  if [ "$manager_db_started" -eq 1 ]; then compose stop manager-db >/dev/null 2>&1 || true; fi
  rm -rf "$tmpdir"
}
trap cleanup EXIT

info "generating disposable lab HTTPS/mTLS CA and Manager server certificate"
mkdir -p "$tmpdir/tls"
openssl genrsa -out "$tmpdir/tls/ca.key" 2048 >/dev/null 2>&1
openssl req -x509 -new -nodes -key "$tmpdir/tls/ca.key" -sha256 -days 2 \
  -subj "/CN=HexDNS ACME DNS-01 Agent Writer Lab CA" \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:1" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -out "$tmpdir/tls/ca.crt" >/dev/null 2>&1
openssl genrsa -out "$tmpdir/tls/server.key" 2048 >/dev/null 2>&1
openssl req -new -key "$tmpdir/tls/server.key" \
  -subj "/CN=manager-api" \
  -out "$tmpdir/tls/server.csr" >/dev/null 2>&1
cat > "$tmpdir/tls/server.ext" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:manager-api,DNS:localhost,IP:127.0.0.1
EOF
openssl x509 -req -in "$tmpdir/tls/server.csr" \
  -CA "$tmpdir/tls/ca.crt" -CAkey "$tmpdir/tls/ca.key" -CAcreateserial \
  -out "$tmpdir/tls/server.crt" -days 2 -sha256 \
  -extfile "$tmpdir/tls/server.ext" >/dev/null 2>&1
chmod 0600 "$tmpdir/tls/ca.key" "$tmpdir/tls/server.key"
chmod 0644 "$tmpdir/tls/ca.crt" "$tmpdir/tls/server.crt"
cp "$tmpdir/tls/ca.crt" "$tmpdir/agent/tls-ca.crt"
chmod 0600 "$tmpdir/agent/tls-ca.crt"

if [ "$ACME_DNS01_HA_MODE" = "true" ]; then
  info "starting lab Manager DB, HA PowerDNS hidden primary, and HA secondary databases"
  compose --profile ha up -d manager-db pdns-ha-primary-db pdns-ha-secondary-db pdns-ha-secondary-2-db pdns-auth-ha-primary >/dev/null
else
  info "starting lab Manager DB and PowerDNS hidden primary"
  compose up -d manager-db pdns-db pdns-auth >/dev/null
fi
wait_for_powerdns_api

info "running Manager migrations"
compose --profile manager run --rm manager-migrate >/dev/null

info "starting Manager with signed expiring desired state and Agent DNS-01 intent custody"
env \
  HEXDNS_L3_TLS_DIR="$tmpdir/tls" \
  HEXDNS_PKI_MODE=dev-local-ca \
  HEXDNS_PKI_DEV_AUTO_CREATE=false \
  HEXDNS_PKI_CA_CERT_FILE=/tls/ca.crt \
  HEXDNS_PKI_CA_KEY_FILE=/tls/ca.key \
  HEXDNS_TLS_REQUIRE_CLIENT_CERT_FOR_AGENT=false \
  HEXDNS_DESIRED_STATE_SIGNING_ENABLED=true \
  HEXDNS_DESIRED_STATE_SIGNING_DEV_AUTO_CREATE=true \
  HEXDNS_DESIRED_STATE_SIGNING_PRIVATE_KEY_FILE=/tmp/hexdns-acme-agent/desired-state.key \
  HEXDNS_DESIRED_STATE_SIGNING_PUBLIC_KEY_FILE=/tmp/hexdns-acme-agent/desired-state.pub \
  HEXDNS_DESIRED_STATE_EXPIRY_ENFORCED=true \
  HEXDNS_REQUIRE_AGENT_ZONE_DELIVERY_FENCES=true \
  HEXDNS_ENABLE_AGENT_ZONE_RECORD_SETS=true \
  HEXDNS_ENABLE_ZONE_CHANGE_SETS=true \
  HEXDNS_SECRETS_ENCRYPTION_MODE=dev-auto \
  HEXDNS_SECRETS_DEV_AUTO_CREATE=true \
  HEXDNS_SECRETS_KEY_FILE=/tmp/hexdns-acme-agent/secrets.key \
  HEXDNS_SECRETS_KEY_ID=acme-agent-live \
  HEXDNS_ACME_DNS01_REQUIRE_AUTHORITATIVE=true \
  HEXDNS_ACME_DNS01_AUTHORITATIVE_SERVER="$ACME_AUTHORITATIVE_SERVER" \
  HEXDNS_ACME_DNS01_AUTHORITATIVE_PORT=53 \
  HEXDNS_ACME_DNS01_AUTHORITATIVE_PROTOCOL=tcp \
  HEXDNS_POWERDNS_API_URL="$POWERDNS_API_URL" \
  docker compose -f "$COMPOSE_FILE" -f "$COMPOSE_TLS_FILE" --profile manager up -d --force-recreate manager-api >/dev/null
wait_for_manager

info "pinning the Manager desired-state verification key for the Agent"
compose cp manager-api:/tmp/hexdns-acme-agent/desired-state.pub "$tmpdir/agent/desired-state.pub" >/dev/null
chmod 0600 "$tmpdir/agent/desired-state.pub"
manager_bootstrap_login

info "creating scoped ACME DNS-01 API token"
write_json_payload "$tmpdir/api-token.json" api-token "$ZONE_FQDN"
token_json="$(curl_json_bearer "$SESSION_BEARER" \
  -X POST "$MANAGER_URL/api/v1/auth/api-tokens" \
  -H "Idempotency-Key: lab-acme-agent-api-token-$RUN_ID" \
  --data-binary @"$tmpdir/api-token.json")"
ACME_BEARER="$(printf '%s' "$token_json" | json_data_field token)"
if [ -z "$ACME_BEARER" ]; then
  fail "Manager API token creation did not return a bearer token"
fi
printf '%s\n' "$ACME_BEARER" >"$tmpdir/acme-dns01-scoped-token"
chmod 0600 "$tmpdir/acme-dns01-scoped-token"

info "creating Manager zone and guarded provider bootstrap zone $ZONE_FQDN"
write_json_payload "$tmpdir/zone.json" zone "$ZONE_FQDN"
zone_json="$(curl_json_bearer "$SESSION_BEARER" \
  -X POST "$MANAGER_URL/api/v1/zones" \
  -H "Idempotency-Key: lab-acme-agent-zone-$RUN_ID" \
  --data-binary @"$tmpdir/zone.json")"
zone_id="$(printf '%s' "$zone_json" | json_data_field id)"
if [ -z "$zone_id" ]; then
  printf 'Zone response:\n%s\n' "$zone_json" >&2
  fail "zone create did not return an id"
fi
write_json_payload "$tmpdir/dns-apply-zone.json" dns-apply-zone "$zone_id"
curl_json_bearer "$SESSION_BEARER" \
  -X POST "$MANAGER_URL/api/v1/dns/apply" \
  -H "Idempotency-Key: lab-acme-agent-provider-zone-$RUN_ID" \
  --data-binary @"$tmpdir/dns-apply-zone.json" >/dev/null

baseline_json="$(curl_json_bearer "$SESSION_BEARER" "$MANAGER_URL/api/v1/zones/$zone_id/desired-state")"
baseline_generation="$(printf '%s' "$baseline_json" | json_data_field zoneGeneration)"
baseline_hash="$(printf '%s' "$baseline_json" | json_data_field desiredZoneHash)"
if [ -z "$baseline_generation" ] || [ -z "$baseline_hash" ]; then
  printf 'Baseline desired state:\n%s\n' "$baseline_json" >&2
  fail "zone desired-state baseline did not return generation and hash"
fi
write_json_payload "$tmpdir/change-set.json" change-set "$baseline_generation" "$baseline_hash" "$ZONE_FQDN"
change_json="$(curl_json_bearer "$SESSION_BEARER" \
  -X POST "$MANAGER_URL/api/v1/zones/$zone_id/change-sets" \
  -H "Idempotency-Key: lab-acme-agent-zone-managed-$RUN_ID" \
  --data-binary @"$tmpdir/change-set.json")"
managed="$(printf '%s' "$change_json" | json_bool_field managed)"
zone_generation="$(printf '%s' "$change_json" | json_data_field zoneGeneration)"
if [ "$managed" != "true" ] || [ -z "$zone_generation" ] || [ "$zone_generation" = "0" ]; then
  printf 'Change-set response:\n%s\n' "$change_json" >&2
  fail "zone change-set did not create a managed desired generation"
fi

info "enrolling auth-primary Agent"
write_json_payload "$tmpdir/enrollment-token.json" enrollment-token
enrollment_json="$(curl_json_bearer "$SESSION_BEARER" \
  -X POST "$MANAGER_URL/api/v1/nodes/enrollment-tokens" \
  -H "Idempotency-Key: lab-acme-agent-enrollment-$RUN_ID" \
  --data-binary @"$tmpdir/enrollment-token.json")"
enrollment_token="$(printf '%s' "$enrollment_json" | json_data_field token)"
if [ -z "$enrollment_token" ]; then
  fail "enrollment token creation did not return a raw one-time token"
fi
write_json_payload "$tmpdir/agent/agent.json" agent-config "$AGENT_HOSTNAME" "$enrollment_token"
enroll_json="$(agent_run enroll -config /agent-state/agent.json)"
node_id="$(printf '%s' "$enroll_json" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("nodeId",""))')"
if [ -z "$node_id" ]; then
  printf 'Enroll output:\n%s\n' "$enroll_json" >&2
  fail "agent enroll did not return node id"
fi

info "recording durable ACME DNS-01 present intent"
write_json_payload "$tmpdir/present.json" present "$ZONE_FQDN" "$CHALLENGE_HOST" "$CHALLENGE_FQDN" "$CHALLENGE_VALUE" "$ACME_DNS01_TTL"
present_json="$(post_json_bearer "$ACME_BEARER" \
  "$MANAGER_URL/api/v1/integrations/acme-dns01/present" \
  "lab-acme-agent-present-$RUN_ID" \
  "$tmpdir/present.json" \
  202)"
assert_no_value_leak "present" "$present_json"
present_status="$(printf '%s' "$present_json" | json_data_field providerStatus)"
present_intent_status="$(printf '%s' "$present_json" | json_data_field intentStatus)"
ACME_DNS01_INTENT_ID="$(printf '%s' "$present_json" | json_data_field intentId)"
if [ "$present_status" != "intent_recorded" ] || { [ "$present_intent_status" != "requested" ] && [ "$present_intent_status" != "desired" ]; }; then
  printf 'Present response:\n%s\n' "$present_json" >&2
  fail "ACME present did not record an Agent publication intent"
fi
if [ -z "$ACME_DNS01_INTENT_ID" ]; then
  printf 'Present response:\n%s\n' "$present_json" >&2
  fail "ACME present did not return a durable intent id"
fi

info "publishing present desired state through Agent poll-once and live zone writer"
if [ "$present_intent_status" = "requested" ]; then
  write_json_payload "$tmpdir/desired-present.json" desired "$PRESENT_CONFIG_VERSION" "$ZONE_FQDN"
  desired_present_json="$(post_json_bearer "$SESSION_BEARER" \
    "$MANAGER_URL/api/v1/nodes/$node_id/desired-state" \
    "lab-acme-agent-desired-present-$RUN_ID" \
    "$tmpdir/desired-present.json" \
    200)"
  if ! printf '%s' "$desired_present_json" | grep -q '"signature"'; then
    printf 'Desired present response:\n%s\n' "$desired_present_json" >&2
    fail "present desired state was not signed"
  fi
fi
start_zone_writer
present_poll_json="$(agent_run poll-once -config /agent-state/agent.json)"
if ! printf '%s' "$present_poll_json" | grep -q '"status": "succeeded"'; then
  printf 'Present poll output:\n%s\n' "$present_poll_json" >&2
  fail "present poll-once did not succeed"
fi
present_writer_status="$(latest_writer_status)"
present_writer_serial="$(latest_writer_serial)"
if [ "$present_writer_status" != "succeeded" ] || [ -z "$present_writer_serial" ]; then
  fail "Manager did not retain successful present zoneWriter evidence"
fi
present_txt="$(expect_txt_exact "$CHALLENGE_FQDN" "$CHALLENGE_VALUE")"
if [ "$ACME_DNS01_HA_MODE" = "true" ]; then
  info "propagating present DNS-01 state to HA secondary and gateway path through primary NOTIFY"
  ha_notify_transfer_dns01_state "$present_writer_serial"
  ha_start_gateway_path
  HA_PRESENT_SECONDARY_TXT="$(expect_txt_exact "$CHALLENGE_FQDN" "$CHALLENGE_VALUE" 1255 "secondary TXT")"
  HA_PRESENT_SECONDARY_2_TXT="$(expect_txt_exact "$CHALLENGE_FQDN" "$CHALLENGE_VALUE" 1355 "secondary-2 TXT")"
  HA_PRESENT_SITE_A_GATEWAY_TXT="$(expect_txt_exact "$CHALLENGE_FQDN" "$CHALLENGE_VALUE" 1153 "site A gateway TXT")"
  HA_PRESENT_SITE_B_GATEWAY_TXT="$(expect_txt_exact "$CHALLENGE_FQDN" "$CHALLENGE_VALUE" 1253 "site B gateway TXT")"
  ha_record_observed_state present "$CHALLENGE_VALUE" "$ACME_DNS01_TTL" "$present_writer_serial"
fi

info "recording Manager authoritative ACME DNS-01 observation"
write_json_payload "$tmpdir/check.json" check "$ZONE_FQDN" "$CHALLENGE_FQDN" "$CHALLENGE_VALUE"
check_json="$(post_json_bearer "$ACME_BEARER" \
  "$MANAGER_URL/api/v1/integrations/acme-dns01/check" \
  "lab-acme-agent-check-$RUN_ID" \
  "$tmpdir/check.json" \
  200)"
assert_no_value_leak "check" "$check_json"
propagated="$(printf '%s' "$check_json" | json_bool_field propagated)"
if [ "$propagated" != "true" ]; then
  printf 'Check response:\n%s\n' "$check_json" >&2
  fail "Manager authoritative ACME check did not propagate"
fi

info "recording durable ACME DNS-01 cleanup intent"
write_json_payload "$tmpdir/cleanup.json" cleanup "$ZONE_FQDN" "$CHALLENGE_FQDN" "$CHALLENGE_VALUE"
cleanup_request_json="$(post_json_bearer "$ACME_BEARER" \
  "$MANAGER_URL/api/v1/integrations/acme-dns01/cleanup" \
  "lab-acme-agent-cleanup-request-$RUN_ID" \
  "$tmpdir/cleanup.json" \
  202)"
assert_no_value_leak "cleanup request" "$cleanup_request_json"
cleanup_request_status="$(printf '%s' "$cleanup_request_json" | json_data_field providerStatus)"
cleanup_intent_status="$(printf '%s' "$cleanup_request_json" | json_data_field intentStatus)"
if [ "$cleanup_request_status" != "cleanup_intent_recorded" ]; then
  printf 'Cleanup request response:\n%s\n' "$cleanup_request_json" >&2
  fail "ACME cleanup did not record an Agent cleanup intent"
fi

info "publishing cleanup desired state through Agent poll-once and live zone writer"
if [ "$cleanup_intent_status" = "cleanup_requested" ]; then
  write_json_payload "$tmpdir/desired-cleanup.json" desired "$CLEANUP_CONFIG_VERSION" "$ZONE_FQDN"
  desired_cleanup_json="$(post_json_bearer "$SESSION_BEARER" \
    "$MANAGER_URL/api/v1/nodes/$node_id/desired-state" \
    "lab-acme-agent-desired-cleanup-$RUN_ID" \
    "$tmpdir/desired-cleanup.json" \
    200)"
  if ! printf '%s' "$desired_cleanup_json" | grep -q '"signature"'; then
    printf 'Desired cleanup response:\n%s\n' "$desired_cleanup_json" >&2
    fail "cleanup desired state was not signed"
  fi
elif [ "$cleanup_intent_status" != "cleanup_desired" ]; then
  printf 'Cleanup request response:\n%s\n' "$cleanup_request_json" >&2
  fail "ACME cleanup intent status did not remain cleanup_requested or advance to cleanup_desired"
fi
cleanup_poll_json="$(agent_run poll-once -config /agent-state/agent.json)"
if ! printf '%s' "$cleanup_poll_json" | grep -q '"status": "succeeded"'; then
  printf 'Cleanup poll output:\n%s\n' "$cleanup_poll_json" >&2
  fail "cleanup poll-once did not succeed"
fi
cleanup_writer_status="$(latest_writer_status)"
cleanup_writer_serial="$(latest_writer_serial)"
if [ "$cleanup_writer_status" != "succeeded" ] || [ -z "$cleanup_writer_serial" ]; then
  fail "Manager did not retain successful cleanup zoneWriter evidence"
fi
expect_txt_absent "$CHALLENGE_FQDN"
if [ "$ACME_DNS01_HA_MODE" = "true" ]; then
  info "propagating cleanup DNS-01 state through primary NOTIFY and waiting for gateway TTL expiry"
  ha_notify_transfer_dns01_state "$cleanup_writer_serial"
  expect_txt_absent "$CHALLENGE_FQDN" 1255 "secondary TXT"
  expect_txt_absent "$CHALLENGE_FQDN" 1355 "secondary-2 TXT"
  HA_CLEANUP_SECONDARY_ABSENT="true"
  HA_CLEANUP_SECONDARY_2_ABSENT="true"
  expect_txt_absent "$CHALLENGE_FQDN" 1153 "site A gateway TXT" 90
  expect_txt_absent "$CHALLENGE_FQDN" 1253 "site B gateway TXT" 90
  HA_CLEANUP_SITE_A_GATEWAY_ABSENT="true"
  HA_CLEANUP_SITE_B_GATEWAY_ABSENT="true"
  HA_GATEWAY_CLEANUP_OBSERVATION="natural-cache-expiry-no-restart"
  ha_record_observed_state cleanup "" 0 "$cleanup_writer_serial"
fi

cleanup_observed_json="$(post_json_bearer "$ACME_BEARER" \
  "$MANAGER_URL/api/v1/integrations/acme-dns01/cleanup" \
  "lab-acme-agent-cleanup-observed-$RUN_ID" \
  "$tmpdir/cleanup.json" \
  200)"
assert_no_value_leak "cleanup observed" "$cleanup_observed_json"
cleanup_observed_status="$(printf '%s' "$cleanup_observed_json" | json_data_field providerStatus)"
if [ "$cleanup_observed_status" != "cleanup_observed" ]; then
  printf 'Cleanup observed response:\n%s\n' "$cleanup_observed_json" >&2
  fail "ACME cleanup did not record authoritative absence proof"
fi

if [ "$HEXSHIELD_APP_RECORD_MODE" = "true" ]; then
  case "$HEXSHIELD_TTL" in ''|*[!0-9]*) fail "HEXSHIELD_TTL must be an integer" ;; esac
  if [ "$HEXSHIELD_TTL" -lt 30 ] || [ "$HEXSHIELD_TTL" -gt 3600 ]; then
    fail "HEXSHIELD_TTL must be between 30 and 3600"
  fi
  expected_hexshield_a="$(printf '%s\n%s' "$HEXSHIELD_A_VALUE_1" "$HEXSHIELD_A_VALUE_2" | sort)"

  info "creating scoped HexShield application-record API token"
  write_json_payload "$tmpdir/hexshield-api-token.json" hexshield-api-token "$ZONE_FQDN" "$HEXSHIELD_FQDN" "$HEXSHIELD_GATEWAY_ID" "$HEXSHIELD_A_VALUE_1" "$HEXSHIELD_A_VALUE_2" "$HEXSHIELD_TTL"
  hexshield_token_json="$(curl_json_bearer "$SESSION_BEARER" \
    -X POST "$MANAGER_URL/api/v1/auth/api-tokens" \
    -H "Idempotency-Key: lab-hexshield-agent-api-token-$RUN_ID" \
    --data-binary @"$tmpdir/hexshield-api-token.json")"
  HEXSHIELD_BEARER="$(printf '%s' "$hexshield_token_json" | json_data_field token)"
  if [ -z "$HEXSHIELD_BEARER" ]; then
    fail "HexShield API token creation did not return a bearer token"
  fi
  printf '%s\n' "$HEXSHIELD_BEARER" >"$tmpdir/hexshield-scoped-token"
  chmod 0600 "$tmpdir/hexshield-scoped-token"

  info "recording HexShield application-record desired state"
  write_json_payload "$tmpdir/hexshield-application-record.json" hexshield-application-record "$ZONE_FQDN" "$HEXSHIELD_FQDN" "$HEXSHIELD_GATEWAY_ID" "$HEXSHIELD_A_VALUE_1" "$HEXSHIELD_A_VALUE_2" "$HEXSHIELD_TTL"
  hexshield_request_json="$(post_json_bearer "$HEXSHIELD_BEARER" \
    "$MANAGER_URL/api/v1/integrations/hexshield/application-records" \
    "lab-hexshield-agent-application-record-$RUN_ID" \
    "$tmpdir/hexshield-application-record.json" \
    202)"
  HEXSHIELD_CHANGE_ID="$(printf '%s' "$hexshield_request_json" | json_data_field changeId)"
  HEXSHIELD_DELIVERY_STATUS="$(printf '%s' "$hexshield_request_json" | json_data_field deliveryStatus)"
  HEXSHIELD_AGENT_STATUS="$(printf '%s' "$hexshield_request_json" | json_data_field agentStatus)"
  HEXSHIELD_APPLIED_STATUS="$(printf '%s' "$hexshield_request_json" | json_data_field appliedStatus)"
  if [ -z "$HEXSHIELD_CHANGE_ID" ] || [ "$HEXSHIELD_DELIVERY_STATUS" != "desired_state_recorded" ] || [ "$HEXSHIELD_AGENT_STATUS" != "pending_agent_delivery" ] || [ "$HEXSHIELD_APPLIED_STATUS" != "not_applied" ]; then
    printf 'HexShield application-record response:\n%s\n' "$hexshield_request_json" >&2
    fail "HexShield application-record request did not retain truthful pending delivery status"
  fi
  hexshield_read_json="$(curl_json_bearer "$HEXSHIELD_BEARER" "$MANAGER_URL/api/v1/integrations/hexshield/application-records/$HEXSHIELD_CHANGE_ID")"
  hexshield_read_path="$tmpdir/hexshield-application-record-read.json"
  printf '%s' "$hexshield_read_json" >"$hexshield_read_path"
  python3 - "$hexshield_read_path" "$HEXSHIELD_FQDN" "$HEXSHIELD_GATEWAY_ID" "$HEXSHIELD_TTL" "$HEXSHIELD_A_VALUE_1" "$HEXSHIELD_A_VALUE_2" <<'PY'
import json
import sys

response_path, expected_fqdn, expected_gateway, expected_ttl, value_1, value_2 = sys.argv[1:]
with open(response_path, encoding="utf-8") as handle:
    data = json.load(handle).get("data") or {}
values = sorted(data.get("values") or [])
expected_values = sorted([value_1, value_2])
if (
    data.get("requestId") == ""
    or data.get("fqdn") != expected_fqdn
    or data.get("recordType") != "A"
    or int(data.get("ttl") or 0) != int(expected_ttl)
    or values != expected_values
    or data.get("gatewayClusterId") != expected_gateway
    or not data.get("desiredRecordSet")
):
    raise SystemExit(f"retained HexShield binding readback mismatch: {data!r}")
PY
  HEXSHIELD_RETAINED_BINDING_READBACK="true"

  info "publishing HexShield application record through Agent poll-once and live zone writer"
  write_json_payload "$tmpdir/desired-hexshield.json" desired "hexshield-agent-application-record-$RUN_ID" "$ZONE_FQDN"
  desired_hexshield_json="$(post_json_bearer "$SESSION_BEARER" \
    "$MANAGER_URL/api/v1/nodes/$node_id/desired-state" \
    "lab-hexshield-agent-desired-$RUN_ID" \
    "$tmpdir/desired-hexshield.json" \
    200)"
  if ! printf '%s' "$desired_hexshield_json" | grep -q '"signature"'; then
    printf 'Desired HexShield response:\n%s\n' "$desired_hexshield_json" >&2
    fail "HexShield desired state was not signed"
  fi
  hexshield_poll_json="$(agent_run poll-once -config /agent-state/agent.json)"
  if ! printf '%s' "$hexshield_poll_json" | grep -q '"status": "succeeded"'; then
    printf 'HexShield poll output:\n%s\n' "$hexshield_poll_json" >&2
    fail "HexShield poll-once did not succeed"
  fi
  HEXSHIELD_WRITER_STATUS="$(latest_writer_status)"
  HEXSHIELD_WRITER_SERIAL="$(latest_writer_serial)"
  if [ "$HEXSHIELD_WRITER_STATUS" != "succeeded" ] || [ -z "$HEXSHIELD_WRITER_SERIAL" ]; then
    fail "Manager did not retain successful HexShield zoneWriter evidence"
  fi
  HEXSHIELD_HIDDEN_PRIMARY_A="$(expect_a_exact "$HEXSHIELD_FQDN" "$expected_hexshield_a")"
  if [ "$ACME_DNS01_HA_MODE" = "true" ]; then
    info "propagating HexShield application record to HA secondaries and gateway path"
    ha_notify_transfer_dns01_state "$HEXSHIELD_WRITER_SERIAL"
    ha_start_gateway_path
    HEXSHIELD_SECONDARY_1_A="$(expect_a_exact "$HEXSHIELD_FQDN" "$expected_hexshield_a" 1255 "secondary A")"
    HEXSHIELD_SECONDARY_2_A="$(expect_a_exact "$HEXSHIELD_FQDN" "$expected_hexshield_a" 1355 "secondary-2 A")"
    HEXSHIELD_SITE_A_GATEWAY_A="$(expect_a_exact "$HEXSHIELD_FQDN" "$expected_hexshield_a" 1156 "site A authoritative VIP A")"
    HEXSHIELD_SITE_B_GATEWAY_A="$(expect_a_exact "$HEXSHIELD_FQDN" "$expected_hexshield_a" 1256 "site B authoritative VIP A")"
    ha_record_hexshield_observed_state
  fi
fi

python3 - "$OBSERVATION_PATH" \
  "$ZONE_FQDN" "$CHALLENGE_FQDN" "$node_id" "$present_status" "$present_intent_status" \
  "$present_writer_status" "$present_writer_serial" "$present_txt" "$propagated" \
  "$cleanup_request_status" "$cleanup_writer_status" "$cleanup_writer_serial" "$cleanup_observed_status" \
  "$ACME_DNS01_HA_MODE" "$HA_PRESENT_SECONDARY_TXT" "$HA_PRESENT_SECONDARY_2_TXT" "$HA_PRESENT_SITE_A_GATEWAY_TXT" "$HA_PRESENT_SITE_B_GATEWAY_TXT" \
  "$HA_CLEANUP_SECONDARY_ABSENT" "$HA_CLEANUP_SECONDARY_2_ABSENT" "$HA_CLEANUP_SITE_A_GATEWAY_ABSENT" "$HA_CLEANUP_SITE_B_GATEWAY_ABSENT" \
  "$ACME_DNS01_TTL" "$ACME_AUTHORITATIVE_SERVER" "$HA_TRANSFER_MODE" "$HA_GATEWAY_CLEANUP_OBSERVATION" \
  "$HA_PRESENT_OBSERVED_STATE_ID" "$HA_PRESENT_OBSERVED_STATE_HISTORY_MATCHED" \
  "$HA_CLEANUP_OBSERVED_STATE_ID" "$HA_CLEANUP_OBSERVED_STATE_HISTORY_MATCHED" \
  "$HEXSHIELD_APP_RECORD_MODE" "$HEXSHIELD_FQDN" "$HEXSHIELD_CHANGE_ID" "$HEXSHIELD_DELIVERY_STATUS" "$HEXSHIELD_AGENT_STATUS" "$HEXSHIELD_APPLIED_STATUS" \
  "$HEXSHIELD_WRITER_STATUS" "$HEXSHIELD_WRITER_SERIAL" "$HEXSHIELD_HIDDEN_PRIMARY_A" "$HEXSHIELD_SECONDARY_1_A" "$HEXSHIELD_SECONDARY_2_A" \
  "$HEXSHIELD_SITE_A_GATEWAY_A" "$HEXSHIELD_SITE_B_GATEWAY_A" "$HEXSHIELD_OBSERVED_STATE_ID" "$HEXSHIELD_AUTHORITATIVE_VERIFICATION" \
  "$HEXSHIELD_RETAINED_BINDING_READBACK" "$HEXSHIELD_FILTERLESS_AUTHORITATIVE_VERIFICATION" <<'PY'
import json
import sys

(
    path,
    zone,
    challenge_fqdn,
    node_id,
    present_status,
    present_intent_status,
    present_writer_status,
    present_writer_serial,
    present_txt,
    propagated,
    cleanup_request_status,
    cleanup_writer_status,
    cleanup_writer_serial,
    cleanup_observed_status,
    ha_mode,
    ha_present_secondary_txt,
    ha_present_secondary_2_txt,
    ha_present_site_a_gateway_txt,
    ha_present_site_b_gateway_txt,
    ha_cleanup_secondary_absent,
    ha_cleanup_secondary_2_absent,
    ha_cleanup_site_a_gateway_absent,
    ha_cleanup_site_b_gateway_absent,
    acme_dns01_ttl,
    acme_authoritative_server,
    ha_transfer_mode,
    ha_gateway_cleanup_observation,
    ha_present_observed_state_id,
    ha_present_observed_state_history_matched,
    ha_cleanup_observed_state_id,
    ha_cleanup_observed_state_history_matched,
    hexshield_app_record_mode,
    hexshield_fqdn,
    hexshield_change_id,
    hexshield_delivery_status,
    hexshield_agent_status,
    hexshield_applied_status,
    hexshield_writer_status,
    hexshield_writer_serial,
    hexshield_hidden_primary_a,
    hexshield_secondary_1_a,
    hexshield_secondary_2_a,
    hexshield_site_a_gateway_a,
    hexshield_site_b_gateway_a,
    hexshield_observed_state_id,
    hexshield_authoritative_verification,
    hexshield_retained_binding_readback,
    hexshield_filterless_authoritative_verification,
) = sys.argv[1:]

def lines(value):
    return [item for item in value.splitlines() if item]

evidence = {
    "schemaVersion": "hexdns-live-acme-dns01-agent-writer-v1",
    "classification": "IMPLEMENTED_AND_RUNTIME_VERIFIED",
    "zone": zone,
    "challengeFQDN": challenge_fqdn,
    "nodeId": node_id,
    "present": {
        "providerStatus": present_status,
        "intentStatus": present_intent_status,
        "zoneWriterStatus": present_writer_status,
        "ttl": int(acme_dns01_ttl),
        "observedSoaSerial": int(present_writer_serial),
        "directAuthoritativeTXT": [present_txt],
        "managerAuthoritativeCheckTarget": acme_authoritative_server,
        "managerAuthoritativeCheckPropagated": propagated == "true",
    },
    "cleanup": {
        "providerStatus": cleanup_request_status,
        "zoneWriterStatus": cleanup_writer_status,
        "observedSoaSerial": int(cleanup_writer_serial),
        "managerAuthoritativeCleanupTarget": acme_authoritative_server,
        "directAuthoritativeTXTAbsent": True,
        "cleanupProofStatus": cleanup_observed_status,
    },
    "observationSource": {
        "manager": "public API plus retained PostgreSQL apply evidence",
        "agent": "hexdns-agent poll-once in lab Docker network",
        "writer": "hexdns-zone-writer Unix socket gateway",
        "authoritative": "direct host dig against lab pdns-auth hidden primary",
    },
    "limitations": [
        "does not use production PostgreSQL or production PowerDNS",
        "does not prove SecureCommKit certificate lifecycle automation",
        "does not close UAT or GA release gates",
    ],
}
if ha_mode == "true":
    evidence["schemaVersion"] = "hexdns-live-acme-dns01-agent-writer-ha-v1"
    evidence["haObservation"] = {
        "transferMode": ha_transfer_mode,
        "secondary1TXT": [ha_present_secondary_txt],
        "secondary2TXT": [ha_present_secondary_2_txt],
        "siteAGatewayTXT": [ha_present_site_a_gateway_txt],
        "siteBGatewayTXT": [ha_present_site_b_gateway_txt],
        "secondary1TXTAbsentAfterCleanup": ha_cleanup_secondary_absent == "true",
        "secondary2TXTAbsentAfterCleanup": ha_cleanup_secondary_2_absent == "true",
        "siteAGatewayTXTAbsentAfterCleanup": ha_cleanup_site_a_gateway_absent == "true",
        "siteBGatewayTXTAbsentAfterCleanup": ha_cleanup_site_b_gateway_absent == "true",
        "cleanupCacheObservation": ha_gateway_cleanup_observation,
        "presentObservedStateId": ha_present_observed_state_id,
        "presentObservedStateHistoryMatched": ha_present_observed_state_history_matched == "true",
        "cleanupObservedStateId": ha_cleanup_observed_state_id,
        "cleanupObservedStateHistoryMatched": ha_cleanup_observed_state_history_matched == "true",
    }
    evidence["observationSource"]["secondary"] = "direct host dig against both lab PowerDNS secondaries after primary NOTIFY and secondary AXFR"
    evidence["observationSource"]["gateway"] = "direct host dig against lab site A/B dnsdist gateway ports"
    evidence["limitations"].extend([
        "lab secondary authoritative starts after per-run slave-zone metadata is inserted; this does not prove production dynamic-zone lifecycle behavior",
        "lab gateway cleanup absence waits for configured ACME TXT TTL expiry; it does not prove production cache behavior",
        "does not prove production dnsdist/VIP convergence",
    ])
else:
    evidence["limitations"].extend([
        "does not prove secondary convergence",
        "does not prove dnsdist/VIP convergence",
    ])
if hexshield_app_record_mode == "true":
    if not hexshield_change_id or hexshield_writer_status != "succeeded":
        raise SystemExit("HexShield application-record evidence is incomplete")
    evidence["hexshieldApplicationRecord"] = {
        "fqdn": hexshield_fqdn,
        "changeId": hexshield_change_id,
        "requestDeliveryStatus": hexshield_delivery_status,
        "requestAgentStatus": hexshield_agent_status,
        "requestAppliedStatus": hexshield_applied_status,
        "zoneWriterStatus": hexshield_writer_status,
        "observedSoaSerial": int(hexshield_writer_serial),
        "directHiddenPrimaryA": lines(hexshield_hidden_primary_a),
        "secondary1A": lines(hexshield_secondary_1_a),
        "secondary2A": lines(hexshield_secondary_2_a),
        "siteAGatewayA": lines(hexshield_site_a_gateway_a),
        "siteBGatewayA": lines(hexshield_site_b_gateway_a),
        "observedStateId": hexshield_observed_state_id,
        "authoritativeVerification": hexshield_authoritative_verification,
        "retainedBindingReadback": hexshield_retained_binding_readback == "true",
        "authoritativeVerificationFilterMode": "retained-binding-no-query" if hexshield_filterless_authoritative_verification == "true" else "explicit-query",
    }
    evidence["limitations"].append("HexShield application-record proof is bounded local lab evidence, not production infrastructure or UAT proof")
with open(path, "w", encoding="utf-8") as handle:
    json.dump(evidence, handle, indent=2, sort_keys=True)
    handle.write("\n")
PY
sanitize_acme_evidence_files "$OBSERVATION_PATH" "$EVIDENCE_DIR"/*.json
write_hexshield_handoff_env
chmod 0600 "$OBSERVATION_PATH"

info "live ACME DNS-01 Agent writer observation written to $OBSERVATION_PATH"
info "PASS"
