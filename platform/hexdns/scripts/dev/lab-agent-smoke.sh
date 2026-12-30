#!/usr/bin/env bash
set -euo pipefail

COMPOSE_FILE="${COMPOSE_FILE:-deploy/lab/docker-compose.yml}"
MANAGER_URL="${MANAGER_URL:-http://127.0.0.1:18080}"
HEXDNS_LAB_NETWORK="${HEXDNS_LAB_NETWORK:-${COMPOSE_PROJECT_NAME:-lab}_lab}"
LAB_ADMIN_USERNAME="${HEXDNS_LAB_ADMIN_USERNAME:-lab-admin}"
LAB_ADMIN_PASSWORD="${HEXDNS_LAB_ADMIN_PASSWORD:-hexdns-lab-admin-change-me}"
AGENT_IMAGE="${GO_IMAGE:-golang:1.22-alpine}"
PRODUCT_VERSION=""
CONFIG_VERSION="${CONFIG_VERSION:-slice8-agent-$(date +%s)}"
AGENT_HOSTNAME="${AGENT_HOSTNAME:-lab-agent-slice8-$(date +%s)}"
SESSION_BEARER=""

fail() {
  printf 'lab-agent-smoke: ERROR: %s\n' "$*" >&2
  exit 1
}

info() {
  printf 'lab-agent-smoke: %s\n' "$*"
}

require_tool() {
  if ! command -v "$1" >/dev/null 2>&1; then
    fail "required tool '$1' is missing"
  fi
}

compose() {
  docker compose -f "$COMPOSE_FILE" "$@"
}

require_running() {
  local service="$1"
  if ! compose ps --status running --services | grep -qx "$service"; then
    fail "Compose service '$service' is not running. Run 'make lab-up' first."
  fi
}

curl_json() {
  curl -fsS -H 'Content-Type: application/json' "$@"
}

curl_json_bearer() {
  local bearer="$1"
  shift
  printf 'Authorization: Bearer %s\n' "$bearer" \
    | curl -fsS -H 'Content-Type: application/json' --header @- "$@"
}

json_data_field() {
  local field="$1"
  python3 -c 'import json,sys; data=json.load(sys.stdin).get("data") or {}; print(data.get(sys.argv[1], ""))' "$field"
}

json_nested_field() {
  python3 -c 'import json,sys
data=json.load(sys.stdin).get("data") or {}
for part in sys.argv[1].split("."):
    data=data.get(part) if isinstance(data, dict) else None
print(data or "")' "$1"
}

json_error_code() {
  python3 -c 'import json,sys
try:
    errors=json.load(sys.stdin).get("errors") or []
    print(errors[0].get("code","") if errors else "")
except Exception:
    print("")'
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
if len(parts) < 3:
    raise SystemExit("missing auth payload input")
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

write_enrollment_reuse_payload() {
  local payload_file="$1"
  {
    printf '%s\0' "$enrollment_token"
  } | python3 -c '
import json
import sys

parts = sys.stdin.buffer.read().split(b"\0")
if len(parts) < 2:
    raise SystemExit("missing enrollment payload input")
with open(sys.argv[1], "w", encoding="utf-8") as handle:
    json.dump({"token": parts[0].decode("utf-8"), "hostname": "lab-agent-reuse", "site": "DC1", "roles": ["resolver"]}, handle, separators=(",", ":"))
' "$payload_file"
  chmod 0600 "$payload_file"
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

manager_bootstrap_login() {
  local bootstrap_body_file bootstrap_tmp bootstrap_status login_body_file login_json
  bootstrap_body_file="$tmpdir/bootstrap-body.json"
  login_body_file="$tmpdir/login-body.json"
  write_auth_payloads "$bootstrap_body_file" "$login_body_file"
  bootstrap_tmp="$(mktemp "$tmpdir/bootstrap-response.XXXXXX")"
  bootstrap_status="$(curl -sS -o "$bootstrap_tmp" -w '%{http_code}' -H 'Content-Type: application/json' \
    -H "Idempotency-Key: lab-agent-bootstrap-$(date +%s%N)" \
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

  login_json="$(curl_json \
    -X POST "$MANAGER_URL/api/v1/auth/login" \
    --data-binary @"$login_body_file")"
  SESSION_BEARER="$(printf '%s' "$login_json" | json_data_field token)"
  if [ -z "$SESSION_BEARER" ]; then
    fail "Manager login did not return a bearer token"
  fi
}

agent_run() {
  local state_root="$1"
  shift
  docker run --rm --network "$HEXDNS_LAB_NETWORK" \
    -v "$PWD":/workspace \
    -v "$state_root":/agent-state \
    -w /workspace/services/agent \
    "$AGENT_IMAGE" go run -trimpath -ldflags "-X main.buildVersion=$PRODUCT_VERSION" ./cmd/hexdns-agent "$@"
}

require_tool docker
require_tool curl
require_tool python3
if ! PRODUCT_VERSION="$(python3 scripts/release/product_version.py)"; then
  fail "canonical product version is invalid"
fi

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

tmpdir="$(mktemp -d)"
cleanup() {
  if [ "$manager_was_running" -eq 0 ]; then
    compose stop manager-api >/dev/null 2>&1 || true
  fi
  rm -rf "$tmpdir"
}
trap cleanup EXIT

wait_for_manager
manager_bootstrap_login

token_json="$(curl_json_bearer "$SESSION_BEARER" \
  -X POST "$MANAGER_URL/api/v1/nodes/enrollment-tokens" \
  -H "Idempotency-Key: lab-agent-enrollment-token-$(date +%s%N)" \
  --data '{"allowedRoles":["resolver","edge"],"allowedSite":"DC1"}')"
enrollment_token="$(printf '%s' "$token_json" | json_data_field token)"
if [ -z "$enrollment_token" ]; then
  fail "enrollment token creation did not return a raw one-time token"
fi

cat > "$tmpdir/agent.json" <<JSON
{
  "hostname": "$AGENT_HOSTNAME",
  "site": "DC1",
  "roles": ["resolver", "edge"],
  "managerUrl": "http://manager-api:8080",
  "allowInsecureHTTP": true,
  "stateDir": "/agent-state/state",
  "enrollmentToken": "$enrollment_token",
  "allowApply": true,
  "requireDNSProbeSuccess": false
}
JSON

enroll_json="$(agent_run "$tmpdir" enroll -config /agent-state/agent.json)"
node_id="$(printf '%s' "$enroll_json" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("nodeId",""))')"
if [ -z "$node_id" ]; then
  printf 'Enroll output:\n%s\n' "$enroll_json" >&2
  fail "agent enroll did not return nodeId"
fi
info "agent enrolled node $node_id"
node_json="$(curl_json_bearer "$SESSION_BEARER" "$MANAGER_URL/api/v1/nodes/$node_id")"
if [ "$(printf '%s' "$node_json" | json_data_field agentVersion)" != "$PRODUCT_VERSION" ]; then
  printf 'Node response:\n%s\n' "$node_json" >&2
  fail "Manager did not persist the canonical Agent version"
fi

reuse_body_file="$tmpdir/enrollment-reuse-body.json"
write_enrollment_reuse_payload "$reuse_body_file"
reuse_status="$(curl -sS -o "$tmpdir/reuse.json" -w '%{http_code}' -H 'Content-Type: application/json' \
  -X POST "$MANAGER_URL/api/v1/agent/enroll" \
  --data-binary @"$reuse_body_file")"
if [ "$reuse_status" != "409" ]; then
  printf 'Reuse response:\n%s\n' "$(cat "$tmpdir/reuse.json")" >&2
  fail "reusing enrollment token should fail with HTTP 409"
fi

desired_json="$(curl_json_bearer "$SESSION_BEARER" \
  -X POST "$MANAGER_URL/api/v1/nodes/$node_id/desired-state" \
  -H "Idempotency-Key: lab-agent-desired-state-$(date +%s%N)" \
  --data "{\"configVersion\":\"$CONFIG_VERSION\",\"roles\":[\"resolver\",\"edge\"],\"site\":\"DC1\",\"internalZones\":[\"corp.internal.\",\"dev.corp.internal.\"],\"trustedCidrs\":[\"10.0.0.0/8\"],\"authServers\":[\"172.28.53.10@53\"],\"resolverPool\":[\"172.28.53.20@53\"],\"servicePorts\":{\"unbound\":5301,\"dnsdist\":5302},\"strictAirgap\":true}")"
if [ "$(printf '%s' "$desired_json" | json_data_field configVersion)" != "$CONFIG_VERSION" ]; then
  printf 'Desired-state response:\n%s\n' "$desired_json" >&2
  fail "desired state was not stored"
fi

agent_run "$tmpdir" preflight -config /agent-state/agent.json >/dev/null
poll_json="$(agent_run "$tmpdir" poll-once -config /agent-state/agent.json)"
if ! printf '%s' "$poll_json" | grep -q '"status": "succeeded"'; then
  printf 'Poll output:\n%s\n' "$poll_json" >&2
  fail "agent poll-once did not promote config successfully"
fi

if [ ! -f "$tmpdir/state/active/unbound/unbound.conf" ]; then
  fail "agent did not render/promote active Unbound config"
fi
if [ ! -f "$tmpdir/state/active/dnsdist/dnsdist.conf" ]; then
  fail "agent did not render/promote active dnsdist config"
fi

health_json="$(curl_json_bearer "$SESSION_BEARER" "$MANAGER_URL/api/v1/nodes/$node_id/health")"
if ! printf '%s' "$health_json" | grep -q "$CONFIG_VERSION"; then
  printf 'Node health response:\n%s\n' "$health_json" >&2
  fail "node health does not show expected config version"
fi

applies_json="$(curl_json_bearer "$SESSION_BEARER" "$MANAGER_URL/api/v1/nodes/$node_id/config-applies")"
if ! printf '%s' "$applies_json" | grep -q "$CONFIG_VERSION"; then
  printf 'Config applies response:\n%s\n' "$applies_json" >&2
  fail "config apply result was not recorded"
fi

info "desired config $CONFIG_VERSION rendered and reported"
printf 'lab-agent-smoke: PASS\n'
