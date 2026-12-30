#!/usr/bin/env bash
set -euo pipefail
umask 077

COMPOSE_FILE="${COMPOSE_FILE:-deploy/lab/docker-compose.yml}"
MANAGER_URL="${MANAGER_URL:-http://127.0.0.1:18080}"
HEXDNS_LAB_NETWORK="${HEXDNS_LAB_NETWORK:-${COMPOSE_PROJECT_NAME:-lab}_lab}"
LAB_ADMIN_USERNAME="${HEXDNS_LAB_ADMIN_USERNAME:-lab-admin}"
LAB_ADMIN_PASSWORD="${HEXDNS_LAB_ADMIN_PASSWORD:-hexdns-lab-admin-change-me}"
AGENT_IMAGE="${GO_IMAGE:-golang:1.22-alpine}"
PRODUCT_VERSION=""
KEEP_MANAGER_RUNNING="${KEEP_MANAGER_RUNNING:-false}"
AGENT_CONTAINER_NAME="${AGENT_CONTAINER_NAME:-}"
AGENT_EVIDENCE_PROJECT="${AGENT_EVIDENCE_PROJECT:-}"
AGENT_RUN_TIMEOUT_SECONDS="${AGENT_RUN_TIMEOUT_SECONDS:-180}"
CONFIG_VERSION="${CONFIG_VERSION:-slice9-secure-agent-$(date +%s)}"
AGENT_HOSTNAME="${AGENT_HOSTNAME:-lab-agent-slice9-$(date +%s)}"
SESSION_BEARER=""

fail() {
  printf 'lab-agent-secure-smoke: ERROR: %s\n' "$*" >&2
  exit 1
}

info() {
  printf 'lab-agent-secure-smoke: %s\n' "$*"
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

json_first_data_field() {
  local field="$1"
  python3 -c 'import json,sys; data=json.load(sys.stdin).get("data") or []; print(data[0].get(sys.argv[1], "") if len(data) == 1 else "")' "$field"
}

manager_db_query() {
  compose exec -T manager-db psql -X -qAt -v ON_ERROR_STOP=1 -U hexdns -d hexdns_manager "$@"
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

write_claim_renew_payload() {
  local payload_file="$1"
  {
    printf '%s\0' "$claim_task_id"
    printf '%s\0' "$claim_token"
  } | python3 -c '
import json
import sys

parts = sys.stdin.buffer.read().split(b"\0")
if len(parts) < 3:
    raise SystemExit("missing claim-renew payload input")
with open(sys.argv[1], "w", encoding="utf-8") as handle:
    json.dump({"taskId": parts[0].decode("utf-8"), "claimToken": parts[1].decode("utf-8")}, handle, separators=(",", ":"))
' "$payload_file"
  chmod 0600 "$payload_file"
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
  local bootstrap_body_file bootstrap_tmp bootstrap_status login_body_file login_json
  bootstrap_body_file="$tmpdir/bootstrap-body.json"
  login_body_file="$tmpdir/login-body.json"
  write_auth_payloads "$bootstrap_body_file" "$login_body_file"
  bootstrap_tmp="$(mktemp "$tmpdir/bootstrap-response.XXXXXX")"
  bootstrap_status="$(curl -sS -o "$bootstrap_tmp" -w '%{http_code}' -H 'Content-Type: application/json' \
    -H "Idempotency-Key: lab-secure-agent-bootstrap-$(date +%s%N)" \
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
  local -a command=(docker run --rm --pull never)
  if [ -n "$AGENT_CONTAINER_NAME" ]; then
    command+=(--name "$AGENT_CONTAINER_NAME")
  fi
  if [ -n "$AGENT_EVIDENCE_PROJECT" ]; then
    command+=(--label "com.hexdns.evidence.project=$AGENT_EVIDENCE_PROJECT")
  fi
  command+=( \
    --network "$HEXDNS_LAB_NETWORK" \
    --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    --pids-limit 256 --memory 2g --cpus 2 --user "$(id -u):$(id -g)" \
    --tmpfs /tmp:rw,exec,nosuid,nodev,size=1g,mode=1777 \
    --env HOME=/tmp --env GOCACHE=/tmp/go-build --env GOMODCACHE=/tmp/go-mod \
    --mount "type=bind,src=$PWD,dst=/workspace,readonly" \
    --mount "type=bind,src=$state_root,dst=/agent-state" \
    -w /workspace/services/agent \
    "$AGENT_IMAGE" go run -trimpath -ldflags "-X main.buildVersion=$PRODUCT_VERSION" ./cmd/hexdns-agent "$@")
  python3 - "$AGENT_RUN_TIMEOUT_SECONDS" "${command[@]}" <<'PY'
import subprocess
import sys

try:
    timeout = float(sys.argv[1])
    if not 0 < timeout <= 900:
        raise ValueError
    result = subprocess.run(sys.argv[2:], timeout=timeout, check=False)
except (subprocess.TimeoutExpired, ValueError):
    print("lab-agent-secure-smoke: Agent command timed out or timeout is invalid", file=sys.stderr)
    raise SystemExit(124)
raise SystemExit(result.returncode)
PY
}

require_tool docker
require_tool curl
require_tool python3
case "$KEEP_MANAGER_RUNNING" in true|false) ;; *) fail "KEEP_MANAGER_RUNNING must be true or false" ;; esac
if [ "$KEEP_MANAGER_RUNNING" = "true" ] && [ -z "$AGENT_CONTAINER_NAME" ]; then
  fail "KEEP_MANAGER_RUNNING evidence mode requires an exact Agent container name"
fi
for value in "$AGENT_CONTAINER_NAME" "$AGENT_EVIDENCE_PROJECT"; do
  case "$value" in ''|*[!A-Za-z0-9_.-]*) [ -z "$value" ] || fail "Agent evidence identifiers contain forbidden characters" ;; esac
done
if ! PRODUCT_VERSION="$(python3 scripts/release/product_version.py)"; then
  fail "canonical product version is invalid"
fi

for service in manager-db pdns-db pdns-auth unbound dnsdist; do
  require_running "$service"
done

tmpdir="$(mktemp -d)"
cleanup() {
  if [ -n "$AGENT_CONTAINER_NAME" ]; then
    docker rm -f "$AGENT_CONTAINER_NAME" >/dev/null 2>&1 || true
  fi
  if [ "$KEEP_MANAGER_RUNNING" != "true" ]; then
    compose stop manager-api >/dev/null 2>&1 || true
  fi
  rm -rf "$tmpdir"
}
trap cleanup EXIT

info "running Manager migrations"
compose --profile manager run --rm manager-migrate >/dev/null

info "starting Manager API with dev-local CA and desired-state signing"
env \
  HEXDNS_PKI_MODE=dev-local-ca \
  HEXDNS_PKI_DEV_AUTO_CREATE=true \
  HEXDNS_PKI_CA_CERT_FILE=/tmp/hexdns-secure-lab/ca.pem \
  HEXDNS_PKI_CA_KEY_FILE=/tmp/hexdns-secure-lab/ca-key.pem \
  HEXDNS_DESIRED_STATE_SIGNING_ENABLED=true \
  HEXDNS_DESIRED_STATE_SIGNING_DEV_AUTO_CREATE=true \
  HEXDNS_DESIRED_STATE_SIGNING_PRIVATE_KEY_FILE=/tmp/hexdns-secure-lab/desired-state.key \
  HEXDNS_DESIRED_STATE_SIGNING_PUBLIC_KEY_FILE=/tmp/hexdns-secure-lab/desired-state.pub \
  docker compose -f "$COMPOSE_FILE" --profile manager up -d --force-recreate manager-api >/dev/null

wait_for_manager
info "pinning the Manager desired-state verification key for the Agent"
compose cp manager-api:/tmp/hexdns-secure-lab/desired-state.pub "$tmpdir/desired-state.pub" >/dev/null
chmod 0600 "$tmpdir/desired-state.pub"
manager_bootstrap_login

token_json="$(curl_json_bearer "$SESSION_BEARER" \
  -X POST "$MANAGER_URL/api/v1/nodes/enrollment-tokens" \
  -H "Idempotency-Key: lab-secure-agent-enrollment-token-$(date +%s%N)" \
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
  "authMode": "auto",
  "allowApply": true,
  "verifyDesiredStateSignature": true,
  "desiredStateSigningPublicKeyFile": "/agent-state/desired-state.pub",
  "desiredStateExpiryEnforced": true,
  "healthGateEnabled": true,
  "allowServiceReload": false,
  "requireDNSProbeSuccess": false
}
JSON

enroll_json="$(agent_run "$tmpdir" enroll -config /agent-state/agent.json)"
node_id="$(printf '%s' "$enroll_json" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("nodeId",""))')"
cert_fp="$(printf '%s' "$enroll_json" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("certificateFingerprint",""))')"
node_credential="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="utf-8")).get("nodeCredential", ""))' "$tmpdir/state/state.json")"
if [ -z "$node_id" ] || [ -z "$cert_fp" ] || [ -z "$node_credential" ]; then
  printf 'Enroll output:\n%s\n' "$enroll_json" >&2
  fail "secure enroll did not retain node identity, credential, and certificate fingerprint"
fi
info "agent enrolled node $node_id with cert fingerprint $cert_fp"
node_json="$(curl_json_bearer "$SESSION_BEARER" "$MANAGER_URL/api/v1/nodes/$node_id")"
if [ "$(printf '%s' "$node_json" | json_data_field agentVersion)" != "$PRODUCT_VERSION" ]; then
  printf 'Node response:\n%s\n' "$node_json" >&2
  fail "Manager did not persist the canonical Agent version"
fi

cert_dir="$tmpdir/state/certs"
if [ ! -f "$cert_dir/node-key.pem" ]; then
  fail "agent did not store the local node private key"
fi
if [ -f "$cert_dir/node-identity.current" ]; then
  generation="$(tr -d '\r\n' < "$cert_dir/node-identity.current")"
  case "$generation" in
    ""|*/*|*\\*) fail "agent certificate generation pointer is empty or unsafe" ;;
  esac
  if [ ! -f "$cert_dir/node-identity-generations/$generation" ]; then
    fail "agent certificate generation pointer does not resolve to an active bundle"
  fi
elif [ ! -f "$cert_dir/node-cert.pem" ] || [ ! -f "$cert_dir/manager-ca.pem" ]; then
  fail "agent did not store node certificate and CA certificate"
fi

desired_json="$(curl_json_bearer "$SESSION_BEARER" \
  -X POST "$MANAGER_URL/api/v1/nodes/$node_id/desired-state" \
  -H "Idempotency-Key: lab-secure-agent-desired-state-$(date +%s%N)" \
  --data "{\"configVersion\":\"$CONFIG_VERSION\",\"roles\":[\"resolver\",\"edge\"],\"site\":\"DC1\",\"internalZones\":[\"corp.internal.\",\"dev.corp.internal.\"],\"trustedCidrs\":[\"10.0.0.0/8\"],\"authServers\":[\"172.28.53.10@53\"],\"resolverPool\":[\"172.28.53.20@53\"],\"servicePorts\":{\"unbound\":5301,\"dnsdist\":5302},\"strictAirgap\":true}")"
if ! printf '%s' "$desired_json" | grep -q '"signature"'; then
  printf 'Desired-state response:\n%s\n' "$desired_json" >&2
  fail "desired state was not signed"
fi

poll_json="$(agent_run "$tmpdir" poll-once -config /agent-state/agent.json)"
if ! printf '%s' "$poll_json" | grep -q '"status": "succeeded"'; then
  printf 'Poll output:\n%s\n' "$poll_json" >&2
  fail "secure agent poll-once did not promote config successfully"
fi

info "exercising sanitized dead-letter inventory and controlled retry"
quarantine_version="${CONFIG_VERSION}-operator-retry"
quarantine_desired_json="$(curl_json_bearer "$SESSION_BEARER" \
  -X POST "$MANAGER_URL/api/v1/nodes/$node_id/desired-state" \
  -H "Idempotency-Key: lab-secure-agent-quarantine-$(date +%s%N)" \
  --data "{\"configVersion\":\"$quarantine_version\",\"roles\":[\"resolver\",\"edge\"],\"site\":\"DC1\",\"strictAirgap\":true}")"
quarantine_delivery_id="$(printf '%s' "$quarantine_desired_json" | json_data_field nonce)"
case "$quarantine_delivery_id" in
  ????????-????-????-????-????????????) ;;
  *) fail "quarantine desired state did not return a UUID delivery ID" ;;
esac

info "exercising node-authenticated desired-state lease renewal"
claim_json="$(curl_json_bearer "$node_credential" -X POST "$MANAGER_URL/api/v1/agent/desired-state/claim")"
claim_task_id="$(printf '%s' "$claim_json" | json_data_field taskId)"
claim_token="$(printf '%s' "$claim_json" | json_data_field claimToken)"
claim_expires_at="$(printf '%s' "$claim_json" | json_data_field claimExpiresAt)"
case "$claim_task_id" in
  ????????-????-????-????-????????????) ;;
  *) fail "desired-state claim did not return a UUID task" ;;
esac
if [ -z "$claim_token" ] || [ -z "$claim_expires_at" ]; then
  fail "desired-state claim did not return opaque token and expiry"
fi
claim_renew_body_file="$tmpdir/claim-renew-body.json"
write_claim_renew_payload "$claim_renew_body_file"
renew_json="$(curl_json_bearer "$node_credential" \
  -X POST "$MANAGER_URL/api/v1/agent/desired-state/claim/renew" \
  --data-binary @"$claim_renew_body_file")"
renew_task_id="$(printf '%s' "$renew_json" | json_data_field taskId)"
renew_expires_at="$(printf '%s' "$renew_json" | json_data_field claimExpiresAt)"
if [ "$renew_task_id" != "$claim_task_id" ] || ! python3 - "$claim_expires_at" "$renew_expires_at" <<'PY'
from datetime import datetime
import re
import sys

def timestamp(value):
    text = value.replace("Z", "+00:00")
    text = re.sub(r"(\.\d{6})\d+(?=[+-]\d{2}:\d{2}$)", r"\1", text)
    return datetime.fromisoformat(text)

before = timestamp(sys.argv[1])
after = timestamp(sys.argv[2])
raise SystemExit(0 if after > before else 1)
PY
then
  fail "desired-state renewal did not advance the same task lease"
fi
renewal_db_count="$(manager_db_query -v "task_id=$claim_task_id" -v "claim_token=$claim_token" -v "renew_expires_at=$renew_expires_at" <<'SQL'
SELECT count(*)
FROM node_desired_state_delivery_tasks
WHERE id = :'task_id'::uuid
  AND status = 'claimed'
  AND claim_expires_at = :'renew_expires_at'::timestamptz
  AND claim_token_hash <> :'claim_token'
  AND length(claim_token_hash) = 64;
SQL
)"
renewal_audit_count="$(manager_db_query -v "node_id=$node_id" -v "task_id=$claim_task_id" <<'SQL'
SELECT count(*)
FROM audit_events
WHERE object_id = :'node_id'
  AND action = 'node.desired_state.claim_renewed'
  AND after_value->>'taskId' = :'task_id'
  AND COALESCE(before_value::text, '') !~ 'claim(Token|_token|Hash)'
  AND COALESCE(after_value::text, '') !~ 'claim(Token|_token|Hash)';
SQL
)"
if [ "$renewal_db_count" != "1" ] || [ "$renewal_audit_count" != "1" ]; then
  fail "lease renewal was not retained with a hashed token and sanitized audit"
fi

# Unit tests exercise all five lease expirations. The lab changes only the
# disposable, already renewed transport row to reach the same constrained
# quarantine state so it can verify the real PostgreSQL operator transaction
# without a long wait. Do not use this direct transition in production.
manager_db_query -v "node_id=$node_id" -v "delivery_id=$quarantine_delivery_id" -v "task_id=$claim_task_id" <<'SQL' >/dev/null
UPDATE node_desired_state_delivery_tasks
SET status = 'dead_letter', attempt_count = max_attempts,
    claim_token_hash = NULL, claim_expires_at = NULL,
    delivered_at = NULL, superseded_at = NULL,
    last_error_code = 'LAB_SIMULATED_CLAIM_EXPIRY', dead_lettered_at = now()
WHERE node_id = :'node_id'::uuid
  AND delivery_id = :'delivery_id'
  AND id = :'task_id'::uuid
  AND status = 'claimed';
SQL

dead_letter_json="$(curl_json_bearer "$SESSION_BEARER" \
  "$MANAGER_URL/api/v1/nodes/$node_id/desired-state-deliveries?status=dead_letter")"
if printf '%s' "$dead_letter_json" | grep -Eq 'claimToken|claim_token|claimHash|claim_token_hash'; then
  printf 'Dead-letter response:\n%s\n' "$dead_letter_json" >&2
  fail "sanitized dead-letter inventory exposed claim material"
fi
dead_letter_task_id="$(printf '%s' "$dead_letter_json" | json_first_data_field id)"
case "$dead_letter_task_id" in
  ????????-????-????-????-????????????) ;;
  *) fail "dead-letter inventory did not return exactly one UUID task" ;;
esac

retry_json="$(curl_json_bearer "$SESSION_BEARER" \
  -X POST "$MANAGER_URL/api/v1/nodes/$node_id/desired-state-deliveries/$dead_letter_task_id/disposition" \
  -H "Idempotency-Key: lab-secure-agent-retry-$(date +%s%N)" \
  --data '{"action":"retry","reason":"lab operator confirmed no effective activation"}')"
if [ "$(printf '%s' "$retry_json" | json_data_field status)" != "pending" ] || \
   [ "$(printf '%s' "$retry_json" | json_data_field attemptCount)" != "0" ]; then
  printf 'Retry response:\n%s\n' "$retry_json" >&2
  fail "dead-letter retry did not reset the task to pending attempt zero"
fi

disposition_count="$(manager_db_query -v "task_id=$dead_letter_task_id" <<'SQL'
SELECT count(*)
FROM node_desired_state_delivery_dispositions
WHERE task_id = :'task_id'::uuid
  AND action = 'retry'
  AND previous_status = 'dead_letter'
  AND resulting_status = 'pending';
SQL
)"
audit_count="$(manager_db_query -v "task_id=$dead_letter_task_id" <<'SQL'
SELECT count(*)
FROM audit_events
WHERE object_id = :'task_id'
  AND action = 'node.desired_state.delivery.dispositioned'
  AND COALESCE(before_value::text, '') !~ 'claim(Token|_token|Hash)'
  AND COALESCE(after_value::text, '') !~ 'claim(Token|_token|Hash)';
SQL
)"
if [ "$disposition_count" != "1" ] || [ "$audit_count" != "1" ]; then
  fail "retry did not retain exactly one sanitized disposition and audit record"
fi

cert_info="$(agent_run "$tmpdir" cert-info -config /agent-state/agent.json)"
if ! printf '%s' "$cert_info" | grep -q "$cert_fp"; then
  printf 'cert-info output:\n%s\n' "$cert_info" >&2
  fail "cert-info did not report the enrolled certificate fingerprint"
fi

renew_json="$(agent_run "$tmpdir" cert-renew -config /agent-state/agent.json)"
if ! printf '%s' "$renew_json" | grep -q '"status": "renewed"'; then
  printf 'cert-renew output:\n%s\n' "$renew_json" >&2
  fail "cert-renew did not complete"
fi

health_json="$(curl_json_bearer "$SESSION_BEARER" "$MANAGER_URL/api/v1/nodes/$node_id/health")"
if ! printf '%s' "$health_json" | grep -q '"signatureStatus":"verified"'; then
  printf 'Node health response:\n%s\n' "$health_json" >&2
  fail "node heartbeat does not show verified desired-state signature"
fi
if ! printf '%s' "$health_json" | grep -q '"healthGateStatus":"passed"'; then
  printf 'Node health response:\n%s\n' "$health_json" >&2
  fail "node heartbeat does not show passed health gate"
fi
if ! printf '%s' "$health_json" | grep -q '"serviceReloadStatus":"skipped"'; then
  printf 'Node health response:\n%s\n' "$health_json" >&2
  fail "node heartbeat should show service reload skipped"
fi

if command -v dig >/dev/null 2>&1; then
  if dig +time=2 +tries=1 @127.0.0.1 -p 5302 example.com A | grep -qE 'status: (NOERROR|ANSWER:)'; then
    fail "example.com unexpectedly resolved through dnsdist"
  fi
fi

info "desired config $CONFIG_VERSION verified, health-gated, and reported"
printf 'lab-agent-secure-smoke: PASS\n'
