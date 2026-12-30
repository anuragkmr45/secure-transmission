#!/usr/bin/env bash
set -euo pipefail

COMPOSE_FILE="${COMPOSE_FILE:-deploy/lab/docker-compose.yml}"
MANAGER_URL="${MANAGER_URL:-http://127.0.0.1:18080}"
HEXDNS_LAB_NETWORK="${HEXDNS_LAB_NETWORK:-${COMPOSE_PROJECT_NAME:-lab}_lab}"
LAB_ADMIN_USERNAME="${HEXDNS_LAB_ADMIN_USERNAME:-lab-admin}"
LAB_ADMIN_PASSWORD="${HEXDNS_LAB_ADMIN_PASSWORD:-hexdns-lab-admin-change-me}"
AGENT_IMAGE="${GO_IMAGE:-golang:1.22-alpine}"
PRODUCT_VERSION=""
CONFIG_VERSION="${CONFIG_VERSION:-slice13-service-health-$(date +%s)}"
AGENT_HOSTNAME="${AGENT_HOSTNAME:-lab-agent-slice13-$(date +%s)}"
SESSION_BEARER=""
UPGRADE_TEST_DB=""

fail() {
  printf 'lab-service-health-smoke: ERROR: %s\n' "$*" >&2
  exit 1
}

info() {
  printf 'lab-service-health-smoke: %s\n' "$*"
}

require_tool() {
  command -v "$1" >/dev/null 2>&1 || fail "required tool '$1' is missing"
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

. scripts/dev/lib/lab-auth.sh

curl_status_json_bearer() {
  local bearer="$1"
  local output_file="$2"
  shift 2
  local header_file status
  header_file="$(mktemp)"
  chmod 0600 "$header_file"
  printf 'Authorization: Bearer %s\n' "$bearer" >"$header_file"
  status="$(curl -sS -o "$output_file" -w '%{http_code}' -H 'Content-Type: application/json' --header @"$header_file" "$@")" || {
    rm -f "$header_file"
    return 1
  }
  rm -f "$header_file"
  printf '%s' "$status"
}

curl_json_bearer_body() {
  local bearer="$1"
  local body="$2"
  shift 2
  local body_file response
  body_file="$(mktemp)"
  printf '%s' "$body" >"$body_file"
  if ! response="$(curl_json_bearer "$bearer" "$@" --data-binary "@$body_file")"; then
    rm -f "$body_file"
    return 1
  fi
  rm -f "$body_file"
  printf '%s' "$response"
}

db_sql() {
  compose exec -T manager-db psql -U hexdns -d hexdns_manager -Atc "$1"
}

upgrade_db_sql() {
  compose exec -T manager-db psql -q -v ON_ERROR_STOP=1 -U hexdns -d "$UPGRADE_TEST_DB" -Atc "$1"
}

verify_delivery_upgrade_migration() {
  local migration node_id backfill
  UPGRADE_TEST_DB="hexdns_delivery_upgrade_$$"
  compose exec -T manager-db createdb -U hexdns "$UPGRADE_TEST_DB"
  for migration in services/manager-api/migrations/[0-9][0-9][0-9]_*.sql; do
    if [ "$(basename "$migration")" = "027_node_desired_state_deliveries.sql" ]; then
      break
    fi
    compose exec -T manager-db psql -v ON_ERROR_STOP=1 -U hexdns -d "$UPGRADE_TEST_DB" -f - < "$migration" >/dev/null
  done

  node_id="$(upgrade_db_sql "INSERT INTO nodes (hostname, roles, status) VALUES ('delivery-upgrade-agent', ARRAY['resolver'], 'pending') RETURNING id;")"
  [ -n "$node_id" ] || fail "pre-027 upgrade fixture did not create a node"
  upgrade_db_sql "INSERT INTO node_desired_states (node_id, config_version, roles, nonce, payload_hash, issued_at, created_by) VALUES ('$node_id'::uuid, 'upgrade-v1', ARRAY['resolver'], '00000000-0000-4000-8000-000000000027', 'sha256:upgrade-v1', now(), 'migration-upgrade-proof');" >/dev/null
  compose exec -T manager-db psql -v ON_ERROR_STOP=1 -U hexdns -d "$UPGRADE_TEST_DB" -f - < services/manager-api/migrations/027_node_desired_state_deliveries.sql >/dev/null

  backfill="$(upgrade_db_sql "SELECT count(*) || ':' || min(config_version) || ':' || min(desired_state->>'config_version') FROM node_desired_state_deliveries WHERE node_id = '$node_id'::uuid;")"
  if [ "$backfill" != "1:upgrade-v1:upgrade-v1" ]; then
    fail "migration 027 backfill returned '$backfill' instead of one retained upgrade-v1 envelope"
  fi
  if upgrade_db_sql "UPDATE node_desired_state_deliveries SET config_version = config_version WHERE node_id = '$node_id'::uuid;" >/dev/null 2>&1; then
    fail "migration 027 backfill unexpectedly allowed UPDATE"
  fi
  if upgrade_db_sql "DELETE FROM node_desired_state_deliveries WHERE node_id = '$node_id'::uuid;" >/dev/null 2>&1; then
    fail "migration 027 backfill unexpectedly allowed DELETE"
  fi
  compose exec -T manager-db dropdb --if-exists -U hexdns "$UPGRADE_TEST_DB"
  UPGRADE_TEST_DB=""
}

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
  local tmp status login_json
  tmp="$(mktemp)"
  status="$(lab_auth_json bootstrap "Lab Admin" | curl -sS -o "$tmp" -w '%{http_code}' -H 'Content-Type: application/json' \
    -H "Idempotency-Key: lab-service-health-bootstrap-$(date +%s%N)" \
    -X POST "$MANAGER_URL/api/v1/auth/bootstrap" \
    --data-binary @-)"
  if [ "$status" != "201" ]; then
    if [ "$status" != "409" ] || [ "$(cat "$tmp" | json_error_code)" != "BOOTSTRAP_DISABLED" ]; then
      cat "$tmp" >&2
      rm -f "$tmp"
      fail "Manager bootstrap failed with HTTP $status"
    fi
  fi
  rm -f "$tmp"
  login_json="$(lab_auth_json login | curl_json -X POST "$MANAGER_URL/api/v1/auth/login" --data-binary @-)"
  SESSION_BEARER="$(printf '%s' "$login_json" | json_data_field token)"
  [ -n "$SESSION_BEARER" ] || fail "Manager login did not return a bearer token"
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

tmpdir="$(mktemp -d)"
cleanup() {
  compose stop manager-api >/dev/null 2>&1 || true
  if [ -n "$UPGRADE_TEST_DB" ]; then
    compose exec -T manager-db dropdb --if-exists -U hexdns "$UPGRADE_TEST_DB" >/dev/null 2>&1 || true
  fi
  rm -rf "$tmpdir"
}
trap cleanup EXIT

info "verifying migration 027 upgrade backfill and append-only guards"
verify_delivery_upgrade_migration

info "running Manager migrations"
compose --profile manager run --rm manager-migrate >/dev/null

info "starting Manager API with dev-local CA and desired-state signing"
env \
  HEXDNS_PKI_MODE=dev-local-ca \
  HEXDNS_PKI_DEV_AUTO_CREATE=true \
  HEXDNS_PKI_CA_CERT_FILE=/tmp/hexdns-service-health/ca.pem \
  HEXDNS_PKI_CA_KEY_FILE=/tmp/hexdns-service-health/ca-key.pem \
  HEXDNS_DESIRED_STATE_SIGNING_ENABLED=true \
  HEXDNS_DESIRED_STATE_SIGNING_DEV_AUTO_CREATE=true \
  HEXDNS_DESIRED_STATE_SIGNING_PRIVATE_KEY_FILE=/tmp/hexdns-service-health/desired-state.key \
  HEXDNS_DESIRED_STATE_SIGNING_PUBLIC_KEY_FILE=/tmp/hexdns-service-health/desired-state.pub \
  docker compose -f "$COMPOSE_FILE" --profile manager up -d --force-recreate manager-api >/dev/null

wait_for_manager
manager_bootstrap_login

lease_clock_metric="$(printf 'Authorization: Bearer %s\n' "$SESSION_BEARER" | curl -fsS --header @- "$MANAGER_URL/metrics" | awk '$1 == "hexdns_agent_lease_clock_safe" && $2 + 0 == 1 { print "1" }')"
if [ "$lease_clock_metric" != "1" ]; then
  fail "Manager lease clock safety metric was '${lease_clock_metric:-missing}' instead of 1"
fi

info "pinning the Manager desired-state verification key for the Agent"
compose cp manager-api:/tmp/hexdns-service-health/desired-state.pub "$tmpdir/desired-state.pub" >/dev/null
chmod 0600 "$tmpdir/desired-state.pub"

token_json="$(curl_json_bearer "$SESSION_BEARER" \
  -X POST "$MANAGER_URL/api/v1/nodes/enrollment-tokens" \
  -H "Idempotency-Key: lab-service-health-enrollment-token-$(date +%s%N)" \
  --data '{"allowedRoles":["resolver","edge"],"allowedSite":"DC1"}')"
enrollment_token="$(printf '%s' "$token_json" | json_data_field token)"
[ -n "$enrollment_token" ] || fail "enrollment token creation did not return token"

cat > "$tmpdir/probes.json" <<'JSON'
[
  {
    "name": "repo-through-dnsdist-udp",
    "server": "172.28.53.30",
    "port": 53,
    "protocol": "udp",
    "queryName": "repo.corp.internal.",
    "queryType": "A",
    "expectedRcode": "NOERROR",
    "expectedAnswers": ["10.20.4.11"],
    "required": true,
    "timeoutMs": 2000
  },
  {
    "name": "repo-through-dnsdist-tcp",
    "server": "172.28.53.30",
    "port": 53,
    "protocol": "tcp",
    "queryName": "repo.corp.internal.",
    "queryType": "A",
    "expectedRcode": "NOERROR",
    "expectedAnswers": ["10.20.4.11"],
    "required": true,
    "timeoutMs": 2000
  },
  {
    "name": "external-refused",
    "server": "172.28.53.30",
    "port": 53,
    "protocol": "udp",
    "queryName": "example.com.",
    "queryType": "A",
    "expectedRcode": "REFUSED",
    "required": true,
    "timeoutMs": 2000
  }
]
JSON

activation_probes="$(python3 -c 'import json,sys; print(json.dumps(json.load(open(sys.argv[1])), separators=(",", ":")))' "$tmpdir/probes.json")"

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
  "allowServiceReload": false,
  "verifyDesiredStateSignature": true,
  "desiredStateSigningPublicKeyFile": "/agent-state/desired-state.pub",
  "healthGateEnabled": true,
  "enableConfigValidation": true,
  "enableDNSProbes": true,
  "dnsProbesFile": "/agent-state/probes.json"
}
JSON

enroll_json="$(agent_run "$tmpdir" enroll -config /agent-state/agent.json)"
node_id="$(printf '%s' "$enroll_json" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("nodeId",""))')"
[ -n "$node_id" ] || fail "agent enroll did not return node id"
info "agent enrolled node $node_id"
node_json="$(curl_json_bearer "$SESSION_BEARER" "$MANAGER_URL/api/v1/nodes/$node_id")"
if [ "$(printf '%s' "$node_json" | json_data_field agentVersion)" != "$PRODUCT_VERSION" ]; then
  printf 'Node response:\n%s\n' "$node_json" >&2
  fail "Manager did not persist the canonical Agent version"
fi

desired_json="$(curl_json_bearer "$SESSION_BEARER" \
  -X POST "$MANAGER_URL/api/v1/nodes/$node_id/desired-state" \
  -H "Idempotency-Key: lab-service-health-desired-state-$(date +%s%N)" \
  --data "{\"configVersion\":\"$CONFIG_VERSION\",\"roles\":[\"resolver\",\"edge\"],\"site\":\"DC1\",\"internalZones\":[\"corp.internal.\"],\"trustedCidrs\":[\"10.0.0.0/8\"],\"authServers\":[\"172.28.53.10@53\"],\"resolverPool\":[\"172.28.53.20@53\"],\"activationProbes\":$activation_probes,\"servicePorts\":{\"unbound\":5301,\"dnsdist\":5302},\"strictAirgap\":true}")"
desired_delivery_id="$(printf '%s' "$desired_json" | json_data_field nonce)"
[ -n "$desired_delivery_id" ] || fail "desired state did not return a delivery nonce"

poll_json="$(agent_run "$tmpdir" poll-once -config /agent-state/agent.json)"
if ! printf '%s' "$poll_json" | grep -q '"healthGate": "passed"'; then
  printf 'Poll output:\n%s\n' "$poll_json" >&2
  fail "health gate did not pass"
fi
if ! printf '%s' "$poll_json" | grep -q '"status": "skipped"'; then
  printf 'Poll output:\n%s\n' "$poll_json" >&2
  fail "service reload should be skipped by default"
fi
if ! printf '%s' "$poll_json" | grep -q '"repo-through-dnsdist-tcp"'; then
  printf 'Poll output:\n%s\n' "$poll_json" >&2
  fail "TCP DNS probe result missing"
fi

health_json="$(curl_json_bearer "$SESSION_BEARER" "$MANAGER_URL/api/v1/nodes/$node_id/health")"
if ! printf '%s' "$health_json" | grep -q '"healthGateStatus":"passed"'; then
  printf 'Node health response:\n%s\n' "$health_json" >&2
  fail "Manager did not record passed health gate"
fi
if ! printf '%s' "$health_json" | grep -q '"dnsProbeStatus":"passed"'; then
  printf 'Node health response:\n%s\n' "$health_json" >&2
  fail "Manager did not record passed DNS probe status"
fi
if ! printf '%s' "$health_json" | grep -q '"validationStatus":"passed"'; then
  printf 'Node health response:\n%s\n' "$health_json" >&2
  fail "Manager did not record passed validation status"
fi
if ! printf '%s' "$health_json" | grep -q "\"deliveryId\":\"$desired_delivery_id\""; then
  printf 'Node health response:\n%s\n' "$health_json" >&2
  fail "Manager did not persist the desired-state delivery identity"
fi

inbox_summary="$(python3 -c 'import json,sys
state=json.load(open(sys.argv[1]))
delivery=sys.argv[2]
entries=state.get("deliveryInbox") or []
matches=[entry for entry in entries if entry.get("deliveryId") == delivery]
entry=matches[0] if len(matches) == 1 else {}
payload_hash=str(entry.get("payloadHash", ""))
print(f"{len(entries)}:{len(matches)}:{entry.get('"'"'status'"'"','"'"''"'"')}:{int(bool(entry.get('"'"'result'"'"')))}:{int(bool(entry.get('"'"'acknowledgedAt'"'"')))}:{int(payload_hash.startswith('"'"'sha256:'"'"'))}")' "$tmpdir/state/state.json" "$desired_delivery_id")"
if [ "$inbox_summary" != "1:1:completed:1:1:1" ]; then
  fail "Agent durable delivery inbox summary was '$inbox_summary' instead of 1:1:completed:1:1:1"
fi
if grep -q 'deliveryClaimToken' "$tmpdir/state/state.json"; then
  fail "Agent retained delivery claim material after Manager acknowledgement"
fi

node_credential="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("nodeCredential", ""))' "$tmpdir/state/state.json")"
[ -n "$node_credential" ] || fail "Agent state did not retain its node credential"

next_config_version="${CONFIG_VERSION}-next"
next_desired_json="$(curl_json_bearer "$SESSION_BEARER" \
  -X POST "$MANAGER_URL/api/v1/nodes/$node_id/desired-state" \
  -H "Idempotency-Key: lab-service-health-next-desired-state-$(date +%s%N)" \
  --data "{\"configVersion\":\"$next_config_version\",\"roles\":[\"resolver\",\"edge\"],\"site\":\"DC1\",\"internalZones\":[\"corp.internal.\"],\"trustedCidrs\":[\"10.0.0.0/8\"],\"authServers\":[\"172.28.53.10@53\"],\"resolverPool\":[\"172.28.53.20@53\"],\"activationProbes\":$activation_probes,\"servicePorts\":{\"unbound\":5301,\"dnsdist\":5302},\"strictAirgap\":true}")"
next_delivery_id="$(printf '%s' "$next_desired_json" | json_data_field nonce)"
[ -n "$next_delivery_id" ] || fail "replacement desired state did not return a delivery nonce"
[ "$next_delivery_id" != "$desired_delivery_id" ] || fail "replacement desired state reused its predecessor delivery nonce"

ledger_rows="$(db_sql "SELECT count(*) FROM node_desired_state_deliveries WHERE node_id = '$node_id'::uuid AND delivery_id IN ('$desired_delivery_id', '$next_delivery_id');")"
if [ "$ledger_rows" != "2" ]; then
  fail "Manager retained $ledger_rows of 2 issued desired-state deliveries"
fi
if db_sql "UPDATE node_desired_state_deliveries SET config_version = config_version WHERE node_id = '$node_id'::uuid AND delivery_id = '$desired_delivery_id';" >/dev/null 2>&1; then
  fail "desired-state delivery ledger unexpectedly allowed UPDATE"
fi

cat >"$tmpdir/apply-result-unknown-body.json" <<JSON
{"deliveryId":"00000000-0000-4000-8000-000000000000","deliveryClaimToken":"unknown-delivery-token","configVersion":"$CONFIG_VERSION","status":"failed","signatureStatus":"failed","result":{}}
JSON
unknown_status="$(curl_status_json_bearer "$node_credential" "$tmpdir/apply-result-unknown.json" \
  -X POST "$MANAGER_URL/api/v1/agent/config-apply-result" \
  --data-binary @"$tmpdir/apply-result-unknown-body.json")"
if [ "$unknown_status" != "409" ] || [ "$(cat "$tmpdir/apply-result-unknown.json" | json_error_code)" != "AGENT_CONFIG_APPLY_DELIVERY_UNKNOWN" ]; then
  cat "$tmpdir/apply-result-unknown.json" >&2
  fail "unissued apply-result delivery did not fail closed with the expected 409"
fi

cat >"$tmpdir/apply-result-mismatch-body.json" <<JSON
{"deliveryId":"$desired_delivery_id","deliveryClaimToken":"mismatched-config-token","configVersion":"$next_config_version","status":"failed","signatureStatus":"failed","result":{}}
JSON
mismatch_status="$(curl_status_json_bearer "$node_credential" "$tmpdir/apply-result-mismatch.json" \
  -X POST "$MANAGER_URL/api/v1/agent/config-apply-result" \
  --data-binary @"$tmpdir/apply-result-mismatch-body.json")"
if [ "$mismatch_status" != "409" ] || [ "$(cat "$tmpdir/apply-result-mismatch.json" | json_error_code)" != "AGENT_CONFIG_APPLY_DELIVERY_MISMATCH" ]; then
  cat "$tmpdir/apply-result-mismatch.json" >&2
  fail "delivery/config mismatch did not fail closed with the expected 409"
fi

next_claim_json="$(curl_json_bearer "$node_credential" -X POST "$MANAGER_URL/api/v1/agent/desired-state/claim")"
next_claim_summary="$(printf '%s' "$next_claim_json" | python3 -c 'import json,sys
import re
from datetime import datetime
data=json.load(sys.stdin).get("data") or {}
desired=data.get("desiredState") or {}
def timestamp(value):
    text=str(value).replace("Z", "+00:00")
    text=re.sub(r"(\.\d{6})\d+(?=[+-]\d{2}:\d{2}$)", r"\1", text)
    return datetime.fromisoformat(text)
try:
    lease_ms=int((timestamp(data.get("claimExpiresAt"))-timestamp(data.get("serverTime"))).total_seconds()*1000)
except Exception:
    lease_ms=-1
print(":".join([str(data.get("taskId", "")), str(data.get("claimToken", "")), str(desired.get("nonce", "")), str(desired.get("configVersion", "")), str(lease_ms)]))')"
IFS=: read -r next_task_id next_claim_token next_claim_delivery next_claim_version next_claim_lease_ms <<EOF
$next_claim_summary
EOF
next_claim_expires_at="$(printf '%s' "$next_claim_json" | json_data_field claimExpiresAt)"
[ -n "$next_task_id" ] && [ -n "$next_claim_token" ] || fail "leased replay proof did not return task and claim identities"
[ "$next_claim_delivery" = "$next_delivery_id" ] && [ "$next_claim_version" = "$next_config_version" ] || fail "leased replay proof claimed the wrong desired state"
if [ "$next_claim_lease_ms" -lt 299000 ] || [ "$next_claim_lease_ms" -gt 300000 ]; then
  fail "Manager claim returned an invalid authoritative lease window of ${next_claim_lease_ms}ms"
fi

claim_before_restart="$(db_sql "SELECT id::text || ':' || status || ':' || attempt_count::text || ':' || (claim_token_hash IS NOT NULL)::text FROM node_desired_state_delivery_tasks WHERE id = '$next_task_id'::uuid AND node_id = '$node_id'::uuid;")"
if [ "$claim_before_restart" != "$next_task_id:claimed:1:true" ]; then
  fail "live desired-state claim before Manager restart was '$claim_before_restart' instead of the exact claimed task"
fi

info "restarting Manager API with an active desired-state claim"
compose restart manager-api >/dev/null
wait_for_manager
manager_bootstrap_login

restart_claim_status="$(curl_status_json_bearer "$node_credential" "$tmpdir/claim-after-restart.json" \
  -X POST "$MANAGER_URL/api/v1/agent/desired-state/claim")"
if [ "$restart_claim_status" != "204" ]; then
  cat "$tmpdir/claim-after-restart.json" >&2
  fail "active desired-state claim was stealable after Manager restart; second claim returned HTTP $restart_claim_status"
fi
if [ -s "$tmpdir/claim-after-restart.json" ]; then
  fail "idle claim response after Manager restart unexpectedly returned a body"
fi

claim_after_restart="$(db_sql "SELECT id::text || ':' || status || ':' || attempt_count::text || ':' || (claim_token_hash IS NOT NULL)::text FROM node_desired_state_delivery_tasks WHERE id = '$next_task_id'::uuid AND node_id = '$node_id'::uuid;")"
if [ "$claim_after_restart" != "$claim_before_restart" ]; then
  fail "Manager restart changed live desired-state claim '$claim_before_restart' to '$claim_after_restart'"
fi

renew_body="$({
  printf '%s\0' "$next_task_id"
  printf '%s\0' "$next_claim_token"
} | python3 -c 'import json,sys
parts=sys.stdin.buffer.read().split(b"\0")
if len(parts) < 3:
    raise SystemExit("missing renew payload input")
print(json.dumps({"taskId":parts[0].decode(),"claimToken":parts[1].decode()}, separators=(",", ":")))')"
renew_json="$(curl_json_bearer_body "$node_credential" "$renew_body" \
  -X POST "$MANAGER_URL/api/v1/agent/desired-state/claim/renew")"
renew_summary="$(printf '%s' "$renew_json" | python3 -c 'import json,sys
import re
from datetime import datetime
data=json.load(sys.stdin).get("data") or {}
def timestamp(value):
    text=str(value).replace("Z", "+00:00")
    text=re.sub(r"(\.\d{6})\d+(?=[+-]\d{2}:\d{2}$)", r"\1", text)
    return datetime.fromisoformat(text)
try:
    lease_ms=int((timestamp(data.get("claimExpiresAt"))-timestamp(data.get("serverTime"))).total_seconds()*1000)
    advanced=int(timestamp(data.get("claimExpiresAt")) > timestamp(sys.argv[1]))
except Exception:
    lease_ms=-1
    advanced=0
print(":".join([str(data.get("taskId", "")), str(lease_ms), str(advanced)]))' "$next_claim_expires_at")"
IFS=: read -r renewed_task_id renew_lease_ms renew_advanced <<EOF
$renew_summary
EOF
if [ "$renewed_task_id" != "$next_task_id" ] || [ "$renew_lease_ms" -lt 299000 ] || [ "$renew_lease_ms" -gt 300000 ] || [ "$renew_advanced" != "1" ]; then
  fail "Manager renewal did not return the same task with an advancing authoritative five-minute lease"
fi

replay_body="$({
  printf '%s\0' "$next_claim_delivery"
  printf '%s\0' "$next_claim_token"
  printf '%s\0' "$next_claim_version"
} | python3 -c 'import json,sys
parts=sys.stdin.buffer.read().split(b"\0")
if len(parts) < 4:
    raise SystemExit("missing replay payload input")
print(json.dumps({"deliveryId":parts[0].decode(),"deliveryClaimToken":parts[1].decode(),"configVersion":parts[2].decode(),"status":"failed","signatureStatus":"failed","result":{"reason":"leased-idempotency-proof"}}, separators=(",", ":"), sort_keys=True))')"
first_replay_json="$(curl_json_bearer_body "$node_credential" "$replay_body" \
  -X POST "$MANAGER_URL/api/v1/agent/config-apply-result")"
replay_apply_id="$(printf '%s' "$first_replay_json" | json_data_field id)"
[ -n "$replay_apply_id" ] || fail "leased apply-result proof did not return a durable record"
second_replay_json="$(curl_json_bearer_body "$node_credential" "$replay_body" \
  -X POST "$MANAGER_URL/api/v1/agent/config-apply-result")"
if [ "$(printf '%s' "$second_replay_json" | json_data_field id)" != "$replay_apply_id" ]; then
  printf 'Replay response:\n%s\n' "$second_replay_json" >&2
  fail "exact leased apply-result replay did not return the original record"
fi

conflict_body="$(printf '%s' "$replay_body" | python3 -c 'import json,sys
apply=json.load(sys.stdin)
apply["result"]["reason"]="leased-idempotency-conflict"
print(json.dumps(apply, separators=(",", ":"), sort_keys=True))')"
printf '%s' "$conflict_body" >"$tmpdir/apply-result-conflict-body.json"
conflict_status="$(curl_status_json_bearer "$node_credential" "$tmpdir/apply-result-conflict.json" \
  -X POST "$MANAGER_URL/api/v1/agent/config-apply-result" \
  --data-binary @"$tmpdir/apply-result-conflict-body.json")"
if [ "$conflict_status" != "409" ]; then
  cat "$tmpdir/apply-result-conflict.json" >&2
  fail "mismatched apply-result replay returned HTTP $conflict_status instead of 409"
fi
if [ "$(cat "$tmpdir/apply-result-conflict.json" | json_error_code)" != "AGENT_CONFIG_APPLY_RESULT_CONFLICT" ]; then
  cat "$tmpdir/apply-result-conflict.json" >&2
  fail "mismatched apply-result replay returned the wrong error code"
fi

health_after_replay="$(curl_json_bearer "$SESSION_BEARER" "$MANAGER_URL/api/v1/nodes/$node_id/health")"
delivery_rows="$(printf '%s' "$health_after_replay" | python3 -c 'import json,sys
deliveries=sys.argv[1:]
applies=(json.load(sys.stdin).get("data") or {}).get("configApplies") or []
print(":".join(str(sum(1 for apply in applies if apply.get("deliveryId") == delivery)) for delivery in deliveries))' "$desired_delivery_id" "$next_delivery_id")"
if [ "$delivery_rows" != "1:1" ]; then
  printf 'Node health after replay:\n%s\n' "$health_after_replay" >&2
  fail "apply-result retries retained unexpected delivery row counts $delivery_rows instead of 1:1"
fi

denied_audits="$(db_sql "SELECT count(*) FROM audit_events WHERE object_id = '$node_id' AND action = 'node.config_apply_result.denied' AND error_code IN ('AGENT_CONFIG_APPLY_DELIVERY_UNKNOWN', 'AGENT_CONFIG_APPLY_DELIVERY_MISMATCH', 'AGENT_CONFIG_APPLY_RESULT_CONFLICT');")"
if [ "$denied_audits" != "3" ]; then
  fail "Manager retained $denied_audits of 3 rejected apply-result audits"
fi

info "config $CONFIG_VERSION promoted; its retained delivery remained idempotent after replacement, while unissued and mismatched reports failed closed"
printf 'lab-service-health-smoke: PASS\n'
