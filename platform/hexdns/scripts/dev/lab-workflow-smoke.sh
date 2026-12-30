#!/usr/bin/env bash
set -euo pipefail

COMPOSE_FILE="${COMPOSE_FILE:-deploy/lab/docker-compose.yml}"
DNSDIST_PORT="${DNSDIST_PORT:-5302}"
MANAGER_URL="${MANAGER_URL:-http://127.0.0.1:18080}"
ZONE_NAME="${ZONE_NAME:-corp.internal}"
ZONE_BASE="${ZONE_NAME%.}"
ZONE_FQDN="$ZONE_BASE."
WORKFLOW_RECORD="${WORKFLOW_RECORD:-slice6-workflow-$(date +%s)}"
WORKFLOW_FQDN="$WORKFLOW_RECORD.$ZONE_FQDN"
WORKFLOW_IP="${WORKFLOW_IP:-10.20.4.100}"
LAB_ADMIN_USERNAME="${HEXDNS_LAB_ADMIN_USERNAME:-lab-admin}"
LAB_ADMIN_PASSWORD="${HEXDNS_LAB_ADMIN_PASSWORD:-hexdns-lab-admin-change-me}"
LAB_APPROVER_USERNAME="lab-workflow-approver"
LAB_APPROVER_PASSWORD="${HEXDNS_LAB_WORKFLOW_APPROVER_PASSWORD:-HexDNS-Lab-Approver-9!}"
SESSION_BEARER=""
REQUESTER_BEARER=""
APPROVER_BEARER=""

fail() {
  printf 'lab-workflow-smoke: ERROR: %s\n' "$*" >&2
  exit 1
}

info() {
  printf 'lab-workflow-smoke: %s\n' "$*"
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

curl_json() {
  curl -fsS -H 'Content-Type: application/json' "$@"
}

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

login_json_for_user() {
  local username="$1"
  local password="$2"
  {
    printf '%s\0' "$username"
    printf '%s\0' "$password"
  } | python3 -c '
import json
import sys

parts = sys.stdin.buffer.read().split(b"\0")
if len(parts) < 3:
    raise SystemExit("missing login payload input")
json.dump(
    {"username": parts[0].decode("utf-8"), "password": parts[1].decode("utf-8")},
    sys.stdout,
    separators=(",", ":"),
)
'
}

reset_password_json() {
  local password="$1"
  printf '%s\0' "$password" | python3 -c '
import json
import sys

password = sys.stdin.buffer.read().split(b"\0")[0].decode("utf-8")
json.dump({"newPassword": password}, sys.stdout, separators=(",", ":"))
'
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
  local bootstrap_tmp bootstrap_status login_json
  bootstrap_tmp="$(mktemp)"
  bootstrap_status="$(lab_auth_json bootstrap "Lab Admin" | curl -sS -o "$bootstrap_tmp" -w '%{http_code}' -H 'Content-Type: application/json' \
    -H "Idempotency-Key: lab-workflow-bootstrap-$(date +%s%N)" \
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
  if [ -z "$SESSION_BEARER" ]; then
    fail "Manager login did not return a bearer token. If this lab DB already has a different admin password, set HEXDNS_LAB_ADMIN_PASSWORD."
  fi
  REQUESTER_BEARER="$SESSION_BEARER"
}

manager_lab_approver_session() {
  local approver_user_id login_json reset_payload sql
  sql="WITH u AS (
      INSERT INTO users (username, display_name, status)
      VALUES ('$LAB_APPROVER_USERNAME', 'Lab Workflow Approver', 'active')
      ON CONFLICT (username) DO UPDATE SET
        display_name = EXCLUDED.display_name,
        status = EXCLUDED.status,
        failed_login_attempts = 0,
        locked_until = NULL
      RETURNING id
    ), r AS (
      SELECT id FROM roles WHERE name = 'DNS Admin'
    ), ur AS (
      INSERT INTO user_roles (user_id, role_id)
      SELECT u.id, r.id FROM u, r
      ON CONFLICT DO NOTHING
    )
    SELECT id::text FROM u;"
  approver_user_id="$(compose exec -T manager-db psql -U hexdns -d hexdns_manager -v ON_ERROR_STOP=1 -qAt -c "$sql")"
  if [ -z "$approver_user_id" ]; then
    fail "could not create or find lab workflow approver user"
  fi
  reset_payload="$(mktemp)"
  reset_password_json "$LAB_APPROVER_PASSWORD" >"$reset_payload"
  if ! curl_json_bearer "$SESSION_BEARER" \
    -X POST "$MANAGER_URL/api/v1/security/users/$approver_user_id/reset-password" \
    -H "Idempotency-Key: lab-workflow-approver-password-$(date +%s%N)" \
    --data-binary "@$reset_payload" >/dev/null; then
    rm -f "$reset_payload"
    fail "could not reset lab workflow approver password"
  fi
  rm -f "$reset_payload"
  login_json="$(login_json_for_user "$LAB_APPROVER_USERNAME" "$LAB_APPROVER_PASSWORD" | curl_json \
    -X POST "$MANAGER_URL/api/v1/auth/login" \
    --data-binary @-)"
  APPROVER_BEARER="$(printf '%s' "$login_json" | json_data_field token)"
  if [ -z "$APPROVER_BEARER" ]; then
    fail "Lab workflow approver login did not return a bearer token"
  fi
}

ensure_manager_zone() {
  local zones_json zone_id create_json
  zones_json="$(curl_json_bearer "$REQUESTER_BEARER" "$MANAGER_URL/api/v1/zones")"
  zone_id="$(printf '%s' "$zones_json" | json_find_zone_id "$ZONE_BASE")"
  if [ -n "$zone_id" ]; then
    printf '%s' "$zone_id"
    return 0
  fi

  create_json="$(curl_json_bearer "$REQUESTER_BEARER" \
    -X POST "$MANAGER_URL/api/v1/zones" \
    -H "Idempotency-Key: lab-workflow-zone-$(date +%s%N)" \
    --data "$(python3 - "$ZONE_BASE" <<'PY'
import json
import sys

print(json.dumps({
    "name": sys.argv[1],
    "type": "primary",
    "defaultTtl": 300,
    "owner": "lab-workflow",
}))
PY
)")"
  printf '%s' "$create_json" | json_data_field id
}

create_change_request() {
  local zone_id="$1"
  local body response
  body="$(cat <<JSON
{"title":"Add $WORKFLOW_FQDN A","description":"Slice 7 workflow smoke","reason":"lab workflow proof","zoneId":"$zone_id","items":[{"operation":"upsert_record","zoneId":"$zone_id","record":{"name":"$WORKFLOW_RECORD","type":"A","ttl":300,"value":"$WORKFLOW_IP","owner":"lab-workflow"}}]}
JSON
)"
  response="$(curl_json_bearer "$REQUESTER_BEARER" \
    -X POST "$MANAGER_URL/api/v1/change-requests" \
    -H "Idempotency-Key: lab-workflow-create-$(date +%s%N)" \
    --data "$body")"
  printf '%s' "$response" | json_data_field id
}

create_decision_key_probe() {
  local zone_id="$1"
  local body response
  body="$(cat <<JSON
{"title":"Decision idempotency probe","description":"Non-executing workflow security proof","reason":"verify principal-scoped decision key reservation","zoneId":"$zone_id","items":[{"operation":"delete_zone","zoneId":"$zone_id"}]}
JSON
)"
  response="$(curl_json_bearer "$REQUESTER_BEARER" \
    -X POST "$MANAGER_URL/api/v1/change-requests" \
    -H "Idempotency-Key: lab-workflow-decision-probe-create-$(date +%s%N)" \
    --data "$body")"
  printf '%s' "$response" | json_data_field id
}

verify_decision_key_reuse_fails_closed() {
  local zone_id="$1"
  local probe_id decision_key first_json replay_tmp replay_status replay_code persisted ledger_count
  probe_id="$(create_decision_key_probe "$zone_id")"
  if [ -z "$probe_id" ]; then
    fail "decision idempotency probe create did not return an id"
  fi
  change_action "$REQUESTER_BEARER" "/api/v1/change-requests/$probe_id/submit" \
    "lab-workflow-decision-probe-submit-$(date +%s%N)" >/dev/null

  decision_key="lab-workflow-decision-probe-$(date +%s%N)"
  first_json="$(change_action "$APPROVER_BEARER" "/api/v1/change-requests/$probe_id/approve" \
    "$decision_key" --data '{"note":"first probe approval"}')"
  if [ "$(printf '%s' "$first_json" | json_data_field status)" != "pending_approval" ]; then
    fail "first critical probe approval did not remain pending for a distinct second approver"
  fi

  replay_tmp="$(mktemp)"
  replay_status="$(printf 'Authorization: Bearer %s\n' "$APPROVER_BEARER" | curl -sS -o "$replay_tmp" -w '%{http_code}' \
    -H 'Content-Type: application/json' \
    --header @- \
    -H "Idempotency-Key: $decision_key" \
    -X POST "$MANAGER_URL/api/v1/change-requests/$probe_id/reject" \
    --data '{"note":"must not replace the first decision"}')"
  replay_code="$(cat "$replay_tmp" | json_error_code)"
  rm -f "$replay_tmp"
  if [ "$replay_status" != "409" ] || [ "$replay_code" != "CHANGE_REQUEST_DECISION_CONFLICT" ]; then
    fail "reused decision key did not return non-mutating workflow conflict (HTTP $replay_status, code $replay_code)"
  fi

  persisted="$(curl_json_bearer "$REQUESTER_BEARER" "$MANAGER_URL/api/v1/change-requests/$probe_id")"
  if ! printf '%s' "$persisted" | python3 -c 'import json,sys
data=json.load(sys.stdin).get("data") or {}
ok=data.get("status") == "pending_approval" and len(data.get("approvals") or []) == 1
raise SystemExit(0 if ok else 1)'; then
    fail "reused decision key changed workflow state or appended a second decision"
  fi

  ledger_count="$(compose exec -T manager-db psql -U hexdns -d hexdns_manager -qAt \
    -c "SELECT count(*) FROM workflow_decision_keys WHERE change_request_id = '$probe_id'::uuid;")"
  if [ "$ledger_count" != "1" ]; then
    fail "decision idempotency ledger contains $ledger_count rows for $probe_id, expected 1"
  fi
  info "decision key reuse failed closed for $probe_id"
}

change_action() {
  local bearer="$1"
  local method_path="$2"
  local idem="$3"
  shift 3
  curl_json_bearer "$bearer" \
    -X POST "$MANAGER_URL$method_path" \
    -H "Idempotency-Key: $idem" \
    "$@"
}

apply_dns_action() {
  local payload="$1"
  curl_json_bearer "$REQUESTER_BEARER" \
    -X POST "$MANAGER_URL/api/v1/dns/apply" \
    -H "Idempotency-Key: lab-workflow-apply-$(date +%s%N)" \
    --data "$payload" >/dev/null
}

ensure_provider_zone() {
  local zone_id="$1"
  local provider_zones provider_has_zone
  provider_zones="$(curl_json_bearer "$REQUESTER_BEARER" "$MANAGER_URL/api/v1/dns/provider/zones")"
  provider_has_zone="$(printf '%s' "$provider_zones" | json_has_zone_name "$ZONE_BASE")"
  if [ "$provider_has_zone" = "true" ]; then
    return 0
  fi
  apply_dns_action "{\"operation\":\"create_zone\",\"zoneId\":\"$zone_id\",\"reason\":\"Slice 7 workflow smoke publish zone\"}"
}

dig_short() {
  local name="$1"
  local record_type="$2"
  shift 2
  dig @"127.0.0.1" -p "$DNSDIST_PORT" "$name" "$record_type" +time=2 +tries=1 +short "$@"
}

expect_dig_contains() {
  local label="$1"
  local name="$2"
  local record_type="$3"
  local expected="$4"
  shift 4
  local output
  output="$(dig_short "$name" "$record_type" "$@")"
  if ! printf '%s\n' "$output" | grep -Fxq "$expected"; then
    printf 'Command output for %s:\n%s\n' "$label" "$output" >&2
    fail "$label did not return expected '$expected'"
  fi
  printf '%s\n%s\n' "$label" "$output"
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

require_tool docker
require_tool dig
require_tool curl
require_tool python3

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
cleanup() {
  if [ "$manager_was_running" -eq 0 ]; then
    compose stop manager-api >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

wait_for_manager
manager_bootstrap_login
manager_lab_approver_session

provider_health="$(curl_json_bearer "$REQUESTER_BEARER" "$MANAGER_URL/api/v1/dns/provider/health")"
if ! printf '%s' "$provider_health" | grep -q '"status":"healthy"'; then
  printf 'Provider health response:\n%s\n' "$provider_health" >&2
  fail "Manager PowerDNS provider health check is not healthy"
fi

zone_id="$(ensure_manager_zone)"
if [ -z "$zone_id" ]; then
  fail "could not find or create Manager desired-state zone for $ZONE_FQDN"
fi
ensure_provider_zone "$zone_id"

verify_decision_key_reuse_fails_closed "$zone_id"

change_request_id="$(create_change_request "$zone_id")"
if [ -z "$change_request_id" ]; then
  fail "change request create did not return an id"
fi
info "created change request $change_request_id"

change_action "$REQUESTER_BEARER" "/api/v1/change-requests/$change_request_id/submit" "lab-workflow-submit-$(date +%s%N)" >/dev/null
change_action "$APPROVER_BEARER" "/api/v1/change-requests/$change_request_id/approve" "lab-workflow-approve-$(date +%s%N)" --data '{"note":"lab workflow smoke approval"}' >/dev/null
change_action "$REQUESTER_BEARER" "/api/v1/change-requests/$change_request_id/execute" "lab-workflow-execute-$(date +%s%N)" >/dev/null

expect_dig_contains "dnsdist UDP A $WORKFLOW_FQDN after workflow execute" "$WORKFLOW_FQDN" A "$WORKFLOW_IP"
ensure_external_blocked

info "PASS"
