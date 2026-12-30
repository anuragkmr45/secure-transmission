#!/usr/bin/env bash
set -euo pipefail

umask 077

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
cd "$REPO_ROOT"

BASE_COMPOSE_FILE="deploy/lab/docker-compose.frontend-quality.yml"
HEAD_FULL="$(git rev-parse HEAD)"
HEAD_SHORT="${HEAD_FULL:0:8}"
RUN_EPOCH="$(date +%s)"
RUN_ID="t0364-${HEAD_SHORT}-${RUN_EPOCH}-$$"
PROJECT_NAME="hexdns_t0364_${HEAD_SHORT}_${RUN_EPOCH}_$$"
FRONTEND_NETWORK="${PROJECT_NAME}_frontend"
WORK_ROOT=".hexdns-airgap-work/workflow-decision-qa-evidence"
TEMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/hexdns-t0364-qa.XXXXXX")"
OVERRIDE_FILE="$TEMP_ROOT/compose.override.yml"
MANAGER_LOG_FILE="$TEMP_ROOT/manager.log"
SECRET_PATTERNS_FILE="$TEMP_ROOT/secret-patterns"
OVERSIZE_BODY_FILE="$TEMP_ROOT/oversize.json"
SESSION_AUTH_FILE="$TEMP_ROOT/session.token"
REQUESTER_AUTH_FILE="$TEMP_ROOT/requester.token"
APPROVER_AUTH_FILE="$TEMP_ROOT/approver.token"
FORBIDDEN_AUTH_FILE="$TEMP_ROOT/forbidden.token"
INVALID_AUTH_FILE="$TEMP_ROOT/invalid.token"
EVIDENCE_PATH="$WORK_ROOT/$RUN_ID.json"

MANAGER_IMAGE_ID=""
POSTGRES_IMAGE_ID=""
QUALITY_IMAGE_ID=""
SOURCE_FINGERPRINT_BEFORE=""
SOURCE_FINGERPRINT_AFTER=""
APPROVER_USER_ID=""
ZONE_ID=""
HTTP_STATUS=""
HTTP_BODY=""
HTTP_TRANSPORT=""
CREATED_REQUEST_ID=""
LOCK_PID=""
RESOURCES_STARTED=0
RESOURCES_CLEANED=0
REQUEST_COUNTER=0
POSITIVE_REQUEST_IDS=""
CONFLICT_REQUEST_IDS=""
TIMEOUT_REQUEST_IDS=""

NODE_HTTP_CLIENT='const chunks = [];
for await (const chunk of process.stdin) chunks.push(chunk);
const input = JSON.parse(Buffer.concat(chunks).toString("utf8"));
const headers = {"Content-Type": "application/json"};
if (input.token) headers.Authorization = `Bearer ${input.token}`;
if (input.idempotencyKey) headers["Idempotency-Key"] = input.idempotencyKey;
const controller = new AbortController();
const timer = setTimeout(() => controller.abort(), input.timeoutMs);
try {
  const options = {method: input.method, headers, signal: controller.signal};
  if (input.body !== null) options.body = input.body;
  const response = await fetch(`http://manager-api:8080${input.path}`, options);
  const body = await response.text();
  process.stdout.write(JSON.stringify({transport: "ok", status: String(response.status), body}));
} catch (_error) {
  const transport = controller.signal.aborted ? "timeout" : "error";
  process.stdout.write(JSON.stringify({transport, status: "", body: ""}));
} finally {
  clearTimeout(timer);
}'

fail() {
  printf 'workflow-decision-qa: ERROR: %s\n' "$*" >&2
  exit 1
}

info() {
  printf 'workflow-decision-qa: %s\n' "$*"
}

require_tool() {
  command -v "$1" >/dev/null 2>&1 || fail "required tool '$1' is missing"
}

forbidden_ambient() {
  local name="$1"
  if [ -n "${!name:-}" ]; then
    fail "ambient $name is forbidden for the isolated QA run"
  fi
}

compose() {
  HEXDNS_FRONTEND_MANAGER_IMAGE_ID="$MANAGER_IMAGE_ID" \
  HEXDNS_FRONTEND_POSTGRES_IMAGE_ID="$POSTGRES_IMAGE_ID" \
  HEXDNS_FRONTEND_QUALITY_IMAGE_ID="$QUALITY_IMAGE_ID" \
  HEXDNS_FRONTEND_NETWORK="$FRONTEND_NETWORK" \
  HEXDNS_EVIDENCE_RUN_ID="$RUN_ID" \
    docker compose --project-name "$PROJECT_NAME" \
      -f "$BASE_COMPOSE_FILE" -f "$OVERRIDE_FILE" "$@"
}

single_container_id() {
  local service="$1"
  compose ps -q "$service" | python3 -c 'import re,sys
ids=[line.strip() for line in sys.stdin if line.strip()]
if len(ids) != 1 or re.fullmatch(r"[0-9a-f]{12,64}", ids[0]) is None:
    raise SystemExit(1)
print(ids[0])'
}

verify_runtime_isolation() {
  local manager_id qa_client_id backend_network
  manager_id="$(single_container_id manager-api)" || fail "Manager did not resolve to exactly one container"
  qa_client_id="$(single_container_id qa-client)" || fail "QA client did not resolve to exactly one container"
  backend_network="${PROJECT_NAME}_backend"

  if ! docker inspect "$manager_id" "$qa_client_id" | python3 -c 'import json,sys
backend, frontend = sys.argv[1:]
items=json.load(sys.stdin)
if not isinstance(items, list) or len(items) != 2:
    raise SystemExit(1)
manager, client = items
if manager.get("HostConfig", {}).get("PortBindings"):
    raise SystemExit(1)
if client.get("HostConfig", {}).get("PortBindings"):
    raise SystemExit(1)
manager_networks=set((manager.get("NetworkSettings", {}).get("Networks") or {}).keys())
client_networks=set((client.get("NetworkSettings", {}).get("Networks") or {}).keys())
if manager_networks != {backend, frontend} or client_networks != {frontend}:
    raise SystemExit(1)
host=client.get("HostConfig", {})
config=client.get("Config", {})
if config.get("User") != "10001:10001" or host.get("ReadonlyRootfs") is not True:
    raise SystemExit(1)
if set(host.get("CapDrop") or []) != {"ALL"}:
    raise SystemExit(1)
if "no-new-privileges:true" not in set(host.get("SecurityOpt") or []):
    raise SystemExit(1)
if host.get("PidsLimit") != 64 or host.get("Memory") != 268435456:
    raise SystemExit(1)
if set((host.get("Tmpfs") or {}).keys()) != {"/tmp"}:
    raise SystemExit(1)' "$backend_network" "$FRONTEND_NETWORK"; then
    fail "Manager/QA-client container isolation did not match the reviewed contract"
  fi

  if ! docker network inspect "$backend_network" "$FRONTEND_NETWORK" | python3 -c 'import json,sys
items=json.load(sys.stdin)
if len(items) != 2 or any(item.get("Internal") is not True for item in items):
    raise SystemExit(1)'; then
    fail "QA networks are not both internal-only"
  fi
}

cleanup_resources() {
  local cleanup_status=0
  if [ -n "$LOCK_PID" ]; then
    kill "$LOCK_PID" >/dev/null 2>&1 || true
    wait "$LOCK_PID" >/dev/null 2>&1 || true
    LOCK_PID=""
  fi
  if [ "$RESOURCES_STARTED" -eq 1 ] && [ "$RESOURCES_CLEANED" -eq 0 ]; then
    compose down --volumes --remove-orphans >/dev/null 2>&1 || cleanup_status=1
    if scripts/ci/verify-project-cleanup.sh "$PROJECT_NAME" >/dev/null; then
      RESOURCES_CLEANED=1
    else
      cleanup_status=1
    fi
  fi
  return "$cleanup_status"
}

cleanup() {
  local result=$? cleanup_status=0
  trap - EXIT HUP INT TERM
  cleanup_resources || cleanup_status=1
  rm -rf -- "$TEMP_ROOT" || cleanup_status=1
  if [ "$cleanup_status" -ne 0 ]; then
    printf 'workflow-decision-qa: ERROR: exact QA cleanup could not be confirmed\n' >&2
    result=1
  fi
  exit "$result"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

write_auth_config() {
  local path="$1"
  local token="$2"
  printf '%s\n' "$token" >"$path"
  printf '%s\n' "$token" >>"$SECRET_PATTERNS_FILE"
}

json_data_field() {
  local field="$1"
  python3 -c 'import json,sys
data=json.load(sys.stdin).get("data") or {}
value=data.get(sys.argv[1], "")
print(value if value is not None else "")' "$field"
}

json_error_code() {
  python3 -c 'import json,sys
try:
    errors=json.load(sys.stdin).get("errors") or []
    print(errors[0].get("code", "") if errors else "")
except Exception:
    print("")'
}

json_status() {
  printf '%s' "$HTTP_BODY" | json_data_field status
}

require_uuid() {
  local value="$1"
  local label="$2"
  if ! printf '%s\n' "$value" | grep -Eq '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'; then
    fail "$label did not return a UUID"
  fi
}

http_request_raw() {
  local auth_file="$1"
  local method="$2"
  local path="$3"
  local idempotency_key="$4"
  local body_mode="$5"
  local body_value="${6:-}"
  local timeout_ms="${7:-15000}"
  local request_result

  case "$body_mode" in omitted|literal|file) ;; *) fail "unsupported HTTP body mode '$body_mode'" ;; esac
  if ! request_result="$(
    python3 - "$auth_file" "$method" "$path" "$idempotency_key" "$body_mode" "$body_value" "$timeout_ms" <<'PY' |
import json
import pathlib
import sys

auth_path, method, path, key, body_mode, body_value, timeout_ms = sys.argv[1:]
token = "" if auth_path == "-" else pathlib.Path(auth_path).read_text(encoding="utf-8").strip()
if body_mode == "omitted":
    body = None
elif body_mode == "file":
    body = pathlib.Path(body_value).read_text(encoding="utf-8")
else:
    body = body_value
json.dump(
    {
        "token": token,
        "method": method,
        "path": path,
        "idempotencyKey": "" if key == "-" else key,
        "body": body,
        "timeoutMs": int(timeout_ms),
    },
    sys.stdout,
    separators=(",", ":"),
)
PY
    compose exec -T qa-client node --input-type=module -e "$NODE_HTTP_CLIENT"
  )"; then
    fail "internal HTTP client failed for $method $path"
  fi
  HTTP_TRANSPORT="$(printf '%s' "$request_result" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("transport", ""))')"
  HTTP_STATUS="$(printf '%s' "$request_result" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("status", ""))')"
  HTTP_BODY="$(printf '%s' "$request_result" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("body", ""), end="")')"
}

http_request() {
  http_request_raw "$1" "$2" "$3" "$4" "$5" "${6:-}" 15000
  [ "$HTTP_TRANSPORT" = "ok" ] || fail "HTTP transport failed for $2 $3"
}

expect_http() {
  local expected_status="$1"
  local expected_code="$2"
  local label="$3"
  local actual_code=""
  if [ -n "$expected_code" ]; then
    actual_code="$(printf '%s' "$HTTP_BODY" | json_error_code)"
  fi
  if [ "$HTTP_STATUS" != "$expected_status" ] || { [ -n "$expected_code" ] && [ "$actual_code" != "$expected_code" ]; }; then
    fail "$label expected HTTP $expected_status ${expected_code:-success}, got HTTP $HTTP_STATUS ${actual_code:-without-error-code}"
  fi
}

expect_data_status() {
  local expected="$1"
  local label="$2"
  local actual
  actual="$(json_status)"
  [ "$actual" = "$expected" ] || fail "$label returned status '$actual', expected '$expected'"
}

db_sql() {
  compose exec -T manager-db psql -X -qAt -v ON_ERROR_STOP=1 \
    -U hexdns -d hexdns_manager -c "$1"
}

assert_scalar() {
  local sql="$1"
  local expected="$2"
  local label="$3"
  local actual
  actual="$(db_sql "$sql")"
  [ "$actual" = "$expected" ] || fail "$label expected '$expected', got '$actual'"
}

assert_pending_unmutated() {
  local request_id="$1"
  local actual
  actual="$(db_sql "SELECT
      (SELECT status FROM change_requests WHERE id = '$request_id'::uuid) || '|' ||
      (SELECT count(*) FROM change_approvals WHERE change_request_id = '$request_id'::uuid) || '|' ||
      (SELECT count(*) FROM workflow_decision_keys WHERE change_request_id = '$request_id'::uuid) || '|' ||
      (SELECT count(*) FROM audit_events WHERE object_id = '$request_id' AND action IN ('change_request.approved','change_request.rejected') AND result = 'success') || '|' ||
      (SELECT count(*) FROM change_request_events WHERE change_request_id = '$request_id'::uuid AND action IN ('change_request.approved','change_request.rejected') AND result = 'success');")"
  [ "$actual" = "pending_approval|0|0|0|0" ] || fail "request $request_id mutated during a rejected or timed-out decision ($actual)"
}

assert_decision_persisted() {
  local request_id="$1"
  local key="$2"
  local decision="$3"
  local note="$4"
  local status="$5"
  local actual
  actual="$(db_sql "SELECT
      (SELECT status FROM change_requests WHERE id = '$request_id'::uuid) || '|' ||
      (SELECT count(*) FROM change_approvals WHERE change_request_id = '$request_id'::uuid
        AND action = '$decision' AND COALESCE(note, '') = '$note'
        AND actor_principal_id = '$APPROVER_USER_ID'::text AND idempotency_key = '$key') || '|' ||
      (SELECT count(*) FROM workflow_decision_keys WHERE change_request_id = '$request_id'::uuid
        AND actor_principal_id = '$APPROVER_USER_ID'::text AND idempotency_key = '$key' AND decision = '$decision') || '|' ||
      (SELECT count(*) FROM audit_events WHERE object_id = '$request_id'
        AND action = 'change_request.$decision' AND result = 'success' AND idempotency_key = '$key') || '|' ||
      (SELECT count(*) FROM change_request_events WHERE change_request_id = '$request_id'::uuid
        AND action = 'change_request.$decision' AND result = 'success' AND idempotency_key = '$key');")"
  [ "$actual" = "$status|1|1|1|1" ] || fail "persisted $decision decision for $request_id did not match its HTTP/audit/ledger contract ($actual)"
}

create_api_token_config() {
  local output_file="$1"
  local display_name="$2"
  local scopes_json="$3"
  local token
  http_request "$SESSION_AUTH_FILE" POST /api/v1/auth/api-tokens \
    "qa-token-${RUN_EPOCH}-$REQUEST_COUNTER-$RANDOM" literal \
    "{\"displayName\":\"$display_name\",\"scopes\":$scopes_json}"
  expect_http 201 "" "create API token $display_name"
  token="$(printf '%s' "$HTTP_BODY" | json_data_field token)"
  [ -n "$token" ] || fail "create API token $display_name returned no token"
  write_auth_config "$output_file" "$token"
  unset token
}

create_submitted_request() {
  local kind="${1:-record}"
  local create_key submit_key body request_id
  REQUEST_COUNTER=$((REQUEST_COUNTER + 1))
  create_key="qa-create-${RUN_EPOCH}-${REQUEST_COUNTER}"
  submit_key="qa-submit-${RUN_EPOCH}-${REQUEST_COUNTER}"
  if [ "$kind" = "critical" ]; then
    body="{\"title\":\"QA critical decision $REQUEST_COUNTER\",\"description\":\"T0364 isolated QA\",\"reason\":\"decision conflict contract\",\"zoneId\":\"$ZONE_ID\",\"items\":[{\"operation\":\"delete_zone\",\"zoneId\":\"$ZONE_ID\"}]}"
  else
    body="{\"title\":\"QA record decision $REQUEST_COUNTER\",\"description\":\"T0364 isolated QA\",\"reason\":\"decision body contract\",\"zoneId\":\"$ZONE_ID\",\"items\":[{\"operation\":\"upsert_record\",\"zoneId\":\"$ZONE_ID\",\"record\":{\"name\":\"qa-$REQUEST_COUNTER\",\"type\":\"A\",\"ttl\":300,\"value\":\"10.20.30.$((REQUEST_COUNTER % 200 + 1))\",\"owner\":\"t0364-qa\"}}]}"
  fi
  http_request "$REQUESTER_AUTH_FILE" POST /api/v1/change-requests "$create_key" literal "$body"
  expect_http 201 "" "create change request"
  request_id="$(printf '%s' "$HTTP_BODY" | json_data_field id)"
  require_uuid "$request_id" "create change request"

  http_request "$REQUESTER_AUTH_FILE" POST "/api/v1/change-requests/$request_id/submit" "$submit_key" omitted
  expect_http 200 "" "submit change request"
  expect_data_status pending_approval "submit change request"
  assert_pending_unmutated "$request_id"
  CREATED_REQUEST_ID="$request_id"
}

record_request_id() {
  local list_name="$1"
  local request_id="$2"
  case "$list_name" in
    positive) POSITIVE_REQUEST_IDS="${POSITIVE_REQUEST_IDS}${POSITIVE_REQUEST_IDS:+,}$request_id" ;;
    conflict) CONFLICT_REQUEST_IDS="${CONFLICT_REQUEST_IDS}${CONFLICT_REQUEST_IDS:+,}$request_id" ;;
    timeout) TIMEOUT_REQUEST_IDS="${TIMEOUT_REQUEST_IDS}${TIMEOUT_REQUEST_IDS:+,}$request_id" ;;
    *) fail "unknown request ID evidence group" ;;
  esac
}

run_positive_contract() {
  local request_id key

  create_submitted_request
  request_id="$CREATED_REQUEST_ID"
  record_request_id positive "$request_id"
  key="qa-approve-empty-${RUN_EPOCH}"
  http_request "$APPROVER_AUTH_FILE" POST "/api/v1/change-requests/$request_id/approve" "$key" omitted
  expect_http 200 "" "approve with omitted body"
  expect_data_status approved "approve with omitted body"
  assert_decision_persisted "$request_id" "$key" approved "" approved

  create_submitted_request
  request_id="$CREATED_REQUEST_ID"
  record_request_id positive "$request_id"
  key="qa-approve-note-${RUN_EPOCH}"
  http_request "$APPROVER_AUTH_FILE" POST "/api/v1/change-requests/$request_id/approve" "$key" literal '{"note":"qa approval"}'
  expect_http 200 "" "approve with exact note"
  expect_data_status approved "approve with exact note"
  assert_decision_persisted "$request_id" "$key" approved "qa approval" approved

  create_submitted_request
  request_id="$CREATED_REQUEST_ID"
  record_request_id positive "$request_id"
  key="qa-reject-empty-${RUN_EPOCH}"
  http_request "$APPROVER_AUTH_FILE" POST "/api/v1/change-requests/$request_id/reject" "$key" literal '{}'
  expect_http 200 "" "reject with empty object"
  expect_data_status rejected "reject with empty object"
  assert_decision_persisted "$request_id" "$key" rejected "" rejected

  create_submitted_request
  request_id="$CREATED_REQUEST_ID"
  record_request_id positive "$request_id"
  key="qa-reject-note-${RUN_EPOCH}"
  http_request "$APPROVER_AUTH_FILE" POST "/api/v1/change-requests/$request_id/reject" "$key" literal '{"note":"qa rejection"}'
  expect_http 200 "" "reject with exact note"
  expect_data_status rejected "reject with exact note"
  assert_decision_persisted "$request_id" "$key" rejected "qa rejection" rejected
}

run_input_contract() {
  local request_id action path prefix
  create_submitted_request
  request_id="$CREATED_REQUEST_ID"
  for action in approve reject; do
    path="/api/v1/change-requests/$request_id/$action"
    prefix="qa-input-${action}-${RUN_EPOCH}"

    http_request "$APPROVER_AUTH_FILE" POST "$path" "${prefix}-unknown" literal '{"reason":"legacy field"}'
    expect_http 400 INVALID_JSON "$action unknown field"
    assert_pending_unmutated "$request_id"

    http_request "$APPROVER_AUTH_FILE" POST "$path" "${prefix}-malformed" literal '{"note":'
    expect_http 400 INVALID_JSON "$action malformed JSON"
    assert_pending_unmutated "$request_id"

    http_request "$APPROVER_AUTH_FILE" POST "$path" "${prefix}-null" literal 'null'
    expect_http 400 INVALID_JSON "$action top-level null"
    assert_pending_unmutated "$request_id"

    http_request "$APPROVER_AUTH_FILE" POST "$path" "${prefix}-note-null" literal '{"note":null}'
    expect_http 400 INVALID_JSON "$action null note"
    assert_pending_unmutated "$request_id"

    http_request "$APPROVER_AUTH_FILE" POST "$path" "${prefix}-oversize" file "$OVERSIZE_BODY_FILE"
    expect_http 413 REQUEST_BODY_TOO_LARGE "$action oversized body"
    assert_pending_unmutated "$request_id"

    http_request "$APPROVER_AUTH_FILE" POST "$path" - literal '{}'
    expect_http 400 IDEMPOTENCY_KEY_REQUIRED "$action missing idempotency key"
    assert_pending_unmutated "$request_id"

    http_request "$APPROVER_AUTH_FILE" POST "$path" short literal '{}'
    expect_http 400 IDEMPOTENCY_KEY_REQUIRED "$action short idempotency key"
    assert_pending_unmutated "$request_id"
  done
}

run_auth_contract() {
  local request_id action path self_code precedence_mode precedence_value
  create_submitted_request
  request_id="$CREATED_REQUEST_ID"
  for action in approve reject; do
    path="/api/v1/change-requests/$request_id/$action"
    self_code=APPROVAL_DENIED
    if [ "$action" = reject ]; then
      self_code=REJECTION_DENIED
    fi

    http_request - POST "$path" "qa-auth-missing-${action}-${RUN_EPOCH}" literal '{"note":'
    expect_http 401 UNAUTHENTICATED "$action missing bearer before decoding"
    assert_pending_unmutated "$request_id"

    http_request "$INVALID_AUTH_FILE" POST "$path" "qa-auth-invalid-${action}-${RUN_EPOCH}" literal '{"note":"not decoded"}'
    expect_http 401 UNAUTHENTICATED "$action invalid bearer"
    assert_pending_unmutated "$request_id"

    http_request "$FORBIDDEN_AUTH_FILE" POST "$path" "qa-auth-forbidden-${action}-${RUN_EPOCH}" literal '{}'
    expect_http 403 FORBIDDEN "$action forbidden scope"
    assert_pending_unmutated "$request_id"

    precedence_mode=literal
    precedence_value='{"note":'
    if [ "$action" = reject ]; then
      precedence_mode=file
      precedence_value="$OVERSIZE_BODY_FILE"
    fi
    http_request "$FORBIDDEN_AUTH_FILE" POST "$path" "qa-auth-order-${action}-${RUN_EPOCH}" "$precedence_mode" "$precedence_value"
    expect_http 403 FORBIDDEN "$action RBAC before body decoding"
    assert_pending_unmutated "$request_id"

    http_request "$SESSION_AUTH_FILE" POST "$path" "qa-self-session-${action}-${RUN_EPOCH}" literal '{"note":"must not persist"}'
    expect_http 403 "$self_code" "$action requester session separation"
    assert_pending_unmutated "$request_id"

    http_request "$REQUESTER_AUTH_FILE" POST "$path" "qa-self-token-${action}-${RUN_EPOCH}" literal '{"note":"must not persist"}'
    expect_http 403 "$self_code" "$action requester-owned token separation"
    assert_pending_unmutated "$request_id"
  done
}

run_conflict_contract() {
  local request_id key terminal_id terminal_key

  create_submitted_request critical
  request_id="$CREATED_REQUEST_ID"
  record_request_id conflict "$request_id"
  key="qa-conflict-reuse-${RUN_EPOCH}"
  http_request "$APPROVER_AUTH_FILE" POST "/api/v1/change-requests/$request_id/approve" "$key" literal '{"note":"conflict first"}'
  expect_http 200 "" "initial critical approval"
  expect_data_status pending_approval "initial critical approval"
  assert_decision_persisted "$request_id" "$key" approved "conflict first" pending_approval

  http_request "$APPROVER_AUTH_FILE" POST "/api/v1/change-requests/$request_id/approve" "$key" literal '{"note":"conflict first"}'
  expect_http 409 CHANGE_REQUEST_DECISION_CONFLICT "same-action key reuse"
  assert_decision_persisted "$request_id" "$key" approved "conflict first" pending_approval

  http_request "$APPROVER_AUTH_FILE" POST "/api/v1/change-requests/$request_id/reject" "$key" literal '{"note":"must not replace"}'
  expect_http 409 CHANGE_REQUEST_DECISION_CONFLICT "opposite-action key reuse"
  assert_decision_persisted "$request_id" "$key" approved "conflict first" pending_approval

  create_submitted_request
  terminal_id="$CREATED_REQUEST_ID"
  record_request_id conflict "$terminal_id"
  terminal_key="qa-conflict-terminal-${RUN_EPOCH}"
  http_request "$APPROVER_AUTH_FILE" POST "/api/v1/change-requests/$terminal_id/reject" "$terminal_key" literal '{"note":"terminal first"}'
  expect_http 200 "" "initial terminal rejection"
  expect_data_status rejected "initial terminal rejection"
  assert_decision_persisted "$terminal_id" "$terminal_key" rejected "terminal first" rejected

  http_request "$APPROVER_AUTH_FILE" POST "/api/v1/change-requests/$terminal_id/approve" "qa-conflict-fresh-${RUN_EPOCH}" literal '{}'
  expect_http 409 CHANGE_REQUEST_DECISION_CONFLICT "fresh key against terminal state"
  assert_decision_persisted "$terminal_id" "$terminal_key" rejected "terminal first" rejected
}

wait_for_exclusive_lock() {
  local attempt count
  for attempt in $(seq 1 50); do
    count="$(db_sql "SELECT count(*) FROM pg_locks l JOIN pg_class c ON c.oid = l.relation WHERE c.relname = 'workflow_decision_keys' AND l.mode = 'AccessExclusiveLock' AND l.granted;")"
    if [ "$count" = "1" ]; then
      return 0
    fi
    sleep 0.1
  done
  fail "PostgreSQL timeout injection lock was not granted"
}

run_one_timeout() {
  local action="$1"
  local request_id path key
  create_submitted_request
  request_id="$CREATED_REQUEST_ID"
  record_request_id timeout "$request_id"
  path="/api/v1/change-requests/$request_id/$action"
  key="qa-timeout-${action}-${RUN_EPOCH}"

  compose exec -T manager-db psql -X -qAt -v ON_ERROR_STOP=1 \
    -U hexdns -d hexdns_manager \
    -c "BEGIN; LOCK TABLE workflow_decision_keys IN ACCESS EXCLUSIVE MODE; SELECT pg_sleep(4); COMMIT;" \
    >/dev/null 2>&1 &
  LOCK_PID=$!
  wait_for_exclusive_lock

  http_request_raw "$APPROVER_AUTH_FILE" POST "$path" "$key" literal \
    '{"note":"timeout must roll back"}' 1000
  [ "$HTTP_TRANSPORT" = "timeout" ] || fail "$action timeout injection expected a client timeout, got ${HTTP_TRANSPORT:-unknown}"

  wait "$LOCK_PID"
  LOCK_PID=""
  sleep 1
  assert_pending_unmutated "$request_id"
  http_request "$REQUESTER_AUTH_FILE" GET "/api/v1/change-requests/$request_id" - omitted
  expect_http 200 "" "$action timeout read-back"
  expect_data_status pending_approval "$action timeout read-back"
}

run_timeout_contract() {
  run_one_timeout approve
  run_one_timeout reject
}

write_evidence() {
  local migration_count="$1"
  local final_counts="$2"
  local denied_audit_count="$3"
  local output_tmp="$EVIDENCE_PATH.tmp.$$"
  mkdir -p "$WORK_ROOT"
  [ ! -L "$WORK_ROOT" ] || fail "QA evidence directory must not be a symbolic link"
  [ ! -e "$EVIDENCE_PATH" ] || fail "QA evidence path already exists"
  python3 - "$output_tmp" "$RUN_ID" "$PROJECT_NAME" "$HEAD_FULL" \
    "$SOURCE_FINGERPRINT_BEFORE" "$MANAGER_IMAGE_ID" "$POSTGRES_IMAGE_ID" "$QUALITY_IMAGE_ID" \
    "$migration_count" "$POSITIVE_REQUEST_IDS" "$CONFLICT_REQUEST_IDS" \
    "$TIMEOUT_REQUEST_IDS" "$final_counts" "$denied_audit_count" <<'PY'
import json
import os
import sys
from datetime import datetime, timezone

(
    path,
    run_id,
    project,
    head,
    fingerprint,
    manager_image,
    postgres_image,
    quality_image,
    migration_count,
    positive_ids,
    conflict_ids,
    timeout_ids,
    final_counts,
    denied_audit_count,
) = sys.argv[1:]

payload = {
    "schemaVersion": 1,
    "task": "HDNS-T0364",
    "runId": run_id,
    "composeProject": project,
    "head": head,
    "sourceFingerprint": fingerprint,
    "managerImageId": manager_image,
    "postgresImageId": postgres_image,
    "qaClientImageId": quality_image,
    "httpBoundary": "non-root read-only QA client on an internal-only Compose network; no host-published Manager port",
    "migrationCount": int(migration_count),
    "migration020Present": True,
    "scenarios": {
        "positive": {"count": 4, "requestIds": positive_ids.split(",") if positive_ids else []},
        "inputAndAuthorizationNegatives": {
            "count": 26,
            "workflowDecisionStateUnchanged": True,
            "noSuccessfulDecisionMutation": True,
            "deniedAuditEvents": int(denied_audit_count),
            "apiTokenUseMetadataMayAdvance": True,
        },
        "conflict": {
            "sequenceSteps": 5,
            "successfulSetups": 2,
            "conflictResponses": 3,
            "requestIds": conflict_ids.split(",") if conflict_ids else [],
        },
        "preCommitTimeout": {
            "count": 2,
            "requestIds": timeout_ids.split(",") if timeout_ids else [],
            "workflowDecisionStateUnchanged": True,
            "noSuccessfulDecisionMutation": True,
        },
    },
    "finalDecisionCounts": final_counts,
    "managerLogSecretScan": "pass",
    "sourceUnchanged": True,
    "cleanup": {"containers": 0, "volumes": 0, "networks": 0},
    "limitations": [
        "conflict-only duplicate suppression; no retained response replay",
        "pre-commit cancellation only; no timeout-after-commit classification",
        "no restart, expiry, or parallel decision-race proof",
        "no production, release, RC, GA, or ARM64 clean-daemon claim",
    ],
    "completedAt": datetime.now(timezone.utc).isoformat(),
}
with open(path, "x", encoding="utf-8") as handle:
    json.dump(payload, handle, indent=2, sort_keys=True)
    handle.write("\n")
os.chmod(path, 0o600)
PY
  mv "$output_tmp" "$EVIDENCE_PATH"
}

require_tool docker
require_tool awk
require_tool git
require_tool grep
require_tool python3
require_tool seq
require_tool shasum

forbidden_ambient COMPOSE_PROJECT_NAME
forbidden_ambient HEXDNS_FRONTEND_MANAGER_IMAGE_ID
forbidden_ambient HEXDNS_FRONTEND_POSTGRES_IMAGE_ID
forbidden_ambient HEXDNS_FRONTEND_QUALITY_IMAGE_ID
forbidden_ambient HEXDNS_FRONTEND_NETWORK
forbidden_ambient HEXDNS_EVIDENCE_RUN_ID

: >"$SECRET_PATTERNS_FILE"
printf '%s\n' \
  'services:' \
  '  qa-client:' \
  '    image: ${HEXDNS_FRONTEND_QUALITY_IMAGE_ID:?immutable local quality image ID is required}' \
  '    pull_policy: never' \
  '    entrypoint: ["tail", "-f", "/dev/null"]' \
  '    depends_on:' \
  '      manager-api:' \
  '        condition: service_healthy' \
  '    user: "10001:10001"' \
  '    read_only: true' \
  '    cap_drop: [ALL]' \
  '    security_opt: ["no-new-privileges:true"]' \
  '    pids_limit: 64' \
  '    mem_limit: 256m' \
  '    tmpfs:' \
  '      - /tmp:rw,nosuid,nodev,noexec,size=16m,mode=0700,uid=10001,gid=10001' \
  '    networks: [frontend]' >"$OVERRIDE_FILE"
python3 - "$OVERSIZE_BODY_FILE" <<'PY'
import os
import sys

with open(sys.argv[1], "x", encoding="utf-8") as handle:
    handle.write('{"note":"' + ('x' * 32768) + '"}')
os.chmod(sys.argv[1], 0o600)
PY

SOURCE_FINGERPRINT_BEFORE="$(PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/incremental_worktree_fingerprint.py --root .)"
MANAGER_IMAGE_ID="$(scripts/quality/frontend-docker.sh manager-image-id)"
POSTGRES_IMAGE_ID="$(scripts/quality/frontend-docker.sh postgres-image-id)"
QUALITY_IMAGE_ID="$(scripts/quality/frontend-docker.sh image-id)"

info "starting isolated fresh PostgreSQL/Manager project $PROJECT_NAME"
RESOURCES_STARTED=1
compose up -d --wait --pull never manager-api qa-client
verify_runtime_isolation
http_request - GET /readyz - omitted
expect_http 200 "" "Manager readiness"

migration_count="$(db_sql 'SELECT count(*) FROM schema_migrations;')"
expected_migration_count="$(python3 -c 'import pathlib; print(len(list(pathlib.Path("services/manager-api/migrations").glob("[0-9][0-9][0-9]_*.sql"))))')"
[ "$migration_count" = "$expected_migration_count" ] || fail "fresh database applied $migration_count migrations, expected $expected_migration_count"
assert_scalar "SELECT count(*) FROM schema_migrations WHERE version = '020_workflow_decision_idempotency';" 1 "migration 020 presence"
assert_scalar "SELECT (SELECT count(*) FROM users) || '|' || (SELECT count(*) FROM change_requests) || '|' || (SELECT count(*) FROM change_approvals) || '|' || (SELECT count(*) FROM workflow_decision_keys);" "0|0|0|0" "fresh control-plane baseline"

admin_username="t0364-admin-$RUN_EPOCH"
bootstrap_body_file="$TEMP_ROOT/bootstrap.json"
login_body_file="$TEMP_ROOT/login.json"
python3 - "$bootstrap_body_file" "$login_body_file" "$SECRET_PATTERNS_FILE" "$admin_username" <<'PY'
import json
import os
import secrets
import sys

bootstrap_path, login_path, patterns_path, username = sys.argv[1:]
password = "T0364-" + secrets.token_urlsafe(24) + "-9!"
with open(bootstrap_path, "x", encoding="utf-8") as handle:
    json.dump({"username": username, "password": password, "displayName": "T0364 QA Admin"}, handle)
with open(login_path, "x", encoding="utf-8") as handle:
    json.dump({"username": username, "password": password}, handle)
with open(patterns_path, "a", encoding="utf-8") as handle:
    handle.write(password + "\n")
os.chmod(bootstrap_path, 0o600)
os.chmod(login_path, 0o600)
PY

http_request - POST /api/v1/auth/bootstrap "qa-bootstrap-${RUN_EPOCH}" file "$bootstrap_body_file"
expect_http 201 "" "fresh bootstrap"
http_request - POST /api/v1/auth/login - file "$login_body_file"
expect_http 200 "" "fresh login"
session_token="$(printf '%s' "$HTTP_BODY" | json_data_field token)"
[ -n "$session_token" ] || fail "login returned no session token"
write_auth_config "$SESSION_AUTH_FILE" "$session_token"
unset session_token

create_api_token_config "$REQUESTER_AUTH_FILE" "T0364 requester" \
  '["zones:read","zones:write","records:read","records:write","requests:read","requests:write","approvals:approve"]'
create_api_token_config "$FORBIDDEN_AUTH_FILE" "T0364 forbidden" '["requests:read"]'
write_auth_config "$INVALID_AUTH_FILE" "hexdns_tok_invalid_t0364_bearer"

token_parts="$(python3 -c 'import hashlib,secrets; raw="hexdns_tok_"+secrets.token_hex(32); print(raw, hashlib.sha256(raw.encode()).hexdigest(), "hexdns_tok_"+raw.split("_")[-1][:10])')"
read -r approver_raw_token approver_token_hash approver_token_prefix <<<"$token_parts"
unset token_parts
APPROVER_USER_ID="$(db_sql "WITH u AS (
    INSERT INTO users (username, display_name, status)
    VALUES ('t0364-approver-$RUN_EPOCH', 'T0364 QA Approver', 'active')
    RETURNING id
  ), assigned AS (
    INSERT INTO user_roles (user_id, role_id)
    SELECT u.id, r.id FROM u JOIN roles r ON r.name = 'DNS Admin'
    RETURNING user_id
  ), token AS (
    INSERT INTO api_tokens (token_hash, token_prefix, display_name, owner_user_id, scopes)
    SELECT '$approver_token_hash', '$approver_token_prefix', 'T0364 approver token', u.id,
      ARRAY['requests:read','requests:write','approvals:approve']::text[]
    FROM u
    RETURNING owner_user_id
  )
  SELECT owner_user_id FROM token;")"
require_uuid "$APPROVER_USER_ID" "approver fixture"
write_auth_config "$APPROVER_AUTH_FILE" "$approver_raw_token"
unset approver_raw_token approver_token_hash approver_token_prefix

http_request "$REQUESTER_AUTH_FILE" POST /api/v1/zones "qa-zone-${RUN_EPOCH}" literal \
  '{"name":"qa.internal","type":"primary","defaultTtl":300,"owner":"t0364-qa"}'
expect_http 201 "" "create QA zone"
ZONE_ID="$(printf '%s' "$HTTP_BODY" | json_data_field id)"
require_uuid "$ZONE_ID" "create QA zone"

info "running positive optional-body and note persistence scenarios"
run_positive_contract
info "running strict input and body-size scenarios"
run_input_contract
info "running authentication, RBAC, and requester-separation scenarios"
run_auth_contract
info "running durable conflict-only reservation scenarios"
run_conflict_contract
info "running live pre-commit cancellation scenarios"
run_timeout_contract

http_request - GET /readyz - omitted
expect_http 200 "" "Manager readiness after timeout scenarios"
final_counts="$(db_sql "SELECT
  (SELECT count(*) FROM change_approvals WHERE action IN ('approved','rejected')) || '|' ||
  (SELECT count(*) FROM workflow_decision_keys) || '|' ||
  (SELECT count(*) FROM audit_events WHERE action IN ('change_request.approved','change_request.rejected') AND result = 'success') || '|' ||
  (SELECT count(*) FROM change_request_events WHERE action IN ('change_request.approved','change_request.rejected') AND result = 'success');")"
[ "$final_counts" = "6|6|6|6" ] || fail "final decision/audit/ledger counts diverged ($final_counts)"
denied_audit_count="$(db_sql "SELECT count(*) FROM audit_events WHERE result = 'denied';")"
[ "$denied_audit_count" = "12" ] || fail "authorization scenarios recorded $denied_audit_count denied audits, expected 12"

compose logs --no-color manager-api >"$MANAGER_LOG_FILE"
if [ -s "$SECRET_PATTERNS_FILE" ] && grep -F -f "$SECRET_PATTERNS_FILE" "$MANAGER_LOG_FILE" >/dev/null 2>&1; then
  fail "Manager log contains a QA credential or bearer value"
fi

SOURCE_FINGERPRINT_AFTER="$(PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/incremental_worktree_fingerprint.py --root .)"
[ "$SOURCE_FINGERPRINT_AFTER" = "$SOURCE_FINGERPRINT_BEFORE" ] || fail "source fingerprint changed during QA"
[ "$(git rev-parse HEAD)" = "$HEAD_FULL" ] || fail "Git HEAD changed during QA"

cleanup_resources || fail "isolated Compose project cleanup failed"
write_evidence "$migration_count" "$final_counts" "$denied_audit_count"

evidence_sha256="$(shasum -a 256 "$EVIDENCE_PATH" | awk '{print $1}')"
info "PASS positive=4 input_and_auth_negative=26 conflict_responses=3 conflict_sequence_steps=5 precommit_timeout=2 denied_audits=$denied_audit_count migrations=$migration_count decisions=$final_counts"
info "source_fingerprint=$SOURCE_FINGERPRINT_BEFORE"
info "manager_image=$MANAGER_IMAGE_ID"
info "postgres_image=$POSTGRES_IMAGE_ID"
info "qa_client_image=$QUALITY_IMAGE_ID"
info "retained_evidence=$EVIDENCE_PATH"
info "retained_evidence_sha256=$evidence_sha256"
info "cleanup=zero_containers_zero_volumes_zero_networks"
