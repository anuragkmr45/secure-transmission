#!/usr/bin/env bash
set -euo pipefail

umask 077

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
cd "$REPO_ROOT"

BASE_COMPOSE_FILE="deploy/lab/docker-compose.frontend-quality.yml"
HEAD_FULL="$(git rev-parse HEAD)"
HEAD_SHORT="${HEAD_FULL:0:8}"
RUN_EPOCH="$(date +%s)"
RUN_STARTED_AT="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
BRANCH_NAME="$(git symbolic-ref --quiet --short HEAD 2>/dev/null || printf '%s' '(detached)')"
WORKTREE_STATUS="$(git status --porcelain=v1 --untracked-files=all)"
DIRTY_STATE="false"
if [ -n "$WORKTREE_STATUS" ]; then
  DIRTY_STATE="true"
fi
WORKTREE_STATUS_SHA256="$(printf '%s' "$WORKTREE_STATUS" | shasum -a 256 | awk '{print $1}')"
RUN_ID="t0373-${HEAD_SHORT}-${RUN_EPOCH}-$$"
PROJECT_NAME="hexdns_t0373_${HEAD_SHORT}_${RUN_EPOCH}_$$"
FRONTEND_NETWORK="${PROJECT_NAME}_frontend"
WORK_ROOT=".hexdns-airgap-work/workflow-schedule-ops-evidence"
TEMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/hexdns-t0373-ops.XXXXXX")"
OVERRIDE_FILE="$TEMP_ROOT/compose.override.yml"
SECRET_PATTERNS_FILE="$TEMP_ROOT/secret-patterns"
SESSION_AUTH_FILE="$TEMP_ROOT/session.token"
REQUESTER_AUTH_FILE="$TEMP_ROOT/requester.token"
OPERATOR_AUTH_FILE="$TEMP_ROOT/operator.token"
MANAGER_LOG_FILE="$TEMP_ROOT/manager.log"
EVIDENCE_PATH="$WORK_ROOT/$RUN_ID.json"
OVERRIDE_SHA256=""

MANAGER_IMAGE_ID=""
POSTGRES_IMAGE_ID=""
QUALITY_IMAGE_ID=""
SOURCE_FINGERPRINT_BEFORE=""
SOURCE_FINGERPRINT_AFTER=""
SCHEDULER_ENABLED="false"
RESOURCES_STARTED=0
RESOURCES_CLEANED=0
HTTP_STATUS=""
HTTP_BODY=""
HTTP_TRANSPORT=""
REQUEST_COUNTER=0
CREATED_REQUEST_ID=""
UNSCHEDULE_REQUEST_ID=""
DIRECT_REQUEST_ID=""
BATCH_REQUEST_ID=""
UNSCHEDULE_TIME=""
DIRECT_TIME=""
BATCH_TIME=""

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
  printf 'workflow-schedule-ops: ERROR: %s\n' "$*" >&2
  exit 1
}

info() {
  printf 'workflow-schedule-ops: %s\n' "$*"
}

require_tool() {
  command -v "$1" >/dev/null 2>&1 || fail "required tool '$1' is missing"
}

forbidden_ambient() {
  local name="$1"
  if [ -n "${!name:-}" ]; then
    fail "ambient $name is forbidden for the isolated Ops run"
  fi
}

compose() {
  HEXDNS_FRONTEND_MANAGER_IMAGE_ID="$MANAGER_IMAGE_ID" \
  HEXDNS_FRONTEND_POSTGRES_IMAGE_ID="$POSTGRES_IMAGE_ID" \
  HEXDNS_FRONTEND_QUALITY_IMAGE_ID="$QUALITY_IMAGE_ID" \
  HEXDNS_FRONTEND_NETWORK="$FRONTEND_NETWORK" \
  HEXDNS_EVIDENCE_RUN_ID="$RUN_ID" \
  T0373_SCHEDULER_ENABLED="$SCHEDULER_ENABLED" \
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
  local manager_id client_id backend_network
  manager_id="$(single_container_id manager-api)" || fail "Manager did not resolve to exactly one container"
  client_id="$(single_container_id qa-client)" || fail "Ops client did not resolve to exactly one container"
  backend_network="${PROJECT_NAME}_backend"
  if ! docker inspect "$manager_id" "$client_id" | python3 -c 'import json,sys
backend, frontend = sys.argv[1:]
items=json.load(sys.stdin)
if not isinstance(items, list) or len(items) != 2:
    raise SystemExit(1)
manager, client = items
if manager.get("HostConfig", {}).get("PortBindings") or client.get("HostConfig", {}).get("PortBindings"):
    raise SystemExit(1)
if set((manager.get("NetworkSettings", {}).get("Networks") or {}).keys()) != {backend, frontend}:
    raise SystemExit(1)
if set((client.get("NetworkSettings", {}).get("Networks") or {}).keys()) != {frontend}:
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
    fail "Manager/Ops-client isolation does not match the reviewed contract"
  fi
  if ! docker network inspect "$backend_network" "$FRONTEND_NETWORK" | python3 -c 'import json,sys
items=json.load(sys.stdin)
if len(items) != 2 or any(item.get("Internal") is not True for item in items):
    raise SystemExit(1)'; then
    fail "Ops networks are not both internal-only"
  fi
}

cleanup_resources() {
  local cleanup_status=0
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
    printf 'workflow-schedule-ops: ERROR: exact Ops cleanup could not be confirmed\n' >&2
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
value=data.get(sys.argv[1], "") if isinstance(data, dict) else ""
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
json.dump({"token": token, "method": method, "path": path,
           "idempotencyKey": "" if key == "-" else key,
           "body": body, "timeoutMs": int(timeout_ms)},
          sys.stdout, separators=(",", ":"))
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
  python3 - "$PROJECT_NAME" "$BASE_COMPOSE_FILE" "$OVERRIDE_FILE" \
    "$MANAGER_IMAGE_ID" "$POSTGRES_IMAGE_ID" "$QUALITY_IMAGE_ID" \
    "$FRONTEND_NETWORK" "$RUN_ID" "$SCHEDULER_ENABLED" "$1" <<'PY'
import os
import subprocess
import sys

(project, base_file, override_file, manager_image, postgres_image,
 quality_image, frontend_network, run_id, scheduler_enabled, sql) = sys.argv[1:]
environment = os.environ.copy()
environment.update({
    "HEXDNS_FRONTEND_MANAGER_IMAGE_ID": manager_image,
    "HEXDNS_FRONTEND_POSTGRES_IMAGE_ID": postgres_image,
    "HEXDNS_FRONTEND_QUALITY_IMAGE_ID": quality_image,
    "HEXDNS_FRONTEND_NETWORK": frontend_network,
    "HEXDNS_EVIDENCE_RUN_ID": run_id,
    "T0373_SCHEDULER_ENABLED": scheduler_enabled,
})
command = [
    "docker", "compose", "--project-name", project,
    "-f", base_file, "-f", override_file,
    "exec", "-T", "-e", "PGCONNECT_TIMEOUT=5",
    "-e", "PGOPTIONS=-c statement_timeout=15000",
    "manager-db", "psql", "-X", "-qAt", "-v", "ON_ERROR_STOP=1",
    "-U", "hexdns", "-d", "hexdns_manager", "-c", sql,
]
try:
    result = subprocess.run(
        command,
        env=environment,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=20,
        check=False,
    )
except subprocess.TimeoutExpired:
    print("workflow-schedule-ops: ERROR: bounded PostgreSQL operation timed out", file=sys.stderr)
    raise SystemExit(124)
if result.returncode:
    print("workflow-schedule-ops: ERROR: PostgreSQL operation failed", file=sys.stderr)
    raise SystemExit(result.returncode)
sys.stdout.buffer.write(result.stdout)
PY
}

assert_scalar() {
  local sql="$1"
  local expected="$2"
  local label="$3"
  local actual
  actual="$(db_sql "$sql")"
  [ "$actual" = "$expected" ] || fail "$label expected '$expected', got '$actual'"
}

future_timestamp() {
  local seconds="$1"
  db_sql "SELECT to_char((clock_timestamp() + interval '$seconds seconds') AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"');"
}

wait_until_due() {
  local request_id="$1"
  local label="$2"
  local deadline=$((SECONDS + 60)) state
  while [ "$SECONDS" -lt "$deadline" ]; do
    state="$(db_sql "SELECT CASE WHEN scheduled_for <= clock_timestamp() THEN 'due' ELSE 'future' END FROM change_requests WHERE id = '$request_id'::uuid;")"
    if [ "$state" = "due" ]; then
      sleep 1
      return 0
    fi
    sleep 0.2
  done
  fail "$label did not become due within the bounded wait"
}

provider_zone_count() {
  local zone_name="$1"
  http_request "$OPERATOR_AUTH_FILE" GET /api/v1/dns/provider/zones - omitted
  expect_http 200 "" "list mock-provider zones"
  printf '%s' "$HTTP_BODY" | python3 -c 'import json,sys
name=sys.argv[1]
data=json.load(sys.stdin).get("data") or []
print(sum(1 for item in data if isinstance(item, dict) and item.get("name") == name))' "$zone_name"
}

assert_provider_zone_count() {
  local zone_name="$1"
  local expected="$2"
  local label="$3"
  local actual
  actual="$(provider_zone_count "$zone_name")"
  [ "$actual" = "$expected" ] || fail "$label expected provider count $expected, got $actual"
}

create_api_token_config() {
  local output_file="$1"
  local display_name="$2"
  local scopes_json="$3"
  local token
  REQUEST_COUNTER=$((REQUEST_COUNTER + 1))
  http_request "$SESSION_AUTH_FILE" POST /api/v1/auth/api-tokens \
    "ops-token-${RUN_EPOCH}-${REQUEST_COUNTER}" literal \
    "{\"displayName\":\"$display_name\",\"scopes\":$scopes_json}"
  expect_http 201 "" "create API token $display_name"
  token="$(printf '%s' "$HTTP_BODY" | json_data_field token)"
  [ -n "$token" ] || fail "create API token $display_name returned no token"
  write_auth_config "$output_file" "$token"
  unset token
}

create_human_session_config() {
  local output_file="$1"
  local username="$2"
  local display_name="$3"
  local reset_file login_file user_id token
  reset_file="$TEMP_ROOT/$username-reset.json"
  login_file="$TEMP_ROOT/$username-login.json"
  python3 - "$reset_file" "$login_file" "$SECRET_PATTERNS_FILE" "$username" <<'PY'
import json
import os
import secrets
import sys

reset_path, login_path, patterns_path, username = sys.argv[1:]
password = "T0373-" + secrets.token_urlsafe(24) + "-9!"
with open(reset_path, "x", encoding="utf-8") as handle:
    json.dump({"newPassword": password}, handle)
with open(login_path, "x", encoding="utf-8") as handle:
    json.dump({"username": username, "password": password}, handle)
with open(patterns_path, "a", encoding="utf-8") as handle:
    handle.write(password + "\n")
os.chmod(reset_path, 0o600)
os.chmod(login_path, 0o600)
PY
  user_id="$(db_sql "WITH u AS (
      INSERT INTO users (username, display_name, status)
      VALUES ('$username', '$display_name', 'active')
      ON CONFLICT (username) DO UPDATE SET
        display_name = EXCLUDED.display_name,
        status = EXCLUDED.status,
        failed_login_attempts = 0,
        locked_until = NULL
      RETURNING id
    ), assigned AS (
      INSERT INTO user_roles (user_id, role_id)
      SELECT u.id, r.id FROM u JOIN roles r ON r.name = 'DNS Admin'
      ON CONFLICT DO NOTHING
    )
    SELECT id::text FROM u;")"
  require_uuid "$user_id" "$display_name fixture"
  http_request "$SESSION_AUTH_FILE" POST "/api/v1/security/users/$user_id/reset-password" \
    "ops-reset-$username-${RUN_EPOCH}" file "$reset_file"
  expect_http 200 "" "reset $display_name password"
  http_request - POST /api/v1/auth/login - file "$login_file"
  expect_http 200 "" "login $display_name"
  token="$(printf '%s' "$HTTP_BODY" | json_data_field token)"
  [ -n "$token" ] || fail "login $display_name returned no session token"
  write_auth_config "$output_file" "$token"
  unset token
}

create_approved_request() {
  local zone_name="$1"
  local body request_id
  REQUEST_COUNTER=$((REQUEST_COUNTER + 1))
  body="{\"title\":\"T0373 create $zone_name\",\"description\":\"isolated Ops proof\",\"reason\":\"schedule/manual-run contract\",\"items\":[{\"operation\":\"create_zone\",\"zone\":{\"name\":\"$zone_name\",\"type\":\"primary\",\"defaultTtl\":300,\"owner\":\"t0373-ops\"}}]}"
  http_request "$REQUESTER_AUTH_FILE" POST /api/v1/change-requests \
    "ops-create-${RUN_EPOCH}-${REQUEST_COUNTER}" literal "$body"
  expect_http 201 "" "create $zone_name request"
  expect_data_status draft "create $zone_name request"
  request_id="$(printf '%s' "$HTTP_BODY" | json_data_field id)"
  require_uuid "$request_id" "create $zone_name request"
  http_request "$REQUESTER_AUTH_FILE" POST "/api/v1/change-requests/$request_id/submit" \
    "ops-submit-${RUN_EPOCH}-${REQUEST_COUNTER}" omitted
  expect_http 200 "" "submit $zone_name request"
  expect_data_status pending_approval "submit $zone_name request"
  http_request "$OPERATOR_AUTH_FILE" POST "/api/v1/change-requests/$request_id/approve" \
    "ops-approve-${RUN_EPOCH}-${REQUEST_COUNTER}" literal '{"note":"T0373 Ops approval"}'
  expect_http 200 "" "approve $zone_name request"
  expect_data_status approved "approve $zone_name request"
  CREATED_REQUEST_ID="$request_id"
}

schedule_request() {
  local request_id="$1"
  local scheduled_for="$2"
  local key="$3"
  local returned
  http_request "$OPERATOR_AUTH_FILE" POST "/api/v1/change-requests/$request_id/schedule" \
    "$key" literal "{\"scheduledFor\":\"$scheduled_for\"}"
  expect_http 200 "" "schedule request $request_id"
  expect_data_status scheduled "schedule request $request_id"
  returned="$(printf '%s' "$HTTP_BODY" | json_data_field scheduledFor)"
  [ "$returned" = "$scheduled_for" ] || fail "schedule response did not preserve exact scheduledFor"
}

assert_scheduled_no_execution() {
  local request_id="$1"
  local zone_name="$2"
  local label="$3"
  local canonical_zone="${zone_name%.}."
  assert_scalar "SELECT
      status || '|' || (scheduled_for IS NOT NULL)::text || '|' || risk_level || '|' ||
      COALESCE(approval_summary->>'quorumSatisfied', '') || '|' ||
      (SELECT count(*) FROM workflow_executions WHERE change_request_id = '$request_id'::uuid) || '|' ||
      (SELECT count(*) FROM change_request_items WHERE change_request_id = '$request_id'::uuid AND applied) || '|' ||
      (SELECT count(*) FROM zones WHERE name = '$canonical_zone')
    FROM change_requests WHERE id = '$request_id'::uuid;" \
    "scheduled|true|medium|true|0|0|0" "$label"
}

assert_execution_success() {
  local request_id="$1"
  local zone_name="$2"
  local label="$3"
  local canonical_zone="${zone_name%.}."
  assert_scalar "SELECT
      status || '|' || (executed_at IS NOT NULL)::text || '|' ||
      (SELECT count(*) FROM workflow_executions WHERE change_request_id = '$request_id'::uuid) || '|' ||
      COALESCE((SELECT execution_type || ':' || status || ':' || provider FROM workflow_executions WHERE change_request_id = '$request_id'::uuid), '') || '|' ||
      COALESCE((SELECT applied::text || ':' || COALESCE(execution_result->>'status','') FROM change_request_items WHERE change_request_id = '$request_id'::uuid), '') || '|' ||
      COALESCE((SELECT name || ':' || kind || ':' || status || ':' || default_ttl || ':' || COALESCE(owner_team,'') FROM zones WHERE name = '$canonical_zone'), '')
    FROM change_requests WHERE id = '$request_id'::uuid;" \
    "succeeded|true|1|execute:succeeded:mock|true:applied|${canonical_zone}:primary:active:300:t0373-ops" "$label"
  assert_scalar "SELECT count(*) FROM audit_events WHERE object_id = '$request_id' AND action IN
      ('change_request.execution_started','change_request.execution_item_succeeded','change_request.execution_succeeded') AND result = 'success';" \
    3 "$label audit actions"
  assert_scalar "SELECT count(*) FROM change_request_events WHERE change_request_id = '$request_id'::uuid AND action IN
      ('change_request.execution_started','change_request.execution_succeeded') AND result = 'success';" \
    2 "$label workflow events"
}

expect_due_list_exact() {
  local request_id="$1"
  local label="$2"
  local actual
  http_request "$OPERATOR_AUTH_FILE" GET '/api/v1/change-requests/scheduled?due=true' - omitted
  expect_http 200 "" "$label due-list request"
  actual="$(printf '%s' "$HTTP_BODY" | python3 -c 'import json,sys
data=json.load(sys.stdin).get("data") or []
ids=[item.get("id", "") for item in data if isinstance(item, dict)]
print("|".join(ids))')"
  [ "$actual" = "$request_id" ] || fail "$label expected only $request_id in due list, got '$actual'"
}

scan_manager_logs() {
  local phase="$1"
  local phase_file="$TEMP_ROOT/manager-$phase.log"
  compose logs --no-color manager-api >"$phase_file"
  if [ -s "$SECRET_PATTERNS_FILE" ] && grep -F -f "$SECRET_PATTERNS_FILE" "$phase_file" >/dev/null 2>&1; then
    fail "Manager $phase log contains an Ops credential or bearer value"
  fi
  printf '%s\n' "phase=$phase" >>"$MANAGER_LOG_FILE"
  sed -E 's/[[:cntrl:]]//g' "$phase_file" >>"$MANAGER_LOG_FILE"
}

write_evidence() {
  local migration_count="$1"
  local completed_at="$2"
  local duration_seconds="$3"
  local output_tmp="$EVIDENCE_PATH.tmp.$$"
  mkdir -p "$WORK_ROOT"
  [ ! -L "$WORK_ROOT" ] || fail "Ops evidence directory must not be a symbolic link"
  [ ! -e "$EVIDENCE_PATH" ] || fail "Ops evidence path already exists"
  python3 - "$output_tmp" "$RUN_ID" "$PROJECT_NAME" "$HEAD_FULL" \
    "$SOURCE_FINGERPRINT_BEFORE" "$MANAGER_IMAGE_ID" "$POSTGRES_IMAGE_ID" "$QUALITY_IMAGE_ID" \
    "$migration_count" "$UNSCHEDULE_REQUEST_ID" "$DIRECT_REQUEST_ID" "$BATCH_REQUEST_ID" \
    "$UNSCHEDULE_TIME" "$DIRECT_TIME" "$BATCH_TIME" "$RUN_STARTED_AT" "$completed_at" \
    "$duration_seconds" "$BRANCH_NAME" "$DIRTY_STATE" "$WORKTREE_STATUS_SHA256" \
    "$BASE_COMPOSE_FILE" "$OVERRIDE_SHA256" "$EVIDENCE_PATH" <<'PY'
import json
import os
import sys

(path, run_id, project, head, fingerprint, manager_image, postgres_image,
 quality_image, migration_count, unschedule_id, direct_id, batch_id,
 unschedule_time, direct_time, batch_time, started_at, completed_at,
 duration_seconds, branch, dirty_state, worktree_status_sha256,
 base_compose_file, override_sha256, evidence_path) = sys.argv[1:]

payload = {
    "schema": "hexdns.workflow-schedule-ops/v1",
    "task": "HDNS-T0373",
    "runId": run_id,
    "command": "make lab-workflow-schedule-ops",
    "exitCode": 0,
    "result": "pass",
    "startedAt": started_at,
    "completedAt": completed_at,
    "durationSeconds": int(duration_seconds),
    "branch": branch,
    "dirtyState": dirty_state == "true",
    "worktreeStatusSha256": worktree_status_sha256,
    "composeProject": project,
    "compose": {
        "files": [base_compose_file, "generated-private-override"],
        "generatedOverrideSha256": override_sha256,
        "profiles": [],
        "project": project,
        "networks": [f"{project}_backend", f"{project}_frontend"],
        "volumes": [f"{project}_manager-data"],
        "pullPolicy": "never",
    },
    "featureFlags": {
        "workflowDnsExecution": True,
        "workflowSchedulerPhases": [False, True],
        "autoApproveLowRisk": False,
        "requiredApprovalsMedium": 1,
        "blockStaleDiffExecution": True,
    },
    "serviceReadiness": {
        "freshDatabase": "healthy",
        "freshMigration": "exited_zero",
        "managerDisabledPhase": "healthy",
        "opsClientDisabledPhase": "running_and_exec_verified",
        "managerEnabledRestartPhase": "healthy",
        "opsClientEnabledRestartPhase": "running_and_exec_verified",
    },
    "testTotals": {"passed": 6, "failed": 0},
    "failureDefectIds": [],
    "diagnosticPaths": [],
    "retainedEvidencePath": evidence_path,
    "head": head,
    "sourceFingerprint": fingerprint,
    "managerImageId": manager_image,
    "postgresImageId": postgres_image,
    "opsClientImageId": quality_image,
    "httpBoundary": "non-root read-only client on internal-only Compose networks; Manager has no host-published port",
    "migrationCount": int(migration_count),
    "provider": "mock",
    "dnsPublicationClaim": False,
    "scenarios": {
        "scheduleThenUnschedule": {"requestId": unschedule_id, "scheduledFor": unschedule_time, "result": "approved_without_execution"},
        "dueDirectExecute": {"requestId": direct_id, "scheduledFor": direct_time, "earlyResult": "SCHEDULE_NOT_DUE", "result": "succeeded_only_after_explicit_execute"},
        "restartAndRunDue": {"requestId": batch_id, "scheduledFor": batch_time, "disabledResult": "WORKFLOW_SCHEDULER_DISABLED", "restartPersisted": True, "result": "succeeded_only_after_enabled_explicit_run_due"},
    },
    "noExecutionObservedAfterRequestsBecameDue": True,
    "restartNoAutoExecutionObservationSeconds": 2,
    "managerRestartPreservedDatabaseSchedule": True,
    "mockProviderResetOnManagerRestartObserved": True,
    "managerLogGeneratedCredentialValueScan": "pass",
    "sourceUnchanged": True,
    "cleanup": {"containers": 0, "volumes": 0, "networks": 0},
    "limitations": [
        "mock provider is process-local and exposes no DNS listener",
        "no PowerDNS, dnsdist, DNS publication, Agent, production, release, GA, or clean-target ARM64 claim",
        "schedule decoding is not size-, duplicate-key-, or trailing-value-strict",
        "bodyless Manager handlers currently ignore supplied bytes; this harness sends zero bytes",
        "schedule, unschedule, and run-due lack retained idempotent response replay",
        "run-due has no durable claim, lease, concurrency, or retry ownership",
        "log scan matches exact generated/runtime credential values in Manager logs; it is not a generic secret scanner",
    ],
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
require_tool sed
require_tool shasum

forbidden_ambient COMPOSE_PROJECT_NAME
forbidden_ambient HEXDNS_FRONTEND_MANAGER_IMAGE_ID
forbidden_ambient HEXDNS_FRONTEND_POSTGRES_IMAGE_ID
forbidden_ambient HEXDNS_FRONTEND_QUALITY_IMAGE_ID
forbidden_ambient HEXDNS_FRONTEND_NETWORK
forbidden_ambient HEXDNS_EVIDENCE_RUN_ID
forbidden_ambient T0373_SCHEDULER_ENABLED

: >"$SECRET_PATTERNS_FILE"
: >"$MANAGER_LOG_FILE"
printf '%s\n' 'hexdns-frontend-quality-only' >>"$SECRET_PATTERNS_FILE"
printf '%s\n' \
  'services:' \
  '  manager-api:' \
  '    environment:' \
  '      HEXDNS_DNS_PROVIDER: mock' \
  '      HEXDNS_ENABLE_WORKFLOW_DNS_EXECUTION: "true"' \
  '      HEXDNS_ENABLE_WORKFLOW_SCHEDULER: ${T0373_SCHEDULER_ENABLED:?explicit scheduler phase is required}' \
  '      HEXDNS_AUTO_APPROVE_LOW_RISK: "false"' \
  '      HEXDNS_REQUIRED_APPROVALS_MEDIUM: "1"' \
  '      HEXDNS_BLOCK_STALE_DIFF_EXECUTION: "true"' \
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
OVERRIDE_SHA256="$(shasum -a 256 "$OVERRIDE_FILE" | awk '{print $1}')"

SOURCE_FINGERPRINT_BEFORE="$(PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/incremental_worktree_fingerprint.py --root .)"
MANAGER_IMAGE_ID="$(scripts/quality/frontend-docker.sh manager-image-id)"
POSTGRES_IMAGE_ID="$(scripts/quality/frontend-docker.sh postgres-image-id)"
QUALITY_IMAGE_ID="$(scripts/quality/frontend-docker.sh image-id)"

info "starting isolated fresh PostgreSQL/Manager project $PROJECT_NAME with scheduler disabled"
RESOURCES_STARTED=1
compose up -d --wait --wait-timeout 120 --pull never manager-api qa-client
verify_runtime_isolation
http_request - GET /readyz - omitted
expect_http 200 "" "Manager readiness"

migration_count="$(db_sql 'SELECT count(*) FROM schema_migrations;')"
expected_migration_count="$(python3 -c 'import pathlib; print(len(list(pathlib.Path("services/manager-api/migrations").glob("[0-9][0-9][0-9]_*.sql"))))')"
[ "$migration_count" = "$expected_migration_count" ] || fail "fresh database applied $migration_count migrations, expected $expected_migration_count"
assert_scalar "SELECT (SELECT count(*) FROM users) || '|' || (SELECT count(*) FROM change_requests) || '|' || (SELECT count(*) FROM workflow_executions) || '|' || (SELECT count(*) FROM zones);" \
  "0|0|0|0" "fresh control-plane baseline"

admin_username="t0373-admin-$RUN_EPOCH"
bootstrap_file="$TEMP_ROOT/bootstrap.json"
login_file="$TEMP_ROOT/login.json"
python3 - "$bootstrap_file" "$login_file" "$SECRET_PATTERNS_FILE" "$admin_username" <<'PY'
import json
import os
import secrets
import sys

bootstrap_path, login_path, patterns_path, username = sys.argv[1:]
password = "T0373-" + secrets.token_urlsafe(24) + "-9!"
with open(bootstrap_path, "x", encoding="utf-8") as handle:
    json.dump({"username": username, "password": password, "displayName": "T0373 Ops Admin"}, handle)
with open(login_path, "x", encoding="utf-8") as handle:
    json.dump({"username": username, "password": password}, handle)
with open(patterns_path, "a", encoding="utf-8") as handle:
    handle.write(password + "\n")
os.chmod(bootstrap_path, 0o600)
os.chmod(login_path, 0o600)
PY

http_request - POST /api/v1/auth/bootstrap "ops-bootstrap-${RUN_EPOCH}" file "$bootstrap_file"
expect_http 201 "" "fresh bootstrap"
http_request - POST /api/v1/auth/login - file "$login_file"
expect_http 200 "" "fresh login"
session_token="$(printf '%s' "$HTTP_BODY" | json_data_field token)"
[ -n "$session_token" ] || fail "login returned no session token"
write_auth_config "$SESSION_AUTH_FILE" "$session_token"
unset session_token

create_human_session_config "$REQUESTER_AUTH_FILE" "t0373-requester-$RUN_EPOCH" "T0373 Ops Requester"
create_human_session_config "$OPERATOR_AUTH_FILE" "t0373-operator-$RUN_EPOCH" "T0373 Ops Operator"

zone_a="ops-a-${RUN_EPOCH}-$$.internal"
zone_b="ops-b-${RUN_EPOCH}-$$.internal"
zone_c="ops-c-${RUN_EPOCH}-$$.internal"

info "proving Approved scheduling persists timing only and unschedule restores Approved"
create_approved_request "$zone_a"
UNSCHEDULE_REQUEST_ID="$CREATED_REQUEST_ID"
UNSCHEDULE_TIME="$(future_timestamp 120)"
schedule_request "$UNSCHEDULE_REQUEST_ID" "$UNSCHEDULE_TIME" "ops-schedule-a-${RUN_EPOCH}"
assert_scheduled_no_execution "$UNSCHEDULE_REQUEST_ID" "$zone_a" "schedule A pre-execution state"
assert_scalar "SELECT count(*) FROM audit_events WHERE object_id = '$UNSCHEDULE_REQUEST_ID' AND action = 'change_request.schedule_created' AND result = 'success';" 1 "schedule A audit"
assert_scalar "SELECT count(*) FROM change_request_events WHERE change_request_id = '$UNSCHEDULE_REQUEST_ID'::uuid AND action = 'change_request.schedule_created' AND result = 'success';" 1 "schedule A workflow event"
http_request "$OPERATOR_AUTH_FILE" POST "/api/v1/change-requests/$UNSCHEDULE_REQUEST_ID/unschedule" \
  "ops-unschedule-a-${RUN_EPOCH}" omitted
expect_http 200 "" "unschedule request A"
expect_data_status approved "unschedule request A"
assert_scalar "SELECT status || '|' || (scheduled_for IS NULL)::text || '|' || (executed_at IS NULL)::text || '|' ||
    (SELECT count(*) FROM workflow_executions WHERE change_request_id = '$UNSCHEDULE_REQUEST_ID'::uuid) || '|' ||
    (SELECT count(*) FROM zones WHERE name = '${zone_a}.') FROM change_requests WHERE id = '$UNSCHEDULE_REQUEST_ID'::uuid;" \
  "approved|true|true|0|0" "unschedule A persisted state"
assert_scalar "SELECT count(*) FROM audit_events WHERE object_id = '$UNSCHEDULE_REQUEST_ID' AND action = 'change_request.schedule_removed' AND result = 'success';" 1 "unschedule A audit"
assert_scalar "SELECT count(*) FROM change_request_events WHERE change_request_id = '$UNSCHEDULE_REQUEST_ID'::uuid AND action = 'change_request.schedule_removed' AND result = 'success';" 1 "unschedule A workflow event"
assert_provider_zone_count "${zone_a}." 0 "unschedule A provider isolation"

info "proving a future Scheduled request cannot execute early and time passing does not execute it"
create_approved_request "$zone_b"
DIRECT_REQUEST_ID="$CREATED_REQUEST_ID"
DIRECT_TIME="$(future_timestamp 30)"
schedule_request "$DIRECT_REQUEST_ID" "$DIRECT_TIME" "ops-schedule-b-${RUN_EPOCH}"
assert_scheduled_no_execution "$DIRECT_REQUEST_ID" "$zone_b" "schedule B pre-execution state"
assert_scalar "SELECT (scheduled_for - clock_timestamp() > interval '20 seconds')::text FROM change_requests WHERE id = '$DIRECT_REQUEST_ID'::uuid;" true "early execute B timing margin"
http_request "$OPERATOR_AUTH_FILE" POST "/api/v1/change-requests/$DIRECT_REQUEST_ID/execute" \
  "ops-early-execute-b-${RUN_EPOCH}" omitted
expect_http 409 SCHEDULE_NOT_DUE "early execute B"
assert_scheduled_no_execution "$DIRECT_REQUEST_ID" "$zone_b" "early execute B immutability"
assert_scalar "SELECT count(*) FROM audit_events WHERE object_id = '$DIRECT_REQUEST_ID' AND action = 'change_request.execution_failed' AND result = 'denied' AND error_code = 'SCHEDULE_NOT_DUE';" 1 "early execute B denied audit"
assert_scalar "SELECT count(*) FROM change_request_events WHERE change_request_id = '$DIRECT_REQUEST_ID'::uuid AND action = 'change_request.execution_failed';" 0 "early execute B workflow-event exclusion"
wait_until_due "$DIRECT_REQUEST_ID" "request B"
assert_scheduled_no_execution "$DIRECT_REQUEST_ID" "$zone_b" "due B remains manual"
expect_due_list_exact "$DIRECT_REQUEST_ID" "due B"
http_request "$OPERATOR_AUTH_FILE" POST "/api/v1/change-requests/$DIRECT_REQUEST_ID/execute" \
  "ops-due-execute-b-${RUN_EPOCH}" omitted
expect_http 200 "" "due direct execute B"
expect_data_status succeeded "due direct execute B"
assert_execution_success "$DIRECT_REQUEST_ID" "$zone_b" "due direct execute B"
assert_provider_zone_count "${zone_b}." 1 "due direct execute B provider projection"

info "proving disabled run-due, restart persistence, a bounded no-auto-run observation, and enabled explicit batch dispatch"
create_approved_request "$zone_c"
BATCH_REQUEST_ID="$CREATED_REQUEST_ID"
BATCH_TIME="$(future_timestamp 30)"
schedule_request "$BATCH_REQUEST_ID" "$BATCH_TIME" "ops-schedule-c-${RUN_EPOCH}"
wait_until_due "$BATCH_REQUEST_ID" "request C"
assert_scheduled_no_execution "$BATCH_REQUEST_ID" "$zone_c" "due C remains manual"
expect_due_list_exact "$BATCH_REQUEST_ID" "due C before disabled run"
http_request "$OPERATOR_AUTH_FILE" POST /api/v1/change-requests/run-due \
  "ops-run-due-disabled-${RUN_EPOCH}" omitted
expect_http 409 WORKFLOW_SCHEDULER_DISABLED "disabled run-due C"
assert_scheduled_no_execution "$BATCH_REQUEST_ID" "$zone_c" "disabled run-due C immutability"
assert_scalar "SELECT count(*) FROM audit_events WHERE action = 'change_request.scheduler_run_started' AND result = 'denied' AND error_code = 'WORKFLOW_SCHEDULER_DISABLED' AND idempotency_key = 'ops-run-due-disabled-${RUN_EPOCH}';" 1 "disabled run-due audit"
scan_manager_logs phase-disabled

SCHEDULER_ENABLED="true"
compose up -d --wait --wait-timeout 120 --pull never --force-recreate manager-api qa-client
verify_runtime_isolation
http_request "$OPERATOR_AUTH_FILE" GET /readyz - omitted
expect_http 200 "" "Manager readiness after scheduler-enabled restart"
sleep 2
assert_scheduled_no_execution "$BATCH_REQUEST_ID" "$zone_c" "restart C remains manual"
expect_due_list_exact "$BATCH_REQUEST_ID" "due C after restart"
assert_scalar "SELECT status || '|' || (executed_at IS NOT NULL)::text || '|' ||
    (SELECT count(*) FROM workflow_executions WHERE change_request_id = '$DIRECT_REQUEST_ID'::uuid) || '|' ||
    (SELECT count(*) FROM zones WHERE name = '${zone_b}.') FROM change_requests WHERE id = '$DIRECT_REQUEST_ID'::uuid;" \
  "succeeded|true|1|1" "direct execution DB state survived Manager restart"
assert_provider_zone_count "${zone_b}." 0 "mock provider reset is explicit"

run_due_key="ops-run-due-enabled-${RUN_EPOCH}"
http_request "$OPERATOR_AUTH_FILE" POST /api/v1/change-requests/run-due "$run_due_key" omitted
expect_http 200 "" "enabled run-due C"
run_due_result="$(printf '%s' "$HTTP_BODY" | python3 -c 'import json,sys
data=json.load(sys.stdin).get("data") or {}
results=data.get("results") or []
if data.get("count") != 1 or len(results) != 1:
    print("invalid")
else:
    item=results[0]
    print("{}|{}|{}".format(item.get("changeRequestId", ""), str(item.get("success")).lower(), item.get("statusCode", "")))')"
[ "$run_due_result" = "$BATCH_REQUEST_ID|true|200" ] || fail "enabled run-due returned '$run_due_result'"
assert_execution_success "$BATCH_REQUEST_ID" "$zone_c" "enabled run-due C"
assert_provider_zone_count "${zone_c}." 1 "enabled run-due C provider projection"
assert_scalar "SELECT count(*) FROM audit_events WHERE idempotency_key = '$run_due_key' AND action IN ('change_request.scheduler_run_started','change_request.scheduler_run_completed') AND result = 'success';" 2 "enabled run-due outer audits"
scan_manager_logs phase-enabled

SOURCE_FINGERPRINT_AFTER="$(PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/incremental_worktree_fingerprint.py --root .)"
[ "$SOURCE_FINGERPRINT_AFTER" = "$SOURCE_FINGERPRINT_BEFORE" ] || fail "source fingerprint changed during Ops proof"
[ "$(git rev-parse HEAD)" = "$HEAD_FULL" ] || fail "Git HEAD changed during Ops proof"

cleanup_resources || fail "isolated Compose project cleanup failed"
RUN_COMPLETED_AT="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
RUN_COMPLETED_EPOCH="$(date +%s)"
RUN_DURATION_SECONDS="$((RUN_COMPLETED_EPOCH - RUN_EPOCH))"
write_evidence "$migration_count" "$RUN_COMPLETED_AT" "$RUN_DURATION_SECONDS"
evidence_sha256="$(shasum -a 256 "$EVIDENCE_PATH" | awk '{print $1}')"
info "PASS schedule_unschedule=1 early_execute_denied=1 due_direct_execute=1 disabled_run_due=1 restart_persistence=1 enabled_run_due=1 migrations=$migration_count"
info "source_fingerprint=$SOURCE_FINGERPRINT_BEFORE"
info "manager_image=$MANAGER_IMAGE_ID"
info "postgres_image=$POSTGRES_IMAGE_ID"
info "ops_client_image=$QUALITY_IMAGE_ID"
info "retained_evidence=$EVIDENCE_PATH"
info "retained_evidence_sha256=$evidence_sha256"
info "cleanup=zero_containers_zero_volumes_zero_networks"
