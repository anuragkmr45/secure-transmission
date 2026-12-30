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
RUN_ID="t0370-${HEAD_SHORT}-${RUN_EPOCH}-$$"
PROJECT_NAME="hexdns_t0370_${HEAD_SHORT}_${RUN_EPOCH}_$$"
FRONTEND_NETWORK="${PROJECT_NAME}_frontend"
WORK_ROOT=".hexdns-airgap-work/workflow-schedule-qa-evidence"
TEMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/hexdns-t0370-qa.XXXXXX")"
OVERRIDE_FILE="$TEMP_ROOT/compose.override.yml"
SECRET_PATTERNS_FILE="$TEMP_ROOT/secret-patterns"
SESSION_AUTH_FILE="$TEMP_ROOT/session.token"
REQUESTER_AUTH_FILE="$TEMP_ROOT/requester.token"
OPERATOR_AUTH_FILE="$TEMP_ROOT/operator.token"
FORBIDDEN_AUTH_FILE="$TEMP_ROOT/forbidden.token"
INVALID_AUTH_FILE="$TEMP_ROOT/invalid.token"
OVERSIZE_BODY_FILE="$TEMP_ROOT/oversize-schedule.json"
MANAGER_LOG_FILE="$TEMP_ROOT/manager.log"
EVIDENCE_PATH="$WORK_ROOT/$RUN_ID.json"

MANAGER_IMAGE_ID=""
POSTGRES_IMAGE_ID=""
QUALITY_IMAGE_ID=""
SOURCE_FINGERPRINT_BEFORE=""
SOURCE_FINGERPRINT_AFTER=""
OVERRIDE_SHA256=""
SCHEDULER_ENABLED="false"
SCHEDULER_WORKER_ENABLED="false"
RESOURCES_STARTED=0
RESOURCES_CLEANED=0
HTTP_STATUS=""
HTTP_BODY=""
HTTP_TRANSPORT=""
REQUEST_COUNTER=0
CREATED_REQUEST_ID=""
UNSCHEDULE_REQUEST_ID=""
DIRECT_REQUEST_ID=""
INPUT_REQUEST_ID=""
FUTURE_REQUEST_ID=""
BATCH_REQUEST_ID=""
CAS_REQUEST_ID=""
EXECUTE_RACE_REQUEST_ID=""
IDEMPOTENCY_FIRST_REQUEST_ID=""
IDEMPOTENCY_SECOND_REQUEST_ID=""
AUTO_REQUEST_ID=""
LEASE_REQUEST_ID=""
UNSCHEDULE_TIME=""
DIRECT_TIME=""
FUTURE_TIME=""
BATCH_TIME=""
CAS_TIME=""
AUTO_TIME=""
LEASE_TIME=""
ROW_LOCK_APP=""
ROW_LOCK_PID=""
ROW_LOCK_LOG=""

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
  printf 'workflow-schedule-qa: ERROR: %s\n' "$*" >&2
  exit 1
}

info() {
  printf 'workflow-schedule-qa: %s\n' "$*"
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
  T0370_SCHEDULER_ENABLED="$SCHEDULER_ENABLED" \
  T0370_SCHEDULER_WORKER_ENABLED="$SCHEDULER_WORKER_ENABLED" \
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
  client_id="$(single_container_id qa-client)" || fail "QA client did not resolve to exactly one container"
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
    fail "Manager/QA-client isolation does not match the reviewed contract"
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
  if [ -n "$ROW_LOCK_PID" ]; then
    wait "$ROW_LOCK_PID" >/dev/null 2>&1 || true
    ROW_LOCK_PID=""
  fi
  rm -rf -- "$TEMP_ROOT" || cleanup_status=1
  if [ "$cleanup_status" -ne 0 ]; then
    printf 'workflow-schedule-qa: ERROR: exact QA cleanup could not be confirmed\n' >&2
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

json_error_property() {
  local property="$1"
  python3 -c 'import json,sys
try:
    errors=json.load(sys.stdin).get("errors") or []
    print(errors[0].get(sys.argv[1], "") if errors else "")
except Exception:
    print("")' "$property"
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

capture_http_request() {
  local output_file="$1"
  shift
  http_request_raw "$@"
  python3 - "$output_file" "$HTTP_TRANSPORT" "$HTTP_STATUS" "$HTTP_BODY" <<'PY'
import json
import os
import sys

path, transport, status, body = sys.argv[1:]
with open(path, "x", encoding="utf-8") as handle:
    json.dump({"transport": transport, "status": status, "body": body}, handle, separators=(",", ":"))
os.chmod(path, 0o600)
PY
}

load_http_capture() {
  local input_file="$1"
  HTTP_TRANSPORT="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="utf-8")).get("transport", ""))' "$input_file")"
  HTTP_STATUS="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="utf-8")).get("status", ""))' "$input_file")"
  HTTP_BODY="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="utf-8")).get("body", ""), end="")' "$input_file")"
}

expect_concurrent_cas_pair() {
  local first_file="$1"
  local second_file="$2"
  local success_state="$3"
  local conflict_code="$4"
  local conflict_message="$5"
  local label="$6"
  if ! python3 - "$first_file" "$second_file" "$success_state" "$conflict_code" "$conflict_message" <<'PY'
import json
import pathlib
import sys

first_path, second_path, success_state, conflict_code, conflict_message = sys.argv[1:]
responses=[]
for path in (first_path, second_path):
    outer=json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
    if outer.get("transport") != "ok":
        raise SystemExit(1)
    body=json.loads(outer.get("body") or "{}")
    responses.append((outer.get("status"), body))

success=[body for status, body in responses if status == "200"]
conflict=[body for status, body in responses if status == "409"]
if len(success) != 1 or len(conflict) != 1:
    raise SystemExit(1)
if (success[0].get("data") or {}).get("status") != success_state:
    raise SystemExit(1)
errors=conflict[0].get("errors") or []
if len(errors) != 1 or errors[0].get("code") != conflict_code:
    raise SystemExit(1)
if errors[0].get("message") != conflict_message:
    raise SystemExit(1)
PY
  then
    fail "$label did not produce exactly one HTTP 200 and one truthful HTTP 409"
  fi
}

expect_http() {
  local expected_status="$1"
  local expected_code="$2"
  local label="$3"
  local actual_code=""
  if [ -n "$expected_code" ]; then
    actual_code="$(printf '%s' "$HTTP_BODY" | json_error_property code)"
  fi
  if [ "$HTTP_STATUS" != "$expected_status" ] || { [ -n "$expected_code" ] && [ "$actual_code" != "$expected_code" ]; }; then
    fail "$label expected HTTP $expected_status ${expected_code:-success}, got HTTP $HTTP_STATUS ${actual_code:-without-error-code}"
  fi
}

expect_error_message() {
  local expected="$1"
  local label="$2"
  local actual
  actual="$(printf '%s' "$HTTP_BODY" | json_error_property message)"
  [ "$actual" = "$expected" ] || fail "$label returned error message '$actual', expected '$expected'"
}

expect_error_field() {
  local expected="$1"
  local label="$2"
  local actual
  actual="$(printf '%s' "$HTTP_BODY" | json_error_property field)"
  [ "$actual" = "$expected" ] || fail "$label returned error field '$actual', expected '$expected'"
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
    "$FRONTEND_NETWORK" "$RUN_ID" "$SCHEDULER_ENABLED" "$SCHEDULER_WORKER_ENABLED" "$1" <<'PY'
import os
import subprocess
import sys

(project, base_file, override_file, manager_image, postgres_image,
 quality_image, frontend_network, run_id, scheduler_enabled,
 scheduler_worker_enabled, sql) = sys.argv[1:]
environment = os.environ.copy()
environment.update({
    "HEXDNS_FRONTEND_MANAGER_IMAGE_ID": manager_image,
    "HEXDNS_FRONTEND_POSTGRES_IMAGE_ID": postgres_image,
    "HEXDNS_FRONTEND_QUALITY_IMAGE_ID": quality_image,
    "HEXDNS_FRONTEND_NETWORK": frontend_network,
    "HEXDNS_EVIDENCE_RUN_ID": run_id,
    "T0370_SCHEDULER_ENABLED": scheduler_enabled,
    "T0370_SCHEDULER_WORKER_ENABLED": scheduler_worker_enabled,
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
    print("workflow-schedule-qa: ERROR: bounded PostgreSQL operation timed out", file=sys.stderr)
    raise SystemExit(124)
if result.returncode:
    print("workflow-schedule-qa: ERROR: PostgreSQL operation failed", file=sys.stderr)
    sys.stderr.buffer.write(result.stderr)
    raise SystemExit(result.returncode)
sys.stdout.buffer.write(result.stdout)
PY
}

reapply_scheduler_migration() {
  compose exec -T -e PGCONNECT_TIMEOUT=5 -e PGOPTIONS=-c\ statement_timeout=15000 manager-db \
    psql -X -qAt -v ON_ERROR_STOP=1 -U hexdns -d hexdns_manager \
    <services/manager-api/migrations/022_durable_workflow_scheduler.sql \
    >/dev/null
}

start_change_request_row_lock() {
  local request_id="$1"
  local label="$2"
  local deadline lock_count
  [ -z "$ROW_LOCK_PID" ] || fail "row lock holder is already active"
  require_uuid "$request_id" "$label row-lock request"
  ROW_LOCK_APP="t0370-${label}-${RUN_EPOCH}-$$"
  ROW_LOCK_LOG="$TEMP_ROOT/row-lock-${label}.log"
  compose exec -T -e PGCONNECT_TIMEOUT=5 manager-db \
    psql -X -qAt -v ON_ERROR_STOP=1 -U hexdns -d hexdns_manager \
    -c "SET application_name = '$ROW_LOCK_APP'; BEGIN; SELECT id FROM change_requests WHERE id = '$request_id'::uuid FOR NO KEY UPDATE; SELECT pg_sleep(30); COMMIT;" \
    >"$ROW_LOCK_LOG" 2>&1 &
  ROW_LOCK_PID=$!
  deadline=$((SECONDS + 10))
  while [ "$SECONDS" -lt "$deadline" ]; do
    lock_count="$(db_sql "SELECT count(*) FROM pg_stat_activity WHERE application_name = '$ROW_LOCK_APP' AND state = 'active' AND wait_event = 'PgSleep';")"
    if [ "$lock_count" = 1 ]; then
      return 0
    fi
    if ! kill -0 "$ROW_LOCK_PID" 2>/dev/null; then
      fail "$label row-lock holder exited before acquiring the lock"
    fi
    sleep 0.1
  done
  fail "$label row-lock holder did not reach its bounded hold state"
}

wait_for_change_request_update_waiters() {
  local expected="$1"
  local label="$2"
  local deadline=$((SECONDS + 10)) count
  while [ "$SECONDS" -lt "$deadline" ]; do
    count="$(db_sql "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid() AND state = 'active' AND wait_event_type = 'Lock' AND query ILIKE '%UPDATE change_requests%';")"
    if [ "$count" -ge "$expected" ]; then
      return 0
    fi
    sleep 0.1
  done
  fail "$label did not place $expected Manager update request(s) behind the row lock"
}

wait_for_no_change_request_update_waiters() {
  local label="$1"
  local deadline=$((SECONDS + 10)) count
  while [ "$SECONDS" -lt "$deadline" ]; do
    count="$(db_sql "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid() AND state = 'active' AND wait_event_type = 'Lock' AND query ILIKE '%UPDATE change_requests%';")"
    if [ "$count" = 0 ]; then
      return 0
    fi
    sleep 0.1
  done
  fail "$label did not cancel every Manager change-request UPDATE waiter"
}

release_change_request_row_lock() {
  local label="$1"
  local backend_pid cancelled
  [ -n "$ROW_LOCK_PID" ] || fail "$label has no active row-lock holder"
  backend_pid="$(db_sql "SELECT pid FROM pg_stat_activity WHERE datname = current_database() AND usename = current_user AND backend_type = 'client backend' AND application_name = '$ROW_LOCK_APP' AND pid <> pg_backend_pid() ORDER BY pid;")"
  case "$backend_pid" in
    ''|*[!0-9]*) fail "$label did not resolve exactly one numeric row-lock backend PID" ;;
  esac
  cancelled="$(db_sql "WITH target AS MATERIALIZED (SELECT pid FROM pg_stat_activity WHERE pid = $backend_pid AND datname = current_database() AND usename = current_user AND backend_type = 'client backend' AND application_name = '$ROW_LOCK_APP' AND pid <> pg_backend_pid()) SELECT count(*) FROM target WHERE pg_cancel_backend(pid);")"
  [ "$cancelled" = 1 ] || fail "$label expected to cancel one row-lock holder, cancelled $cancelled"
  if wait "$ROW_LOCK_PID"; then
    fail "$label row-lock holder committed instead of being cancelled"
  fi
  ROW_LOCK_APP=""
  ROW_LOCK_PID=""
  ROW_LOCK_LOG=""
}

forget_change_request_row_lock_after_database_stop() {
  local label="$1"
  [ -n "$ROW_LOCK_PID" ] || fail "$label has no active row-lock holder"
  if wait "$ROW_LOCK_PID"; then
    fail "$label row-lock holder unexpectedly survived the database stop"
  fi
  ROW_LOCK_APP=""
  ROW_LOCK_PID=""
  ROW_LOCK_LOG=""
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

wait_for_scheduler_success() {
  local request_id="$1"
  local label="$2"
  local expected_attempts="${3:-1}"
  local deadline=$((SECONDS + 60)) state details
  while [ "$SECONDS" -lt "$deadline" ]; do
    state="$(db_sql "SELECT status || '|' ||
      COALESCE((SELECT status || ':' || attempt_count || ':' || (claim_token IS NULL)::text
        FROM workflow_schedule_jobs WHERE change_request_id = '$request_id'::uuid), '')
      FROM change_requests WHERE id = '$request_id'::uuid;")"
    if [ "$state" = "succeeded|completed:${expected_attempts}:true" ]; then
      return 0
    fi
    case "$state" in
      failed\|dead:* | ambiguous\|dead:*)
        break
        ;;
    esac
    sleep 0.2
  done
  details="$(db_sql "SELECT
      cr.status || '|' || j.status || ':' || j.attempt_count || ':' || (j.claim_token IS NULL)::text || '|' ||
      COALESCE(j.last_error_code, '') || '|' ||
      COALESCE((SELECT status FROM workflow_executions WHERE change_request_id = cr.id), '') || '|' ||
      COALESCE(cr.execution_result->>'message', '') || '|' ||
      COALESCE((SELECT status || ':' || COALESCE(error_code, '')
        FROM zone_provider_mutation_attempts WHERE zone_id = (
          SELECT (desired_state->0->>'zoneId')::uuid FROM workflow_execution_outbox
          WHERE change_request_id = cr.id
        ) ORDER BY created_at DESC LIMIT 1), '')
    FROM change_requests cr
    JOIN workflow_schedule_jobs j ON j.change_request_id = cr.id
    WHERE cr.id = '$request_id'::uuid;")"
  fail "$label did not reach durable scheduler success at attempt $expected_attempts; last state '$state'; diagnostics '$details'"
}

create_api_token_config() {
  local output_file="$1"
  local display_name="$2"
  local scopes_json="$3"
  local token
  REQUEST_COUNTER=$((REQUEST_COUNTER + 1))
  http_request "$SESSION_AUTH_FILE" POST /api/v1/auth/api-tokens \
    "qa-token-${RUN_EPOCH}-${REQUEST_COUNTER}" literal \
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
password = "T0370-" + secrets.token_urlsafe(24) + "-9!"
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
    "qa-reset-$username-${RUN_EPOCH}" file "$reset_file"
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
  body="{\"title\":\"T0370 create $zone_name\",\"description\":\"isolated scheduling endpoint QA\",\"reason\":\"schedule security and failure contract\",\"items\":[{\"operation\":\"create_zone\",\"zone\":{\"name\":\"$zone_name\",\"type\":\"primary\",\"defaultTtl\":300,\"owner\":\"t0370-qa\"}}]}"
  http_request "$REQUESTER_AUTH_FILE" POST /api/v1/change-requests \
    "qa-create-${RUN_EPOCH}-${REQUEST_COUNTER}" literal "$body"
  expect_http 201 "" "create $zone_name request"
  expect_data_status draft "create $zone_name request"
  request_id="$(printf '%s' "$HTTP_BODY" | json_data_field id)"
  require_uuid "$request_id" "create $zone_name request"
  http_request "$REQUESTER_AUTH_FILE" POST "/api/v1/change-requests/$request_id/submit" \
    "qa-submit-${RUN_EPOCH}-${REQUEST_COUNTER}" omitted
  expect_http 200 "" "submit $zone_name request"
  expect_data_status pending_approval "submit $zone_name request"
  http_request "$OPERATOR_AUTH_FILE" POST "/api/v1/change-requests/$request_id/approve" \
    "qa-approve-${RUN_EPOCH}-${REQUEST_COUNTER}" literal '{"note":"T0370 QA approval"}'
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

assert_request_state() {
  local request_id="$1"
  local expected_status="$2"
  local scheduled_present="$3"
  local execution_count="$4"
  local label="$5"
  assert_scalar "SELECT status || '|' || (scheduled_for IS NOT NULL)::text || '|' ||
      (SELECT count(*) FROM workflow_executions WHERE change_request_id = '$request_id'::uuid)
    FROM change_requests WHERE id = '$request_id'::uuid;" \
    "$expected_status|$scheduled_present|$execution_count" "$label"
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
      COALESCE((SELECT attempt::text || ':' || status || ':' || (finished_at IS NOT NULL)::text FROM workflow_execution_attempts WHERE change_request_id = '$request_id'::uuid), '') || '|' ||
      COALESCE((SELECT applied::text || ':' || COALESCE(execution_result->>'status','') FROM change_request_items WHERE change_request_id = '$request_id'::uuid), '') || '|' ||
      COALESCE((SELECT name || ':' || kind || ':' || status || ':' || default_ttl || ':' || COALESCE(owner_team,'') FROM zones WHERE name = '$canonical_zone'), '')
    FROM change_requests WHERE id = '$request_id'::uuid;" \
    "succeeded|true|1|execute:succeeded:mock|1:succeeded:true|true:applied|${canonical_zone}:primary:active:300:t0370-qa" "$label"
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

expect_scheduled_list() {
  local query="$1"
  local expected_ids="$2"
  local label="$3"
  local actual
  http_request "$OPERATOR_AUTH_FILE" GET "/api/v1/change-requests/scheduled$query" - omitted
  expect_http 200 "" "$label"
  actual="$(printf '%s' "$HTTP_BODY" | python3 -c 'import json,sys
data=json.load(sys.stdin).get("data") or []
print("|".join(sorted(item.get("id", "") for item in data if isinstance(item, dict))))')"
  [ "$actual" = "$expected_ids" ] || fail "$label expected IDs '$expected_ids', got '$actual'"
}

scan_manager_logs() {
  local phase="$1"
  local phase_file="$TEMP_ROOT/manager-$phase.log"
  compose logs --no-color manager-api >"$phase_file"
  if [ -s "$SECRET_PATTERNS_FILE" ] && grep -F -f "$SECRET_PATTERNS_FILE" "$phase_file" >/dev/null 2>&1; then
    fail "Manager $phase log contains a QA credential, bearer value, or body sentinel"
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
  [ ! -L "$WORK_ROOT" ] || fail "QA evidence directory must not be a symbolic link"
  [ ! -e "$EVIDENCE_PATH" ] || fail "QA evidence path already exists"
  python3 - "$output_tmp" "$RUN_ID" "$PROJECT_NAME" "$HEAD_FULL" \
    "$SOURCE_FINGERPRINT_BEFORE" "$MANAGER_IMAGE_ID" "$POSTGRES_IMAGE_ID" "$QUALITY_IMAGE_ID" \
    "$migration_count" "$UNSCHEDULE_REQUEST_ID" "$DIRECT_REQUEST_ID" "$INPUT_REQUEST_ID" \
    "$FUTURE_REQUEST_ID" "$BATCH_REQUEST_ID" "$CAS_REQUEST_ID" "$EXECUTE_RACE_REQUEST_ID" \
    "$IDEMPOTENCY_FIRST_REQUEST_ID" "$IDEMPOTENCY_SECOND_REQUEST_ID" "$AUTO_REQUEST_ID" "$LEASE_REQUEST_ID" \
    "$RECOVERY_PENDING_REQUEST_ID" "$RECOVERY_AMBIGUOUS_REQUEST_ID" \
    "$UNSCHEDULE_TIME" "$DIRECT_TIME" "$FUTURE_TIME" "$BATCH_TIME" "$CAS_TIME" "$AUTO_TIME" "$LEASE_TIME" \
    "$RUN_STARTED_AT" "$completed_at" "$duration_seconds" \
    "$BRANCH_NAME" "$DIRTY_STATE" "$WORKTREE_STATUS_SHA256" "$BASE_COMPOSE_FILE" \
    "$OVERRIDE_SHA256" "$EVIDENCE_PATH" <<'PY'
import json
import os
import sys

(path, run_id, project, head, fingerprint, manager_image, postgres_image,
 quality_image, migration_count, unschedule_id, direct_id, input_id, future_id,
 batch_id, cas_id, execute_race_id, idempotency_first_id, idempotency_second_id,
 auto_id, lease_id, recovery_pending_id, recovery_ambiguous_id,
 unschedule_time, direct_time, future_time, batch_time, cas_time,
 auto_time, lease_time, started_at,
 completed_at, duration_seconds, branch, dirty_state, worktree_status_sha256,
 base_compose_file, override_sha256, evidence_path) = sys.argv[1:]

payload = {
    "schema": "hexdns.workflow-schedule-qa/v2",
    "tasks": ["HDNS-T0370", "HDNS-B0011", "HDNS-B0015"],
    "runId": run_id,
    "command": "make lab-workflow-schedule-qa",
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
        "project": project,
        "networks": [f"{project}_backend", f"{project}_frontend"],
        "volumes": [f"{project}_manager-data"],
        "pullPolicy": "never",
    },
    "featureFlags": {
        "workflowDnsExecution": True,
        "workflowSchedulerPhases": [False, True],
        "durableWorkflowSchedulerWorkerPhases": [False, True],
        "autoApproveLowRisk": False,
        "requiredApprovalsMedium": 1,
        "blockStaleDiffExecution": True,
    },
    "serviceReadiness": {
        "freshDatabase": "healthy",
        "freshMigration": "exited_zero",
        "managerDisabledPhase": "healthy",
        "qaClientDisabledPhase": "running_and_exec_verified",
        "managerEnabledRestartPhase": "healthy",
        "qaClientEnabledRestartPhase": "running_and_exec_verified",
        "managerDurableWorkerRestartPhase": "healthy",
        "qaClientDurableWorkerRestartPhase": "running_and_exec_verified",
    },
    "testTotals": {"passed": 61, "failed": 0},
    "scenarioCounts": {
        "positiveEndpointMutationsAndDenials": 8,
        "strictScheduleBodyNegatives": 5,
        "bodylessByteNegatives": 3,
        "authenticationRbacIdempotencyPrecedence": 16,
        "strictDueQueryCases": 10,
        "truthfulStateConflicts": 2,
        "disabledScheduler": 1,
        "postgresScheduleUnscheduleCasResponses": 4,
        "authenticatedBlockedMutationTimeout": 1,
        "inFlightPostgresFailureAndRecovery": 2,
        "postgresExecutionStartCasResponses": 2,
        "postgresGlobalExecutionKeyResponses": 2,
        "durableAutomaticScheduler": 1,
        "durableExpiredLeaseRecovery": 1,
        "workflowOutboxStartupRecovery": 2,
        "scheduledRequestMigrationBackfill": 1,
    },
    "requests": {
        "scheduleThenUnschedule": {"id": unschedule_id, "scheduledFor": unschedule_time},
        "dueDirectExecute": {"id": direct_id, "scheduledFor": direct_time},
        "strictInputFixture": {"id": input_id},
        "futureScheduled": {"id": future_id, "scheduledFor": future_time},
        "dueBatchExecute": {"id": batch_id, "scheduledFor": batch_time},
        "postgresCasRace": {"id": cas_id, "scheduledFor": cas_time, "scheduleOutcome": "one_200_one_409", "unscheduleOutcome": "one_200_one_409"},
        "postgresExecutionStartCas": {"id": execute_race_id, "outcome": "one_200_one_409", "idempotencyKeys": "distinct"},
        "postgresGlobalExecutionKey": {"firstId": idempotency_first_id, "secondId": idempotency_second_id, "outcome": "first_200_second_409_no_replay"},
        "durableAutomaticScheduler": {"id": auto_id, "scheduledFor": auto_time, "outcome": "completed_once_without_run_due"},
        "durableExpiredLeaseRecovery": {"id": lease_id, "scheduledFor": lease_time, "outcome": "valid_claim_preserved_then_expired_claim_recovered_and_completed_on_attempt_2"},
        "workflowOutboxStartupRecovery": {
            "pendingId": recovery_pending_id,
            "ambiguousId": recovery_ambiguous_id,
            "outcome": "stale_pending_failed_without_dispatch_and_stale_dispatching_marked_ambiguous_without_replay",
        },
    },
    "storeFailureInjection": {
        "runtimeStatus": "exercised_in_isolated_postgres",
        "scenarios": [
            "authenticated schedule blocked behind a proved row lock then cancelled by client timeout",
            "authenticated schedule blocked behind a proved row lock then failed by isolated database stop",
            "database restart and exact non-mutation recovery",
        ],
        "complementaryGoTestsPresent": [
            "services/manager-api/internal/api/workflow_schedule_security_test.go: TestWorkflowScheduleStoreFailuresAreRedactedAndNonMutating",
            "services/manager-api/internal/api/workflow_schedule_security_test.go: TestWorkflowScheduleRunDueReturnsPerRequestPartialResults",
            "services/manager-api/internal/api/workflow_schedule_security_test.go: TestWorkflowScheduleRunDueRevalidatesSnapshotBeforeExecution",
            "services/manager-api/internal/api/workflow_schedule_security_test.go: TestWorkflowScheduleRunDueAtomicallyGuardsExecutionStart",
            "services/manager-api/internal/api/workflow_schedule_security_test.go: TestWorkflowScheduleDirectExecuteAtomicallyGuardsApprovedState",
            "services/manager-api/internal/api/workflow_scheduler_test.go: TestDurableWorkflowSchedulerExecutesDueJobWithoutManualRunDue",
            "services/manager-api/internal/api/workflow_scheduler_test.go: TestWorkflowSchedulerClaimLeaseExpiryPreservesStableExecutionIdentity",
            "services/manager-api/internal/api/workflow_scheduler_test.go: TestWorkflowSchedulerRecoveryDoesNotReplayAmbiguousExecution",
        ],
    },
    "head": head,
    "sourceFingerprint": fingerprint,
    "managerImageId": manager_image,
    "postgresImageId": postgres_image,
    "qaClientImageId": quality_image,
    "httpBoundary": "non-root read-only QA client on internal-only Compose networks; Manager has no host-published port",
    "migrationCount": int(migration_count),
    "provider": "mock",
    "dnsPublicationClaim": False,
    "managerLogGeneratedCredentialAndBodySentinelScan": "pass",
    "sourceUnchanged": True,
    "cleanup": {"containers": 0, "volumes": 0, "networks": 0},
    "retainedEvidencePath": evidence_path,
    "limitations": [
        "mock provider is process-local and exposes no DNS listener",
        "no PowerDNS, dnsdist, Unbound, DNS publication, Agent, production, release, RC, or GA claim",
        "manual run-due remains supported; the separately gated durable worker has PostgreSQL claims, leases, ordering, bounded retry, dead-letter state and restart recovery",
        "crash after execution start is never blindly replayed and requires reconciliation when the terminal outcome is not recorded",
        "schedule, unschedule, execute, and run-due do not provide retained idempotent response replay",
        "workflow execution keys are globally unique rather than principal- or route-scoped",
        "clean-target linux/arm64 qualification HDNS-T0398 remains deferred until matching hardware is available",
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
require_tool sort
require_tool paste

forbidden_ambient COMPOSE_PROJECT_NAME
forbidden_ambient HEXDNS_FRONTEND_MANAGER_IMAGE_ID
forbidden_ambient HEXDNS_FRONTEND_POSTGRES_IMAGE_ID
forbidden_ambient HEXDNS_FRONTEND_QUALITY_IMAGE_ID
forbidden_ambient HEXDNS_FRONTEND_NETWORK
forbidden_ambient HEXDNS_EVIDENCE_RUN_ID
forbidden_ambient T0370_SCHEDULER_ENABLED
forbidden_ambient T0370_SCHEDULER_WORKER_ENABLED

: >"$SECRET_PATTERNS_FILE"
: >"$MANAGER_LOG_FILE"
body_sentinel="t0370-private-body-sentinel-${RUN_EPOCH}-$$"
printf '%s\n' 'hexdns-frontend-quality-only' "$body_sentinel" >>"$SECRET_PATTERNS_FILE"
python3 - "$OVERSIZE_BODY_FILE" "$body_sentinel" <<'PY'
import os
import sys

path, sentinel = sys.argv[1:]
body = '{"scheduledFor":"' + (sentinel * 1200) + '"}'
if len(body.encode("utf-8")) <= 32 * 1024:
    raise SystemExit("oversized QA body generation failed")
with open(path, "x", encoding="utf-8") as handle:
    handle.write(body)
os.chmod(path, 0o600)
PY
unset body_sentinel

printf '%s\n' \
  'services:' \
  '  manager-api:' \
  '    environment:' \
  '      HEXDNS_DNS_PROVIDER: mock' \
  '      HEXDNS_ENABLE_WORKFLOW_DNS_EXECUTION: "true"' \
  '      HEXDNS_ENABLE_WORKFLOW_SCHEDULER: ${T0370_SCHEDULER_ENABLED:?explicit scheduler phase is required}' \
  '      HEXDNS_ENABLE_WORKFLOW_SCHEDULER_WORKER: ${T0370_SCHEDULER_WORKER_ENABLED:?explicit scheduler worker phase is required}' \
  '      HEXDNS_WORKFLOW_SCHEDULER_POLL_INTERVAL_MS: "250"' \
  '      HEXDNS_WORKFLOW_SCHEDULER_CLAIM_TTL_SECONDS: "10"' \
  '      HEXDNS_WORKFLOW_SCHEDULER_BATCH_SIZE: "2"' \
  '      HEXDNS_WORKFLOW_SCHEDULER_RETRY_BASE_SECONDS: "1"' \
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

admin_username="t0370-admin-$RUN_EPOCH"
bootstrap_file="$TEMP_ROOT/bootstrap.json"
login_file="$TEMP_ROOT/login.json"
python3 - "$bootstrap_file" "$login_file" "$SECRET_PATTERNS_FILE" "$admin_username" <<'PY'
import json
import os
import secrets
import sys

bootstrap_path, login_path, patterns_path, username = sys.argv[1:]
password = "T0370-" + secrets.token_urlsafe(24) + "-9!"
with open(bootstrap_path, "x", encoding="utf-8") as handle:
    json.dump({"username": username, "password": password, "displayName": "T0370 QA Admin"}, handle)
with open(login_path, "x", encoding="utf-8") as handle:
    json.dump({"username": username, "password": password}, handle)
with open(patterns_path, "a", encoding="utf-8") as handle:
    handle.write(password + "\n")
os.chmod(bootstrap_path, 0o600)
os.chmod(login_path, 0o600)
PY

http_request - POST /api/v1/auth/bootstrap "qa-bootstrap-${RUN_EPOCH}" file "$bootstrap_file"
expect_http 201 "" "fresh bootstrap"
http_request - POST /api/v1/auth/login - file "$login_file"
expect_http 200 "" "fresh login"
session_token="$(printf '%s' "$HTTP_BODY" | json_data_field token)"
[ -n "$session_token" ] || fail "login returned no session token"
write_auth_config "$SESSION_AUTH_FILE" "$session_token"
unset session_token

create_human_session_config "$REQUESTER_AUTH_FILE" "t0370-requester-$RUN_EPOCH" "T0370 QA Requester"
create_api_token_config "$FORBIDDEN_AUTH_FILE" "T0370 read-only forbidden" '["requests:read"]'
write_auth_config "$INVALID_AUTH_FILE" "hexdns_tok_invalid_t0370_bearer_${RUN_EPOCH}"
create_human_session_config "$OPERATOR_AUTH_FILE" "t0370-operator-$RUN_EPOCH" "T0370 QA Operator"

zone_a="qa-unschedule-${RUN_EPOCH}-$$.internal"
zone_b="qa-direct-${RUN_EPOCH}-$$.internal"
zone_c="qa-input-${RUN_EPOCH}-$$.internal"
zone_d="qa-future-${RUN_EPOCH}-$$.internal"
zone_e="qa-batch-${RUN_EPOCH}-$$.internal"
zone_f="qa-cas-${RUN_EPOCH}-$$.internal"
zone_g="qa-execute-race-${RUN_EPOCH}-$$.internal"
zone_h="qa-idempotency-first-${RUN_EPOCH}-$$.internal"
zone_i="qa-idempotency-second-${RUN_EPOCH}-$$.internal"
zone_j="qa-auto-scheduler-${RUN_EPOCH}-$$.internal"
zone_k="qa-lease-recovery-${RUN_EPOCH}-$$.internal"

info "proving positive schedule and unschedule"
create_approved_request "$zone_a"
UNSCHEDULE_REQUEST_ID="$CREATED_REQUEST_ID"
UNSCHEDULE_TIME="$(future_timestamp 180)"
schedule_request "$UNSCHEDULE_REQUEST_ID" "$UNSCHEDULE_TIME" "qa-schedule-a-${RUN_EPOCH}"
assert_request_state "$UNSCHEDULE_REQUEST_ID" scheduled true 0 "schedule A state"
http_request "$OPERATOR_AUTH_FILE" POST "/api/v1/change-requests/$UNSCHEDULE_REQUEST_ID/unschedule" \
  "qa-unschedule-a-${RUN_EPOCH}" omitted
expect_http 200 "" "unschedule request A"
expect_data_status approved "unschedule request A"
assert_request_state "$UNSCHEDULE_REQUEST_ID" approved false 0 "unschedule A state"

info "proving early denial and due manual execution"
create_approved_request "$zone_b"
DIRECT_REQUEST_ID="$CREATED_REQUEST_ID"
DIRECT_TIME="$(future_timestamp 30)"
schedule_request "$DIRECT_REQUEST_ID" "$DIRECT_TIME" "qa-schedule-b-${RUN_EPOCH}"
assert_scalar "SELECT (scheduled_for - clock_timestamp() > interval '20 seconds')::text FROM change_requests WHERE id = '$DIRECT_REQUEST_ID'::uuid;" true "early execute timing margin"
http_request "$OPERATOR_AUTH_FILE" POST "/api/v1/change-requests/$DIRECT_REQUEST_ID/execute" \
  "qa-early-execute-b-${RUN_EPOCH}" omitted
expect_http 409 SCHEDULE_NOT_DUE "early execute B"
expect_error_message "scheduled request is not due" "early execute B"
assert_request_state "$DIRECT_REQUEST_ID" scheduled true 0 "early execute B immutability"
wait_until_due "$DIRECT_REQUEST_ID" "request B"
http_request "$OPERATOR_AUTH_FILE" POST "/api/v1/change-requests/$DIRECT_REQUEST_ID/execute" \
  "qa-due-execute-b-${RUN_EPOCH}" omitted
expect_http 200 "" "due direct execute B"
expect_data_status succeeded "due direct execute B"
assert_execution_success "$DIRECT_REQUEST_ID" "$zone_b" "due direct execute B"
assert_provider_zone_count "${zone_b}." 1 "due direct execute B provider projection"

info "proving strict schedule body decoding without state or audit mutation"
create_approved_request "$zone_c"
INPUT_REQUEST_ID="$CREATED_REQUEST_ID"
strict_time="$(future_timestamp 300)"
schedule_path="/api/v1/change-requests/$INPUT_REQUEST_ID/schedule"
http_request "$OPERATOR_AUTH_FILE" POST "$schedule_path" "qa-malformed-${RUN_EPOCH}" literal '{"scheduledFor":'
expect_http 400 INVALID_JSON "malformed schedule body"
expect_error_message "request body must be valid JSON" "malformed schedule body"
http_request "$OPERATOR_AUTH_FILE" POST "$schedule_path" "qa-trailing-${RUN_EPOCH}" literal "{\"scheduledFor\":\"$strict_time\"}{}"
expect_http 400 INVALID_JSON "trailing schedule body"
expect_error_message "request body must be valid JSON" "trailing schedule body"
http_request "$OPERATOR_AUTH_FILE" POST "$schedule_path" "qa-duplicate-${RUN_EPOCH}" literal "{\"scheduledFor\":\"$strict_time\",\"scheduledFor\":\"$strict_time\"}"
expect_http 400 INVALID_JSON "duplicate scheduledFor"
expect_error_message "request body must be valid JSON" "duplicate scheduledFor"
http_request "$OPERATOR_AUTH_FILE" POST "$schedule_path" "qa-null-${RUN_EPOCH}" literal 'null'
expect_http 400 INVALID_JSON "null schedule body"
expect_error_message "request body must be valid JSON" "null schedule body"
http_request "$OPERATOR_AUTH_FILE" POST "$schedule_path" "qa-oversize-${RUN_EPOCH}" file "$OVERSIZE_BODY_FILE"
expect_http 413 REQUEST_BODY_TOO_LARGE "oversized schedule body"
expect_error_message "request body exceeds the maximum size" "oversized schedule body"
assert_request_state "$INPUT_REQUEST_ID" approved false 0 "strict body input immutability"
assert_scalar "SELECT count(*) FROM audit_events WHERE object_id = '$INPUT_REQUEST_ID' AND action = 'change_request.schedule_created';" 0 "strict body schedule audit exclusion"

info "proving authentication, RBAC, and idempotency-key precedence for all four mutations"
auth_denied_before="$(db_sql "SELECT count(*) FROM audit_events WHERE event_type = 'manager_api.auth' AND result = 'denied' AND action IN ('authn.missing','authn.invalid','authz.denied');")"
for endpoint in schedule unschedule execute run-due; do
  endpoint_path="/api/v1/change-requests/$INPUT_REQUEST_ID/$endpoint"
  if [ "$endpoint" = run-due ]; then
    endpoint_path="/api/v1/change-requests/run-due"
  fi
  http_request - POST "$endpoint_path" "qa-precedence-missing-${endpoint}-${RUN_EPOCH}" file "$OVERSIZE_BODY_FILE"
  expect_http 401 UNAUTHENTICATED "$endpoint missing bearer precedence"
  expect_error_message "missing bearer token" "$endpoint missing bearer precedence"
  http_request "$INVALID_AUTH_FILE" POST "$endpoint_path" "qa-precedence-invalid-${endpoint}-${RUN_EPOCH}" file "$OVERSIZE_BODY_FILE"
  expect_http 401 UNAUTHENTICATED "$endpoint invalid bearer precedence"
  expect_error_message "invalid bearer token" "$endpoint invalid bearer precedence"
  http_request "$FORBIDDEN_AUTH_FILE" POST "$endpoint_path" "qa-precedence-forbidden-${endpoint}-${RUN_EPOCH}" file "$OVERSIZE_BODY_FILE"
  expect_http 403 FORBIDDEN "$endpoint RBAC precedence"
  expect_error_message "actor is not authorized" "$endpoint RBAC precedence"
  http_request "$OPERATOR_AUTH_FILE" POST "$endpoint_path" - file "$OVERSIZE_BODY_FILE"
  expect_http 400 IDEMPOTENCY_KEY_REQUIRED "$endpoint idempotency precedence"
  expect_error_message "mutation requests require an Idempotency-Key header containing 8 to 512 characters without surrounding whitespace or control characters" "$endpoint idempotency precedence"
  expect_error_field Idempotency-Key "$endpoint idempotency precedence"
done
assert_scalar "SELECT count(*) - $auth_denied_before FROM audit_events WHERE event_type = 'manager_api.auth' AND result = 'denied' AND action IN ('authn.missing','authn.invalid','authz.denied');" 12 "authentication and authorization denial audit total"
assert_request_state "$INPUT_REQUEST_ID" approved false 0 "precedence immutability"

info "proving every bodyless scheduling mutation rejects any supplied byte"
http_request "$OPERATOR_AUTH_FILE" POST "/api/v1/change-requests/$INPUT_REQUEST_ID/unschedule" \
  "qa-body-unschedule-${RUN_EPOCH}" literal ' '
expect_http 400 REQUEST_BODY_NOT_ALLOWED "unschedule supplied byte"
expect_error_message "request body is not allowed for this operation" "unschedule supplied byte"
http_request "$OPERATOR_AUTH_FILE" POST "/api/v1/change-requests/$INPUT_REQUEST_ID/execute" \
  "qa-body-execute-${RUN_EPOCH}" literal '{}'
expect_http 400 REQUEST_BODY_NOT_ALLOWED "execute supplied bytes"
expect_error_message "request body is not allowed for this operation" "execute supplied bytes"
http_request "$OPERATOR_AUTH_FILE" POST /api/v1/change-requests/run-due \
  "qa-body-run-due-${RUN_EPOCH}" literal 'null'
expect_http 400 REQUEST_BODY_NOT_ALLOWED "run-due supplied bytes"
expect_error_message "request body is not allowed for this operation" "run-due supplied bytes"
assert_request_state "$INPUT_REQUEST_ID" approved false 0 "bodyless-byte immutability"

info "proving authenticated schedule timeout cancels a blocked PostgreSQL mutation"
timeout_schedule_file="$TEMP_ROOT/timeout-schedule.json"
timeout_schedule_time="$(future_timestamp 300)"
start_change_request_row_lock "$INPUT_REQUEST_ID" timeout-schedule
capture_http_request "$timeout_schedule_file" "$OPERATOR_AUTH_FILE" POST \
  "/api/v1/change-requests/$INPUT_REQUEST_ID/schedule" "qa-timeout-schedule-${RUN_EPOCH}" \
  literal "{\"scheduledFor\":\"$timeout_schedule_time\"}" 5000 &
timeout_schedule_pid=$!
wait_for_change_request_update_waiters 1 "schedule timeout"
wait "$timeout_schedule_pid"
load_http_capture "$timeout_schedule_file"
[ "$HTTP_TRANSPORT" = timeout ] || fail "blocked schedule expected client timeout, got transport '$HTTP_TRANSPORT' HTTP '$HTTP_STATUS'"
wait_for_no_change_request_update_waiters "schedule timeout"
release_change_request_row_lock "schedule timeout"
sleep 1
assert_request_state "$INPUT_REQUEST_ID" approved false 0 "timed-out schedule immutability"
assert_scalar "SELECT count(*) FROM audit_events WHERE object_id = '$INPUT_REQUEST_ID' AND action = 'change_request.schedule_created';" 0 "timed-out schedule audit exclusion"

info "proving an authenticated in-flight PostgreSQL loss returns a redacted failure and recovers without mutation"
failed_schedule_file="$TEMP_ROOT/failed-schedule.json"
failed_schedule_time="$(future_timestamp 300)"
start_change_request_row_lock "$INPUT_REQUEST_ID" failed-schedule
capture_http_request "$failed_schedule_file" "$OPERATOR_AUTH_FILE" POST \
  "/api/v1/change-requests/$INPUT_REQUEST_ID/schedule" "qa-failed-schedule-${RUN_EPOCH}" \
  literal "{\"scheduledFor\":\"$failed_schedule_time\"}" 30000 &
failed_schedule_pid=$!
wait_for_change_request_update_waiters 1 "in-flight database-loss schedule"
compose stop manager-db
forget_change_request_row_lock_after_database_stop "in-flight database-loss schedule"
wait "$failed_schedule_pid"
load_http_capture "$failed_schedule_file"
[ "$HTTP_TRANSPORT" = ok ] || fail "database-loss schedule expected an HTTP response, got transport '$HTTP_TRANSPORT'"
expect_http 500 CHANGE_REQUEST_SCHEDULE_FAILED "in-flight database-loss schedule"
expect_error_message "could not schedule change request" "in-flight database-loss schedule"
if printf '%s' "$HTTP_BODY" | grep -F -f "$SECRET_PATTERNS_FILE" >/dev/null 2>&1; then
  fail "database-loss schedule response exposed a credential or body sentinel"
fi
compose start manager-db
compose up -d --wait --wait-timeout 120 --pull never manager-api qa-client
verify_runtime_isolation
http_request - GET /readyz - omitted
expect_http 200 "" "Manager readiness after database-loss recovery"
assert_request_state "$INPUT_REQUEST_ID" approved false 0 "database-loss schedule immutability"
assert_scalar "SELECT count(*) FROM audit_events WHERE object_id = '$INPUT_REQUEST_ID' AND action = 'change_request.schedule_created';" 0 "database-loss schedule audit exclusion"

info "proving truthful unschedule conflict"
http_request "$OPERATOR_AUTH_FILE" POST "/api/v1/change-requests/$INPUT_REQUEST_ID/unschedule" \
  "qa-conflict-unschedule-${RUN_EPOCH}" omitted
expect_http 409 INVALID_CHANGE_REQUEST_STATE "unschedule wrong-state conflict"
expect_error_message "change request must be Scheduled to unschedule" "unschedule wrong-state conflict"
assert_request_state "$INPUT_REQUEST_ID" approved false 0 "unschedule conflict immutability"

info "proving PostgreSQL status-predicate compare-and-set behavior with concurrent public requests"
create_approved_request "$zone_f"
CAS_REQUEST_ID="$CREATED_REQUEST_ID"
CAS_TIME="$(future_timestamp 180)"
cas_schedule_one="$TEMP_ROOT/cas-schedule-one.json"
cas_schedule_two="$TEMP_ROOT/cas-schedule-two.json"
start_change_request_row_lock "$CAS_REQUEST_ID" cas-schedule
capture_http_request "$cas_schedule_one" "$OPERATOR_AUTH_FILE" POST \
  "/api/v1/change-requests/$CAS_REQUEST_ID/schedule" "qa-cas-schedule-one-${RUN_EPOCH}" \
  literal "{\"scheduledFor\":\"$CAS_TIME\"}" &
cas_pid_one=$!
capture_http_request "$cas_schedule_two" "$OPERATOR_AUTH_FILE" POST \
  "/api/v1/change-requests/$CAS_REQUEST_ID/schedule" "qa-cas-schedule-two-${RUN_EPOCH}" \
  literal "{\"scheduledFor\":\"$CAS_TIME\"}" &
cas_pid_two=$!
wait_for_change_request_update_waiters 2 "concurrent schedule CAS"
release_change_request_row_lock "concurrent schedule CAS"
wait "$cas_pid_one"
wait "$cas_pid_two"
expect_concurrent_cas_pair "$cas_schedule_one" "$cas_schedule_two" scheduled \
  INVALID_CHANGE_REQUEST_STATE "change request must be Approved to schedule" "concurrent schedule CAS"
assert_request_state "$CAS_REQUEST_ID" scheduled true 0 "concurrent schedule final state"
assert_scalar "SELECT count(*) FROM audit_events WHERE object_id = '$CAS_REQUEST_ID' AND action = 'change_request.schedule_created' AND result = 'success';" 1 "concurrent schedule audit count"
assert_scalar "SELECT count(*) FROM change_request_events WHERE change_request_id = '$CAS_REQUEST_ID'::uuid AND action = 'change_request.schedule_created' AND result = 'success';" 1 "concurrent schedule workflow-event count"

cas_unschedule_one="$TEMP_ROOT/cas-unschedule-one.json"
cas_unschedule_two="$TEMP_ROOT/cas-unschedule-two.json"
start_change_request_row_lock "$CAS_REQUEST_ID" cas-unschedule
capture_http_request "$cas_unschedule_one" "$OPERATOR_AUTH_FILE" POST \
  "/api/v1/change-requests/$CAS_REQUEST_ID/unschedule" "qa-cas-unschedule-one-${RUN_EPOCH}" omitted &
cas_pid_one=$!
capture_http_request "$cas_unschedule_two" "$OPERATOR_AUTH_FILE" POST \
  "/api/v1/change-requests/$CAS_REQUEST_ID/unschedule" "qa-cas-unschedule-two-${RUN_EPOCH}" omitted &
cas_pid_two=$!
wait_for_change_request_update_waiters 2 "concurrent unschedule CAS"
release_change_request_row_lock "concurrent unschedule CAS"
wait "$cas_pid_one"
wait "$cas_pid_two"
expect_concurrent_cas_pair "$cas_unschedule_one" "$cas_unschedule_two" approved \
  INVALID_CHANGE_REQUEST_STATE "change request must be Scheduled to unschedule" "concurrent unschedule CAS"
assert_request_state "$CAS_REQUEST_ID" approved false 0 "concurrent unschedule final state"
assert_scalar "SELECT count(*) FROM audit_events WHERE object_id = '$CAS_REQUEST_ID' AND action = 'change_request.schedule_removed' AND result = 'success';" 1 "concurrent unschedule audit count"
assert_scalar "SELECT count(*) FROM change_request_events WHERE change_request_id = '$CAS_REQUEST_ID'::uuid AND action = 'change_request.schedule_removed' AND result = 'success';" 1 "concurrent unschedule workflow-event count"

info "proving PostgreSQL execution-start compare-and-set with two distinct idempotency keys"
create_approved_request "$zone_g"
EXECUTE_RACE_REQUEST_ID="$CREATED_REQUEST_ID"
execute_race_one="$TEMP_ROOT/execute-race-one.json"
execute_race_two="$TEMP_ROOT/execute-race-two.json"
start_change_request_row_lock "$EXECUTE_RACE_REQUEST_ID" execute-race
capture_http_request "$execute_race_one" "$OPERATOR_AUTH_FILE" POST \
  "/api/v1/change-requests/$EXECUTE_RACE_REQUEST_ID/execute" \
  "qa-execute-race-one-${RUN_EPOCH}" omitted "" 25000 &
execute_race_pid_one=$!
capture_http_request "$execute_race_two" "$OPERATOR_AUTH_FILE" POST \
  "/api/v1/change-requests/$EXECUTE_RACE_REQUEST_ID/execute" \
  "qa-execute-race-two-${RUN_EPOCH}" omitted "" 25000 &
execute_race_pid_two=$!
wait_for_change_request_update_waiters 2 "execution-start CAS"
release_change_request_row_lock "execution-start CAS"
wait "$execute_race_pid_one"
wait "$execute_race_pid_two"
expect_concurrent_cas_pair "$execute_race_one" "$execute_race_two" succeeded \
  CHANGE_REQUEST_EXECUTION_CONFLICT \
  "change request execution eligibility changed before execution could start" \
  "execution-start CAS"
assert_execution_success "$EXECUTE_RACE_REQUEST_ID" "$zone_g" "execution-start CAS winner"
assert_provider_zone_count "${zone_g}." 1 "execution-start CAS provider projection"
assert_scalar "SELECT
    (SELECT count(*) FROM workflow_executions WHERE change_request_id = '$EXECUTE_RACE_REQUEST_ID'::uuid) || '|' ||
    (SELECT count(*) FROM audit_events WHERE object_id = '$EXECUTE_RACE_REQUEST_ID' AND action = 'change_request.execution_started' AND result = 'success') || '|' ||
    (SELECT count(*) FROM audit_events WHERE object_id = '$EXECUTE_RACE_REQUEST_ID' AND action = 'change_request.execution_succeeded' AND result = 'success') || '|' ||
    (SELECT count(*) FROM audit_events WHERE object_id = '$EXECUTE_RACE_REQUEST_ID' AND action = 'change_request.execution_failed' AND result = 'denied' AND error_code = 'CHANGE_REQUEST_EXECUTION_CONFLICT');" \
  "1|1|1|1" "execution-start CAS transactional and audit totals"

info "proving PostgreSQL global execution-key collision is fail closed without retained replay"
create_approved_request "$zone_h"
IDEMPOTENCY_FIRST_REQUEST_ID="$CREATED_REQUEST_ID"
create_approved_request "$zone_i"
IDEMPOTENCY_SECOND_REQUEST_ID="$CREATED_REQUEST_ID"
shared_execute_key="qa-shared-execute-${RUN_EPOCH}"
http_request "$OPERATOR_AUTH_FILE" POST "/api/v1/change-requests/$IDEMPOTENCY_FIRST_REQUEST_ID/execute" \
  "$shared_execute_key" omitted
expect_http 200 "" "first global execution-key use"
expect_data_status succeeded "first global execution-key use"
assert_execution_success "$IDEMPOTENCY_FIRST_REQUEST_ID" "$zone_h" "first global execution-key use"
assert_provider_zone_count "${zone_h}." 1 "first global execution-key provider projection"
http_request "$OPERATOR_AUTH_FILE" POST "/api/v1/change-requests/$IDEMPOTENCY_SECOND_REQUEST_ID/execute" \
  "$shared_execute_key" omitted
expect_http 409 CHANGE_REQUEST_EXECUTION_IDEMPOTENCY_CONFLICT "global execution-key collision"
expect_error_message "Idempotency-Key was already used for a workflow execution" "global execution-key collision"
assert_request_state "$IDEMPOTENCY_SECOND_REQUEST_ID" approved false 0 "global execution-key collision immutability"
assert_provider_zone_count "${zone_i}." 0 "global execution-key collision provider exclusion"
assert_scalar "SELECT
    (SELECT count(*) FROM workflow_executions WHERE idempotency_key = '$shared_execute_key') || '|' ||
    (SELECT count(*) FROM audit_events WHERE object_id = '$IDEMPOTENCY_SECOND_REQUEST_ID' AND idempotency_key = '$shared_execute_key' AND action = 'change_request.execution_failed' AND result = 'denied' AND error_code = 'CHANGE_REQUEST_EXECUTION_IDEMPOTENCY_CONFLICT');" \
  "1|1" "global execution-key collision storage and audit totals"

info "preparing one future and one due scheduled request"
create_approved_request "$zone_d"
FUTURE_REQUEST_ID="$CREATED_REQUEST_ID"
FUTURE_TIME="$(future_timestamp 3600)"
schedule_request "$FUTURE_REQUEST_ID" "$FUTURE_TIME" "qa-schedule-future-${RUN_EPOCH}"
db_sql "DELETE FROM workflow_schedule_jobs WHERE change_request_id = '$FUTURE_REQUEST_ID'::uuid;" >/dev/null
assert_scalar "SELECT count(*) FROM workflow_schedule_jobs WHERE change_request_id = '$FUTURE_REQUEST_ID'::uuid;" 0 "pre-upgrade scheduled request without durable job"
reapply_scheduler_migration
assert_scalar "SELECT status || '|' || attempt_count || '|' || max_attempts || '|' || execution_key
  FROM workflow_schedule_jobs WHERE change_request_id = '$FUTURE_REQUEST_ID'::uuid;" \
  "queued|0|5|workflow-scheduler-$FUTURE_REQUEST_ID" "migration 022 scheduled-request backfill"
http_request "$OPERATOR_AUTH_FILE" POST "/api/v1/change-requests/$FUTURE_REQUEST_ID/schedule" \
  "qa-conflict-schedule-${RUN_EPOCH}" literal "{\"scheduledFor\":\"$(future_timestamp 300)\"}"
expect_http 409 INVALID_CHANGE_REQUEST_STATE "schedule wrong-state conflict"
expect_error_message "change request must be Approved to schedule" "schedule wrong-state conflict"
assert_request_state "$FUTURE_REQUEST_ID" scheduled true 0 "schedule conflict immutability"

create_approved_request "$zone_e"
BATCH_REQUEST_ID="$CREATED_REQUEST_ID"
BATCH_TIME="$(future_timestamp 30)"
schedule_request "$BATCH_REQUEST_ID" "$BATCH_TIME" "qa-schedule-batch-${RUN_EPOCH}"
wait_until_due "$BATCH_REQUEST_ID" "request E"
assert_request_state "$BATCH_REQUEST_ID" scheduled true 0 "due batch remains manual"

sorted_scheduled_ids="$(printf '%s\n%s\n' "$FUTURE_REQUEST_ID" "$BATCH_REQUEST_ID" | sort | paste -sd '|' -)"
expect_scheduled_list "" "$sorted_scheduled_ids" "scheduled list with omitted due"
expect_scheduled_list "?due=false" "$sorted_scheduled_ids" "scheduled list with due=false"
expect_scheduled_list "?due=true" "$BATCH_REQUEST_ID" "scheduled list with due=true"
for invalid_query in '?due=' '?due' '?due=True' '?due=1' '?due=%20true' '?due=true&due=false' '?due=true;other=x'; do
  http_request "$OPERATOR_AUTH_FILE" GET "/api/v1/change-requests/scheduled$invalid_query" - omitted
  expect_http 400 INVALID_QUERY_PARAMETER "strict due query $invalid_query"
  expect_error_field due "strict due query $invalid_query"
  if [ "$invalid_query" = '?due=true;other=x' ]; then
    expect_error_message "query parameters must be valid URL-encoded values" "strict due query $invalid_query"
  else
    expect_error_message "due must be supplied at most once as exactly true or false" "strict due query $invalid_query"
  fi
done

info "proving disabled scheduler rejects explicit run-due without executing"
http_request "$OPERATOR_AUTH_FILE" POST /api/v1/change-requests/run-due \
  "qa-run-due-disabled-${RUN_EPOCH}" omitted
expect_http 409 WORKFLOW_SCHEDULER_DISABLED "disabled run-due"
expect_error_message "workflow scheduler is disabled by configuration" "disabled run-due"
assert_request_state "$BATCH_REQUEST_ID" scheduled true 0 "disabled run-due immutability"
scan_manager_logs phase-disabled

info "restarting only Manager/client with scheduler enabled and proving explicit run-due"
SCHEDULER_ENABLED="true"
compose up -d --wait --wait-timeout 120 --pull never --force-recreate manager-api qa-client
verify_runtime_isolation
http_request - GET /readyz - omitted
expect_http 200 "" "Manager readiness after enabled restart"
assert_request_state "$BATCH_REQUEST_ID" scheduled true 0 "restart does not auto-execute due batch"
run_due_key="qa-run-due-enabled-${RUN_EPOCH}"
http_request "$OPERATOR_AUTH_FILE" POST /api/v1/change-requests/run-due "$run_due_key" omitted
expect_http 200 "" "enabled run-due"
run_due_result="$(printf '%s' "$HTTP_BODY" | python3 -c 'import json,sys
data=json.load(sys.stdin).get("data") or {}
results=data.get("results") or []
if data.get("count") != 1 or len(results) != 1:
    print("invalid")
else:
    item=results[0]
    print("{}|{}|{}".format(item.get("changeRequestId", ""), str(item.get("success")).lower(), item.get("statusCode", "")))')"
[ "$run_due_result" = "$BATCH_REQUEST_ID|true|200" ] || fail "enabled run-due returned '$run_due_result'"
assert_execution_success "$BATCH_REQUEST_ID" "$zone_e" "enabled run-due execution"
assert_provider_zone_count "${zone_e}." 1 "enabled run-due provider projection"
assert_request_state "$FUTURE_REQUEST_ID" scheduled true 0 "future request excluded from run-due"

assert_scalar "SELECT count(*) FROM audit_events WHERE action = 'change_request.schedule_created' AND result = 'success';" 5 "successful schedule audit total"
assert_scalar "SELECT count(*) FROM audit_events WHERE action = 'change_request.schedule_removed' AND result = 'success';" 2 "successful unschedule audit total"
assert_scalar "SELECT count(*) FROM audit_events WHERE action = 'change_request.execution_succeeded' AND result = 'success';" 4 "successful execution audit total"
assert_scalar "SELECT count(*) FROM audit_events WHERE action = 'change_request.scheduler_run_started' AND result = 'denied' AND error_code = 'WORKFLOW_SCHEDULER_DISABLED';" 1 "disabled scheduler audit total"
assert_scalar "SELECT count(*) FROM audit_events WHERE idempotency_key = '$run_due_key' AND action IN ('change_request.scheduler_run_started','change_request.scheduler_run_completed') AND result = 'success';" 2 "enabled scheduler outer audit total"
scan_manager_logs phase-enabled

info "proving durable background claim, automatic due execution, and retained completion"
create_approved_request "$zone_j"
AUTO_REQUEST_ID="$CREATED_REQUEST_ID"
AUTO_TIME="$(future_timestamp 5)"
schedule_request "$AUTO_REQUEST_ID" "$AUTO_TIME" "qa-schedule-auto-${RUN_EPOCH}"
assert_scalar "SELECT status || '|' || attempt_count || '|' || max_attempts || '|' ||
    (claim_token IS NULL)::text || '|' || execution_key
  FROM workflow_schedule_jobs WHERE change_request_id = '$AUTO_REQUEST_ID'::uuid;" \
  "queued|0|5|true|workflow-scheduler-$AUTO_REQUEST_ID" "durable scheduler queued job"
create_approved_request "$zone_k"
LEASE_REQUEST_ID="$CREATED_REQUEST_ID"
LEASE_TIME="$(future_timestamp 5)"
schedule_request "$LEASE_REQUEST_ID" "$LEASE_TIME" "qa-schedule-lease-${RUN_EPOCH}"
db_sql "UPDATE workflow_schedule_jobs
  SET status = 'claimed', claimed_by = 'simulated-live-worker', claim_token = gen_random_uuid(),
      claim_expires_at = clock_timestamp() + interval '60 seconds', attempt_count = 1,
      last_attempt_at = clock_timestamp()
  WHERE change_request_id = '$LEASE_REQUEST_ID'::uuid;" >/dev/null
SCHEDULER_WORKER_ENABLED="true"
compose up -d --wait --wait-timeout 120 --pull never --force-recreate manager-api qa-client
verify_runtime_isolation
http_request - GET /readyz - omitted
expect_http 200 "" "Manager readiness after durable worker restart"
wait_until_due "$LEASE_REQUEST_ID" "valid claimed request"
assert_scalar "SELECT cr.status || '|' || j.status || '|' || j.attempt_count || '|' ||
    (j.claim_token IS NOT NULL)::text
  FROM change_requests cr JOIN workflow_schedule_jobs j ON j.change_request_id = cr.id
  WHERE cr.id = '$LEASE_REQUEST_ID'::uuid;" \
  "scheduled|claimed|1|true" "unexpired scheduler claim preservation"
db_sql "UPDATE workflow_schedule_jobs SET claim_expires_at = clock_timestamp() - interval '1 second'
  WHERE change_request_id = '$LEASE_REQUEST_ID'::uuid AND status = 'claimed';" >/dev/null
wait_for_scheduler_success "$LEASE_REQUEST_ID" "expired scheduler claim recovery" 2
assert_execution_success "$LEASE_REQUEST_ID" "$zone_k" "expired scheduler claim recovery"
assert_provider_zone_count "${zone_k}." 1 "expired scheduler claim provider projection"
assert_scalar "SELECT count(*) FROM audit_events WHERE object_id = '$LEASE_REQUEST_ID' AND actor_type = 'system'
    AND action = 'change_request.scheduler_job_recovered' AND result = 'failure'
    AND error_code = 'SCHEDULER_CLAIM_EXPIRED';" 1 "expired scheduler claim recovery audit"
wait_for_scheduler_success "$AUTO_REQUEST_ID" "automatic scheduled request"
assert_execution_success "$AUTO_REQUEST_ID" "$zone_j" "automatic scheduler execution"
assert_provider_zone_count "${zone_j}." 1 "automatic scheduler provider projection"
assert_scalar "SELECT count(*) FROM audit_events WHERE object_id = '$AUTO_REQUEST_ID' AND actor_type = 'system' AND action = 'change_request.scheduler_job_claimed' AND result = 'success';" 1 "automatic scheduler claim audit"
assert_scalar "SELECT count(*) FROM audit_events WHERE object_id = '$AUTO_REQUEST_ID' AND actor_type = 'system' AND action = 'change_request.scheduler_job_completed' AND result = 'success';" 1 "automatic scheduler completion audit"
scan_manager_logs phase-worker

info "proving stale workflow outbox startup recovery without provider replay"
recovery_ids="$(db_sql "WITH pending_cr AS (
    INSERT INTO change_requests (
      status, risk_level, summary, planned_diff, request_number, title, execution_result
    ) VALUES (
      'executing', 'medium', 'T0370 stale pending dispatch', '{}'::jsonb,
      'qa-recovery-pending-$RUN_EPOCH', 'T0370 stale pending dispatch',
      jsonb_build_object('status','started','provider','mock','type','execute')
    ) RETURNING id
  ), pending_execution AS (
    INSERT INTO workflow_executions (change_request_id, provider, status, idempotency_key, result, execution_type, started_at)
    SELECT id, 'mock', 'started', 'qa-recovery-pending-$RUN_EPOCH',
      jsonb_build_object('status','started','provider','mock','type','execute'), 'execute',
      clock_timestamp() - interval '120 seconds' FROM pending_cr RETURNING id, change_request_id
  ), pending_outbox AS (
    INSERT INTO workflow_execution_outbox (
      workflow_execution_id, change_request_id, provider, status, idempotency_key, desired_state, created_at, updated_at
    ) SELECT id, change_request_id, 'mock', 'pending', 'qa-outbox-pending-$RUN_EPOCH', '[]'::jsonb,
      clock_timestamp() - interval '120 seconds', clock_timestamp() - interval '120 seconds'
    FROM pending_execution
  ), ambiguous_cr AS (
    INSERT INTO change_requests (
      status, risk_level, summary, planned_diff, request_number, title, execution_result
    ) VALUES (
      'executing', 'medium', 'T0370 stale provider dispatch', '{}'::jsonb,
      'qa-recovery-ambiguous-$RUN_EPOCH', 'T0370 stale provider dispatch',
      jsonb_build_object('status','started','provider','mock','type','execute')
    ) RETURNING id
  ), ambiguous_execution AS (
    INSERT INTO workflow_executions (change_request_id, provider, status, idempotency_key, result, execution_type, started_at)
    SELECT id, 'mock', 'started', 'qa-recovery-ambiguous-$RUN_EPOCH',
      jsonb_build_object('status','started','provider','mock','type','execute'), 'execute',
      clock_timestamp() - interval '120 seconds' FROM ambiguous_cr RETURNING id, change_request_id
  ), ambiguous_outbox AS (
    INSERT INTO workflow_execution_outbox (
      workflow_execution_id, change_request_id, provider, status, idempotency_key, desired_state,
      dispatch_started_at, created_at, updated_at
    ) SELECT id, change_request_id, 'mock', 'dispatching', 'qa-outbox-ambiguous-$RUN_EPOCH', '[]'::jsonb,
      clock_timestamp() - interval '120 seconds', clock_timestamp() - interval '120 seconds',
      clock_timestamp() - interval '120 seconds' FROM ambiguous_execution
    RETURNING id, workflow_execution_id, change_request_id, provider
  ), ambiguous_attempt AS (
    INSERT INTO workflow_execution_attempts (
      workflow_outbox_id, workflow_execution_id, change_request_id, provider, attempt, status,
      started_at
    ) SELECT id, workflow_execution_id, change_request_id, provider, 1, 'dispatching',
      clock_timestamp() - interval '120 seconds' FROM ambiguous_outbox
    RETURNING id
  ) SELECT pending_cr.id::text || '|' || ambiguous_cr.id::text
    FROM pending_cr CROSS JOIN ambiguous_cr CROSS JOIN ambiguous_attempt;")"
IFS='|' read -r RECOVERY_PENDING_REQUEST_ID RECOVERY_AMBIGUOUS_REQUEST_ID <<<"$recovery_ids"
require_uuid "$RECOVERY_PENDING_REQUEST_ID" "stale pending recovery fixture"
require_uuid "$RECOVERY_AMBIGUOUS_REQUEST_ID" "stale ambiguous recovery fixture"
compose up -d --wait --wait-timeout 120 --pull never --force-recreate manager-api qa-client
verify_runtime_isolation
http_request - GET /readyz - omitted
expect_http 200 "" "Manager readiness after workflow outbox recovery restart"
assert_scalar "SELECT cr.status || '|' || (cr.execution_result->>'status') || '|' || o.status || '|' ||
    o.last_error_code || '|' || we.status
  FROM change_requests cr
  JOIN workflow_execution_outbox o ON o.change_request_id = cr.id
  JOIN workflow_executions we ON we.id = o.workflow_execution_id
  WHERE cr.id = '$RECOVERY_PENDING_REQUEST_ID'::uuid;" \
  "failed|failed|failed|PROVIDER_DISPATCH_NOT_STARTED|failed" "stale pending workflow outbox recovery"
assert_scalar "SELECT count(*) FROM workflow_execution_attempts
  WHERE change_request_id = '$RECOVERY_PENDING_REQUEST_ID'::uuid;" \
  0 "stale pending recovery has no provider attempt"
assert_scalar "SELECT cr.status || '|' || (cr.execution_result->>'status') || '|' || o.status || '|' ||
    o.last_error_code || '|' || we.status
  FROM change_requests cr
  JOIN workflow_execution_outbox o ON o.change_request_id = cr.id
  JOIN workflow_executions we ON we.id = o.workflow_execution_id
  WHERE cr.id = '$RECOVERY_AMBIGUOUS_REQUEST_ID'::uuid;" \
  "failed|unknown|ambiguous|PROVIDER_OUTCOME_REQUIRES_RECONCILIATION|failed" "stale dispatching workflow outbox recovery"
assert_scalar "SELECT status || '|' || error_code || '|' || (finished_at IS NOT NULL)::text
  FROM workflow_execution_attempts
  WHERE change_request_id = '$RECOVERY_AMBIGUOUS_REQUEST_ID'::uuid AND attempt = 1;" \
  "ambiguous|PROVIDER_OUTCOME_REQUIRES_RECONCILIATION|true" "stale dispatch attempt recovery evidence"
assert_scalar "SELECT count(*) FROM audit_events
  WHERE object_id IN ('$RECOVERY_PENDING_REQUEST_ID', '$RECOVERY_AMBIGUOUS_REQUEST_ID')
    AND actor_type = 'system' AND action = 'change_request.execution_recovered' AND result = 'failure';" \
  2 "workflow outbox recovery audit total"
scan_manager_logs phase-outbox-recovery

SOURCE_FINGERPRINT_AFTER="$(PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/incremental_worktree_fingerprint.py --root .)"
[ "$SOURCE_FINGERPRINT_AFTER" = "$SOURCE_FINGERPRINT_BEFORE" ] || fail "source fingerprint changed during QA"
[ "$(git rev-parse HEAD)" = "$HEAD_FULL" ] || fail "Git HEAD changed during QA"

cleanup_resources || fail "isolated Compose project cleanup failed"
RUN_COMPLETED_AT="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
RUN_COMPLETED_EPOCH="$(date +%s)"
RUN_DURATION_SECONDS="$((RUN_COMPLETED_EPOCH - RUN_EPOCH))"
write_evidence "$migration_count" "$RUN_COMPLETED_AT" "$RUN_DURATION_SECONDS"
evidence_sha256="$(shasum -a 256 "$EVIDENCE_PATH" | awk '{print $1}')"
info "PASS total=61 positive_and_denial=8 strict_schedule_body=5 bodyless_bytes=3 precedence=16 due_query=10 truthful_conflicts=2 disabled_scheduler=1 postgres_schedule_unschedule_cas_responses=4 authenticated_timeout=1 in_flight_failure_recovery=2 execution_start_cas_responses=2 global_execution_key_responses=2 migration_backfill=1 durable_automatic_scheduler=1 expired_lease_recovery=1 workflow_outbox_startup_recovery=2 migrations=$migration_count"
info "store_timeout_failure=exercised_with_proved_row_lock_and_isolated_PostgreSQL_stop"
info "source_fingerprint=$SOURCE_FINGERPRINT_BEFORE"
info "manager_image=$MANAGER_IMAGE_ID"
info "postgres_image=$POSTGRES_IMAGE_ID"
info "qa_client_image=$QUALITY_IMAGE_ID"
info "retained_evidence=$EVIDENCE_PATH"
info "retained_evidence_sha256=$evidence_sha256"
info "cleanup=zero_containers_zero_volumes_zero_networks"
