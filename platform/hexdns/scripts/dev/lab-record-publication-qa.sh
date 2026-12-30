#!/usr/bin/env bash
set -euo pipefail

umask 077

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
cd "$REPO_ROOT"

BASE_COMPOSE_FILE="deploy/lab/docker-compose.frontend-quality.yml"
HEAD_FULL="$(git rev-parse HEAD)"
HEAD_SHORT="${HEAD_FULL:0:8}"
RUN_EPOCH="$(date +%s)"
RUN_ID="t0381-${HEAD_SHORT}-${RUN_EPOCH}-$$"
PROJECT_NAME="hexdns_t0381_${HEAD_SHORT}_${RUN_EPOCH}_$$"
FRONTEND_NETWORK="${PROJECT_NAME}_frontend"
WORK_ROOT=".hexdns-airgap-work/record-publication-qa-evidence"
TEMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/hexdns-t0381-qa.XXXXXX")"
OVERRIDE_FILE="$TEMP_ROOT/compose.override.yml"
MANAGER_LOG_FILE="$TEMP_ROOT/manager.log"
SECRET_PATTERNS_FILE="$TEMP_ROOT/secret-patterns"
SESSION_AUTH_FILE="$TEMP_ROOT/session.token"
WRITER_AUTH_FILE="$TEMP_ROOT/writer.token"
READER_AUTH_FILE="$TEMP_ROOT/reader.token"
EVIDENCE_PATH="$WORK_ROOT/$RUN_ID.json"

MANAGER_IMAGE_ID=""
POSTGRES_IMAGE_ID=""
QUALITY_IMAGE_ID=""
SOURCE_FINGERPRINT_BEFORE=""
SOURCE_FINGERPRINT_AFTER=""
ZONE_ID=""
POSITIVE_RECORD_ID=""
CONFLICT_RECORD_ID=""
HTTP_STATUS=""
HTTP_BODY=""
HTTP_TRANSPORT=""
LOCK_PID=""
RESOURCES_STARTED=0
RESOURCES_CLEANED=0

NODE_HTTP_CLIENT='const chunks = [];
for await (const chunk of process.stdin) chunks.push(chunk);
const input = JSON.parse(Buffer.concat(chunks).toString("utf8"));
const headers = {"Content-Type": "application/json"};
if (input.token) headers.Authorization = "Bearer " + input.token;
if (input.idempotencyKey) headers["Idempotency-Key"] = input.idempotencyKey;
const controller = new AbortController();
const timer = setTimeout(() => controller.abort(), input.timeoutMs);
try {
  const options = {method: input.method, headers, signal: controller.signal};
  if (input.body !== null) options.body = input.body;
  const response = await fetch("http://manager-api:8080" + input.path, options);
  const body = await response.text();
  process.stdout.write(JSON.stringify({transport: "ok", status: String(response.status), body}));
} catch (_error) {
  const transport = controller.signal.aborted ? "timeout" : "error";
  process.stdout.write(JSON.stringify({transport, status: "", body: ""}));
} finally {
  clearTimeout(timer);
}'

fail() {
  printf 'record-publication-qa: ERROR: %s\n' "$*" >&2
  exit 1
}

info() {
  printf 'record-publication-qa: %s\n' "$*"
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
    printf 'record-publication-qa: ERROR: exact QA cleanup could not be confirmed\n' >&2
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

assert_api_record() {
  local record_id="$1"
  local value="$2"
  local status="$3"
  if ! printf '%s' "$HTTP_BODY" | python3 -c 'import json,sys
record_id, value, status = sys.argv[1:]
records=json.load(sys.stdin).get("data") or []
matched=[r for r in records if r.get("id") == record_id]
if len(matched) != 1:
    raise SystemExit(1)
record=matched[0]
if record.get("value") != value or record.get("status") != status:
    raise SystemExit(1)' "$record_id" "$value" "$status"; then
    fail "record list read-back did not match $record_id"
  fi
}

assert_api_record_absent() {
  local record_id="$1"
  if ! printf '%s' "$HTTP_BODY" | python3 -c 'import json,sys
record_id = sys.argv[1]
records=json.load(sys.stdin).get("data") or []
if any(record.get("id") == record_id for record in records):
    raise SystemExit(1)' "$record_id"; then
    fail "disabled record $record_id remained in the active record list"
  fi
}

create_api_token_config() {
  local output_file="$1"
  local display_name="$2"
  local scopes_json="$3"
  local token
  http_request "$SESSION_AUTH_FILE" POST /api/v1/auth/api-tokens \
    "qa-token-${RUN_EPOCH}-$RANDOM" literal \
    "{\"displayName\":\"$display_name\",\"scopes\":$scopes_json}"
  expect_http 201 "" "create API token $display_name"
  token="$(printf '%s' "$HTTP_BODY" | json_data_field token)"
  [ -n "$token" ] || fail "create API token $display_name returned no token"
  write_auth_config "$output_file" "$token"
  unset token
}

wait_for_record_set_lock() {
  local attempt count
  for attempt in $(seq 1 50); do
    count="$(db_sql "SELECT count(*) FROM pg_locks l JOIN pg_class c ON c.oid = l.relation WHERE c.relname = 'record_sets' AND l.mode = 'AccessExclusiveLock' AND l.granted;")"
    if [ "$count" = "1" ]; then
      return 0
    fi
    sleep 0.1
  done
  fail "PostgreSQL timeout injection lock was not granted"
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
    "$migration_count" "$POSITIVE_RECORD_ID" "$CONFLICT_RECORD_ID" "$final_counts" "$denied_audit_count" <<'PY'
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
    positive_record_id,
    conflict_record_id,
    final_counts,
    denied_audit_count,
) = sys.argv[1:]

payload = {
    "schemaVersion": 1,
    "task": "HDNS-T0381",
    "runId": run_id,
    "composeProject": project,
    "head": head,
    "sourceFingerprint": fingerprint,
    "managerImageId": manager_image,
    "postgresImageId": postgres_image,
    "qaClientImageId": quality_image,
    "httpBoundary": "non-root read-only QA client on internal-only Compose networks; no host-published Manager port",
    "migrationCount": int(migration_count),
    "migration023Present": True,
    "records": {
        "positiveRecordId": positive_record_id,
        "conflictRecordId": conflict_record_id,
        "finalCounts": final_counts,
    },
    "scenarios": {
        "positiveCreateEditDisableAndReadback": 4,
        "malformed": {"count": 1, "stateUnchanged": True},
        "unauthenticatedAndForbidden": {
            "count": 2,
            "stateUnchanged": True,
            "deniedAuditEvents": int(denied_audit_count),
        },
        "conflict": {"count": 1, "singleValuePersisted": True},
        "preCommitTimeout": {"count": 1, "stateUnchanged": True, "mutationRetries": 0},
    },
    "controlPlaneOnly": {
        "changeRequests": 0,
        "configVersions": 0,
        "dnsApplySuccessAudits": 0,
        "providerPublicationClaimed": False,
    },
    "managerLogSecretScan": "pass",
    "sourceUnchanged": True,
    "cleanup": {"containers": 0, "volumes": 0, "networks": 0},
    "limitations": [
        "UI truth/failure presentation remains proven by the intercepted Playwright contract, not this API harness",
        "the DNS provider is the process-local mock and no DNS publication or client answer is proven",
        "the timeout is pre-commit cancellation and does not classify timeout-after-commit outcomes",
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
assert_scalar "SELECT count(*) FROM schema_migrations WHERE version = '023_oidc_identity_bindings';" 1 "migration 023 presence"
assert_scalar "SELECT (SELECT count(*) FROM users) || '|' || (SELECT count(*) FROM zones) || '|' || (SELECT count(*) FROM record_values) || '|' || (SELECT count(*) FROM change_requests);" "0|0|0|0" "fresh control-plane baseline"

admin_username="t0381-admin-$RUN_EPOCH"
bootstrap_body_file="$TEMP_ROOT/bootstrap.json"
login_body_file="$TEMP_ROOT/login.json"
python3 - "$bootstrap_body_file" "$login_body_file" "$SECRET_PATTERNS_FILE" "$admin_username" <<'PY'
import json
import os
import secrets
import sys

bootstrap_path, login_path, patterns_path, username = sys.argv[1:]
password = "T0381-" + secrets.token_urlsafe(24) + "-9!"
with open(bootstrap_path, "x", encoding="utf-8") as handle:
    json.dump({"username": username, "password": password, "displayName": "T0381 QA Admin"}, handle)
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

create_api_token_config "$WRITER_AUTH_FILE" "T0381 record writer" \
  '["zones:read","zones:write","records:read","records:write"]'
create_api_token_config "$READER_AUTH_FILE" "T0381 record reader" \
  '["zones:read","records:read"]'

http_request "$WRITER_AUTH_FILE" POST /api/v1/zones "qa-zone-${RUN_EPOCH}" literal \
  '{"name":"qa-records.internal","type":"primary","defaultTtl":300,"owner":"t0381-qa"}'
expect_http 201 "" "create QA zone"
ZONE_ID="$(printf '%s' "$HTTP_BODY" | json_data_field id)"
require_uuid "$ZONE_ID" "create QA zone"
assert_scalar "SELECT count(*) FROM record_values;" 0 "record baseline after zone creation"

info "running positive create, edit, disable, and API read-back"
http_request "$WRITER_AUTH_FILE" POST "/api/v1/zones/$ZONE_ID/records" \
  "qa-record-create-${RUN_EPOCH}" literal \
  '{"name":"api","type":"A","ttl":300,"value":"10.20.30.40","owner":"t0381-qa"}'
expect_http 201 "" "create record"
POSITIVE_RECORD_ID="$(printf '%s' "$HTTP_BODY" | json_data_field id)"
require_uuid "$POSITIVE_RECORD_ID" "create record"
assert_scalar "SELECT rs.name || '|' || rs.record_type || '|' || rs.ttl || '|' || rv.content || '|' || rv.disabled || '|' || rs.status || '|' || COALESCE(rv.metadata->>'owner','') FROM record_values rv JOIN record_sets rs ON rs.id = rv.record_set_id WHERE rv.id = '$POSITIVE_RECORD_ID'::uuid;" \
  "api|A|300|10.20.30.40|false|active|t0381-qa" "created record persistence"

http_request "$WRITER_AUTH_FILE" PATCH "/api/v1/records/$POSITIVE_RECORD_ID" \
  "qa-record-update-${RUN_EPOCH}" literal \
  '{"ttl":600,"value":"10.20.30.41","owner":"t0381-qa-updated"}'
expect_http 200 "" "update record"
assert_scalar "SELECT rs.ttl || '|' || rv.content || '|' || COALESCE(rv.metadata->>'owner','') FROM record_values rv JOIN record_sets rs ON rs.id = rv.record_set_id WHERE rv.id = '$POSITIVE_RECORD_ID'::uuid;" \
  "600|10.20.30.41|t0381-qa-updated" "updated record persistence"

http_request "$READER_AUTH_FILE" GET "/api/v1/zones/$ZONE_ID/records" - omitted
expect_http 200 "" "list records after update"
assert_api_record "$POSITIVE_RECORD_ID" "10.20.30.41" "active"

http_request "$WRITER_AUTH_FILE" DELETE "/api/v1/records/$POSITIVE_RECORD_ID" \
  "qa-record-delete-${RUN_EPOCH}" omitted
expect_http 200 "" "disable record"
assert_scalar "SELECT rv.disabled || '|' || rs.status FROM record_values rv JOIN record_sets rs ON rs.id = rv.record_set_id WHERE rv.id = '$POSITIVE_RECORD_ID'::uuid;" \
  "true|disabled" "disabled record persistence"

http_request "$READER_AUTH_FILE" GET "/api/v1/zones/$ZONE_ID/records" - omitted
expect_http 200 "" "list active records after disable"
assert_api_record_absent "$POSITIVE_RECORD_ID"

info "running malformed, unauthenticated, and forbidden no-mutation scenarios"
http_request "$WRITER_AUTH_FILE" POST "/api/v1/zones/$ZONE_ID/records" \
  "qa-record-malformed-${RUN_EPOCH}" literal '{"name":'
expect_http 400 INVALID_JSON "malformed record create"
assert_scalar "SELECT count(*) FROM record_values;" 1 "malformed create state"

http_request - POST "/api/v1/zones/$ZONE_ID/records" \
  "qa-record-unauthenticated-${RUN_EPOCH}" literal '{"name":'
expect_http 401 UNAUTHENTICATED "unauthenticated create before decode"
assert_scalar "SELECT count(*) FROM record_values;" 1 "unauthenticated create state"

http_request "$READER_AUTH_FILE" POST "/api/v1/zones/$ZONE_ID/records" \
  "qa-record-forbidden-${RUN_EPOCH}" literal \
  '{"name":"forbidden","type":"A","ttl":300,"value":"10.20.30.49","owner":"t0381-qa"}'
expect_http 403 FORBIDDEN "read-only record create"
assert_scalar "SELECT count(*) FROM record_values;" 1 "forbidden create state"

info "running duplicate conflict with one persisted value"
http_request "$WRITER_AUTH_FILE" POST "/api/v1/zones/$ZONE_ID/records" \
  "qa-record-conflict-first-${RUN_EPOCH}" literal \
  '{"name":"conflict","type":"A","ttl":300,"value":"10.20.30.50","owner":"t0381-qa"}'
expect_http 201 "" "conflict fixture create"
CONFLICT_RECORD_ID="$(printf '%s' "$HTTP_BODY" | json_data_field id)"
require_uuid "$CONFLICT_RECORD_ID" "conflict fixture create"

http_request "$WRITER_AUTH_FILE" POST "/api/v1/zones/$ZONE_ID/records" \
  "qa-record-conflict-second-${RUN_EPOCH}" literal \
  '{"name":"conflict","type":"A","ttl":300,"value":"10.20.30.50","owner":"t0381-qa"}'
expect_http 409 DUPLICATE "duplicate record conflict"
assert_scalar "SELECT count(*) FROM record_values rv JOIN record_sets rs ON rs.id = rv.record_set_id WHERE rs.zone_id = '$ZONE_ID'::uuid AND rs.name = 'conflict' AND rs.record_type = 'A' AND rv.content = '10.20.30.50';" \
  1 "conflict single-value persistence"

info "running live pre-commit timeout with zero mutation retries"
compose exec -T manager-db psql -X -qAt -v ON_ERROR_STOP=1 \
  -U hexdns -d hexdns_manager \
  -c "BEGIN; LOCK TABLE record_sets IN ACCESS EXCLUSIVE MODE; SELECT pg_sleep(4); COMMIT;" \
  >/dev/null 2>&1 &
LOCK_PID=$!
wait_for_record_set_lock

http_request_raw "$WRITER_AUTH_FILE" POST "/api/v1/zones/$ZONE_ID/records" \
  "qa-record-timeout-${RUN_EPOCH}" literal \
  '{"name":"timeout","type":"A","ttl":300,"value":"10.20.30.60","owner":"t0381-qa"}' 1000
[ "$HTTP_TRANSPORT" = "timeout" ] || fail "timeout injection expected a client timeout, got ${HTTP_TRANSPORT:-unknown}"

wait "$LOCK_PID"
LOCK_PID=""
sleep 1
assert_scalar "SELECT count(*) FROM record_values rv JOIN record_sets rs ON rs.id = rv.record_set_id WHERE rs.zone_id = '$ZONE_ID'::uuid AND rs.name = 'timeout';" \
  0 "timed-out record create state"
assert_scalar "SELECT count(*) FROM audit_events WHERE idempotency_key = 'qa-record-timeout-${RUN_EPOCH}' AND result = 'success';" \
  0 "timed-out record create audit"

http_request - GET /readyz - omitted
expect_http 200 "" "Manager readiness after timeout"

final_counts="$(db_sql "SELECT
  (SELECT count(*) FROM record_sets WHERE zone_id = '$ZONE_ID'::uuid) || '|' ||
  (SELECT count(*) FROM record_values rv JOIN record_sets rs ON rs.id = rv.record_set_id WHERE rs.zone_id = '$ZONE_ID'::uuid) || '|' ||
  (SELECT count(*) FROM audit_events WHERE action IN ('record.create','record.update','record.soft_delete') AND result = 'success') || '|' ||
  (SELECT count(*) FROM change_requests) || '|' ||
  (SELECT count(*) FROM config_versions) || '|' ||
  (SELECT count(*) FROM audit_events WHERE action = 'dns.apply' AND result = 'success');")"
[ "$final_counts" = "2|2|4|0|0|0" ] || fail "record/audit/control-plane counts diverged ($final_counts)"
denied_audit_count="$(db_sql "SELECT count(*) FROM audit_events WHERE result = 'denied';")"
case "$denied_audit_count" in ''|*[!0-9]*) fail "denied audit count is invalid" ;; esac
[ "$denied_audit_count" -ge 2 ] || fail "authorization scenarios recorded $denied_audit_count denied audits, expected at least 2"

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
info "PASS positive=4 malformed=1 auth_negative=2 conflict=1 precommit_timeout=1 denied_audits=$denied_audit_count migrations=$migration_count records=$final_counts"
info "source_fingerprint=$SOURCE_FINGERPRINT_BEFORE"
info "manager_image=$MANAGER_IMAGE_ID"
info "postgres_image=$POSTGRES_IMAGE_ID"
info "qa_client_image=$QUALITY_IMAGE_ID"
info "retained_evidence=$EVIDENCE_PATH"
info "retained_evidence_sha256=$evidence_sha256"
info "cleanup=zero_containers_zero_volumes_zero_networks"
