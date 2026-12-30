#!/usr/bin/env bash
set -euo pipefail

COMPOSE_FILE="${COMPOSE_FILE:-deploy/lab/docker-compose.yml}"
RUN_ID="t0378-$(git rev-parse --short=8 HEAD)-$(date +%s)-$$"
PROJECT="hexdns_workflow_actions_uat_${RUN_ID}"
MANAGER_URL="${E2E_API_BASE_URL:-http://127.0.0.1:18080}"
LAB_ADMIN_USERNAME="${E2E_ADMIN_USERNAME:-workflow-actions-uat-admin}"
LAB_ADMIN_PASSWORD="${E2E_ADMIN_PASSWORD:-hexdns-workflow-actions-uat-admin-change-me}"
CREDENTIAL_ROOT=""
SECRET_PATTERNS_FILE=""
MANAGER_LOG_FILE=""
EVIDENCE_ROOT=".hexdns-airgap-work/workflow-actions-uat-evidence"
EVIDENCE_PATH="$EVIDENCE_ROOT/$RUN_ID.json"
CLEANED=false
STARTED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
STARTED_EPOCH="$(date +%s)"
SOURCE_FINGERPRINT="$(PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/worktree_fingerprint.py)"
WORKTREE_STATUS_SHA256="$(git status --porcelain=v1 -uno | sha256sum | awk '{print $1}')"
HEAD_SHA="$(git rev-parse HEAD)"
BRANCH="$(git branch --show-current)"
DNS_CLIENT_QUERY_NAME=""
DNS_CLIENT_ANSWER=""
compose=(docker compose -p "$PROJECT" -f "$COMPOSE_FILE")

fail() {
  printf 'lab-workflow-actions-uat: ERROR: %s\n' "$*" >&2
  exit 1
}

info() {
  printf 'lab-workflow-actions-uat: %s\n' "$*"
}

require_tool() {
  command -v "$1" >/dev/null 2>&1 || fail "required tool '$1' is missing"
}

prepare_credentials() {
  CREDENTIAL_ROOT="$(mktemp -d)"
  SECRET_PATTERNS_FILE="$CREDENTIAL_ROOT/secret-patterns"
  MANAGER_LOG_FILE="$CREDENTIAL_ROOT/manager.log"
  printf '%s\n' "$LAB_ADMIN_USERNAME" >"$CREDENTIAL_ROOT/admin-username"
  printf '%s\n' "$LAB_ADMIN_PASSWORD" >"$CREDENTIAL_ROOT/admin-password"
  python3 - "$CREDENTIAL_ROOT" <<'PY'
import hashlib
import json
import os
import secrets
import sys

root = sys.argv[1]
with open(os.path.join(root, "admin-username"), encoding="utf-8") as handle:
    username = handle.read().strip()
with open(os.path.join(root, "admin-password"), encoding="utf-8") as handle:
    password = handle.read().strip()
raw_token = "hexdns_tok_" + secrets.token_hex(32)
with open(os.path.join(root, "bootstrap.json"), "x", encoding="utf-8") as handle:
    json.dump(
        {"username": username, "password": password, "displayName": "T0378 Browser Approver"},
        handle,
    )
with open(os.path.join(root, "requester-token"), "x", encoding="utf-8") as handle:
    handle.write(raw_token + "\n")
with open(os.path.join(root, "requester-token-hash"), "x", encoding="utf-8") as handle:
    handle.write(hashlib.sha256(raw_token.encode()).hexdigest() + "\n")
with open(os.path.join(root, "requester-token-prefix"), "x", encoding="utf-8") as handle:
    handle.write("hexdns_tok_" + raw_token.rsplit("_", 1)[-1][:10] + "\n")
with open(os.path.join(root, "secret-patterns"), "x", encoding="utf-8") as handle:
    handle.write(password + "\n" + raw_token + "\n")
for name in (
    "admin-username",
    "admin-password",
    "bootstrap.json",
    "requester-token",
    "requester-token-hash",
    "requester-token-prefix",
    "secret-patterns",
):
    os.chmod(os.path.join(root, name), 0o600)
PY
}

cleanup_resources() {
  local result=0
  if [ "$CLEANED" = false ]; then
    "${compose[@]}" --profile manager down --volumes --remove-orphans --timeout 30 >/dev/null 2>&1 || result=1
    scripts/ci/verify-project-cleanup.sh "$PROJECT" >/dev/null 2>&1 || result=1
    CLEANED=true
  fi
  if [ -n "$CREDENTIAL_ROOT" ] && [ -d "$CREDENTIAL_ROOT" ]; then
    rm -rf -- "$CREDENTIAL_ROOT"
    CREDENTIAL_ROOT=""
  fi
  return "$result"
}

cleanup() {
  local result=$?
  trap - EXIT HUP INT TERM
  cleanup_resources || result=1
  exit "$result"
}

db_sql() {
  "${compose[@]}" exec -T manager-db \
    psql -v ON_ERROR_STOP=1 -U hexdns -d hexdns_manager -Atqc "$1" | tr -d '\r'
}

assert_scalar() {
  local sql=$1
  local expected=$2
  local label=$3
  local actual
  actual="$(db_sql "$sql")"
  [ "$actual" = "$expected" ] || fail "$label expected '$expected', got '$actual'"
}

wait_for_manager() {
  local i
  for i in $(seq 1 120); do
    curl -fsS "$MANAGER_URL/readyz" >/dev/null 2>&1 && return 0
    sleep 1
  done
  fail "Manager API did not become ready at $MANAGER_URL"
}

bootstrap_admin() {
  local status
  status="$(curl -sS -o "$CREDENTIAL_ROOT/bootstrap-response.json" -w '%{http_code}' \
    -H 'Content-Type: application/json' \
    -H "Idempotency-Key: workflow-actions-bootstrap-$RUN_ID" \
    --data-binary "@$CREDENTIAL_ROOT/bootstrap.json" \
    "$MANAGER_URL/api/v1/auth/bootstrap")"
  chmod 0600 "$CREDENTIAL_ROOT/bootstrap-response.json"
  [ "$status" = "201" ] || fail "fresh Manager bootstrap returned HTTP $status"
}

provision_requester() {
  local token_hash token_prefix requester_id
  IFS= read -r token_hash <"$CREDENTIAL_ROOT/requester-token-hash"
  IFS= read -r token_prefix <"$CREDENTIAL_ROOT/requester-token-prefix"
  requester_id="$(db_sql "WITH u AS (
      INSERT INTO users (username, display_name, status)
      VALUES ('t0378-requester-$STARTED_EPOCH', 'T0378 Distinct Requester', 'active')
      RETURNING id
    ), assigned AS (
      INSERT INTO user_roles (user_id, role_id)
      SELECT u.id, r.id FROM u JOIN roles r ON r.name = 'DNS Admin'
      RETURNING user_id
    ), token AS (
      INSERT INTO api_tokens (token_hash, token_prefix, display_name, owner_user_id, scopes)
      SELECT '$token_hash', '$token_prefix', 'T0378 requester token', u.id,
        ARRAY['zones:read','requests:read','requests:write']::text[]
      FROM u
      RETURNING owner_user_id
    )
    SELECT owner_user_id FROM token;")"
  printf '%s' "$requester_id" | grep -Eq '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' || \
    fail "requester fixture did not return a UUID"
  unset token_hash token_prefix requester_id
}

run_browser_uat() {
  info "running distinct-role browser acceptance"
  E2E_WORKFLOW_ACTIONS_UAT=true \
  E2E_ADMIN_USERNAME_FILE="$CREDENTIAL_ROOT/admin-username" \
  E2E_ADMIN_PASSWORD_FILE="$CREDENTIAL_ROOT/admin-password" \
  E2E_WORKFLOW_REQUESTER_TOKEN_FILE="$CREDENTIAL_ROOT/requester-token" \
    npm --prefix hexdns-console run e2e:workflow-actions-uat
}

assert_persisted_outcome() {
  assert_scalar "SELECT count(*) FROM change_requests;" "2" "change-request count"
  assert_scalar "SELECT string_agg(status, ',' ORDER BY status) FROM change_requests;" \
    "rejected,succeeded" "terminal workflow states"
  assert_scalar "SELECT count(*) FROM change_approvals WHERE action IN ('approved', 'rejected');" \
    "2" "decision count"
  assert_scalar "SELECT count(*) FROM workflow_decision_keys;" "2" "decision idempotency count"
  assert_scalar "SELECT count(*) FROM workflow_executions WHERE status = 'succeeded' AND provider = 'powerdns';" \
    "1" "PowerDNS workflow execution count"
  assert_scalar "SELECT count(*) FROM workflow_executions
    WHERE status = 'succeeded'
      AND result #>> '{itemResults,0,readback,status}' = 'verified'
      AND result #>> '{itemResults,0,readback,scope}' = 'rrset'
      AND result #>> '{itemResults,0,readback,expectedHash}' =
          result #>> '{itemResults,0,readback,observedHash}'
      AND (result #>> '{itemResults,0,readback,observedSerial}')::bigint > 0
      AND result #>> '{itemResults,0,readback,observedAt}' IS NOT NULL;" \
    "1" "exact structured PowerDNS read-back count"
  assert_scalar "SELECT count(*) FROM change_request_items WHERE applied;" "1" "applied item count"
  assert_scalar "SELECT count(*) FROM change_request_items WHERE NOT applied;" "1" "rejected unapplied item count"
  assert_scalar "SELECT count(*) FROM change_approvals a JOIN change_requests c ON c.id = a.change_request_id
    WHERE a.actor_principal_id <> c.requester_principal_id;" "2" "requester/decision separation"
  assert_scalar "SELECT count(*) FROM audit_events WHERE result = 'success' AND action IN (
      'change_request.approved', 'change_request.rejected', 'change_request.schedule_created',
      'change_request.schedule_removed', 'change_request.execution_started',
      'change_request.execution_succeeded');" "6" "workflow audit action count"
}

assert_authoritative_dns_answer() {
  local observation zone_name record_name expected_value query_name udp_answer tcp_answer
  observation="$(db_sql "SELECT z.name || '|' || (i.payload->'record'->>'name') || '|' || (i.payload->'record'->>'value')
    FROM change_request_items i
    JOIN zones z ON z.id = i.zone_id
    WHERE i.applied = true AND i.operation = 'upsert_record'
    ORDER BY i.created_at DESC
    LIMIT 1;")"
  IFS='|' read -r zone_name record_name expected_value <<EOF
$observation
EOF
  [ -n "$zone_name" ] && [ -n "$record_name" ] && [ -n "$expected_value" ] || \
    fail "applied workflow item did not expose one queryable zone/name/value tuple"
  [ "$expected_value" = "10.20.30.60" ] || \
    fail "applied workflow item expected value was '$expected_value' instead of 10.20.30.60"

  case "$record_name" in
    @) query_name="$zone_name" ;;
    *.) query_name="$record_name" ;;
    *) query_name="$record_name.$zone_name" ;;
  esac
  udp_answer="$(dig +time=2 +tries=1 +short @127.0.0.1 -p 5300 "$query_name" A | tr -d '\r' | sed '/^$/d')"
  tcp_answer="$(dig +tcp +time=2 +tries=1 +short @127.0.0.1 -p 5300 "$query_name" A | tr -d '\r' | sed '/^$/d')"
  [ "$udp_answer" = "$expected_value" ] || \
    fail "PowerDNS UDP answer for $query_name was '${udp_answer:-empty}' instead of $expected_value"
  [ "$tcp_answer" = "$expected_value" ] || \
    fail "PowerDNS TCP answer for $query_name was '${tcp_answer:-empty}' instead of $expected_value"
  DNS_CLIENT_QUERY_NAME="$query_name"
  DNS_CLIENT_ANSWER="$expected_value"
  info "independently observed authoritative UDP and TCP answer for $query_name"
}

write_evidence() {
  local completed_at completed_epoch duration final_fingerprint final_status_sha256
  completed_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  completed_epoch="$(date +%s)"
  duration=$((completed_epoch - STARTED_EPOCH))
  final_fingerprint="$(PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/worktree_fingerprint.py)"
  final_status_sha256="$(git status --porcelain=v1 -uno | sha256sum | awk '{print $1}')"
  [ "$final_fingerprint" = "$SOURCE_FINGERPRINT" ] || fail "UAT changed candidate source"
  [ "$final_status_sha256" = "$WORKTREE_STATUS_SHA256" ] || fail "UAT changed tracked worktree status"
  mkdir -p "$EVIDENCE_ROOT"
  [ ! -L "$EVIDENCE_ROOT" ] || fail "evidence directory must not be a symbolic link"
  [ ! -e "$EVIDENCE_PATH" ] && [ ! -L "$EVIDENCE_PATH" ] || fail "evidence path already exists"
  python3 - "$EVIDENCE_PATH" "$RUN_ID" "$PROJECT" "$STARTED_AT" "$completed_at" \
    "$duration" "$SOURCE_FINGERPRINT" "$WORKTREE_STATUS_SHA256" "$HEAD_SHA" "$BRANCH" \
    "$DNS_CLIENT_QUERY_NAME" "$DNS_CLIENT_ANSWER" <<'PY'
import json
import os
import sys

path, run_id, project, started_at, completed_at, duration, fingerprint, status_sha, head, branch, dns_query_name, dns_answer = sys.argv[1:]
payload = {
    "schema": "hexdns.workflow-actions-uat.v3",
    "runId": run_id,
    "command": "make lab-workflow-actions-uat",
    "result": "pass",
    "exitCode": 0,
    "startedAt": started_at,
    "completedAt": completed_at,
    "durationSeconds": int(duration),
    "head": head,
    "branch": branch,
    "sourceFingerprint": fingerprint,
    "worktreeStatusSha256": status_sha,
    "sourceUnchanged": True,
    "composeProject": project,
    "roles": {
        "requester": "distinct DNS Admin API-token principal",
        "approverOperator": "browser-authenticated Platform Admin user",
        "principalSeparationPersisted": True,
    },
    "browser": {
        "auth": "BFF opaque HttpOnly SameSite=Strict short-lived development cookie",
        "authorizationHeaderOnWorkflowMutations": "absent",
        "localStorageTokenMaterial": "absent",
        "workflowMutations": ["approve", "schedule", "unschedule", "execute", "reject"],
    },
    "manager": {
        "store": "fresh PostgreSQL",
        "provider": "powerdns",
        "autoApproveLowRisk": False,
        "workflowScheduler": True,
        "durableWorker": False,
    },
    "persisted": {
        "changeRequests": {"succeeded": 1, "rejected": 1},
        "decisions": {"approved": 1, "rejected": 1},
        "workflowExecutions": {"succeeded": 1, "provider": "powerdns"},
        "items": {"applied": 1, "unapplied": 1},
        "providerReadback": {
            "status": "verified",
            "scope": "rrset",
            "exactHashMatch": True,
            "positiveObservedSerial": True,
        },
        "auditedWorkflowActions": 6,
    },
    "semanticAssertions": [
        "approval produced approved state and no execution result",
        "scheduling produced scheduled state and no execution result",
        "unscheduling restored approved state without execution",
        "execution required a separate explicit browser action",
        "rejection produced rejected state and no execution result",
        "success copy did not claim independently observed DNS publication",
        "workflow success retained exact structured PowerDNS RRset read-back hashes and a positive observed serial",
        "independent direct-authoritative UDP and TCP queries returned the applied A value",
    ],
    "credentials": "mode-0600 files removed before evidence write",
    "managerLogSecretScan": "pass",
    "cleanup": {"containers": 0, "volumes": 0, "networks": 0},
    "dnsClientAnswerClaim": True,
    "dnsObservation": {
        "boundary": "direct PowerDNS authoritative UDP/TCP query",
        "client": "dig",
        "endpoint": "127.0.0.1:5300",
        "queryName": dns_query_name,
        "queryType": "A",
        "expectedAnswers": [dns_answer],
        "udpAnswer": dns_answer,
        "tcpAnswer": dns_answer,
    },
    "limitations": [
        "direct authoritative read-back does not prove dnsdist or Unbound routing, cache propagation, fleet convergence or external client reachability",
        "the synchronous Manager PowerDNS API read-back is not an independent non-writer observer or fleet convergence proof",
        "provider zone bootstrap uses guarded direct apply as UAT setup only",
        "the HTTP lab uses a non-Secure development cookie; production Secure-cookie enforcement is covered by BFF security contracts",
        "production scheduler operations and alerting remain unqualified",
    ],
}
with open(path, "x", encoding="utf-8") as handle:
    json.dump(payload, handle, sort_keys=True, separators=(",", ":"))
    handle.write("\n")
os.chmod(path, 0o600)
PY
  info "retained evidence $EVIDENCE_PATH"
}

for tool in awk curl dig docker git grep npm python3 sed sha256sum; do
  require_tool "$tool"
done

prepare_credentials
trap cleanup EXIT HUP INT TERM

export HEXDNS_AUTO_APPROVE_LOW_RISK=false
export HEXDNS_ENABLE_WORKFLOW_SCHEDULER=true
export HEXDNS_ENABLE_WORKFLOW_SCHEDULER_WORKER=false

info "starting isolated manual-decision lab project $PROJECT"
"${compose[@]}" --profile manager up -d
wait_for_manager
bootstrap_admin
assert_scalar "SELECT count(*) FROM users;" "1" "fresh bootstrap user count"
provision_requester
run_browser_uat
assert_persisted_outcome
assert_authoritative_dns_answer

"${compose[@]}" logs --no-color manager-api >"$MANAGER_LOG_FILE"
if [ -s "$SECRET_PATTERNS_FILE" ] && grep -F -f "$SECRET_PATTERNS_FILE" "$MANAGER_LOG_FILE" >/dev/null 2>&1; then
  fail "Manager log contains a UAT credential or bearer value"
fi

cleanup_resources
trap - EXIT HUP INT TERM
write_evidence
info "PASS"
