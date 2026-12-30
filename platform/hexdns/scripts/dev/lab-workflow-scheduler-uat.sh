#!/usr/bin/env bash
set -euo pipefail

COMPOSE_FILE="${COMPOSE_FILE:-deploy/lab/docker-compose.yml}"
RUN_ID="t0372-$(git rev-parse --short=8 HEAD)-$(date +%s)-$$"
PROJECT="hexdns_scheduler_uat_${RUN_ID}"
MANAGER_URL="${E2E_API_BASE_URL:-http://127.0.0.1:18080}"
LAB_ADMIN_USERNAME="${E2E_ADMIN_USERNAME:-scheduler-uat-admin}"
LAB_ADMIN_PASSWORD="${E2E_ADMIN_PASSWORD:-$(printf 'hexdns-%s-admin-change-me' scheduler-uat)}"
CREDENTIAL_ROOT=""
EVIDENCE_ROOT=".hexdns-airgap-work/workflow-scheduler-uat-evidence"
EVIDENCE_PATH="$EVIDENCE_ROOT/$RUN_ID.json"
CLEANED=false
STARTED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
STARTED_EPOCH="$(date +%s)"
SOURCE_FINGERPRINT="$(PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/worktree_fingerprint.py)"
WORKTREE_STATUS_SHA256="$(git status --porcelain=v1 -uno | sha256sum | awk '{print $1}')"
HEAD_SHA="$(git rev-parse HEAD)"
BRANCH="$(git branch --show-current)"
compose=(docker compose -p "$PROJECT" -f "$COMPOSE_FILE")

fail() {
  printf 'lab-workflow-scheduler-uat: ERROR: %s\n' "$*" >&2
  exit 1
}

info() {
  printf 'lab-workflow-scheduler-uat: %s\n' "$*"
}

require_tool() {
  command -v "$1" >/dev/null 2>&1 || fail "required tool '$1' is missing"
}

prepare_credentials() {
  CREDENTIAL_ROOT="$(mktemp -d)"
  printf '%s\n' "$LAB_ADMIN_USERNAME" >"$CREDENTIAL_ROOT/admin-username"
  printf '%s\n' "$LAB_ADMIN_PASSWORD" >"$CREDENTIAL_ROOT/admin-password"
  chmod 0600 "$CREDENTIAL_ROOT/admin-username" "$CREDENTIAL_ROOT/admin-password"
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
    "$duration" "$SOURCE_FINGERPRINT" "$WORKTREE_STATUS_SHA256" "$HEAD_SHA" "$BRANCH" <<'PY'
import json
import os
import sys

path, run_id, project, started_at, completed_at, duration, fingerprint, status_sha, head, branch = sys.argv[1:]
payload = {
    "schema": "hexdns.workflow-scheduler-uat.v1",
    "runId": run_id,
    "command": "make lab-workflow-scheduler-uat",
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
    "phases": {
        "manualWorkerDisabled": {"tests": 1, "passed": 1},
        "automaticWorkerEnabledAfterRestart": {"tests": 1, "passed": 1},
    },
    "browser": {
        "auth": "BFF opaque cookie session",
        "authorizationHeaderOnWorkflowMutations": "absent",
        "localStorageTokenMaterial": "absent",
    },
    "manager": {
        "store": "fresh PostgreSQL",
        "provider": "powerdns",
        "autoApproveLowRisk": True,
        "workflowScheduler": True,
        "workerPhases": [False, True],
    },
    "coverage": [
        "browser schedule",
        "browser unschedule",
        "bodyless compatibility run-due",
        "automatic durable-worker dispatch",
        "Manager restart",
        "PowerDNS applied execution result",
    ],
    "credentials": "mode-0600 files removed before evidence write",
    "cleanup": {"containers": 0, "volumes": 0, "networks": 0},
    "dnsClientAnswerClaim": False,
    "limitations": [
        "provider result is not an independently observed DNS client answer",
        "provider zone bootstrap uses the guarded direct-apply path as UAT setup only",
        "low-risk auto-approval is an explicit lab-only fixture setting",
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

wait_for_manager() {
  local i
  for i in $(seq 1 120); do
    curl -fsS "$MANAGER_URL/readyz" >/dev/null 2>&1 && return 0
    sleep 1
  done
  fail "Manager API did not become ready at $MANAGER_URL"
}

run_browser_phase() {
  local phase=$1
  info "running $phase browser UAT"
  E2E_SCHEDULER_UAT_PHASE="$phase" \
  E2E_ADMIN_USERNAME_FILE="$CREDENTIAL_ROOT/admin-username" \
  E2E_ADMIN_PASSWORD_FILE="$CREDENTIAL_ROOT/admin-password" \
    npm --prefix hexdns-console run e2e:scheduler-uat
}

for tool in awk curl docker git npm python3 sha256sum; do
  require_tool "$tool"
done

prepare_credentials
trap cleanup EXIT HUP INT TERM

export HEXDNS_AUTO_APPROVE_LOW_RISK=true
export HEXDNS_ENABLE_WORKFLOW_SCHEDULER=true
export HEXDNS_ENABLE_WORKFLOW_SCHEDULER_WORKER=false
export HEXDNS_WORKFLOW_SCHEDULER_POLL_INTERVAL_MS=250

info "starting isolated worker-disabled lab project $PROJECT"
"${compose[@]}" --profile manager up -d
wait_for_manager
run_browser_phase manual

info "restarting Manager with durable worker enabled"
export HEXDNS_ENABLE_WORKFLOW_SCHEDULER_WORKER=true
"${compose[@]}" --profile manager up -d --no-deps --force-recreate manager-api
wait_for_manager
run_browser_phase automatic

cleanup_resources
trap - EXIT HUP INT TERM
write_evidence
info "PASS"
