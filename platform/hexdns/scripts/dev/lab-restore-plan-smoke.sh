#!/usr/bin/env bash
set -euo pipefail

COMPOSE_FILE="${COMPOSE_FILE:-deploy/lab/docker-compose.yml}"
MANAGER_URL="${MANAGER_URL:-http://127.0.0.1:18080}"
LAB_ADMIN_USERNAME="${HEXDNS_LAB_ADMIN_USERNAME:-lab-admin}"
LAB_ADMIN_PASSWORD="${HEXDNS_LAB_ADMIN_PASSWORD:-hexdns-lab-admin-change-me}"
SESSION_BEARER=""
tmpdir="$(mktemp -d "${TMPDIR:-/tmp}/hexdns-restore-plan-smoke.XXXXXX")"
manager_cleanup_mode="none"

fail() {
  printf 'lab-restore-plan-smoke: ERROR: %s\n' "$*" >&2
  exit 1
}

info() {
  printf 'lab-restore-plan-smoke: %s\n' "$*"
}

require_tool() {
  if ! command -v "$1" >/dev/null 2>&1; then
    fail "required tool '$1' is missing"
  fi
}

compose() {
  docker compose -f "$COMPOSE_FILE" "$@"
}

cleanup() {
  rm -rf "$tmpdir"
  case "$manager_cleanup_mode" in
    restore_disabled)
      compose stop manager-api >/dev/null 2>&1 || true
      compose rm -f manager-api >/dev/null 2>&1 || true
      HEXDNS_ENABLE_RESTORE=false docker compose -f "$COMPOSE_FILE" --profile manager up -d manager-api >/dev/null 2>&1 || true
      ;;
    stop_only)
      compose stop manager-api >/dev/null 2>&1 || true
      ;;
  esac
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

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

require_restore_obligation_fields() {
  local label="$1"
  local json="$2"
  local marker
  for marker in \
    '"databaseRestoreMode":"portable-json-rehearsal-only"' \
    '"destructiveExecutionAvailable":false' \
    '"physicalRestoreRequired":true' \
    '"postgresqlPitrRequired":true' \
    '"isolatedRestoreTargetRequired":true' \
    '"preRestoreBackupRequired":true' \
    '"recoveryEpochAssignmentRequired":true' \
    '"postRestoreReconciliationRequired":true' \
    '"staleWriterRejectionRequired":true' \
    '"forwardRecoveryGenerationRequired":true'; do
    if ! printf '%s' "$json" | grep -q "$marker"; then
      printf '%s response:\n%s\n' "$label" "$json" >&2
      fail "$label missing restore obligation field $marker"
    fi
  done
}

require_restore_proof_split() {
  local label="$1"
  local json="$2"
  local mode="$3"
  local marker
  for marker in \
    '"requiredDestructiveRestoreProofs":["successful-restore-rehearsal"' \
    '"satisfiedDestructiveRestoreProofs":' \
    '"missingDestructiveRestoreProofs":'; do
    if ! printf '%s' "$json" | grep -Fq "$marker"; then
      printf '%s response:\n%s\n' "$label" "$json" >&2
      fail "$label missing restore proof split marker $marker"
    fi
  done
  case "$mode" in
    unrehearsed)
      marker='"satisfiedDestructiveRestoreProofs":[]'
      if ! printf '%s' "$json" | grep -Fq "$marker" ||
        ! printf '%s' "$json" | grep -Fq '"missingDestructiveRestoreProofs":["successful-restore-rehearsal"'; then
        printf '%s response:\n%s\n' "$label" "$json" >&2
        fail "$label should report all destructive restore proofs missing before rehearsal"
      fi
      ;;
    rehearsed)
      marker='"satisfiedDestructiveRestoreProofs":["successful-restore-rehearsal"]'
      if ! printf '%s' "$json" | grep -Fq "$marker" ||
        ! printf '%s' "$json" | grep -Fq '"missingDestructiveRestoreProofs":["verified-pre-restore-backup"'; then
        printf '%s response:\n%s\n' "$label" "$json" >&2
        fail "$label should satisfy only the restore rehearsal proof"
      fi
      ;;
    *)
      fail "unknown restore proof split mode $mode"
      ;;
  esac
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
  bootstrap_tmp="$(mktemp "$tmpdir/bootstrap-response.XXXXXX")"
  bootstrap_status="$(lab_auth_json bootstrap "Lab Admin" | curl -sS -o "$bootstrap_tmp" -w '%{http_code}' -H 'Content-Type: application/json' \
    -H "Idempotency-Key: lab-restore-bootstrap-$(date +%s%N)" \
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
    fail "Manager login did not return a bearer token"
  fi
}

require_tool docker
require_tool curl
require_tool python3

for service in manager-db pdns-db pdns-auth unbound dnsdist; do
  require_running "$service"
done

info "running Manager migrations and starting Manager API profile"
compose --profile manager run --rm manager-migrate >/dev/null

if compose ps --status running --services | grep -qx manager-api; then
  manager_cleanup_mode="restore_disabled"
else
  compose rm -f manager-api >/dev/null 2>&1 || true
  compose --profile manager up -d manager-api >/dev/null
  manager_cleanup_mode="stop_only"
fi

wait_for_manager
manager_bootstrap_login

backup_json="$(curl_json_bearer "$SESSION_BEARER" \
  -X POST "$MANAGER_URL/api/v1/backups" \
  -H "Idempotency-Key: lab-restore-backup-create-$(date +%s%N)" \
  --data '{"kind":"full"}')"
backup_id="$(printf '%s' "$backup_json" | json_data_field id)"
if [ -z "$backup_id" ]; then
  printf 'Backup response:\n%s\n' "$backup_json" >&2
  fail "backup create did not return id"
fi

plan_json="$(curl_json_bearer "$SESSION_BEARER" \
  -X POST "$MANAGER_URL/api/v1/restores/plan" \
  --data "{\"backupId\":\"$backup_id\"}")"
if ! printf '%s' "$plan_json" | grep -q '"verify-manifest"'; then
  printf 'Restore plan response:\n%s\n' "$plan_json" >&2
  fail "restore plan does not include manifest verification step"
fi
if ! printf '%s' "$plan_json" | grep -q '"executionEnabled":false'; then
  printf 'Restore plan response:\n%s\n' "$plan_json" >&2
  fail "restore plan should report execution disabled by default"
fi
require_restore_obligation_fields "restore plan" "$plan_json"
require_restore_proof_split "restore plan" "$plan_json" "unrehearsed"

restore_tmp="$(mktemp "$tmpdir/restore-disabled-response.XXXXXX")"
restore_status="$(printf 'Authorization: Bearer %s\n' "$SESSION_BEARER" | curl -sS -o "$restore_tmp" -w '%{http_code}' -H 'Content-Type: application/json' \
  --header @- \
  -H "Idempotency-Key: lab-restore-exec-disabled-$(date +%s%N)" \
  -X POST "$MANAGER_URL/api/v1/restores" \
  --data "{\"backupId\":\"$backup_id\",\"confirmation\":\"RESTORE\"}")"
if [ "$restore_status" != "409" ] || [ "$(cat "$restore_tmp" | json_error_code)" != "RESTORE_DISABLED" ]; then
  printf 'Restore execution response:\n%s\n' "$(cat "$restore_tmp")" >&2
  rm -f "$restore_tmp"
  fail "restore execution should be blocked by default with RESTORE_DISABLED"
fi
rm -f "$restore_tmp"

info "restore plan created for backup $backup_id and execution blocked by default"

dryrun_false_tmp="$(mktemp "$tmpdir/dryrun-false-disabled-response.XXXXXX")"
dryrun_false_status="$(printf 'Authorization: Bearer %s\n' "$SESSION_BEARER" | curl -sS -o "$dryrun_false_tmp" -w '%{http_code}' -H 'Content-Type: application/json' \
  --header @- \
  -H "Idempotency-Key: lab-restore-dryrun-false-disabled-$(date +%s%N)" \
  -X POST "$MANAGER_URL/api/v1/restores" \
  --data "{\"backupId\":\"$backup_id\",\"dryRun\":false,\"confirmation\":\"RESTORE\"}")"
if [ "$dryrun_false_status" != "409" ] || [ "$(cat "$dryrun_false_tmp" | json_error_code)" != "RESTORE_DISABLED" ]; then
  printf 'Restore dryRun=false response:\n%s\n' "$(cat "$dryrun_false_tmp")" >&2
  rm -f "$dryrun_false_tmp"
  fail "restore dryRun=false should still be blocked while restore is disabled"
fi
rm -f "$dryrun_false_tmp"

info "restarting Manager API with restore rehearsal explicitly enabled"
compose stop manager-api >/dev/null 2>&1 || true
compose rm -f manager-api >/dev/null 2>&1 || true
HEXDNS_ENABLE_RESTORE=true docker compose -f "$COMPOSE_FILE" --profile manager up -d manager-api >/dev/null
wait_for_manager
manager_bootstrap_login

rehearsal_backup_json="$(curl_json_bearer "$SESSION_BEARER" \
  -X POST "$MANAGER_URL/api/v1/backups" \
  -H "Idempotency-Key: lab-restore-rehearsal-backup-$(date +%s%N)" \
  --data '{"kind":"full"}')"
rehearsal_backup_id="$(printf '%s' "$rehearsal_backup_json" | json_data_field id)"
if [ -z "$rehearsal_backup_id" ]; then
  printf 'Restore rehearsal backup response:\n%s\n' "$rehearsal_backup_json" >&2
  fail "restore rehearsal backup create did not return id"
fi

rehearsal_tmp="$(mktemp "$tmpdir/rehearsal-response.XXXXXX")"
rehearsal_status="$(printf 'Authorization: Bearer %s\n' "$SESSION_BEARER" | curl -sS -o "$rehearsal_tmp" -w '%{http_code}' -H 'Content-Type: application/json' \
  --header @- \
  -H "Idempotency-Key: lab-restore-rehearsal-$(date +%s%N)" \
  -X POST "$MANAGER_URL/api/v1/restores" \
  --data "{\"backupId\":\"$rehearsal_backup_id\",\"confirmation\":\"RESTORE\"}")"
if [ "$rehearsal_status" != "202" ]; then
  printf 'Restore rehearsal response:\n%s\n' "$(cat "$rehearsal_tmp")" >&2
  rm -f "$rehearsal_tmp"
  fail "restore rehearsal should return 202 when explicitly enabled"
fi
if ! grep -q '"status":"succeeded"' "$rehearsal_tmp" || ! grep -q '"rehearsal":true' "$rehearsal_tmp" || ! grep -q '"archiveChecksumValid":true' "$rehearsal_tmp"; then
  printf 'Restore rehearsal response:\n%s\n' "$(cat "$rehearsal_tmp")" >&2
  rm -f "$rehearsal_tmp"
  fail "restore rehearsal did not verify archive checksum and complete as a dry-run job"
fi
if ! grep -q 'database replacement remains blocked' "$rehearsal_tmp"; then
  printf 'Restore rehearsal response:\n%s\n' "$(cat "$rehearsal_tmp")" >&2
  rm -f "$rehearsal_tmp"
  fail "restore rehearsal response did not preserve destructive restore boundary"
fi
require_restore_obligation_fields "restore rehearsal" "$(cat "$rehearsal_tmp")"
require_restore_proof_split "restore rehearsal" "$(cat "$rehearsal_tmp")" "rehearsed"
rm -f "$rehearsal_tmp"

rehearsal_not_available_tmp="$(mktemp "$tmpdir/rehearsal-not-available-response.XXXXXX")"
rehearsal_not_available_status="$(printf 'Authorization: Bearer %s\n' "$SESSION_BEARER" | curl -sS -o "$rehearsal_not_available_tmp" -w '%{http_code}' -H 'Content-Type: application/json' \
  --header @- \
  -H "Idempotency-Key: lab-restore-dryrun-false-$(date +%s%N)" \
  -X POST "$MANAGER_URL/api/v1/restores" \
  --data "{\"backupId\":\"$rehearsal_backup_id\",\"dryRun\":false,\"confirmation\":\"RESTORE\"}")"
if [ "$rehearsal_not_available_status" != "409" ] || [ "$(cat "$rehearsal_not_available_tmp" | json_error_code)" != "RESTORE_EXECUTION_NOT_AVAILABLE" ]; then
  printf 'Restore dryRun=false while enabled response:\n%s\n' "$(cat "$rehearsal_not_available_tmp")" >&2
  rm -f "$rehearsal_not_available_tmp"
  fail "restore dryRun=false should be rejected as execution not available"
fi
rm -f "$rehearsal_not_available_tmp"

info "restore rehearsal verified backup $rehearsal_backup_id without database replacement"
printf 'lab-restore-plan-smoke: PASS\n'
