#!/usr/bin/env bash
set -euo pipefail

COMPOSE_FILE="${COMPOSE_FILE:-deploy/lab/docker-compose.yml}"
MANAGER_URL="${MANAGER_URL:-http://127.0.0.1:18080}"
LAB_ADMIN_USERNAME="${HEXDNS_LAB_ADMIN_USERNAME:-lab-admin}"
LAB_ADMIN_PASSWORD="${HEXDNS_LAB_ADMIN_PASSWORD:-hexdns-lab-admin-change-me}"
SESSION_BEARER=""
tmpdir="$(mktemp -d "${TMPDIR:-/tmp}/hexdns-backup-smoke.XXXXXX")"
manager_started_by_script=0

fail() {
  printf 'lab-backup-smoke: ERROR: %s\n' "$*" >&2
  exit 1
}

info() {
  printf 'lab-backup-smoke: %s\n' "$*"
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
  if [ "$manager_started_by_script" -eq 1 ]; then
    compose stop manager-api >/dev/null 2>&1 || true
  fi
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
    -H "Idempotency-Key: lab-backup-bootstrap-$(date +%s%N)" \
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

check_archive_exists_and_sanitized() {
  local path="$1"
  if [ -z "$path" ]; then
    fail "backup download did not return a storage path"
  fi
  compose exec -T manager-api sh -c "test -f '$path'" >/dev/null || fail "backup archive does not exist in manager container: $path"
  if compose exec -T manager-api sh -c "tar -xOzf '$path' 2>/dev/null | grep -E 'hexdns_tok|hexdns_node|hexdns_enroll|BEGIN PRIVATE KEY|lab-api-key|hexdns-lab-admin-change-me' >/dev/null"; then
    fail "backup archive contains a forbidden secret marker"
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
  manager_started_by_script=0
else
  compose rm -f manager-api >/dev/null 2>&1 || true
  compose --profile manager up -d manager-api >/dev/null
  manager_started_by_script=1
fi

wait_for_manager
manager_bootstrap_login

backup_json="$(curl_json_bearer "$SESSION_BEARER" \
  -X POST "$MANAGER_URL/api/v1/backups" \
  -H "Idempotency-Key: lab-backup-create-$(date +%s%N)" \
  --data '{"kind":"full"}')"
backup_id="$(printf '%s' "$backup_json" | json_data_field id)"
checksum="$(printf '%s' "$backup_json" | json_data_field checksumSha256)"
if [ -z "$backup_id" ] || [ -z "$checksum" ]; then
  printf 'Backup response:\n%s\n' "$backup_json" >&2
  fail "backup create did not return id and checksum"
fi

verify_json="$(curl_json_bearer "$SESSION_BEARER" \
  -X POST "$MANAGER_URL/api/v1/backups/$backup_id/verify" \
  -H "Idempotency-Key: lab-backup-verify-$(date +%s%N)" \
  --data '{}')"
if ! printf '%s' "$verify_json" | grep -q '"status":"verified"'; then
  printf 'Verify response:\n%s\n' "$verify_json" >&2
  fail "backup verification did not mark backup verified"
fi

manifest_json="$(curl_json_bearer "$SESSION_BEARER" "$MANAGER_URL/api/v1/backups/$backup_id/manifest")"
if ! printf '%s' "$manifest_json" | grep -q '"archiveChecksumSha256"'; then
  printf 'Manifest response:\n%s\n' "$manifest_json" >&2
  fail "backup manifest is missing archive checksum"
fi

download_json="$(curl_json_bearer "$SESSION_BEARER" "$MANAGER_URL/api/v1/backups/$backup_id/download")"
archive_path="$(printf '%s' "$download_json" | json_data_field storagePath)"
check_archive_exists_and_sanitized "$archive_path"

info "backup $backup_id verified with checksum $checksum"
printf 'lab-backup-smoke: PASS\n'
