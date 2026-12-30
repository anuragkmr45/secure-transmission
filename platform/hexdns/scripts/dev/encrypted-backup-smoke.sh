#!/usr/bin/env bash
set -euo pipefail

COMPOSE_FILE="${COMPOSE_FILE:-deploy/lab/docker-compose.yml}"
MANAGER_URL="${MANAGER_URL:-http://127.0.0.1:18080}"
LAB_ADMIN_USERNAME="${HEXDNS_LAB_ADMIN_USERNAME:-lab-admin}"
LAB_ADMIN_PASSWORD="${HEXDNS_LAB_ADMIN_PASSWORD:-hexdns-lab-admin-change-me}"
SESSION_BEARER=""
tmpdir="$(mktemp -d "${TMPDIR:-/tmp}/hexdns-encrypted-backup-smoke.XXXXXX")"
run_id="$(date +%s%N)"

fail() { printf 'encrypted-backup-smoke: ERROR: %s\n' "$*" >&2; exit 1; }
compose() { docker compose -f "$COMPOSE_FILE" "$@"; }
curl_json() { curl -fsS -H 'Content-Type: application/json' "$@"; }
. scripts/dev/lib/lab-auth.sh
json_data_field() { python3 -c 'import json,sys; data=json.load(sys.stdin).get("data") or {}; print(data.get(sys.argv[1], ""))' "$1"; }
json_error_code() { python3 -c 'import json,sys; errors=(json.load(sys.stdin).get("errors") or []); print(errors[0].get("code","") if errors else "")' 2>/dev/null || true; }

wait_for_manager() {
  for _ in $(seq 1 60); do
    curl -fsS "$MANAGER_URL/readyz" >/dev/null 2>&1 && return 0
    sleep 1
  done
  fail "Manager API did not become ready"
}

login() {
  local tmp status login_json
  tmp="$(mktemp "$tmpdir/bootstrap-response.XXXXXX")"
  status="$(lab_auth_json bootstrap "Lab Admin" | curl -sS -o "$tmp" -w '%{http_code}' -H 'Content-Type: application/json' \
    -H "Idempotency-Key: encrypted-backup-bootstrap-$(date +%s%N)" \
    -X POST "$MANAGER_URL/api/v1/auth/bootstrap" \
    --data-binary @-)"
  if [ "$status" != "201" ] && { [ "$status" != "409" ] || [ "$(cat "$tmp" | json_error_code)" != "BOOTSTRAP_DISABLED" ]; }; then
    cat "$tmp" >&2
    rm -f "$tmp"
    fail "bootstrap failed with HTTP $status"
  fi
  rm -f "$tmp"
  login_json="$(lab_auth_json login | curl_json -X POST "$MANAGER_URL/api/v1/auth/login" --data-binary @-)"
  SESSION_BEARER="$(printf '%s' "$login_json" | json_data_field token)"
  [ -n "$SESSION_BEARER" ] || fail "login did not return token"
}

command -v docker >/dev/null 2>&1 || fail "docker is missing"
command -v curl >/dev/null 2>&1 || fail "curl is missing"
command -v python3 >/dev/null 2>&1 || fail "python3 is missing"

export HEXDNS_BACKUP_ENCRYPTION_MODE=dev-auto
export HEXDNS_BACKUP_REQUIRE_ENCRYPTION=true
export HEXDNS_BACKUP_ENCRYPTION_DEV_AUTO_CREATE=true
export HEXDNS_BACKUP_ENCRYPTION_KEY_FILE="/tmp/hexdns-backup-$run_id.key"
export HEXDNS_ENABLE_RESTORE=true

cleanup() {
  rm -rf "$tmpdir"
  compose rm -f -s manager-api >/dev/null 2>&1 || true
  (
    unset HEXDNS_BACKUP_ENCRYPTION_MODE
    unset HEXDNS_BACKUP_REQUIRE_ENCRYPTION
    unset HEXDNS_BACKUP_ENCRYPTION_DEV_AUTO_CREATE
    unset HEXDNS_BACKUP_ENCRYPTION_KEY_FILE
    unset HEXDNS_ENABLE_RESTORE
    compose --profile manager up -d manager-api >/dev/null 2>&1 || true
  )
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

compose --profile manager run --rm manager-migrate >/dev/null
compose rm -f -s manager-api >/dev/null 2>&1 || true
compose --profile manager up -d manager-api >/dev/null
wait_for_manager
login

backup_json="$(curl_json_bearer "$SESSION_BEARER" \
  -X POST "$MANAGER_URL/api/v1/backups" \
  -H "Idempotency-Key: encrypted-backup-$(date +%s%N)" \
  --data '{"kind":"full"}')"
backup_id="$(printf '%s' "$backup_json" | json_data_field id)"
storage_path="$(printf '%s' "$backup_json" | json_data_field storagePath)"
checksum="$(printf '%s' "$backup_json" | json_data_field checksumSha256)"
[ -n "$backup_id" ] || fail "encrypted backup missing id"
[ -n "$storage_path" ] || fail "encrypted backup missing storage path"
[ -n "$checksum" ] || fail "encrypted backup missing checksum"
printf '%s' "$backup_json" | grep -q '"encryptionStatus":"encrypted"' || fail "backup metadata is not encrypted"
case "$storage_path" in
  *.enc) ;;
  *) fail "encrypted backup path does not end with .enc: $storage_path" ;;
esac

compose exec -T manager-api sh -c "test -f '$storage_path'" >/dev/null || fail "encrypted backup file missing in manager container"
if compose exec -T manager-api sh -c "tar -tzf '$storage_path' >/dev/null 2>&1"; then
  fail "encrypted backup archive was readable as plaintext tar.gz"
fi

verify_json="$(curl_json_bearer "$SESSION_BEARER" \
  -X POST "$MANAGER_URL/api/v1/backups/$backup_id/verify" \
  -H "Idempotency-Key: encrypted-backup-verify-$(date +%s%N)" \
  --data '{}')"
printf '%s' "$verify_json" | grep -q '"status":"verified"' || fail "encrypted backup checksum verification failed"

plan_json="$(curl_json_bearer "$SESSION_BEARER" \
  -X POST "$MANAGER_URL/api/v1/restores/plan" \
  --data "{\"backupId\":\"$backup_id\"}")"
printf '%s' "$plan_json" | grep -q 'restore requires the configured backup encryption key' || fail "restore plan missing encrypted backup warning"

restore_json="$(curl_json_bearer "$SESSION_BEARER" \
  -X POST "$MANAGER_URL/api/v1/restores" \
  -H "Idempotency-Key: encrypted-backup-restore-$(date +%s%N)" \
  --data "{\"backupId\":\"$backup_id\",\"confirmation\":\"RESTORE\"}")"
printf '%s' "$restore_json" | grep -q '"status":"succeeded"' || fail "encrypted restore rehearsal did not succeed"
printf '%s' "$restore_json" | grep -q '"archiveChecksumValid":true' || fail "encrypted restore rehearsal did not verify encrypted archive checksum"
printf '%s' "$restore_json" | grep -q '"decryptedArchiveValid":true' || fail "encrypted restore rehearsal did not verify decrypted archive"
printf '%s' "$restore_json" | grep -q '"rehearsal":true' || fail "encrypted restore response was not a rehearsal"
printf '%s' "$restore_json" | grep -q 'database replacement remains blocked' || fail "encrypted restore response lost destructive restore boundary"

printf 'encrypted-backup-smoke: PASS id=%s checksum=%s encrypted_restore_rehearsal=verified\n' "$backup_id" "$checksum"
