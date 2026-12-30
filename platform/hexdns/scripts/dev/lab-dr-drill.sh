#!/usr/bin/env bash
set -euo pipefail

COMPOSE_FILE="${COMPOSE_FILE:-deploy/lab/docker-compose.yml}"
tmpdir="$(mktemp -d "${TMPDIR:-/tmp}/hexdns-dr-drill.XXXXXX")"
backup_out="$tmpdir/backup.out"
restore_out="$tmpdir/restore.out"

cleanup() {
  rm -rf "$tmpdir"
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

fail() {
  printf 'lab-dr-drill: ERROR: %s\n' "$*" >&2
  exit 1
}

require_tool() {
  if ! command -v "$1" >/dev/null 2>&1; then
    fail "required tool '$1' is missing"
  fi
}

require_tool docker
require_tool curl
require_tool python3

printf 'lab-dr-drill: starting lab if needed\n'
docker compose -f "$COMPOSE_FILE" up -d >/dev/null

printf 'lab-dr-drill: creating and verifying backup\n'
scripts/dev/lab-backup-smoke.sh >"$backup_out"

printf 'lab-dr-drill: creating restore plan and confirming execution guard\n'
scripts/dev/lab-restore-plan-smoke.sh >"$restore_out"

if ! grep -q 'lab-backup-smoke: PASS' "$backup_out"; then
  cat "$backup_out" >&2
  fail "backup portion failed"
fi
if ! grep -q 'lab-restore-plan-smoke: PASS' "$restore_out"; then
  cat "$restore_out" >&2
  fail "restore-plan portion failed"
fi

printf 'lab-dr-drill: PASS backup verification and restore planning completed without destructive restore\n'
