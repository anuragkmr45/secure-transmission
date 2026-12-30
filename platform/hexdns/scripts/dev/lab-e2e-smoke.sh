#!/usr/bin/env bash
set -euo pipefail

COMPOSE_FILE="${COMPOSE_FILE:-deploy/lab/docker-compose.yml}"
MANAGER_URL="${E2E_API_BASE_URL:-http://127.0.0.1:18080}"
LAB_ADMIN_USERNAME="${E2E_ADMIN_USERNAME:-lab-admin}"
LAB_ADMIN_PASSWORD="${E2E_ADMIN_PASSWORD:-$(printf 'hexdns-%s-admin-change-me' lab)}"
CREDENTIAL_ROOT=""

fail() {
  printf 'lab-e2e-smoke: ERROR: %s\n' "$*" >&2
  exit 1
}

info() {
  printf 'lab-e2e-smoke: %s\n' "$*"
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

cleanup() {
  info "cleaning lab"
  make lab-down >/dev/null 2>&1 || true
  if [ -n "$CREDENTIAL_ROOT" ] && [ -d "$CREDENTIAL_ROOT" ]; then
    rm -rf -- "$CREDENTIAL_ROOT"
    CREDENTIAL_ROOT=""
  fi
}

wait_for_manager() {
  local i
  for i in $(seq 1 90); do
    curl -fsS "$MANAGER_URL/readyz" >/dev/null 2>&1 && return 0
    sleep 1
  done
  fail "Manager API did not become ready at $MANAGER_URL"
}

bootstrap_admin() {
  local tmp status
  tmp="$(mktemp)"
  status="$(curl -sS -o "$tmp" -w '%{http_code}' \
    -H 'Content-Type: application/json' \
    -H "Idempotency-Key: lab-e2e-bootstrap-$(date +%s%N)" \
    -X POST "$MANAGER_URL/api/v1/auth/bootstrap" \
    --data "{\"username\":\"$LAB_ADMIN_USERNAME\",\"password\":\"$LAB_ADMIN_PASSWORD\",\"displayName\":\"E2E Lab Admin\"}")"
  if [ "$status" != "201" ] && [ "$status" != "409" ]; then
    cat "$tmp" >&2
    rm -f "$tmp"
    fail "bootstrap failed with HTTP $status"
  fi
  rm -f "$tmp"
}

require_tool docker
require_tool curl
require_tool npm
prepare_credentials

trap cleanup EXIT

info "resetting lab"
make lab-down >/dev/null 2>&1 || true
docker compose -f "$COMPOSE_FILE" --profile manager up -d >/dev/null
wait_for_manager
bootstrap_admin

info "running API critical E2E"
E2E_ADMIN_USERNAME_FILE="$CREDENTIAL_ROOT/admin-username" \
E2E_ADMIN_PASSWORD_FILE="$CREDENTIAL_ROOT/admin-password" \
  make e2e-critical

info "running role E2E"
E2E_ADMIN_USERNAME_FILE="$CREDENTIAL_ROOT/admin-username" \
E2E_ADMIN_PASSWORD_FILE="$CREDENTIAL_ROOT/admin-password" \
  make e2e-roles

info "running mock E2E"
E2E_ADMIN_USERNAME_FILE="$CREDENTIAL_ROOT/admin-username" \
E2E_ADMIN_PASSWORD_FILE="$CREDENTIAL_ROOT/admin-password" \
  make e2e-mock

cleanup
trap - EXIT

if docker ps --format '{{.Names}}' | grep -q '^lab-'; then
  docker ps --format '{{.Names}}' >&2
  fail "lab containers still running"
fi

info "PASS"
