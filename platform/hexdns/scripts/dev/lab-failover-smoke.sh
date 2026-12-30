#!/usr/bin/env bash
set -euo pipefail

COMPOSE_FILE="${COMPOSE_FILE:-deploy/lab/docker-compose.yml}"
LAB_HA_CALLER="lab-failover-smoke"
fail() { printf 'lab-failover-smoke: ERROR: %s\n' "$*" >&2; exit 1; }
info() { printf 'lab-failover-smoke: %s\n' "$*"; }
require_tool() { command -v "$1" >/dev/null 2>&1 || fail "required tool '$1' is missing"; }
compose() { docker compose -f "$COMPOSE_FILE" "$@"; }

# shellcheck source=lib/lab-ha-transfer.sh
. "$(dirname "$0")/lib/lab-ha-transfer.sh"

expect_repo() {
  local label="$1" out
  out="$(dig @"127.0.0.1" -p 1153 repo.corp.internal. A +time=2 +tries=1 +short)"
  if ! printf '%s\n' "$out" | grep -Fxq "10.20.4.11"; then
    printf '%s\n%s\n' "$label output:" "$out" >&2
    fail "$label did not resolve repo.corp.internal"
  fi
  printf '%s\n%s\n' "$label" "$out"
}

expect_external_blocked() {
  local out
  out="$(dig @"127.0.0.1" -p 1153 example.com A +time=2 +tries=1 +comments +answer || true)"
  if printf '%s\n' "$out" | awk '$1 ~ /^example\.com\.$/ && $4 == "A" { found = 1 } END { exit found ? 0 : 1 }'; then
    printf '%s\n' "$out" >&2
    fail "example.com returned public A data"
  fi
  printf '%s\n' "$out" | grep -Eq 'status: (REFUSED|SERVFAIL|NXDOMAIN)' || {
    printf '%s\n' "$out" >&2
    fail "example.com was not refused/blocked"
  }
}

restore_backend() {
  compose --profile ha up -d pdns-auth-ha-primary pdns-auth-ha-secondary ha-unbound-site-a >/dev/null 2>&1 || true
}

require_tool docker
require_tool dig

lab_ha_prepare_transfer
compose --profile ha up -d ha-unbound-site-a ha-unbound-site-b ha-dnsdist-site-a >/dev/null
sleep 3
trap restore_backend EXIT

expect_repo "normal site A dnsdist path"
info "stopping hidden primary and secondary-1 authoritative backends to prove secondary-2 transfer failover"
compose stop pdns-auth-ha-primary pdns-auth-ha-secondary >/dev/null
sleep 5
secondary_out="$(dig @127.0.0.1 -p 1355 repo.corp.internal. A +time=2 +tries=1 +short)"
printf '%s\n' "$secondary_out" | grep -Fxq "10.20.4.11" || {
  printf '%s\n' "$secondary_out" >&2
  fail "secondary-2 authoritative did not answer after primary and secondary-1 stop"
}
expect_repo "site A dnsdist path using transferred secondary-2"
expect_external_blocked
restore_backend
sleep 3
expect_repo "site A dnsdist path after backend restore"

info "resolver failover simulation passed with primary and secondary-1 unavailable"
info "PASS"
