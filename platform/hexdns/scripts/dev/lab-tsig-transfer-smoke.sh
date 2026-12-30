#!/usr/bin/env bash
set -euo pipefail

COMPOSE_FILE="${COMPOSE_FILE:-deploy/lab/docker-compose.yml}"
LAB_HA_CALLER="lab-tsig-transfer-smoke"

fail() { printf 'lab-tsig-transfer-smoke: ERROR: %s\n' "$*" >&2; exit 1; }
info() { printf 'lab-tsig-transfer-smoke: %s\n' "$*"; }
require_tool() { command -v "$1" >/dev/null 2>&1 || fail "required tool '$1' is missing"; }

# shellcheck source=lib/lab-ha-transfer.sh
. "$(dirname "$0")/lib/lab-ha-transfer.sh"

assert_no_zone_records() {
  local label="$1" out="$2"
  if printf '%s\n' "$out" | grep -Eq 'repo\.corp\.internal\.|git\.corp\.internal\.|registry\.corp\.internal\.'; then
    printf '%s\n%s\n' "$label output:" "$out" >&2
    fail "$label exposed corp.internal zone records"
  fi
}

require_tool docker
require_tool dig
require_tool curl
require_tool python3

lab_ha_prepare_transfer

secondary_repo="$(dig @127.0.0.1 -p 1255 repo.corp.internal. A +time=2 +tries=1 +short)"
printf '%s\n' "$secondary_repo" | grep -Fxq "10.20.4.11" || {
  printf '%s\n' "$secondary_repo" >&2
  fail "secondary did not contain transferred repo.corp.internal record"
}
secondary_2_repo="$(dig @127.0.0.1 -p 1355 repo.corp.internal. A +time=2 +tries=1 +short)"
printf '%s\n' "$secondary_2_repo" | grep -Fxq "10.20.4.11" || {
  printf '%s\n' "$secondary_2_repo" >&2
  fail "secondary-2 did not contain transferred repo.corp.internal record"
}

no_key_axfr="$(dig @127.0.0.1 -p 1155 corp.internal. AXFR +time=2 +tries=1 2>&1 || true)"
assert_no_zone_records "no-key AXFR" "$no_key_axfr"

wrong_key_axfr="$(dig -y hmac-sha256:hexdns-lab-transfer:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= @127.0.0.1 -p 1155 corp.internal. AXFR +time=2 +tries=1 2>&1 || true)"
assert_no_zone_records "wrong-key AXFR" "$wrong_key_axfr"

if printf '%s\n%s\n' "$no_key_axfr" "$wrong_key_axfr" | grep -Fq -- "$(lab_ha_tsig_secret)"; then
  fail "TSIG secret appeared in smoke output"
fi

info "correct TSIG transfer populated both secondaries with repo.corp.internal. -> 10.20.4.11"
info "no-key AXFR did not expose zone records"
info "wrong-key AXFR did not expose zone records"
info "PASS"
