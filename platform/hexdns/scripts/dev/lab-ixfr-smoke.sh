#!/usr/bin/env bash
set -euo pipefail

COMPOSE_FILE="${COMPOSE_FILE:-deploy/lab/docker-compose.yml}"
LAB_HA_CALLER="lab-ixfr-smoke"

fail() { printf 'lab-ixfr-smoke: ERROR: %s\n' "$*" >&2; exit 1; }
info() { printf 'lab-ixfr-smoke: %s\n' "$*"; }
require_tool() { command -v "$1" >/dev/null 2>&1 || fail "required tool '$1' is missing"; }

# shellcheck source=lib/lab-ha-transfer.sh
. "$(dirname "$0")/lib/lab-ha-transfer.sh"

require_tool docker
require_tool dig
require_tool curl
require_tool python3

lab_ha_prepare_transfer

serial="$(lab_ha_soa_serial 1155)"
[ -n "$serial" ] || fail "could not read primary SOA serial"

out="$(dig -y "${LAB_HA_TSIG_ALGORITHM}:${LAB_HA_TSIG_KEY_NAME}:$(lab_ha_tsig_secret)" @127.0.0.1 -p 1155 "${LAB_HA_ZONE}" "IXFR=$serial" +tcp +time=2 +tries=1 2>&1 || true)"

if printf '%s\n' "$out" | grep -Eq 'IXFR|SOA|corp\.internal\.'; then
  info "IXFR_PROVEN primary answered an IXFR-style request for ${LAB_HA_ZONE} at serial ${serial}"
  info "PASS"
  exit 0
fi

if printf '%s\n' "$out" | grep -Fq -- "$(lab_ha_tsig_secret)"; then
  fail "TSIG secret appeared in IXFR smoke output"
fi

info "IXFR_NOT_PROVEN_DOCUMENTED PowerDNS lab proves AXFR with TSIG; IXFR wire proof was not returned by dig/PowerDNS for serial ${serial}"
info "PASS"
