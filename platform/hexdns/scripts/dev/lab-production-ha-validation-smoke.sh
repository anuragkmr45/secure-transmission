#!/usr/bin/env bash
set -euo pipefail

fail() { printf 'lab-production-ha-validation-smoke: ERROR: %s\n' "$*" >&2; exit 1; }
info() { printf 'lab-production-ha-validation-smoke: %s\n' "$*"; }

valid="examples/topology/production-two-site-ha.yaml"
tmpdir="$(mktemp -d "${TMPDIR:-/tmp}/hexdns-production-ha-validation.XXXXXX")"
cleanup() {
  rm -rf "$tmpdir"
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

invalid="$tmpdir/invalid-production-ha.yaml"
invalid_result="$tmpdir/invalid-production-ha-result.json"
cat > "$invalid" <<'YAML'
product: HexDNS Airgap
deploymentName: invalid-production-ha
environment: production
strictAirgap: false
trustedCidrs:
  - 0.0.0.0/0
sites:
  - code: DC1
    production: true
nodes:
  - hostname: pdns-primary-dc1
    site: DC1
    roles: [auth-primary]
    clientFacing: true
YAML

valid_json="$(scripts/airgap/installer/validate-ha-inventory.sh --inventory "$valid")"
printf '%s\n' "$valid_json" | grep -q '"status": "pass"' || {
  printf '%s\n' "$valid_json" >&2
  fail "valid production HA inventory did not pass"
}

if scripts/airgap/installer/validate-ha-inventory.sh --inventory "$invalid" > "$invalid_result" 2>/dev/null; then
  cat "$invalid_result" >&2
  fail "invalid production HA inventory unexpectedly passed"
fi
grep -q 'deployment.hidden_primary.required' "$invalid_result" || fail "invalid inventory did not report hidden primary failure"
grep -q 'deployment.open_resolver.blocked' "$invalid_result" || fail "invalid inventory did not report open resolver failure"

info "valid inventory passed and invalid inventory failed with expected findings"
info "PASS"
