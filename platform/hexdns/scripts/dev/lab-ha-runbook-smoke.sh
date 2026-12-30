#!/usr/bin/env bash
set -euo pipefail

fail() { printf 'lab-ha-runbook-smoke: ERROR: %s\n' "$*" >&2; exit 1; }
info() { printf 'lab-ha-runbook-smoke: %s\n' "$*"; }
inventory="examples/topology/production-two-site-ha.yaml"

scripts/airgap/installer/ha-preflight.sh --inventory "$inventory" --dry-run >/dev/null
scripts/airgap/installer/ha-replication-drill.sh --inventory "$inventory" --dry-run >/dev/null
scripts/airgap/installer/ha-failover-drill.sh --inventory "$inventory" --dry-run >/dev/null
scripts/airgap/installer/ha-cutover-plan.sh --inventory "$inventory" --dry-run >/dev/null
scripts/airgap/installer/ha-acceptance.sh --inventory "$inventory" --dry-run >/dev/null

for file in ha-preflight.json ha-replication-drill.json ha-failover-drill.json ha-cutover-plan.json ha-acceptance.json; do
  [ -s ".hexdns-airgap-work/ha-runbooks/$file" ] || fail "missing runbook artifact $file"
done
if grep -R -E 'tsig-secret|BEGIN PRIVATE KEY|lab-api-key' .hexdns-airgap-work/ha-runbooks >/dev/null; then
  fail "runbook output contains forbidden secret marker"
fi
info "HA runbook dry-runs passed and wrote sanitized artifacts"
info "PASS"
