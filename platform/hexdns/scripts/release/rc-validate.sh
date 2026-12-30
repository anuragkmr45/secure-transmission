#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$REPO_ROOT"

MODE="${HEXDNS_RC_VALIDATE_MODE:-full}"
COMPOSE_FILE="${COMPOSE_FILE:-deploy/lab/docker-compose.yml}"
SOURCE_VERSION=$(python3 scripts/release/product_version.py)
VERSION="$SOURCE_VERSION"
RUNTIME_STARTED=false
CANDIDATE_BEFORE=""

fail() {
  printf 'rc-validate: ERROR: %s\n' "$*" >&2
  exit 1
}

info() {
  printf 'rc-validate: %s\n' "$*"
}

run() {
  info "running: $*"
  "$@"
}

require_tool() {
  command -v "$1" >/dev/null 2>&1 || fail "required tool '$1' is missing"
}

fingerprint() {
  PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/worktree_fingerprint.py
}

finish() {
  result=$?
  trap - EXIT

  if [ "$RUNTIME_STARTED" = true ]; then
    docker compose -f "$COMPOSE_FILE" --profile manager --profile ha down >/dev/null 2>&1 || true
    make lab-down >/dev/null 2>&1 || true
  fi

  if [ -n "$CANDIDATE_BEFORE" ]; then
    candidate_after=$(fingerprint) || candidate_after="fingerprint-error"
    if [ "$CANDIDATE_BEFORE" != "$candidate_after" ]; then
      printf '%s\n' 'rc-validate: ERROR: validation changed candidate content or semantic index state.' >&2
      git status --short >&2 || true
      result=1
    fi
  fi

  if [ "$result" -ne 0 ]; then
    printf '%s\n' 'rc-validate: NO-GO; one or more required release gates did not pass.' >&2
  fi
  exit "$result"
}

case "$MODE" in
  static|full) ;;
  *) fail "HEXDNS_RC_VALIDATE_MODE must be 'static' or 'full'" ;;
esac
[ "$VERSION" = "$SOURCE_VERSION" ] || fail "HEXDNS_RC_VERSION must exactly match candidate VERSION ($SOURCE_VERSION)"

require_tool git
require_tool docker
require_tool make
require_tool python3
require_tool ruby

repo_root=$(git rev-parse --show-toplevel)
[ "$repo_root" = "$REPO_ROOT" ] || fail "script path is not inside the candidate Git worktree"
CANDIDATE_BEFORE=$(fingerprint)
trap finish EXIT

candidate_sha=$(git rev-parse HEAD)
candidate_status=$(git status --porcelain=v1 --untracked-files=all)
if [ -n "$candidate_status" ]; then
  printf '%s\n' "$candidate_status" >&2
  fail "release candidates must be a clean, committed worktree"
fi

info "validating exact HexDNS Airgap RC candidate $candidate_sha ($VERSION)"
info "candidate fingerprint $CANDIDATE_BEFORE"
info "Git-ignored generated outputs are excluded from the fingerprint by policy."

run git diff --check
run git diff --cached --check

# A releasable PASS requires canonical planning evidence and strict, zero-gap
# contract/runtime hardening. Known-deviation mode is intentionally not accepted.
run make docs-check
run make tracker-check
run make contract-check-strict
run make runtime-hardening-check

# Everything below is check/build/package behavior. Fixture generation and
# gofmt -w are maintainer actions and are deliberately absent from this runner.
run make frontend-contract-fixtures-check
run make api-contract-smoke
run make fmt-check
run make test
run make lint
run make build-manager build-agent
run make frontend-build
run make frontend-lint
run make airgap-bundle-smoke
run make offline-bundle
run make verify-offline-bundle
run make rc-bundle

if [ "$MODE" = "static" ]; then
  info "PASS static RC validation complete for $candidate_sha"
  exit 0
fi

RUNTIME_STARTED=true
run make lab-up
for target in \
  lab-dns-smoke \
  lab-workflow-smoke \
  lab-rollback-smoke \
  lab-agent-smoke \
  lab-agent-secure-smoke \
  lab-service-health-smoke \
  lab-secure-dns-smoke \
  backup-smoke \
  restore-plan-smoke \
  support-bundle-smoke \
  metrics-smoke \
  observability-smoke \
  acceptance-smoke \
  lab-acceptance-smoke \
  installer-acceptance-smoke \
  security-hardening-smoke \
  audit-integrity-smoke \
  compliance-smoke \
  identity-smoke \
  audit-anchor-smoke \
  encrypted-backup-smoke \
  lab-ha-smoke \
  lab-zone-replication-smoke \
  lab-tsig-transfer-smoke \
  lab-failover-smoke \
  lab-ixfr-smoke \
  lab-dnssec-smoke \
  lab-production-ha-validation-smoke \
  lab-deployment-plan-smoke \
  lab-ha-runbook-smoke \
  installer-ha-plan-smoke \
  installer-ha-upgrade-plan-smoke \
  installer-ha-rollback-plan-smoke \
  installer-ha-acceptance-smoke; do
  run make "$target"
done

run make fullstack-smoke
run make rc-demo-smoke
run make secret-scan
run make bundle-secret-scan
run env HEXDNS_REQUIRE_SUPPORT_BUNDLE_SCAN=true make support-secret-scan

info "PASS full RC validation complete for $candidate_sha"
