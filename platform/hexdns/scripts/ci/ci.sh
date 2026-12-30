#!/bin/sh
set -eu

repo_root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$repo_root"

requested_compose_file=${COMPOSE_FILE:-deploy/lab/docker-compose.yml}
unset COMPOSE_FILE COMPOSE_PROJECT_NAME HEXDNS_LAB_NETWORK
COMPOSE_FILE=$requested_compose_file
COMPOSE_PROJECT_NAME="hexdns_ci_$(git rev-parse --short=8 HEAD)_$(date +%s)_$$"
HEXDNS_LAB_NETWORK="${COMPOSE_PROJECT_NAME}_lab"
RUNTIME_STARTED=false

fingerprint() {
  PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/worktree_fingerprint.py
}

candidate_fingerprint=$(fingerprint)

finish() {
  result=$?
  trap - EXIT

  if [ "$RUNTIME_STARTED" = true ]; then
    if ! docker compose -p "$COMPOSE_PROJECT_NAME" -f "$COMPOSE_FILE" --profile manager --profile ha down --volumes --remove-orphans --timeout 30; then
      printf '%s\n' "ERROR: CI could not tear down isolated Compose project $COMPOSE_PROJECT_NAME." >&2
      result=1
    fi

    if ! scripts/ci/verify-project-cleanup.sh "$COMPOSE_PROJECT_NAME"; then
      result=1
    fi
  fi

  final_fingerprint=$(fingerprint) || final_fingerprint="fingerprint-error"
  if [ "$candidate_fingerprint" != "$final_fingerprint" ]; then
    printf '%s\n' 'ERROR: CI changed candidate content or semantic index state.' >&2
    git status --short >&2 || true
    result=1
  fi
  exit "$result"
}
trap finish EXIT

before_static_fingerprint=$candidate_fingerprint

make docs-check
make tracker-check
make contract-check

after_static_fingerprint=$(fingerprint)
if [ "$before_static_fingerprint" != "$after_static_fingerprint" ]; then
  printf '%s\n' 'ERROR: static planning/contract validation changed candidate content or index state.' >&2
  git status --short >&2
  exit 1
fi

printf '%s\n' 'PASS static validators preserved tracked and non-ignored untracked content/index state.'
printf '%s\n' 'INFO Git-ignored generated output is intentionally outside the mutation fingerprint.'

# The hardening smoke owns an isolated Manager project and intentionally
# rejects ambient Compose identity. Run it before the shared lab starts;
# the remaining security smokes below exercise that shared lab.
env -u COMPOSE_PROJECT_NAME -u HEXDNS_LAB_NETWORK make -j1 security-hardening-smoke

export COMPOSE_FILE
export COMPOSE_PROJECT_NAME
export HEXDNS_LAB_NETWORK
docker info >/dev/null

make test-unit
printf '%s\n' "INFO starting isolated Compose project $COMPOSE_PROJECT_NAME"
RUNTIME_STARTED=true
docker compose -p "$COMPOSE_PROJECT_NAME" -f "$COMPOSE_FILE" up -d --wait --wait-timeout 120 manager-db pdns-db pdns-auth unbound dnsdist
make -j1 test-integration
make -j1 test-regression
make -j1 log-redaction-smoke audit-integrity-smoke compliance-smoke identity-smoke secret-scan

if [ "${HEXDNS_CI_INCLUDE_UAT:-false}" = "true" ]; then
  make test-uat
else
  printf '%s\n' 'SKIP UAT: set HEXDNS_CI_INCLUDE_UAT=true to include the role-based browser UAT suite.'
fi
