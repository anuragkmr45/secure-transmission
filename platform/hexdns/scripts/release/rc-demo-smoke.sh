#!/usr/bin/env bash
set -euo pipefail

fail() {
  printf 'rc-demo-smoke: ERROR: %s\n' "$*" >&2
  exit 1
}

info() {
  printf 'rc-demo-smoke: %s\n' "$*"
}

run() {
  info "running: $*"
  "$@"
}

require_tool() {
  command -v "$1" >/dev/null 2>&1 || fail "required tool '$1' is missing"
}

require_tool make
require_tool docker
require_tool curl
require_tool npm

cleanup() {
  make lab-down >/dev/null 2>&1 || true
}
trap cleanup EXIT

run make lab-down
run make lab-up

for target in \
  lab-dns-smoke \
  lab-workflow-smoke \
  lab-rollback-smoke \
  observability-smoke \
  support-bundle-smoke \
  fullstack-smoke; do
  run make "$target"
done

info "PASS demo/UAT smoke path completed"
