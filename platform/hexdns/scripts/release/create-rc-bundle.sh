#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$REPO_ROOT"
VERSION=$(python3 scripts/release/product_version.py)
RC_BUNDLE_ROOT="${RC_BUNDLE_ROOT:-.hexdns-rc-bundles}"
RC_BUNDLE_DIR="${RC_BUNDLE_DIR:-$RC_BUNDLE_ROOT/hexdns-airgap-$VERSION}"

fail() {
  printf 'create-rc-bundle: ERROR: %s\n' "$*" >&2
  exit 1
}

require_tool() {
  command -v "$1" >/dev/null 2>&1 || fail "required tool '$1' is missing"
}

require_tool docker
require_tool python3

RC_BUNDLE_ROOT=$(python3 scripts/airgap/resolve-output-path.py \
  --repo-root "$REPO_ROOT" --root "$RC_BUNDLE_ROOT")
RC_BUNDLE_DIR=$(python3 scripts/airgap/resolve-output-path.py \
  --repo-root "$REPO_ROOT" --root "$RC_BUNDLE_ROOT" --path "$RC_BUNDLE_DIR")
mkdir -p "$RC_BUNDLE_ROOT"

printf 'create-rc-bundle: generating %s\n' "$RC_BUNDLE_DIR"
HEXDNS_PRODUCT_VERSION="$VERSION" \
  BUNDLE_ROOT="$RC_BUNDLE_ROOT" \
  BUNDLE_DIR="$RC_BUNDLE_DIR" \
  scripts/airgap/create-offline-bundle.sh

printf '%s\n' "$RC_BUNDLE_DIR" > "$RC_BUNDLE_ROOT/latest.txt"
printf 'create-rc-bundle: PASS %s\n' "$RC_BUNDLE_DIR"
