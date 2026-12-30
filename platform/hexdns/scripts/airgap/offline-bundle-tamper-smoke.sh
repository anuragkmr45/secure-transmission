#!/usr/bin/env bash
set -euo pipefail

tmp_root="/tmp/hexdns-offline-tamper-$(date +%s)"
tmp_bundle="$tmp_root/candidate"
BUNDLE_ROOT="$tmp_root" BUNDLE_DIR="$tmp_bundle" scripts/airgap/create-offline-bundle.sh >/dev/null
HEXDNS_TRUSTED_ARTIFACT_VERSION_VERIFIER="$PWD/scripts/airgap/verify-artifact-versions.py" \
  scripts/airgap/verify-bundle.sh "$tmp_bundle" >/dev/null
printf '\ntamper\n' >> "$tmp_bundle/VERSION"
if HEXDNS_TRUSTED_ARTIFACT_VERSION_VERIFIER="$PWD/scripts/airgap/verify-artifact-versions.py" \
  scripts/airgap/verify-bundle.sh "$tmp_bundle" >/tmp/hexdns-tamper.out 2>&1; then
  printf 'offline-bundle-tamper-smoke: verifier unexpectedly passed after tamper\n' >&2
  exit 1
fi
printf 'offline-bundle-tamper-smoke: PASS verifier failed after tamper\n'
