#!/usr/bin/env bash
set -euo pipefail

GO_IMAGE="${GO_IMAGE:-golang:1.22-alpine}"

fail() {
  printf 'desired-state-trust-rotation-smoke: ERROR: %s\n' "$*" >&2
  exit 1
}

info() {
  printf 'desired-state-trust-rotation-smoke: %s\n' "$*"
}

require_tool() {
  if ! command -v "$1" >/dev/null 2>&1; then
    fail "required tool '$1' is missing"
  fi
}

require_tool docker
require_tool python3

info "checking Manager active signing key selection and overlap bundle rejection"
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api "$GO_IMAGE" \
  go test ./internal/signing \
  -run 'TestSignerSelectsActivePublicKeyFromOverlapBundle|TestSignerInfoReportsDisabledAndOverlapBundle|TestNewRejectsPublicKeyOverlapBundleWithoutActiveKey|TestNewRejectsDuplicatePublicKeyOverlapBundleEntry' \
  -count=1 -v

info "checking Agent trust bundle verification and unsafe trust-anchor rejection"
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent "$GO_IMAGE" \
  go test ./internal/signing \
  -run 'TestVerifyConfiguredTrustBundleSelectsKeyByID|TestVerifyConfiguredTrustKeyRejectsUnsafeRuntimeReplacement|TestVerifyConfiguredTrustKeyRejectsTrailingPEMMaterial|TestVerifyConfiguredTrustKeyRejectsWritableTrustAnchor|TestVerifyConfiguredTrustKeyRejectsWrongOwnerTrustAnchor|TestVerifyConfiguredTrustKeyRejectsWritableTrustAnchorParent|TestVerifyConfiguredTrustKeyRejectsWritableTrustAnchorAncestor|TestVerifyConfiguredTrustKeyRejectsSymlinkedParentDirectory|TestVerifyConfiguredTrustKeyRejectsNonCanonicalPath' \
  -count=1 -v

info "checking on-prem signed desired-state custody contract"
PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_onprem_agent_signing.py

printf 'desired-state-trust-rotation-smoke: PASS\n'
