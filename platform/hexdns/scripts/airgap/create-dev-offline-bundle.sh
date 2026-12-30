#!/usr/bin/env bash
set -euo pipefail

GO_IMAGE="${GO_IMAGE:-golang:1.22-alpine}"
DOCKER="${DOCKER:-docker}"
REPO_ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$REPO_ROOT"
PRODUCT_VERSION=$(python3 scripts/release/product_version.py)
SOURCE_COMMIT=$(git rev-parse --short HEAD 2>/dev/null || printf unknown)
GENERATED_AT=$(date -u +%Y-%m-%dT%H:%M:%SZ)
BUNDLE_ROOT="${BUNDLE_ROOT:-.hexdns-airgap-bundles}"
BUNDLE_NAME="${BUNDLE_NAME:-dev-$(date +%Y%m%d-%H%M%S)}"
BUNDLE_DIR="${1:-$BUNDLE_ROOT/$BUNDLE_NAME}"
WORK_ROOT="${WORK_ROOT:-.hexdns-airgap-work}"
WORK_DIR="${WORK_DIR:-$WORK_ROOT/dev-$BUNDLE_NAME}"

fail() {
  printf 'create-dev-offline-bundle: ERROR: %s\n' "$*" >&2
  exit 1
}

require_tool() {
  if ! command -v "$1" >/dev/null 2>&1; then
    fail "required tool '$1' is missing"
  fi
}

copy_if_exists() {
  local src="$1"
  local dst="$2"
  if [ -e "$src" ]; then
    mkdir -p "$(dirname "$dst")"
    cp -R "$src" "$dst"
  fi
}

require_tool python3
require_tool "$DOCKER"

BUNDLE_ROOT=$(python3 scripts/airgap/resolve-output-path.py \
  --repo-root "$REPO_ROOT" --root "$BUNDLE_ROOT")
BUNDLE_DIR=$(python3 scripts/airgap/resolve-output-path.py \
  --repo-root "$REPO_ROOT" --root "$BUNDLE_ROOT" --path "$BUNDLE_DIR")
WORK_ROOT=$(python3 scripts/airgap/resolve-output-path.py \
  --repo-root "$REPO_ROOT" --root "$WORK_ROOT" --scope repo --kind work)
WORK_DIR=$(python3 scripts/airgap/resolve-output-path.py \
  --repo-root "$REPO_ROOT" --root "$WORK_ROOT" --path "$WORK_DIR" --scope repo --kind work)
WORK_REL=${WORK_DIR#"$REPO_ROOT"/}
case "$BUNDLE_DIR/" in "$WORK_DIR/"*) fail "bundle and work paths must not overlap" ;; esac
case "$WORK_DIR/" in "$BUNDLE_DIR/"*) fail "bundle and work paths must not overlap" ;; esac

mkdir -p "$WORK_DIR/bin"

printf 'create-dev-offline-bundle: building manager and agent binaries\n'
"$DOCKER" run --rm -v "$PWD":/workspace -w /workspace/services/manager-api "$GO_IMAGE" \
  go build -trimpath -ldflags "-X main.buildVersion=$PRODUCT_VERSION" -o "/workspace/$WORK_REL/bin/hexdns-manager" ./cmd/hexdns-manager
"$DOCKER" run --rm -v "$PWD":/workspace -w /workspace/services/agent "$GO_IMAGE" \
  go build -trimpath -ldflags "-X main.buildVersion=$PRODUCT_VERSION" -o "/workspace/$WORK_REL/bin/hexdns-agent" ./cmd/hexdns-agent

rm -rf "$BUNDLE_DIR"
mkdir -p \
  "$BUNDLE_DIR/bin" \
  "$BUNDLE_DIR/metadata" \
  "$BUNDLE_DIR/licenses" \
  "$BUNDLE_DIR/packages" \
  "$BUNDLE_DIR/sbom" \
  "$BUNDLE_DIR/security"
cp "$WORK_DIR/bin/hexdns-manager" "$BUNDLE_DIR/bin/hexdns-manager"
cp "$WORK_DIR/bin/hexdns-agent" "$BUNDLE_DIR/bin/hexdns-agent"

copy_if_exists "services/manager-api/migrations" "$BUNDLE_DIR/migrations"
mkdir -p "$BUNDLE_DIR/openapi"
copy_if_exists "services/manager-api/openapi/openapi.yaml" "$BUNDLE_DIR/openapi/openapi.yaml"
copy_if_exists "docs" "$BUNDLE_DIR/docs"
copy_if_exists "deploy/lab" "$BUNDLE_DIR/deploy/lab"
copy_if_exists "scripts/dev" "$BUNDLE_DIR/scripts/dev"
copy_if_exists "scripts/airgap" "$BUNDLE_DIR/scripts/airgap"
cp "scripts/airgap/verify-packages.sh" "$BUNDLE_DIR/scripts/verify-packages.sh"
chmod 755 "$BUNDLE_DIR/scripts/verify-packages.sh"
copy_if_exists "Makefile" "$BUNDLE_DIR/Makefile"

for markdown in ./*.md; do
  [ -e "$markdown" ] || continue
  cp "$markdown" "$BUNDLE_DIR/$(basename "$markdown")"
done

cat > "$BUNDLE_DIR/metadata/image-list.txt" <<'EOF'
postgres:16-alpine
powerdns/pdns-auth-49:latest
mvance/unbound:latest
powerdns/dnsdist-20:2.0.7
golang:1.22-alpine
EOF

cat > "$BUNDLE_DIR/licenses/LICENSES_SUMMARY.md" <<'EOF'
# HexDNS Airgap License Summary Placeholder
EOF
cat >> "$BUNDLE_DIR/licenses/LICENSES_SUMMARY.md" <<EOF

Bundle version: $PRODUCT_VERSION
Source commit: $SOURCE_COMMIT
Network fetch allowed: no
License completeness: not claimed
Source-offer material: not included
Production release gate: legal review required

This developer smoke bundle includes a placeholder license summary so manifest
and verification paths exercise the canonical compliance artifact layout.
Complete OSS notices, source-offer material, and legal review remain external
release gates before production use.
EOF

cat > "$BUNDLE_DIR/licenses/OSS_NOTICES.md" <<'EOF'
# HexDNS Airgap OSS Notices Placeholder
EOF
cat >> "$BUNDLE_DIR/licenses/OSS_NOTICES.md" <<EOF

Bundle version: $PRODUCT_VERSION
Source commit: $SOURCE_COMMIT
Network fetch allowed: no
OSS notice completeness: not claimed
Third-party license texts: not included
Production release gate: legal review required

Use docs/legal/08_Open_Source_Evaluation_and_Licensing_Notes.md as the current
source for OSS evaluation notes. Production bundles must include complete
third-party notices and source-offer material before release.
EOF

cat > "$BUNDLE_DIR/packages/README.md" <<'EOF'
# HexDNS Airgap Package Mirror Placeholder
EOF
cat >> "$BUNDLE_DIR/packages/README.md" <<EOF

Bundle version: $PRODUCT_VERSION
Source commit: $SOURCE_COMMIT
Network fetch allowed: no
Package mirror completeness: not claimed
Package archives included: no
Production release gate: approved offline package mirror required

This developer smoke bundle does not include an offline OS package mirror.
Production validation must provide reviewed package archives and package
verification evidence from an approved offline source.
EOF

cat > "$BUNDLE_DIR/packages/package-list.rpm.txt" <<'EOF'
# HexDNS Airgap RPM Package List Placeholder
EOF
cat >> "$BUNDLE_DIR/packages/package-list.rpm.txt" <<EOF

Bundle version: $PRODUCT_VERSION
Source commit: $SOURCE_COMMIT
Network fetch allowed: no
Package list completeness: bounded placeholder
Package archives included: no
Production release gate: approved offline package mirror required

ca-certificates
tar
gzip
docker
docker-compose-plugin
EOF

cat > "$BUNDLE_DIR/packages/package-list.deb.txt" <<'EOF'
# HexDNS Airgap DEB Package List Placeholder
EOF
cat >> "$BUNDLE_DIR/packages/package-list.deb.txt" <<EOF

Bundle version: $PRODUCT_VERSION
Source commit: $SOURCE_COMMIT
Network fetch allowed: no
Package list completeness: bounded placeholder
Package archives included: no
Production release gate: approved offline package mirror required

ca-certificates
tar
gzip
docker.io
docker-compose-plugin
EOF

cat > "$BUNDLE_DIR/sbom/sbom-placeholder.json" <<EOF
{
  "schemaVersion": "hexdns.airgap.sbom-placeholder/v1",
  "product": "HexDNS Airgap",
  "bundleVersion": "$PRODUCT_VERSION",
  "sourceCommit": "$SOURCE_COMMIT",
  "generatedAt": "$GENERATED_AT",
  "placeholder": true,
  "networkFetchAllowed": false,
  "limitations": [
    "Developer smoke bundle placeholder only; generate and review a complete SBOM before production release."
  ],
  "components": []
}
EOF

cat > "$BUNDLE_DIR/security/advisories.json" <<EOF
{
  "schemaVersion": "hexdns.airgap.advisories/v1",
  "product": "HexDNS Airgap",
  "bundleVersion": "$PRODUCT_VERSION",
  "sourceCommit": "$SOURCE_COMMIT",
  "generatedAt": "$GENERATED_AT",
  "ingestionPolicy": {
    "offlineOnly": true,
    "networkFetchAllowed": false,
    "failClosedOnInvalidAdvisory": true,
    "humanTriageRequiredForAffected": true,
    "requiredFields": [
      "id",
      "source",
      "severity",
      "status",
      "components",
      "summary",
      "triage"
    ]
  },
  "advisories": []
}
EOF

cat > "$BUNDLE_DIR/security/vulnerability-report-placeholder.json" <<EOF
{
  "schemaVersion": "hexdns.airgap.vulnerability-report/v1",
  "product": "HexDNS Airgap",
  "bundleVersion": "$PRODUCT_VERSION",
  "sourceCommit": "$SOURCE_COMMIT",
  "generatedAt": "$GENERATED_AT",
  "scanner": {
    "mode": "placeholder",
    "networkFetchAllowed": false,
    "humanTriageRequiredForFindings": true,
    "legalReviewRequired": true
  },
  "vulnerabilities": [],
  "limitations": [
    "Developer smoke bundle placeholder only; run approved offline vulnerability scanning and human triage before production release."
  ]
}
EOF

manifest_path="$(scripts/airgap/create-artifact-manifest.sh "$BUNDLE_DIR")"
scripts/airgap/verify-artifact-manifest.sh "$manifest_path" "$BUNDLE_DIR"

printf 'create-dev-offline-bundle: PASS %s\n' "$BUNDLE_DIR"
