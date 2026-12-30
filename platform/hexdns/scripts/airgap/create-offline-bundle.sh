#!/usr/bin/env bash
set -euo pipefail

GO_IMAGE="${GO_IMAGE:-golang:1.22-alpine}"
DOCKER="${DOCKER:-docker}"
REPO_ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$REPO_ROOT"
PRODUCT_VERSION=$(python3 scripts/release/product_version.py)
MANAGER_IMAGE="${HEXDNS_RELEASE_MANAGER_IMAGE:-hexdns/manager-api:$PRODUCT_VERSION}"
CONSOLE_IMAGE="${HEXDNS_RELEASE_CONSOLE_IMAGE:-hexdns/console:$PRODUCT_VERSION}"
BUNDLE_ROOT="${BUNDLE_ROOT:-.hexdns-airgap-bundles}"
BUNDLE_DIR="${BUNDLE_DIR:-$BUNDLE_ROOT/hexdns-airgap-$PRODUCT_VERSION}"
WORK_ROOT="${WORK_ROOT:-.hexdns-airgap-work}"
WORK_DIR="${WORK_DIR:-$WORK_ROOT/offline-$PRODUCT_VERSION}"
EVIDENCE_RUN_ID="${HEXDNS_EVIDENCE_RUN_ID:-}"
EVIDENCE_RUN_ARGS=()

fail() {
  printf 'create-offline-bundle: ERROR: %s\n' "$*" >&2
  exit 1
}

read_bool_env() {
  local name="$1"
  local default="$2"
  local value="${!name:-$default}"
  case "$value" in
    true|false) printf '%s\n' "$value" ;;
    *) fail "$name must be true or false" ;;
  esac
}

require_tool() {
  if ! command -v "$1" >/dev/null 2>&1; then
    fail "required tool '$1' is missing"
  fi
}

require_tool python3
require_tool "$DOCKER"

bundle_signing_required="$(read_bool_env HEXDNS_BUNDLE_SIGNING_REQUIRED false)"
bundle_signing_enabled="$(read_bool_env HEXDNS_BUNDLE_SIGNING_ENABLED false)"

if [ "$bundle_signing_required" = "true" ] && [ "$bundle_signing_enabled" != "true" ]; then
  fail "bundle signing is required but HEXDNS_BUNDLE_SIGNING_ENABLED is not true"
fi

if [ -n "$EVIDENCE_RUN_ID" ]; then
  case "$EVIDENCE_RUN_ID" in
    [!a-z0-9]*|*[!a-z0-9_.-]*) fail "evidence run identifier is invalid" ;;
  esac
  [ "${#EVIDENCE_RUN_ID}" -le 96 ] || fail "evidence run identifier is invalid"
  EVIDENCE_RUN_ARGS=(--label "com.hexdns.evidence.run=$EVIDENCE_RUN_ID")
fi

python3 scripts/airgap/verify-artifact-versions.py builder-reference \
  --reference "$GO_IMAGE" >/dev/null \
  || fail "Go builder image reference is invalid or floating"
for image in "$MANAGER_IMAGE" "$CONSOLE_IMAGE"; do
  python3 scripts/airgap/verify-artifact-versions.py image-reference \
    --reference "$image" --expected "$PRODUCT_VERSION" >/dev/null \
    || fail "release image reference is invalid or not qualified by the canonical product version"
done
for source_tree in "$REPO_ROOT/services/manager-api" "$REPO_ROOT/services/agent"; do
  python3 scripts/airgap/verify-artifact-versions.py source-tree --path "$source_tree" >/dev/null \
    || fail "service source tree contains a symlink or special file"
done

BUNDLE_ROOT=$(python3 scripts/airgap/resolve-output-path.py \
  --repo-root "$REPO_ROOT" --root "$BUNDLE_ROOT")
BUNDLE_DIR=$(python3 scripts/airgap/resolve-output-path.py \
  --repo-root "$REPO_ROOT" --root "$BUNDLE_ROOT" --path "$BUNDLE_DIR")
WORK_ROOT=$(python3 scripts/airgap/resolve-output-path.py \
  --repo-root "$REPO_ROOT" --root "$WORK_ROOT" --scope repo --kind work)
WORK_DIR=$(python3 scripts/airgap/resolve-output-path.py \
  --repo-root "$REPO_ROOT" --root "$WORK_ROOT" --path "$WORK_DIR" --scope repo --kind work)
case "$BUNDLE_DIR/" in "$WORK_DIR/"*) fail "bundle and work paths must not overlap" ;; esac
case "$WORK_DIR/" in "$BUNDLE_DIR/"*) fail "bundle and work paths must not overlap" ;; esac

builder_metadata=$("$DOCKER" image inspect --format '{{.Id}}|{{.Os}}|{{.Architecture}}' "$GO_IMAGE") \
  || fail "the configured Go builder image must already exist locally"
IFS='|' read -r BUILDER_IMAGE_ID BUILDER_OS BUILDER_ARCH <<EOF
$builder_metadata
EOF
case "$BUILDER_IMAGE_ID" in sha256:*) ;; *) fail "Go builder has no immutable local image ID" ;; esac

mkdir -p "$WORK_DIR/bin"
case "$REPO_ROOT,$WORK_DIR" in *,*,*) fail "build paths containing commas are unsupported" ;; esac
rm -f "$WORK_DIR/bin/hexdns-manager" "$WORK_DIR/bin/hexdns-agent"

printf 'create-offline-bundle: building manager and agent binaries\n'
active_builder=""

cleanup_active_builder() {
  [ -n "$active_builder" ] || return 0
  "$DOCKER" rm -f "$active_builder" >/dev/null 2>&1 || true
  remaining=$("$DOCKER" ps -aq --filter "name=^$active_builder$") || return 1
  [ -z "$remaining" ]
}

exit_during_build() {
  status=$?
  trap - EXIT HUP INT TERM
  cleanup_active_builder || status=1
  exit "$status"
}

run_bounded_build() {
  active_builder=$1
  shift
  trap exit_during_build EXIT HUP INT TERM
  set +e
  python3 - "${HEXDNS_BUNDLE_BUILD_TIMEOUT_SECONDS:-300}" "$@" <<'PY'
import subprocess
import sys

try:
    timeout = float(sys.argv[1])
    if not 0 < timeout <= 3600:
        raise ValueError
    result = subprocess.run(sys.argv[2:], timeout=timeout, check=False)
except (subprocess.TimeoutExpired, ValueError):
    print("create-offline-bundle: builder timed out or has an invalid timeout", file=sys.stderr)
    raise SystemExit(124)
raise SystemExit(result.returncode)
PY
  status=$?
  set -e
  trap - EXIT HUP INT TERM
  cleanup_active_builder || status=1
  active_builder=""
  return "$status"
}

build_binary() {
  source_dir=$1
  output_name=$2
  build_name="hexdns-bundle-${output_name}-$(python3 -c 'import uuid; print(uuid.uuid4().hex)')"
  local -a build_args
  build_args=(
    run --rm --pull never
    --name "$build_name" --label com.hexdns.evidence.probe=bundle-build
  )
  if [ -n "$EVIDENCE_RUN_ID" ]; then
    build_args=("${build_args[@]}" "${EVIDENCE_RUN_ARGS[@]}")
  fi
  build_args=(
    "${build_args[@]}"
    --read-only --cap-drop ALL --security-opt no-new-privileges:true
    --pids-limit 256 --memory 2g --cpus 2
    --user "$(id -u):$(id -g)"
    --tmpfs /tmp:rw,nosuid,nodev,size=1g,mode=1777
    --env HOME=/tmp --env GOCACHE=/tmp/go-build --env GOMODCACHE=/tmp/go-mod
    --env CGO_ENABLED=0
    --mount "type=bind,src=$source_dir,dst=/src,readonly"
    --mount "type=bind,src=$WORK_DIR/bin,dst=/out"
    --workdir /src
    "$BUILDER_IMAGE_ID"
    go build -trimpath -ldflags "-X main.buildVersion=$PRODUCT_VERSION" -o "/out/$output_name" "./cmd/$output_name"
  )
  run_bounded_build "$build_name" "$DOCKER" "${build_args[@]}"
}

build_binary "$REPO_ROOT/services/manager-api" hexdns-manager
build_binary "$REPO_ROOT/services/agent" hexdns-agent

python3 - "$BUNDLE_DIR" "$PRODUCT_VERSION" "$WORK_DIR/bin" \
  "$MANAGER_IMAGE" "$CONSOLE_IMAGE" "$GO_IMAGE" "$BUILDER_IMAGE_ID" \
  "$BUILDER_OS" "$BUILDER_ARCH" <<'PY'
import datetime
import hashlib
import json
import os
import platform
import shutil
import stat
import subprocess
import sys
from pathlib import Path

bundle = Path(sys.argv[1])
version = sys.argv[2]
bin_dir = Path(sys.argv[3])
manager_image, console_image = sys.argv[4:6]
builder_reference, builder_id, builder_os, builder_arch = sys.argv[6:10]
root = Path.cwd()

if bundle.exists():
    shutil.rmtree(bundle)

for path in [
    "bin", "migrations", "openapi", "docs", "deploy/lab", "deploy/compose", "deploy/observability",
    "scripts", "images/image-archives", "packages", "licenses", "sbom", "security",
    "examples/env", "examples/configs",
]:
    (bundle / path).mkdir(parents=True, exist_ok=True)

def copy_file(src, dst, mode=None):
    source_mode = src.lstat().st_mode
    if stat.S_ISLNK(source_mode) or not stat.S_ISREG(source_mode):
        raise SystemExit("create-offline-bundle: ERROR: copied source must be a regular non-symlink file")
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)
    if mode is not None:
        os.chmod(dst, mode)

def write_public_text(dst, body):
    dst.write_text(body)
    os.chmod(dst, 0o644)

def copy_tree(src, dst, sanitize=False):
    src = Path(src)
    if src.is_symlink():
        raise SystemExit("create-offline-bundle: ERROR: copied source tree must not be a symlink")
    if not src.exists():
        return
    source_mode = src.lstat().st_mode
    if stat.S_ISLNK(source_mode) or not stat.S_ISDIR(source_mode):
        raise SystemExit("create-offline-bundle: ERROR: copied source tree must be a regular directory")
    if dst.exists():
        shutil.rmtree(dst)
    dst.mkdir(parents=True, exist_ok=True)
    for item in src.rglob("*"):
        item_mode = item.lstat().st_mode
        if stat.S_ISLNK(item_mode) or not (stat.S_ISDIR(item_mode) or stat.S_ISREG(item_mode)):
            raise SystemExit("create-offline-bundle: ERROR: copied source tree contains a symlink or special file")
        rel = item.relative_to(src)
        target = dst / rel
        if item.is_dir():
            target.mkdir(parents=True, exist_ok=True)
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        if sanitize and item.suffix in {".yml", ".yaml", ".conf", ".md", ".sql", ".txt", ""}:
            text = item.read_text(errors="ignore")
            replacements = {
                "hexdns-lab-only": "${HEXDNS_MANAGER_DB_PASSWORD}",
                "pdns-lab-only": "${HEXDNS_PDNS_DB_PASSWORD}",
                "lab-api-key": "${HEXDNS_POWERDNS_API_KEY}",
                '"lab-only"': '"${HEXDNS_DNSDIST_WEB_PASSWORD}"',
                "hexdns-lab-admin-change-me": "${HEXDNS_LAB_ADMIN_PASSWORD}",
            }
            for old, new in replacements.items():
                text = text.replace(old, new)
            target.write_text(text)
            shutil.copymode(item, target)
        else:
            shutil.copy2(item, target)

copy_file(bin_dir / "hexdns-manager", bundle / "bin/hexdns-manager", 0o755)
copy_file(bin_dir / "hexdns-agent", bundle / "bin/hexdns-agent", 0o755)
copy_tree(root / "services/manager-api/migrations", bundle / "migrations")
copy_file(root / "services/manager-api/openapi/openapi.yaml", bundle / "openapi/openapi.yaml")
copy_tree(root / "docs", bundle / "docs")
# Planning state and evidence records are external attestations about the
# completed artifact. Embedding them would make the artifact contradict or
# recursively change its own final disposition and hash.
shutil.rmtree(bundle / "docs/planning", ignore_errors=True)
shutil.rmtree(bundle / "docs/release/evidence", ignore_errors=True)
copy_tree(root / "deploy/lab", bundle / "deploy/lab", sanitize=True)
copy_tree(root / "deploy/lab", bundle / "deploy/compose/lab", sanitize=True)
copy_tree(root / "deploy/observability", bundle / "deploy/observability", sanitize=True)
copy_tree(root / "services/unbound-exporter", bundle / "services/unbound-exporter", sanitize=True)

for script in [
    "install.sh", "uninstall.sh", "upgrade.sh", "rollback.sh", "preflight.sh", "verify-install.sh", "acceptance.sh",
    "validate-ha-inventory.sh", "ha-preflight.sh", "ha-acceptance.sh", "ha-failover-drill.sh",
    "ha-replication-drill.sh", "ha-cutover-plan.sh", "plan-ha-install.sh", "plan-ha-upgrade.sh", "plan-ha-rollback.sh",
]:
    copy_file(root / "scripts/airgap/installer" / script, bundle / "scripts" / script, 0o755)
for script in ["verify-bundle.sh", "verify-artifact-versions.py", "validate-bundle-manifest.sh", "save-images.sh", "load-images.sh", "verify-images.sh"]:
    copy_file(root / "scripts/airgap" / script, bundle / "scripts" / script, 0o755)

copy_file(root / "scripts/airgap/image-list.txt", bundle / "images/images.txt")
with (bundle / "images/images.txt").open("a", encoding="utf-8") as handle:
    handle.write(f"{manager_image}\n{console_image}\n")
copy_file(root / "packages/README.md", bundle / "packages/README.md")
copy_file(root / "scripts/airgap/package-list.rpm.txt", bundle / "packages/package-list.rpm.txt")
copy_file(root / "scripts/airgap/package-list.deb.txt", bundle / "packages/package-list.deb.txt")
copy_file(root / "scripts/airgap/verify-packages.sh", bundle / "scripts/verify-packages.sh", 0o755)
copy_tree(root / "licenses", bundle / "licenses")
copy_tree(root / "sbom", bundle / "sbom")
copy_tree(root / "examples", bundle / "examples")

write_public_text(bundle / "VERSION", version + "\n")
write_public_text(bundle / "README_OFFLINE_INSTALL.md", """# HexDNS Airgap Offline Bundle

This bundle is an internal release-candidate artifact. It is suitable for offline validation, production HA inventory validation, deployment-plan dry runs, install rehearsals, and UAT. It is not a final remote HA orchestrator.

Start with:

```bash
HEXDNS_TRUSTED_ARTIFACT_VERSION_VERIFIER=/trusted/verify-artifact-versions.py \
  ./scripts/verify-bundle.sh .
./scripts/preflight.sh --bundle . --mode compose-lab
./scripts/validate-ha-inventory.sh --inventory examples/topology/production-two-site-ha.yaml
./scripts/install.sh --bundle . --mode compose-lab
```

All installer scripts run in dry-run mode by default. Mutating actions require `--yes`.

Project planning state and release evidence are intentionally external to this
bundle so they can attest to its immutable manifest without a self-reference.
""")

def git_value(args, default=""):
    try:
        return subprocess.check_output(["git", *args], cwd=root, text=True, stderr=subprocess.DEVNULL).strip()
    except Exception:
        return default

now = datetime.datetime.now(datetime.UTC).isoformat().replace("+00:00", "Z")
git_commit = git_value(["rev-parse", "--short", "HEAD"], "unknown")
git_dirty = bool(git_value(["status", "--short"], ""))

write_public_text(bundle / "licenses/LICENSES_SUMMARY.md", f"""# HexDNS Airgap License Summary Placeholder

Bundle version: {version}
Source commit: {git_commit}
Network fetch allowed: no
License completeness: not claimed
Source-offer material: not included
Production release gate: legal review required

This generated placeholder keeps the offline bundle manifest fail-closed without
claiming legal completeness. Complete license inventory, source-offer material
where required, and legal approval remain external release gates.
""")

write_public_text(bundle / "licenses/OSS_NOTICES.md", f"""# HexDNS Airgap OSS Notices Placeholder

Bundle version: {version}
Source commit: {git_commit}
Network fetch allowed: no
OSS notice completeness: not claimed
Third-party license texts: not included
Production release gate: legal review required

This generated placeholder exercises the canonical OSS notices artifact path.
Production release requires complete third-party notices, applicable license
texts, source-offer material, and legal approval records.
""")

write_public_text(bundle / "packages/README.md", f"""# HexDNS Airgap Package Mirror Placeholder

Bundle version: {version}
Source commit: {git_commit}
Network fetch allowed: no
Package mirror completeness: not claimed
Package archives included: no
Production release gate: approved offline package mirror required

This generated placeholder keeps the package mirror path explicit without
claiming RPM/DEB archive completeness. Production installation must use an
approved offline package mirror with checksum and signature verification.
""")

write_public_text(bundle / "packages/package-list.rpm.txt", f"""# HexDNS Airgap RPM Package List Placeholder

Bundle version: {version}
Source commit: {git_commit}
Network fetch allowed: no
Package list completeness: bounded placeholder
Package archives included: no
Production release gate: approved offline package mirror required

ca-certificates
tar
gzip
docker
docker-compose-plugin
""")

write_public_text(bundle / "packages/package-list.deb.txt", f"""# HexDNS Airgap DEB Package List Placeholder

Bundle version: {version}
Source commit: {git_commit}
Network fetch allowed: no
Package list completeness: bounded placeholder
Package archives included: no
Production release gate: approved offline package mirror required

ca-certificates
tar
gzip
docker.io
docker-compose-plugin
""")

write_public_text(bundle / "sbom/sbom-placeholder.json", json.dumps({
    "schemaVersion": "hexdns.airgap.sbom-placeholder/v1",
    "product": "HexDNS Airgap",
    "bundleVersion": version,
    "sourceCommit": git_commit,
    "generatedAt": now,
    "placeholder": True,
    "networkFetchAllowed": False,
    "limitations": [
        "Placeholder only; generate SPDX or CycloneDX before production release."
    ],
    "components": [],
}, indent=2) + "\n")

write_public_text(bundle / "security/advisories.json", json.dumps({
    "schemaVersion": "hexdns.airgap.advisories/v1",
    "product": "HexDNS Airgap",
    "bundleVersion": version,
    "sourceCommit": git_commit,
    "generatedAt": now,
    "ingestionPolicy": {
        "offlineOnly": True,
        "networkFetchAllowed": False,
        "failClosedOnInvalidAdvisory": True,
        "humanTriageRequiredForAffected": True,
        "requiredFields": [
            "id", "source", "severity", "status", "components", "summary", "triage",
        ],
    },
    "advisories": [],
}, indent=2) + "\n")

write_public_text(bundle / "security/vulnerability-report-placeholder.json", json.dumps({
    "schemaVersion": "hexdns.airgap.vulnerability-report/v1",
    "product": "HexDNS Airgap",
    "bundleVersion": version,
    "sourceCommit": git_commit,
    "generatedAt": now,
    "scanner": {
        "mode": "placeholder",
        "networkFetchAllowed": False,
        "humanTriageRequiredForFindings": True,
        "legalReviewRequired": True,
    },
    "vulnerabilities": [],
    "limitations": [
        "Placeholder only; run approved offline vulnerability scanning and human triage before production release."
    ],
}, indent=2) + "\n")

excluded = {"manifest.json", "manifest.sha256", "manifest.sig", "checksums.sha256"}
artifacts = []
checksum_lines = []
for path in sorted(p for p in bundle.rglob("*") if p.is_file()):
    rel = path.relative_to(bundle).as_posix()
    if rel in excluded:
        continue
    body = path.read_bytes()
    digest = hashlib.sha256(body).hexdigest()
    mode = stat.S_IMODE(path.stat().st_mode)
    artifacts.append({
        "path": rel,
        "component": rel.split("/", 1)[0],
        "sizeBytes": len(body),
        "sha256": digest,
        "mode": oct(mode),
    })
    checksum_lines.append(f"{digest}  {rel}")

write_public_text(bundle / "checksums.sha256", "\n".join(checksum_lines) + "\n")

manifest = {
    "schemaVersion": "hexdns.airgap.bundle/v1",
    "product": "HexDNS Airgap",
    "productVersion": version,
    "bundleVersion": version,
    "builtAt": now,
    "git": {
        "commit": git_commit,
        "dirty": git_dirty,
    },
    "buildHost": {
        "os": platform.system(),
        "arch": platform.machine(),
        "python": platform.python_version(),
    },
    "buildInputs": {
        "goImageReference": builder_reference,
        "goImageId": builder_id,
        "goImagePlatform": f"{builder_os}/{builder_arch}",
    },
    "releaseImages": {
        "manager": manager_image,
        "console": console_image,
    },
    "antiRollback": {
        "enabled": True,
        "policyVersion": 1,
        "minimumAcceptedBundleVersion": version,
        "sourceCommit": git_commit,
        "rejectOlderBundleVersion": True,
        "rejectUnknownInstalledVersion": True,
    },
    "advisoryIngestion": {
        "enabled": True,
        "policyVersion": 1,
        "advisoryFile": "security/advisories.json",
        "offlineOnly": True,
        "networkFetchAllowed": False,
        "failClosedOnInvalidAdvisory": True,
        "humanTriageRequiredForAffected": True,
    },
    "supportedInstallModes": ["compose-lab", "single-node-dev"],
    "requiredRuntimeTools": ["sh", "tar", "sha256sum or shasum", "docker", "docker compose"],
    "requiredPorts": [53, 8080, 8081, 5432],
    "minimumResources": {"cpuCores": 2, "memoryMiB": 4096, "diskGiB": 20},
    "components": [
        "manager binary", "agent binary", "migrations", "OpenAPI", "docs",
        "sanitized lab deploy files", "observability assets", "installer scripts", "image list",
        "package mirror placeholders", "license notices", "SBOM placeholder",
        "offline security advisory manifest", "vulnerability report placeholder",
    ],
    "artifacts": artifacts + [{
        "path": "checksums.sha256",
        "component": "metadata",
        "sizeBytes": (bundle / "checksums.sha256").stat().st_size,
        "sha256": hashlib.sha256((bundle / "checksums.sha256").read_bytes()).hexdigest(),
        "mode": "0o644",
    }],
    "signature": {
        "enabled": False,
        "algorithm": "none",
        "keyId": "",
        "signatureFile": "manifest.sig",
        "publicKeyRequired": False,
    },
    "warnings": [
        "Installer scripts are dry-run first and not a full HA installer.",
        "Container images and OS packages must be mirrored separately for production.",
        "Legal review is required before relying on bundled notices/SBOM.",
        "The vulnerability report is a placeholder until approved offline scanning runs.",
    ],
}
write_public_text(bundle / "manifest.json", json.dumps(manifest, indent=2) + "\n")
manifest_hash = hashlib.sha256((bundle / "manifest.json").read_bytes()).hexdigest()
write_public_text(bundle / "manifest.sha256", f"{manifest_hash}  manifest.json\n")
write_public_text(bundle / "manifest.sig", "SIGNING_DISABLED\n")
print(bundle)
PY

if [ "$bundle_signing_enabled" = "true" ]; then
  scripts/airgap/sign-bundle.sh "$BUNDLE_DIR"
fi

HEXDNS_TRUSTED_ARTIFACT_VERSION_VERIFIER="$REPO_ROOT/scripts/airgap/verify-artifact-versions.py" \
  scripts/airgap/verify-bundle.sh "$BUNDLE_DIR"
python3 "$REPO_ROOT/scripts/airgap/verify-artifact-versions.py" \
  --docker "$DOCKER" --timeout-seconds "${HEXDNS_ARTIFACT_VERIFY_TIMEOUT_SECONDS:-20}" \
  all --expected-file "$REPO_ROOT/VERSION" --bundle "$BUNDLE_DIR" \
  --manager-image "$MANAGER_IMAGE" --console-image "$CONSOLE_IMAGE" \
  --runtime-image "${HEXDNS_ARTIFACT_RUNTIME_IMAGE:-$GO_IMAGE}"
printf 'create-offline-bundle: PASS %s\n' "$BUNDLE_DIR"
