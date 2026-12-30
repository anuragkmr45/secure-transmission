#!/usr/bin/env bash
set -euo pipefail
umask 077

REPO_ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$REPO_ROOT"

DOCKER_BIN="docker"
COMPOSE_FILE="deploy/lab/docker-compose.yml"
BUILDER_IMAGE="golang:1.22-alpine"
BUILDER_IMAGE_ID=""
TRUSTED_VERIFIER="$REPO_ROOT/scripts/airgap/verify-artifact-versions.py"
PHASE_TIMEOUT_SECONDS="${HEXDNS_VERSION_REGRESSION_PHASE_TIMEOUT_SECONDS:-1800}"
TERM_GRACE_SECONDS=45
VERIFY_TIMEOUT_SECONDS=60
RUN_ID=""
PRODUCT_VERSION=""
MANAGER_IMAGE=""
CONSOLE_IMAGE=""
BUNDLE_DIR=""
WORK_DIR=""
ENV_FILE=""
LOCK_DIR="$REPO_ROOT/.hexdns-airgap-work/version-parity-regression.lock"
HARNESS_PROJECT=""
AGENT_CONTAINER_NAME=""
BROWSER_ARTIFACT_ROOT=""
WORKTREE_BEFORE=""
LOCK_OWNED=false
WORK_OWNED=false
BUNDLE_OWNED=false
IMAGES_OWNED=false
HARNESS_OWNED=false
BROWSER_OUTPUT_OWNED=false
COMPLETED=false

fail() {
  printf 'version-parity-regression: ERROR: %s\n' "$*" >&2
  exit 1
}

info() {
  printf 'version-parity-regression: %s\n' "$*"
}

require_tool() {
  command -v "$1" >/dev/null 2>&1 || fail "required tool '$1' is missing"
}

fingerprint() {
  PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/worktree_fingerprint.py --root .
}

path_is_absent() {
  [ ! -e "$1" ] && [ ! -L "$1" ]
}

image_ids_for_ref() {
  "$DOCKER_BIN" image ls -q --filter "reference=$1"
}

inspect_image_id() {
  python3 - "$DOCKER_BIN" "$1" <<'PY'
import subprocess
import sys

try:
    result = subprocess.run(
        [
            sys.argv[1],
            "image",
            "ls",
            "-q",
            "--no-trunc",
            "--filter",
            f"reference={sys.argv[2]}",
        ],
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
except (OSError, subprocess.TimeoutExpired):
    raise SystemExit(1)
values = sorted(set(result.stdout.splitlines()))
if result.returncode != 0 or len(values) != 1 or not values[0].startswith("sha256:"):
    raise SystemExit(1)
print(values[0])
PY
}

cleanup_owned() {
  local cleanup_status=0 ids ref path

  if [ -n "$RUN_ID" ]; then
    if ids=$("$DOCKER_BIN" ps -aq --filter "label=com.hexdns.evidence.run=$RUN_ID" 2>/dev/null); then
      for id in $ids; do
        "$DOCKER_BIN" rm -f "$id" >/dev/null 2>&1 || cleanup_status=1
      done
    else
      cleanup_status=1
    fi
  fi

  if [ "$HARNESS_OWNED" = true ] && [ -n "$HARNESS_PROJECT" ]; then
    if ids=$("$DOCKER_BIN" ps -aq --filter "label=com.hexdns.evidence.project=$HARNESS_PROJECT" 2>/dev/null); then
      for id in $ids; do
        "$DOCKER_BIN" rm -f "$id" >/dev/null 2>&1 || cleanup_status=1
      done
    else
      cleanup_status=1
    fi
    "$DOCKER_BIN" compose -p "$HARNESS_PROJECT" -f "$COMPOSE_FILE" \
      --profile manager --profile agent --profile ha \
      down --volumes --remove-orphans --timeout 30 >/dev/null 2>&1 || cleanup_status=1
    scripts/ci/verify-project-cleanup.sh "$HARNESS_PROJECT" >/dev/null 2>&1 \
      || cleanup_status=1
    if ! ids=$("$DOCKER_BIN" ps -aq --filter "label=com.hexdns.evidence.project=$HARNESS_PROJECT" 2>/dev/null); then
      cleanup_status=1
    elif [ -n "$ids" ]; then
      cleanup_status=1
    fi
  fi

  if [ "$IMAGES_OWNED" = true ]; then
    for ref in "$MANAGER_IMAGE" "$CONSOLE_IMAGE"; do
      if ids=$(image_ids_for_ref "$ref" 2>/dev/null); then
        if [ -n "$ids" ]; then
          "$DOCKER_BIN" image rm "$ref" >/dev/null 2>&1 || cleanup_status=1
        fi
      else
        cleanup_status=1
      fi
    done
  fi

  if [ "$BROWSER_OUTPUT_OWNED" = true ]; then
    browser_output_present=false
    for path in \
      "$BROWSER_ARTIFACT_ROOT/test-results" \
      "$BROWSER_ARTIFACT_ROOT/playwright-report" \
      "$BROWSER_ARTIFACT_ROOT/.playwright" \
      "$BROWSER_ARTIFACT_ROOT/e2e-artifacts"; do
      if [ -e "$path" ] || [ -L "$path" ]; then
        browser_output_present=true
      fi
    done
    if [ "$browser_output_present" = true ]; then
      scripts/ci/scan-browser-artifacts.sh \
        "$BROWSER_ARTIFACT_ROOT/test-results" \
        "$BROWSER_ARTIFACT_ROOT/playwright-report" \
        "$BROWSER_ARTIFACT_ROOT/.playwright" \
        "$BROWSER_ARTIFACT_ROOT/e2e-artifacts" >/dev/null 2>&1 \
        || cleanup_status=1
    fi
    for path in \
      "$BROWSER_ARTIFACT_ROOT/test-results" \
      "$BROWSER_ARTIFACT_ROOT/playwright-report" \
      "$BROWSER_ARTIFACT_ROOT/.playwright" \
      "$BROWSER_ARTIFACT_ROOT/e2e-artifacts"; do
      rm -rf -- "$path" || cleanup_status=1
    done
  fi

  if [ "$BUNDLE_OWNED" = true ] && [ -n "$BUNDLE_DIR" ]; then
    rm -rf -- "$BUNDLE_DIR" || cleanup_status=1
  fi
  if [ "$WORK_OWNED" = true ] && [ -n "$WORK_DIR" ]; then
    rm -rf -- "$WORK_DIR" || cleanup_status=1
  fi
  if [ "$LOCK_OWNED" = true ]; then
    rmdir "$LOCK_DIR" >/dev/null 2>&1 || cleanup_status=1
    LOCK_OWNED=false
  fi

  if [ -n "$RUN_ID" ]; then
    if ! ids=$("$DOCKER_BIN" ps -aq --filter "label=com.hexdns.evidence.run=$RUN_ID" 2>/dev/null); then
      cleanup_status=1
    elif [ -n "$ids" ]; then
      cleanup_status=1
    fi
  fi
  if [ "$IMAGES_OWNED" = true ]; then
    for ref in "$MANAGER_IMAGE" "$CONSOLE_IMAGE"; do
      if ! ids=$(image_ids_for_ref "$ref" 2>/dev/null); then
        cleanup_status=1
      elif [ -n "$ids" ]; then
        cleanup_status=1
      fi
    done
  fi
  for path in "$BUNDLE_DIR" "$WORK_DIR"; do
    if [ -n "$path" ] && ! path_is_absent "$path"; then
      cleanup_status=1
    fi
  done
  if [ "$BROWSER_OUTPUT_OWNED" = true ] && [ -n "$BROWSER_ARTIFACT_ROOT" ] \
    && ! path_is_absent "$BROWSER_ARTIFACT_ROOT"; then
    cleanup_status=1
  fi
  return "$cleanup_status"
}

finish() {
  local status=$? cleanup_status=0 worktree_after=""
  trap - EXIT HUP INT TERM
  cleanup_owned || cleanup_status=1
  worktree_after=$(fingerprint) || worktree_after="fingerprint-error"
  if [ -n "$WORKTREE_BEFORE" ] && [ "$worktree_after" != "$WORKTREE_BEFORE" ]; then
    printf '%s\n' 'version-parity-regression: ERROR: reviewed worktree changed during regression' >&2
    status=1
  fi
  if [ "$cleanup_status" -ne 0 ]; then
    printf '%s\n' 'version-parity-regression: ERROR: exact cleanup could not be confirmed' >&2
    status=1
  fi
  if [ "$status" -eq 0 ] && [ "$COMPLETED" = true ]; then
    info "PASS version $PRODUCT_VERSION fingerprint $WORKTREE_BEFORE"
  fi
  exit "$status"
}

on_signal() {
  case "$1" in
    HUP) exit 129 ;;
    INT) exit 130 ;;
    TERM) exit 143 ;;
  esac
}

run_phase() {
  local phase=$1
  shift
  info "phase $phase"
  python3 - "$PHASE_TIMEOUT_SECONDS" "$TERM_GRACE_SECONDS" "$phase" "$@" <<'PY'
import os
import signal
import subprocess
import sys
import time

timeout = float(sys.argv[1])
grace = float(sys.argv[2])
phase = sys.argv[3]
command = sys.argv[4:]
if not command or not 0 < timeout <= 3600 or not 0.1 <= grace <= 120:
    print("version-parity-regression: invalid phase watchdog configuration", file=sys.stderr)
    raise SystemExit(2)

process = subprocess.Popen(command, start_new_session=True)
process_group = process.pid

def group_exists() -> bool:
    try:
        os.killpg(process_group, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True

def stop_group(exit_code: int, reason: str) -> None:
    try:
        os.killpg(process_group, signal.SIGTERM)
    except ProcessLookupError:
        pass
    deadline = time.monotonic() + grace
    while time.monotonic() < deadline:
        process.poll()
        if not group_exists():
            break
        time.sleep(0.1)
    process.poll()
    if group_exists():
        try:
            os.killpg(process_group, signal.SIGKILL)
        except ProcessLookupError:
            pass
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        pass
    print(f"version-parity-regression: phase {phase} {reason}", file=sys.stderr)
    raise SystemExit(exit_code)

def forwarded(signum, _frame):
    stop_group(128 + signum, "was interrupted")

signal.signal(signal.SIGHUP, forwarded)
signal.signal(signal.SIGINT, forwarded)
signal.signal(signal.SIGTERM, forwarded)
try:
    status = process.wait(timeout=timeout)
except subprocess.TimeoutExpired:
    stop_group(124, "timed out")
raise SystemExit(status)
PY
}

for tool in docker git make npm python3 rg; do
  require_tool "$tool"
done

for name in \
  COMPOSE_PROJECT_NAME COMPOSE_FILE HEXDNS_LAB_NETWORK CI \
  E2E_API_BASE_URL E2E_BASE_URL E2E_MOCK_BASE_URL E2E_HOST \
  E2E_API_PORT E2E_MOCK_PORT E2E_REUSE_SERVER E2E_EXPECTED_AGENT_HOSTNAME \
  E2E_ADMIN_USERNAME E2E_ADMIN_PASSWORD E2E_IGNORE_HTTPS_ERRORS \
  E2E_ARTIFACT_ROOT E2E_ROUTE_ARTIFACT_DIR HEXDNS_VERSION_REGRESSION_ARTIFACT_ROOT \
  HEXDNS_PRODUCT_VERSION HEXDNS_RC_VERSION RC_VERSION VITE_HEXDNS_APP_VERSION \
  HEXDNS_RELEASE_MANAGER_IMAGE HEXDNS_RELEASE_CONSOLE_IMAGE \
  BUNDLE_ROOT BUNDLE_DIR WORK_ROOT WORK_DIR HEXDNS_ENV_FILE \
  HEXDNS_BUNDLE_SIGNING_ENABLED HEXDNS_BUNDLE_SIGNING_KEY \
  HEXDNS_TRUSTED_ARTIFACT_VERSION_VERIFIER HEXDNS_ARTIFACT_RUNTIME_IMAGE \
  HEXDNS_EVIDENCE_RUN_ID HEXDNS_BUNDLE_BUILD_TIMEOUT_SECONDS \
  HEXDNS_ARTIFACT_VERIFY_TIMEOUT_SECONDS GO_IMAGE DOCKER DOCKER_HOST \
  DOCKER_CONTEXT COMPOSE COMPOSE_PROFILES \
  HEXDNS_AUDIT_ANCHOR_DIR HEXDNS_BACKUP_ENCRYPTION_DEV_AUTO_CREATE \
  HEXDNS_BACKUP_ENCRYPTION_KEY_FILE HEXDNS_BACKUP_ENCRYPTION_MODE \
  HEXDNS_BACKUP_REQUIRE_ENCRYPTION HEXDNS_BACKUP_RETENTION_DAYS \
  HEXDNS_DESIRED_STATE_MAX_AGE_SECONDS HEXDNS_DESIRED_STATE_SIGNING_DEV_AUTO_CREATE \
  HEXDNS_DESIRED_STATE_SIGNING_ENABLED HEXDNS_DESIRED_STATE_SIGNING_PRIVATE_KEY_FILE \
  HEXDNS_DESIRED_STATE_SIGNING_PUBLIC_KEY_FILE HEXDNS_ENABLE_RESTORE \
  HEXDNS_IDENTITY_PROVIDER HEXDNS_LAB_POWERDNS_API_KEY HEXDNS_LDAP_ENABLED \
  HEXDNS_MFA_ENABLED HEXDNS_MFA_REQUIRED_FOR_ADMINS HEXDNS_NODE_CERT_TTL_HOURS \
  HEXDNS_OIDC_ENABLED HEXDNS_PKI_CA_CERT_FILE HEXDNS_PKI_CA_KEY_FILE \
  HEXDNS_PKI_DEV_AUTO_CREATE HEXDNS_PKI_MODE; do
  if printenv "$name" >/dev/null 2>&1; then
    fail "ambient $name is forbidden for canonical regression"
  fi
done

case "$PHASE_TIMEOUT_SECONDS" in
  ''|*[!0-9]*) fail "phase timeout must be an integer from 1 through 3600" ;;
esac
if [ "$PHASE_TIMEOUT_SECONDS" -lt 1 ] || [ "$PHASE_TIMEOUT_SECONDS" -gt 3600 ]; then
  fail "phase timeout must be an integer from 1 through 3600"
fi

[ -f "$TRUSTED_VERIFIER" ] && [ ! -L "$TRUSTED_VERIFIER" ] \
  || fail "trusted artifact verifier must be a repository-owned regular non-symlink file"

PRODUCT_VERSION=$(python3 scripts/release/product_version.py) \
  || fail "canonical product version is invalid"
WORKTREE_BEFORE=$(fingerprint) || fail "could not fingerprint reviewed worktree"
baseline=$(git rev-parse --short=8 HEAD)
uuid=$(python3 -c 'import uuid; print(uuid.uuid4().hex[:12])')
RUN_ID="t0392-${baseline}-$$-${uuid}"
case "$RUN_ID" in [!a-z0-9]*|*[!a-z0-9.-]*) fail "generated run identifier is invalid" ;; esac

MANAGER_IMAGE="hexdns/version-parity-manager-${RUN_ID}:$PRODUCT_VERSION"
CONSOLE_IMAGE="hexdns/version-parity-console-${RUN_ID}:$PRODUCT_VERSION"
BUNDLE_DIR="$REPO_ROOT/.hexdns-airgap-bundles/version-parity-${RUN_ID}"
WORK_DIR="$REPO_ROOT/.hexdns-airgap-work/version-parity-${RUN_ID}"
ENV_FILE="$WORK_DIR/image-build.env"
BROWSER_ARTIFACT_ROOT="$WORK_DIR/browser"
HARNESS_PROJECT="hexdns_version_${baseline}_${RUN_ID}"
AGENT_CONTAINER_NAME="${HARNESS_PROJECT}-agent"

for path in "$REPO_ROOT/.hexdns-airgap-work" "$REPO_ROOT/.hexdns-airgap-bundles"; do
  [ ! -L "$path" ] || fail "generated-output root cannot be a symlink"
  if [ -e "$path" ] && [ ! -d "$path" ]; then
    fail "generated-output root must be a directory"
  fi
done
mkdir -p "$REPO_ROOT/.hexdns-airgap-work" "$REPO_ROOT/.hexdns-airgap-bundles"
mkdir "$LOCK_DIR" || fail "another version-parity regression owns the fixed local ports"
LOCK_OWNED=true
trap finish EXIT
trap 'on_signal HUP' HUP
trap 'on_signal INT' INT
trap 'on_signal TERM' TERM

python3 - <<'PY' || fail "one or more required loopback TCP/UDP ports are already in use"
import socket

tcp_ports = (5300, 5301, 5302, 6173, 6174, 8081, 8083, 15432, 15433, 18080)
udp_ports = (5300, 5301, 5302)
sockets = []
try:
    for socket_type, ports in ((socket.SOCK_STREAM, tcp_ports), (socket.SOCK_DGRAM, udp_ports)):
        for port in ports:
            sock = socket.socket(socket.AF_INET, socket_type)
            sock.bind(("127.0.0.1", port))
            sockets.append(sock)
finally:
    for sock in sockets:
        sock.close()
PY

BUILDER_IMAGE_ID=$(inspect_image_id "$BUILDER_IMAGE") \
  || fail "required local builder image is unavailable"
case "$BUILDER_IMAGE_ID" in sha256:*) ;; *) fail "builder image lacks an immutable local ID" ;; esac
[ "$(inspect_image_id "$BUILDER_IMAGE")" = "$BUILDER_IMAGE_ID" ] \
  || fail "builder image reference changed during preflight"

for ref in "$MANAGER_IMAGE" "$CONSOLE_IMAGE"; do
  python3 "$TRUSTED_VERIFIER" image-reference --reference "$ref" --expected "$PRODUCT_VERSION" >/dev/null
  ids=$(image_ids_for_ref "$ref") || fail "could not inventory generated image reference"
  [ -z "$ids" ] || fail "generated image reference already exists"
done
path_is_absent "$BUNDLE_DIR" || fail "generated bundle path already exists"
path_is_absent "$WORK_DIR" || fail "generated work path already exists"
scripts/ci/verify-project-cleanup.sh "$HARNESS_PROJECT" >/dev/null
ids=$("$DOCKER_BIN" ps -aq --filter "name=^${AGENT_CONTAINER_NAME}$") \
  || fail "could not inventory generated Agent container name"
[ -z "$ids" ] || fail "generated Agent container name already exists"
ids=$("$DOCKER_BIN" ps -aq --filter "label=com.hexdns.evidence.project=$HARNESS_PROJECT") \
  || fail "could not inventory generated Agent evidence project"
[ -z "$ids" ] || fail "generated Agent evidence project already exists"
ids=$("$DOCKER_BIN" ps -aq --filter "label=com.hexdns.evidence.run=$RUN_ID") \
  || fail "could not inventory evidence-run containers"
[ -z "$ids" ] || fail "generated evidence run identifier already exists"

mkdir "$WORK_DIR"
WORK_OWNED=true
ENV_FILE="$WORK_DIR/image-build.env"
cat > "$ENV_FILE" <<EOF
HEXDNS_MANAGER_IMAGE='$MANAGER_IMAGE'
HEXDNS_CONSOLE_IMAGE='$CONSOLE_IMAGE'
HEXDNS_MANAGER_FQDN='hexdns-manager.lan.internal'
HEXDNS_MANAGER_PORT='8443'
VITE_HEXDNS_API_TIMEOUT_MS='15000'
VITE_HEXDNS_ENVIRONMENT='version-parity-regression'
EOF
chmod 600 "$ENV_FILE"

run_phase strict-source env MAKEFLAGS= make contract-check-strict
run_phase quality-negative-matrix sh -c \
  'umask 022; exec env -u HEXDNS_ENABLE_RESTORE -u HEXDNS_BACKUP_RETENTION_DAYS PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py'

case "$REPO_ROOT" in *,*) fail "repository paths containing commas are unsupported" ;; esac
for component in manager-api agent; do
  test_name="hexdns-${RUN_ID}-${component}-tests"
  run_phase "${component}-unit" "$DOCKER_BIN" run --rm --pull never \
    --name "$test_name" --label "com.hexdns.evidence.run=$RUN_ID" \
    --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    --pids-limit 512 --memory 3g --cpus 2 \
    --user "$(id -u):$(id -g)" \
    --tmpfs /tmp:rw,exec,nosuid,nodev,size=2g,mode=1777 \
    --env HOME=/tmp --env GOCACHE=/tmp/go-build --env GOMODCACHE=/tmp/go-mod \
    --mount "type=bind,src=$REPO_ROOT,dst=/workspace,readonly" \
    --workdir "/workspace/services/$component" \
    "$BUILDER_IMAGE_ID" go test ./...
done

IMAGES_OWNED=true
[ "$(inspect_image_id "$BUILDER_IMAGE")" = "$BUILDER_IMAGE_ID" ] \
  || fail "builder image reference changed before image build"
run_phase force-build-images env MAKEFLAGS= HEXDNS_ENV_FILE="$ENV_FILE" \
  deploy/onprem/scripts/build-dev-images.sh --force
[ "$(inspect_image_id "$BUILDER_IMAGE")" = "$BUILDER_IMAGE_ID" ] \
  || fail "builder image reference changed during image build"

run_phase verify-fresh-images env HEXDNS_EVIDENCE_RUN_ID="$RUN_ID" \
  python3 "$TRUSTED_VERIFIER" --docker "$DOCKER_BIN" \
  --timeout-seconds "$VERIFY_TIMEOUT_SECONDS" images \
  --expected-file "$REPO_ROOT/VERSION" \
  --manager-image "$MANAGER_IMAGE" --console-image "$CONSOLE_IMAGE"

BUNDLE_OWNED=true
run_phase build-fresh-bundle env \
  DOCKER="$DOCKER_BIN" GO_IMAGE="$BUILDER_IMAGE" \
  HEXDNS_EVIDENCE_RUN_ID="$RUN_ID" HEXDNS_BUNDLE_SIGNING_ENABLED=false \
  HEXDNS_BUNDLE_BUILD_TIMEOUT_SECONDS=600 HEXDNS_ARTIFACT_VERIFY_TIMEOUT_SECONDS="$VERIFY_TIMEOUT_SECONDS" \
  HEXDNS_ARTIFACT_RUNTIME_IMAGE="$BUILDER_IMAGE_ID" \
  HEXDNS_RELEASE_MANAGER_IMAGE="$MANAGER_IMAGE" \
  HEXDNS_RELEASE_CONSOLE_IMAGE="$CONSOLE_IMAGE" \
  BUNDLE_ROOT="$REPO_ROOT/.hexdns-airgap-bundles" BUNDLE_DIR="$BUNDLE_DIR" \
  WORK_ROOT="$REPO_ROOT/.hexdns-airgap-work" WORK_DIR="$WORK_DIR" \
  scripts/airgap/create-offline-bundle.sh
[ "$(inspect_image_id "$BUILDER_IMAGE")" = "$BUILDER_IMAGE_ID" ] \
  || fail "builder image reference changed during bundle build"

run_phase verify-external-bundle env \
  HEXDNS_EVIDENCE_RUN_ID="$RUN_ID" \
  HEXDNS_TRUSTED_ARTIFACT_VERSION_VERIFIER="$TRUSTED_VERIFIER" \
  HEXDNS_ARTIFACT_RUNTIME_IMAGE="$BUILDER_IMAGE_ID" \
  HEXDNS_ARTIFACT_VERIFY_TIMEOUT_SECONDS="$VERIFY_TIMEOUT_SECONDS" \
  scripts/airgap/verify-bundle.sh "$BUNDLE_DIR"

run_phase verify-composite-parity env HEXDNS_EVIDENCE_RUN_ID="$RUN_ID" \
  python3 "$TRUSTED_VERIFIER" --docker "$DOCKER_BIN" \
  --timeout-seconds "$VERIFY_TIMEOUT_SECONDS" all \
  --expected-file "$REPO_ROOT/VERSION" --bundle "$BUNDLE_DIR" \
  --manager-image "$MANAGER_IMAGE" --console-image "$CONSOLE_IMAGE" \
  --runtime-image "$BUILDER_IMAGE_ID"

run_phase record-artifact-hashes python3 -c '
import hashlib
import sys
from pathlib import Path

bundle = Path(sys.argv[1])
for label, path in (
    ("manifest", bundle / "manifest.json"),
    ("manager_binary", bundle / "bin/hexdns-manager"),
    ("agent_binary", bundle / "bin/hexdns-agent"),
):
    print(f"version-parity-regression: artifact {label}_sha256={hashlib.sha256(path.read_bytes()).hexdigest()}")
' "$BUNDLE_DIR"

HARNESS_OWNED=true
BROWSER_OUTPUT_OWNED=true
run_phase impacted-browser-regression env HEXDNS_EVIDENCE_RUN_ID="$RUN_ID" CI= \
  HEXDNS_VERSION_REGRESSION_ARTIFACT_ROOT="$BROWSER_ARTIFACT_ROOT" \
  scripts/dev/lab-version-parity-e2e.sh regression "$RUN_ID"

COMPLETED=true
