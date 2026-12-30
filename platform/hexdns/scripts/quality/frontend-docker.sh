#!/usr/bin/env bash
set -euo pipefail
umask 077

REPO_ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$REPO_ROOT"

readonly BUN_IMAGE_REF="oven/bun@sha256:e90cdbaf9ccdb3d4bd693aa335c3310a6004286a880f62f79b18f9b1312a8ec3"
readonly BUN_IMAGE_ID="sha256:e90cdbaf9ccdb3d4bd693aa335c3310a6004286a880f62f79b18f9b1312a8ec3"
readonly PLAYWRIGHT_IMAGE_REF="mcr.microsoft.com/playwright@sha256:9bd26ad900bb5e0f4dee75839e957a89ae89c2b7ab1e76050e559790e946b948"
readonly PLAYWRIGHT_IMAGE_ID="sha256:9bd26ad900bb5e0f4dee75839e957a89ae89c2b7ab1e76050e559790e946b948"
readonly IMAGE_REPOSITORY="hexdns/frontend-quality"
readonly MANAGER_IMAGE_REPOSITORY="hexdns/frontend-quality-manager"
readonly POSTGRES_IMAGE_REF="postgres:16-alpine"
readonly WORK_ROOT="$REPO_ROOT/.hexdns-airgap-work"
readonly EXPECTED_PLATFORM="linux/arm64"

PRODUCT_VERSION=""
LOCK_SHA256=""
SOURCE_FINGERPRINT=""
QUALITY_IMAGE=""
QUALITY_IMAGE_ID=""
MANAGER_IMAGE=""
MANAGER_APPROVAL_FILE=""
POSTGRES_APPROVAL_FILE=""
APPROVAL_FILE=""
BUILD_CONTEXT_ROOT=""
BUILD_CONTEXT_SHA256=""
APPROVED_CONTEXT_SHA256=""
HOST_UID=""
HOST_GID=""
RUN_ID=""
CONTAINER_NAME=""
CONTAINER_ID=""
CONTAINER_OPERATION=""
ARTIFACT_ROOT=""
ARTIFACT_OWNED=false
CONTRACT_SECRET_FILES=()
SCAN_ATTEMPTED=false
SCAN_STATUS=0
RUN_STARTED_EPOCH=""
RUN_MANIFEST_FINALIZED=false

fail() {
  printf 'frontend-docker: ERROR: %s\n' "$*" >&2
  exit 2
}

info() {
  printf 'frontend-docker: %s\n' "$*"
}

require_tool() {
  command -v "$1" >/dev/null 2>&1 || fail "required tool '$1' is missing"
}

path_is_absent() {
  [ ! -e "$1" ] && [ ! -L "$1" ]
}

file_mode() {
  local value
  if value=$(stat -f '%Lp' "$1" 2>/dev/null); then
    printf '%s\n' "$value"
    return
  fi
  stat -c '%a' "$1" 2>/dev/null
}

file_owner() {
  local value
  if value=$(stat -f '%u' "$1" 2>/dev/null); then
    printf '%s\n' "$value"
    return
  fi
  stat -c '%u' "$1" 2>/dev/null
}

prepare_work_root() {
  local owner mode
  if path_is_absent "$WORK_ROOT"; then
    mkdir "$WORK_ROOT" || fail "could not create the approved work root"
  else
    [ -d "$WORK_ROOT" ] && [ ! -L "$WORK_ROOT" ] \
      || fail "approved work root must be a real directory"
    owner=$(file_owner "$WORK_ROOT") \
      || fail "could not inspect approved work-root ownership"
    [ "$owner" = "$HOST_UID" ] \
      || fail "approved work root must be owned by the invoking user"
    chmod 0700 "$WORK_ROOT" \
      || fail "could not make the approved work root private"
  fi
  owner=$(file_owner "$WORK_ROOT") \
    || fail "could not inspect approved work-root ownership"
  mode=$(file_mode "$WORK_ROOT") \
    || fail "could not inspect approved work-root permissions"
  [ "$owner" = "$HOST_UID" ] && [ "$mode" = 700 ] \
    || fail "approved work root ownership or permissions are invalid"
}

run_phase() {
  local phase=$1
  local timeout_seconds=$2
  shift 2
  python3 - "$timeout_seconds" "$phase" "$@" <<'PY'
import os
import signal
import stat
import subprocess
import sys
import time

timeout = float(sys.argv[1])
phase = sys.argv[2]
command = sys.argv[3:]
artifact_root = os.environ.get("HEXDNS_FRONTEND_WATCH_ROOT")
if not command or not 0 < timeout <= 3600:
    print("frontend-docker: invalid watchdog configuration", file=sys.stderr)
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

def stop_group(code: int, reason: str) -> None:
    try:
        os.killpg(process_group, signal.SIGTERM)
    except ProcessLookupError:
        pass
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline and group_exists():
        process.poll()
        time.sleep(0.1)
    if group_exists():
        try:
            os.killpg(process_group, signal.SIGKILL)
        except ProcessLookupError:
            pass
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        pass
    print(f"frontend-docker: phase {phase} {reason}", file=sys.stderr)
    raise SystemExit(code)

def artifacts_within_bounds() -> bool:
    if not artifact_root:
        return True
    entries = 0
    total = 0
    try:
        for current, directories, names in os.walk(artifact_root, followlinks=False):
            for name in directories:
                metadata = os.lstat(os.path.join(current, name))
                if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
                    return False
                entries += 1
                if entries > 20_000:
                    return False
            for name in names:
                metadata = os.lstat(os.path.join(current, name))
                if not stat.S_ISREG(metadata.st_mode):
                    return False
                entries += 1
                total += metadata.st_size
                if entries > 20_000 or metadata.st_size > 256 * 1024 * 1024 or total > 1024 * 1024 * 1024:
                    return False
    except OSError:
        return False
    return True

def forward(signum, _frame):
    stop_group(128 + signum, "was interrupted")

signal.signal(signal.SIGHUP, forward)
signal.signal(signal.SIGINT, forward)
signal.signal(signal.SIGTERM, forward)
deadline = time.monotonic() + timeout
next_artifact_check = 0.0
while True:
    result = process.poll()
    if result is not None:
        break
    now = time.monotonic()
    if now >= deadline:
        stop_group(124, "timed out")
    if artifact_root and now >= next_artifact_check:
        if not artifacts_within_bounds():
            stop_group(125, "exceeded artifact bounds")
        next_artifact_check = now + 1.0
    time.sleep(0.1)
raise SystemExit(result)
PY
}

scan_artifacts_once() {
  if [ "$SCAN_ATTEMPTED" = true ]; then
    return "$SCAN_STATUS"
  fi
  SCAN_ATTEMPTED=true
  if [ -z "$ARTIFACT_ROOT" ]; then
    return 0
  fi
  scan_args=(--artifact-root "$ARTIFACT_ROOT")
  if [ "${#CONTRACT_SECRET_FILES[@]}" -gt 0 ]; then
    for secret_file in "${CONTRACT_SECRET_FILES[@]}"; do
      scan_args+=(--secret-file "$secret_file")
    done
  fi
  if run_phase artifact-structure-scan 120 python3 \
    scripts/quality/scan_frontend_quality_artifacts.py "${scan_args[@]}" \
    && run_phase artifact-pattern-scan 120 \
      scripts/ci/scan-browser-artifacts.sh "$ARTIFACT_ROOT"; then
    SCAN_STATUS=0
  else
    SCAN_STATUS=$?
  fi
  return "$SCAN_STATUS"
}

validate_artifact_bounds() {
  python3 - "$ARTIFACT_ROOT" <<'PY'
import os
import stat
import sys

root = os.path.realpath(sys.argv[1])
maximum_files = 20_000
maximum_file_bytes = 256 * 1024 * 1024
maximum_total_bytes = 1024 * 1024 * 1024
entries = 0
total = 0
for current, directories, names in os.walk(root, followlinks=False):
    for name in directories:
        metadata = os.lstat(os.path.join(current, name))
        if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
            print("frontend-docker: ERROR: artifact tree contains a symbolic link", file=sys.stderr)
            raise SystemExit(1)
        entries += 1
        if entries > maximum_files:
            print("frontend-docker: ERROR: artifact bounds were exceeded", file=sys.stderr)
            raise SystemExit(1)
    for name in names:
        path = os.path.join(current, name)
        metadata = os.lstat(path)
        if not stat.S_ISREG(metadata.st_mode):
            print("frontend-docker: ERROR: artifact tree contains a non-regular file", file=sys.stderr)
            raise SystemExit(1)
        entries += 1
        total += metadata.st_size
        if entries > maximum_files or metadata.st_size > maximum_file_bytes or total > maximum_total_bytes:
            print("frontend-docker: ERROR: artifact bounds were exceeded", file=sys.stderr)
            raise SystemExit(1)
raise SystemExit(0)
PY
}

validate_container_artifact_bounds() {
  local container_id=$1
  run_phase container-artifact-bounds 120 docker exec "$container_id" \
    node --input-type=module -e '
import { lstatSync, opendirSync } from "node:fs";
import { join } from "node:path";

try {
  const root = "/artifacts";
  const rootMetadata = lstatSync(root);
  if (!rootMetadata.isDirectory() || rootMetadata.isSymbolicLink()) throw new Error();
  const pending = [root];
  let entries = 0;
  let totalBytes = 0;
  while (pending.length > 0) {
    const current = pending.pop();
    const directory = opendirSync(current);
    try {
      while (true) {
        const entry = directory.readSync();
        if (entry === null) break;
        entries += 1;
        if (entries > 20_000) throw new Error();
        const path = join(current, entry.name);
        const metadata = lstatSync(path);
        if (metadata.isSymbolicLink()) throw new Error();
        if (metadata.isDirectory()) {
          pending.push(path);
        } else if (metadata.isFile()) {
          totalBytes += metadata.size;
          if (metadata.size > 256 * 1024 * 1024 || totalBytes > 1024 * 1024 * 1024) {
            throw new Error();
          }
        } else {
          throw new Error();
        }
      }
    } finally {
      directory.closeSync();
    }
  }
} catch {
  console.error("frontend-quality: container artifact bounds are invalid");
  process.exit(1);
}
'
}

container_is_owned() {
  local id=$1 expected_name=$2 expected_operation=$3 actual
  actual=$(docker inspect --format '{{.Name}}' "$id" 2>/dev/null) || return 1
  [ "$actual" = "/$expected_name" ] || return 1
  actual=$(docker inspect --format '{{.Image}}' "$id" 2>/dev/null) || return 1
  [ "$actual" = "$QUALITY_IMAGE_ID" ] || return 1
  actual=$(docker inspect --format '{{index .Config.Labels "com.hexdns.frontend-quality.run"}}' "$id" 2>/dev/null) || return 1
  [ "$actual" = "$RUN_ID" ] || return 1
  actual=$(docker inspect --format '{{index .Config.Labels "com.hexdns.frontend-quality.operation"}}' "$id" 2>/dev/null) || return 1
  [ "$actual" = "$expected_operation" ] || return 1
}

cleanup() {
  local result=$? cleanup_status=0 ids="" after=""
  trap - EXIT HUP INT TERM
  if [ -n "$CONTAINER_ID" ]; then
    if container_is_owned "$CONTAINER_ID" "$CONTAINER_NAME" "$CONTAINER_OPERATION"; then
      docker rm -f "$CONTAINER_ID" >/dev/null 2>&1 || cleanup_status=1
    elif docker inspect "$CONTAINER_ID" >/dev/null 2>&1; then
      cleanup_status=1
    fi
    CONTAINER_ID=""
  fi
  if [ -n "$RUN_ID" ]; then
    if ids=$(docker ps -aq --filter "label=com.hexdns.frontend-quality.run=$RUN_ID" 2>/dev/null); then
      for id in $ids; do
        if container_is_owned "$id" "$CONTAINER_NAME" "$CONTAINER_OPERATION"; then
          docker rm -f "$id" >/dev/null 2>&1 || cleanup_status=1
        else
          cleanup_status=1
        fi
      done
    else
      cleanup_status=1
    fi
  fi
  scan_artifacts_once || cleanup_status=1
  if [ -n "$SOURCE_FINGERPRINT" ]; then
    after=$(run_phase source-fingerprint-cleanup 120 env PYTHONDONTWRITEBYTECODE=1 \
      python3 scripts/quality/incremental_worktree_fingerprint.py --root .) \
      || cleanup_status=1
    [ "$after" = "$SOURCE_FINGERPRINT" ] || cleanup_status=1
  fi
  if [ -n "$RUN_ID" ]; then
    if ! ids=$(docker ps -aq --filter "label=com.hexdns.frontend-quality.run=$RUN_ID" 2>/dev/null); then
      cleanup_status=1
    elif [ -n "$ids" ]; then
      cleanup_status=1
    fi
  fi
  if [ "$result" -eq 0 ] && [ "$cleanup_status" -eq 0 ]; then
    finalize_run_manifest pass || cleanup_status=1
  else
    finalize_run_manifest fail || cleanup_status=1
  fi
  if [ "$ARTIFACT_OWNED" = true ] && [ -n "$ARTIFACT_ROOT" ]; then
    rm -rf -- "$ARTIFACT_ROOT" || cleanup_status=1
    path_is_absent "$ARTIFACT_ROOT" || cleanup_status=1
  fi
  if [ "$cleanup_status" -ne 0 ]; then
    printf '%s\n' 'frontend-docker: ERROR: exact cleanup could not be confirmed' >&2
    result=1
  fi
  exit "$result"
}

cleanup_build_context() {
  local result=$? cleanup_status=0
  trap - EXIT HUP INT TERM
  if [ -n "$BUILD_CONTEXT_ROOT" ]; then
    rm -rf -- "$BUILD_CONTEXT_ROOT" || cleanup_status=1
    path_is_absent "$BUILD_CONTEXT_ROOT" || cleanup_status=1
  fi
  if [ "$cleanup_status" -ne 0 ]; then
    printf '%s\n' 'frontend-docker: ERROR: exact build-context cleanup could not be confirmed' >&2
    result=1
  fi
  exit "$result"
}

prepare_identity() {
  PRODUCT_VERSION=$(python3 scripts/release/product_version.py) \
    || fail "canonical product version is invalid"
  LOCK_SHA256=$(sha256sum hexdns-console/bun.lock)
  LOCK_SHA256=${LOCK_SHA256%% *}
  SOURCE_FINGERPRINT=$(run_phase source-fingerprint 120 env PYTHONDONTWRITEBYTECODE=1 \
    python3 scripts/quality/incremental_worktree_fingerprint.py --root .) \
    || fail "could not fingerprint the reviewed worktree"
  QUALITY_IMAGE="${IMAGE_REPOSITORY}:${PRODUCT_VERSION}-${SOURCE_FINGERPRINT:0:12}-${LOCK_SHA256:0:12}"
  APPROVAL_FILE="$WORK_ROOT/frontend-quality-approvals/${PRODUCT_VERSION}-${SOURCE_FINGERPRINT}-${LOCK_SHA256}.approved"
  MANAGER_IMAGE="${MANAGER_IMAGE_REPOSITORY}:${PRODUCT_VERSION}-${SOURCE_FINGERPRINT:0:12}"
  MANAGER_APPROVAL_FILE="$WORK_ROOT/frontend-quality-approvals/manager-${PRODUCT_VERSION}-${SOURCE_FINGERPRINT}.approved"
  POSTGRES_APPROVAL_FILE="$WORK_ROOT/frontend-quality-approvals/postgres-16-alpine-${EXPECTED_PLATFORM//\//-}.approved"
}

prepare_host_identity() {
  HOST_UID=$(id -u) || fail "could not determine the invoking user ID"
  HOST_GID=$(id -g) || fail "could not determine the invoking group ID"
  case "$HOST_UID:$HOST_GID" in
    *[!0-9:]*) fail "invoking user identity is invalid" ;;
  esac
  [ "$HOST_UID" -gt 0 ] || fail "frontend quality must not run as host root"
}

require_build_base_images() {
  local actual platform
  actual=$(docker image inspect --format '{{.Id}}' "$BUN_IMAGE_REF" 2>/dev/null) \
    || fail "pinned Bun image is not available locally"
  [ "$actual" = "$BUN_IMAGE_ID" ] || fail "pinned Bun image ID does not match"
  platform=$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$BUN_IMAGE_REF")
  [ "$platform" = "$EXPECTED_PLATFORM" ] || fail "pinned Bun image platform does not match"
  actual=$(docker image inspect --format '{{.Id}}' "$PLAYWRIGHT_IMAGE_REF" 2>/dev/null) \
    || fail "pinned Playwright image is not available locally"
  [ "$actual" = "$PLAYWRIGHT_IMAGE_ID" ] || fail "pinned Playwright image ID does not match"
  platform=$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$PLAYWRIGHT_IMAGE_REF")
  [ "$platform" = "$EXPECTED_PLATFORM" ] || fail "pinned Playwright image platform does not match"
}

verify_quality_image_metadata() {
  local expected_context=$1 label platform
  QUALITY_IMAGE_ID=$(docker image inspect --format '{{.Id}}' "$QUALITY_IMAGE" 2>/dev/null) \
    || fail "current frontend quality image is absent; run build-image explicitly"
  case "$QUALITY_IMAGE_ID" in sha256:*) ;; *) fail "frontend quality image lacks an immutable ID" ;; esac
  platform=$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$QUALITY_IMAGE")
  [ "$platform" = "$EXPECTED_PLATFORM" ] || fail "quality image platform does not match"
  label=$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.version"}}' "$QUALITY_IMAGE")
  [ "$label" = "$PRODUCT_VERSION" ] || fail "quality image product-version label does not match"
  label=$(docker image inspect --format '{{index .Config.Labels "com.hexdns.frontend-quality.bun"}}' "$QUALITY_IMAGE")
  [ "$label" = 1.3.5 ] || fail "quality image Bun label does not match"
  label=$(docker image inspect --format '{{index .Config.Labels "com.hexdns.frontend-quality.playwright"}}' "$QUALITY_IMAGE")
  [ "$label" = 1.60.0 ] || fail "quality image Playwright label does not match"
  label=$(docker image inspect --format '{{index .Config.Labels "com.hexdns.frontend-quality.bun-lock-sha256"}}' "$QUALITY_IMAGE")
  [ "$label" = "$LOCK_SHA256" ] || fail "quality image lock label does not match"
  label=$(docker image inspect --format '{{index .Config.Labels "com.hexdns.frontend-quality.source-fingerprint"}}' "$QUALITY_IMAGE")
  [ "$label" = "$SOURCE_FINGERPRINT" ] || fail "quality image source label does not match"
  label=$(docker image inspect --format '{{index .Config.Labels "com.hexdns.frontend-quality.context-sha256"}}' "$QUALITY_IMAGE")
  [ "$label" = "$expected_context" ] || fail "quality image context label does not match"
  label=$(docker image inspect --format '{{index .Config.Labels "com.hexdns.frontend-quality.platform"}}' "$QUALITY_IMAGE")
  [ "$label" = "$EXPECTED_PLATFORM" ] || fail "quality image platform label does not match"
}

verify_quality_image() {
  local mode approved_id approved_platform approved_context extra=""
  [ -f "$APPROVAL_FILE" ] && [ ! -L "$APPROVAL_FILE" ] \
    || fail "current frontend quality image lacks a local approval record"
  mode=$(file_mode "$APPROVAL_FILE") || fail "could not inspect frontend quality approval permissions"
  [ "$mode" = 600 ] || fail "frontend quality approval record permissions must be 0600"
  read -r approved_id approved_platform approved_context extra <"$APPROVAL_FILE" \
    || fail "frontend quality approval record is invalid"
  [ -z "$extra" ] || fail "frontend quality approval record is invalid"
  case "$approved_id" in sha256:[0-9a-f][0-9a-f]*) ;; *) fail "frontend quality approval image ID is invalid" ;; esac
  [ "${#approved_id}" -eq 71 ] || fail "frontend quality approval image ID is invalid"
  [ "$approved_platform" = "$EXPECTED_PLATFORM" ] || fail "frontend quality approval platform does not match"
  case "$approved_context" in *[!0-9a-f]*|'') fail "frontend quality approval context is invalid" ;; esac
  [ "${#approved_context}" -eq 64 ] || fail "frontend quality approval context is invalid"
  verify_quality_image_metadata "$approved_context"
  [ "$QUALITY_IMAGE_ID" = "$approved_id" ] || fail "quality image ID does not match its local approval"
  APPROVED_CONTEXT_SHA256=$approved_context
}

verify_manager_image() {
  local mode approved_id approved_platform approved_source extra="" actual label platform
  [ -f "$MANAGER_APPROVAL_FILE" ] && [ ! -L "$MANAGER_APPROVAL_FILE" ] \
    || fail "current frontend Manager fixture image lacks a local approval record"
  mode=$(file_mode "$MANAGER_APPROVAL_FILE") || fail "could not inspect Manager fixture approval permissions"
  [ "$mode" = 600 ] || fail "Manager fixture approval record permissions must be 0600"
  read -r approved_id approved_platform approved_source extra <"$MANAGER_APPROVAL_FILE" \
    || fail "Manager fixture approval record is invalid"
  [ -z "$extra" ] || fail "Manager fixture approval record is invalid"
  case "$approved_id" in sha256:[0-9a-f][0-9a-f]*) ;; *) fail "Manager fixture approval image ID is invalid" ;; esac
  [ "${#approved_id}" -eq 71 ] || fail "Manager fixture approval image ID is invalid"
  case "$approved_source" in *[!0-9a-f]*|'') fail "Manager fixture approval source is invalid" ;; esac
  [ "${#approved_source}" -eq 64 ] || fail "Manager fixture approval source is invalid"
  actual=$(docker image inspect --format '{{.Id}}' "$MANAGER_IMAGE" 2>/dev/null) \
    || fail "current frontend Manager fixture image is absent; build it explicitly"
  [ "$actual" = "$approved_id" ] || fail "Manager fixture image ID does not match its local approval"
  platform=$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$MANAGER_IMAGE")
  [ "$platform" = "$EXPECTED_PLATFORM" ] && [ "$platform" = "$approved_platform" ] \
    || fail "Manager fixture image platform does not match"
  label=$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.version"}}' "$MANAGER_IMAGE")
  [ "$label" = "$PRODUCT_VERSION" ] || fail "Manager fixture image version label does not match"
  [ "$approved_source" = "$SOURCE_FINGERPRINT" ] || fail "Manager fixture approval source does not match"
  printf '%s\n' "$actual"
}

verify_postgres_image() {
  local mode approved_id approved_platform approved_ref extra="" actual platform
  [ -f "$POSTGRES_APPROVAL_FILE" ] && [ ! -L "$POSTGRES_APPROVAL_FILE" ] \
    || fail "frontend PostgreSQL fixture image lacks a local approval record"
  mode=$(file_mode "$POSTGRES_APPROVAL_FILE") || fail "could not inspect PostgreSQL approval permissions"
  [ "$mode" = 600 ] || fail "PostgreSQL approval record permissions must be 0600"
  read -r approved_id approved_platform approved_ref extra <"$POSTGRES_APPROVAL_FILE" \
    || fail "PostgreSQL approval record is invalid"
  [ -z "$extra" ] || fail "PostgreSQL approval record is invalid"
  actual=$(docker image inspect --format '{{.Id}}' "$POSTGRES_IMAGE_REF" 2>/dev/null) \
    || fail "approved local PostgreSQL fixture image is absent"
  [ "$actual" = "$approved_id" ] || fail "PostgreSQL image ID does not match its local approval"
  platform=$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$POSTGRES_IMAGE_REF")
  [ "$platform" = "$EXPECTED_PLATFORM" ] && [ "$platform" = "$approved_platform" ] \
    || fail "PostgreSQL image platform does not match"
  [ "$approved_ref" = "$POSTGRES_IMAGE_REF" ] || fail "PostgreSQL approval reference does not match"
  printf '%s\n' "$actual"
}

prepare_artifact_root() {
  local requested=${HEXDNS_FRONTEND_ARTIFACT_ROOT:-}
  prepare_work_root
  if [ -n "$requested" ]; then
    ARTIFACT_ROOT=$(python3 scripts/airgap/resolve-output-path.py \
      --repo-root "$REPO_ROOT" --root "$WORK_ROOT" --path "$requested" \
      --scope repo --kind work) \
      || fail "artifact root is outside the approved work root"
  else
    ARTIFACT_ROOT="$WORK_ROOT/frontend-quality-$RUN_ID"
    ARTIFACT_OWNED=true
  fi
  path_is_absent "$ARTIFACT_ROOT" \
    || fail "frontend quality artifact root already exists"
  mkdir "$ARTIFACT_ROOT"
}

write_run_manifest() {
  local operation=$1 source_sha docker_server
  RUN_STARTED_EPOCH=$(date +%s)
  source_sha=$(git rev-parse HEAD) || fail "could not resolve source SHA for run evidence"
  docker_server=$(docker version --format '{{.Server.Version}}') \
    || fail "could not resolve Docker engine identity for run evidence"
  python3 - "$ARTIFACT_ROOT/frontend-quality-run.json" \
    "$PRODUCT_VERSION" "$source_sha" "$SOURCE_FINGERPRINT" "$LOCK_SHA256" \
    "$APPROVED_CONTEXT_SHA256" "$QUALITY_IMAGE_ID" "$BUN_IMAGE_ID" \
    "$PLAYWRIGHT_IMAGE_ID" "$EXPECTED_PLATFORM" "$docker_server" \
    "$RUN_ID" "$operation" "$RUN_STARTED_EPOCH" "$ARTIFACT_ROOT" <<'PY'
import json
import os
import sys

path = sys.argv[1]
payload = {
    "productVersion": sys.argv[2],
    "sourceSha": sys.argv[3],
    "sourceFingerprint": sys.argv[4],
    "bunLockSha256": sys.argv[5],
    "contextSha256": sys.argv[6],
    "qualityImageId": sys.argv[7],
    "bunImageId": sys.argv[8],
    "playwrightImageId": sys.argv[9],
    "platform": sys.argv[10],
    "dockerServerVersion": sys.argv[11],
    "runId": sys.argv[12],
    "operation": sys.argv[13],
    "startedEpoch": int(sys.argv[14]),
    "outputRoot": sys.argv[15],
    "status": "running",
}
temporary = f"{path}.tmp"
with open(temporary, "w", encoding="utf-8") as handle:
    json.dump(payload, handle, sort_keys=True)
    handle.write("\n")
os.chmod(temporary, 0o600)
os.replace(temporary, path)
PY
}

finalize_run_manifest() {
  local status=$1 completed
  [ "$RUN_MANIFEST_FINALIZED" = false ] || return 0
  completed=$(date +%s) || return 1
  python3 - "$ARTIFACT_ROOT/frontend-quality-run.json" "$status" "$completed" <<'PY'
import json
import os
import sys

path = sys.argv[1]
with open(path, encoding="utf-8") as handle:
    payload = json.load(handle)
completed = int(sys.argv[3])
payload["status"] = sys.argv[2]
payload["completedEpoch"] = completed
payload["durationSeconds"] = max(0, completed - int(payload["startedEpoch"]))
temporary = f"{path}.tmp"
with open(temporary, "w", encoding="utf-8") as handle:
    json.dump(payload, handle, sort_keys=True)
    handle.write("\n")
os.chmod(temporary, 0o600)
os.replace(temporary, path)
PY
  RUN_MANIFEST_FINALIZED=true
}

validate_secret_file() {
  local original=$1 resolved mode
  [ -n "$original" ] || fail "contract credential file is required"
  [ -f "$original" ] && [ ! -L "$original" ] \
    || fail "contract credential file must be a regular non-symlink file"
  resolved=$(python3 scripts/airgap/resolve-output-path.py \
    --repo-root "$REPO_ROOT" --root "$WORK_ROOT" --path "$original" \
    --scope repo --kind work) \
    || fail "contract credential file is outside the approved work root"
  case "$resolved" in "$ARTIFACT_ROOT"|"$ARTIFACT_ROOT"/*) fail "credential file must not be inside browser artifacts" ;; esac
  mode=$(file_mode "$resolved") || fail "could not inspect contract credential permissions"
  case "$mode" in 400|600) ;; *) fail "contract credential file permissions must be 0400 or 0600" ;; esac
  printf '%s\n' "$resolved"
}

validate_contract_network() {
  local project=${HEXDNS_FRONTEND_PROJECT:-}
  local network=${HEXDNS_FRONTEND_NETWORK:-}
  local evidence_run=${HEXDNS_FRONTEND_EVIDENCE_RUN_ID:-}
  local label manager_ids manager_id networks
  [ -n "$project" ] || fail "contract project identity is missing"
  case "$project" in *[!A-Za-z0-9_.-]*) fail "contract project identity is invalid" ;; esac
  case "$project" in hexdns_frontend_*) ;; *) fail "contract project identity is invalid" ;; esac
  [ -n "$evidence_run" ] || fail "contract evidence run identity is missing"
  case "$evidence_run" in [!a-z0-9]*|*[!a-z0-9.-]*) fail "contract evidence run identity is invalid" ;; esac
  [ "${#evidence_run}" -le 64 ] || fail "contract evidence run identity is invalid"
  [ "$network" = "${project}_frontend_quality" ] || fail "contract network does not match its project"
  label=$(docker network inspect --format '{{index .Labels "com.docker.compose.project"}}' "$network" 2>/dev/null) \
    || fail "contract network is unavailable"
  [ "$label" = "$project" ] || fail "contract network ownership label does not match"
  label=$(docker network inspect --format '{{index .Labels "com.hexdns.frontend-quality.run"}}' "$network")
  [ "$label" = "$evidence_run" ] || fail "contract network run label does not match"
  label=$(docker network inspect --format '{{.Internal}}' "$network")
  [ "$label" = true ] || fail "contract network must be internal"
  manager_ids=$(docker ps -q \
    --filter "label=com.docker.compose.project=$project" \
    --filter 'label=com.docker.compose.service=manager-api') \
    || fail "could not inventory the contract Manager fixture"
  set -- $manager_ids
  [ "$#" -eq 1 ] || fail "contract requires exactly one running Manager fixture"
  manager_id=$1
  networks=$(docker inspect --format '{{json .NetworkSettings.Networks}}' "$manager_id") \
    || fail "could not inspect the contract Manager fixture"
  python3 - "$network" "$networks" <<'PY' \
    || fail "contract Manager is not isolated on the selected network and alias"
import json
import sys

network = sys.argv[1]
networks = json.loads(sys.argv[2])
selected = networks.get(network)
if not isinstance(selected, dict):
    raise SystemExit(1)
aliases = selected.get("Aliases")
if not isinstance(aliases, list) or "manager-api" not in aliases:
    raise SystemExit(1)
PY
}

scan_contract_handoff() {
  local username_file password_file
  username_file=$(validate_secret_file "${HEXDNS_FRONTEND_USERNAME_FILE:-}") \
    || return 1
  password_file=$(validate_secret_file "${HEXDNS_FRONTEND_PASSWORD_FILE:-}") \
    || return 1
  [ -f "$ARTIFACT_ROOT/playwright-discovered-count.txt" ] \
    && [ ! -L "$ARTIFACT_ROOT/playwright-discovered-count.txt" ] \
    || return 1
  [ -f "$ARTIFACT_ROOT/browser-self-check.json" ] \
    && [ ! -L "$ARTIFACT_ROOT/browser-self-check.json" ] \
    || return 1
  validate_artifact_bounds || return 1
  run_phase contract-handoff-structure-scan 120 python3 \
    scripts/quality/scan_frontend_quality_artifacts.py \
    --artifact-root "$ARTIFACT_ROOT" \
    --secret-file "$username_file" \
    --secret-file "$password_file" \
    || return 1
  run_phase contract-handoff-pattern-scan 120 \
    scripts/ci/scan-browser-artifacts.sh "$ARTIFACT_ROOT"
}

run_container() {
  local operation=$1 timeout_seconds=$2
  shift 2
  local container_args=(--network none)
  local phases=("$operation") phase phase_timeout phase_status=0
  local username_file="" password_file="" remaining=""
  if [ "$#" -gt 0 ]; then
    phases=("$@")
  fi
  if [ "$operation" = contract ] || [ "$operation" = all-contract ]; then
    validate_contract_network
    username_file=$(validate_secret_file "${HEXDNS_FRONTEND_USERNAME_FILE:-}")
    password_file=$(validate_secret_file "${HEXDNS_FRONTEND_PASSWORD_FILE:-}")
    CONTRACT_SECRET_FILES=("$username_file" "$password_file")
    container_args=(
      --network "$HEXDNS_FRONTEND_NETWORK"
      --mount "type=bind,src=$username_file,dst=/run/secrets/hexdns-e2e-admin-username,readonly"
      --mount "type=bind,src=$password_file,dst=/run/secrets/hexdns-e2e-admin-password,readonly"
      --mount "type=bind,src=$ARTIFACT_ROOT,dst=/prepared-artifacts,readonly"
      --env E2E_DISCOVERED_COUNT_FILE=/prepared-artifacts/playwright-discovered-count.txt
      --env E2E_API_BASE_URL=http://manager-api:8080
      --env E2E_HOST=127.0.0.1
      --env E2E_API_PORT=6173
      --env E2E_MOCK_PORT=6174
      --env E2E_REUSE_SERVER=false
      --env E2E_IGNORE_HTTPS_ERRORS=false
    )
  fi
  CONTAINER_NAME="hexdns-frontend-quality-$RUN_ID-$operation"
  CONTAINER_OPERATION=$operation
  [ -z "$(docker ps -aq --filter "name=^${CONTAINER_NAME}$")" ] \
    || fail "generated frontend quality container name is already in use"
  [ -z "$(docker ps -aq --filter "label=com.hexdns.frontend-quality.run=$RUN_ID")" ] \
    || fail "generated frontend quality run label is already in use"
  CONTAINER_ID=$(run_phase create 120 docker create --pull never \
    --name "$CONTAINER_NAME" \
    --label "com.hexdns.frontend-quality.run=$RUN_ID" \
    --label "com.hexdns.frontend-quality.operation=$operation" \
    --read-only --user "$HOST_UID:$HOST_GID" --cap-drop ALL \
    --security-opt no-new-privileges:true --pids-limit 256 --memory 3g --cpus 2 \
    --shm-size 1g --init --log-driver none \
    --tmpfs "/tmp:rw,nosuid,nodev,noexec,size=512m,mode=0700,uid=$HOST_UID,gid=$HOST_GID" \
    --tmpfs "/home/hexdns:rw,nosuid,nodev,size=512m,mode=0700,uid=$HOST_UID,gid=$HOST_GID" \
    --tmpfs "/workspace/hexdns-console/.tanstack:rw,nosuid,nodev,noexec,size=256m,mode=0700,uid=$HOST_UID,gid=$HOST_GID" \
    --tmpfs "/workspace/hexdns-console/.output:rw,nosuid,nodev,noexec,size=256m,mode=0700,uid=$HOST_UID,gid=$HOST_GID" \
    --tmpfs "/workspace/hexdns-console/.vinxi:rw,nosuid,nodev,noexec,size=256m,mode=0700,uid=$HOST_UID,gid=$HOST_GID" \
    --tmpfs "/workspace/hexdns-console/.nitro:rw,nosuid,nodev,noexec,size=256m,mode=0700,uid=$HOST_UID,gid=$HOST_GID" \
    --tmpfs "/workspace/hexdns-console/node_modules/.vite-temp:rw,nosuid,nodev,noexec,size=256m,mode=0700,uid=$HOST_UID,gid=$HOST_GID" \
    --tmpfs "/artifacts:rw,nosuid,nodev,noexec,size=1g,mode=0700,uid=$HOST_UID,gid=$HOST_GID" \
    --env "HEXDNS_PRODUCT_VERSION=$PRODUCT_VERSION" \
    --env "VITE_HEXDNS_APP_VERSION=$PRODUCT_VERSION" \
    "${container_args[@]}" \
    --entrypoint /bin/sh \
    "$QUALITY_IMAGE_ID" -euc 'trap "exit 0" TERM INT; while :; do sleep 3600; done')
  case "$CONTAINER_ID" in *[!0-9a-f]*|'') fail "Docker returned an invalid frontend quality container ID" ;; esac
  [ "${#CONTAINER_ID}" -eq 64 ] || fail "Docker returned an invalid frontend quality container ID"
  container_is_owned "$CONTAINER_ID" "$CONTAINER_NAME" "$CONTAINER_OPERATION" \
    || fail "created frontend quality container ownership could not be verified"
  run_phase start 120 docker start "$CONTAINER_ID" >/dev/null
  validate_artifact_bounds || fail "frontend quality input artifacts exceed bounds"
  for phase in "${phases[@]}"; do
    case "$phase" in
      preflight) phase_timeout=120 ;;
      build|lint|playwright-prepare) phase_timeout=600 ;;
      contract) phase_timeout=1200 ;;
      *) fail "unsupported frontend quality container phase" ;;
    esac
    if run_phase "$phase" "$phase_timeout" \
      docker exec "$CONTAINER_ID" /usr/local/bin/frontend-quality "$phase"; then
      :
    else
      phase_status=$?
      break
    fi
    validate_container_artifact_bounds "$CONTAINER_ID" \
      || fail "frontend quality container artifacts exceed bounds"
  done
  validate_container_artifact_bounds "$CONTAINER_ID" \
    || fail "frontend quality container artifacts exceed bounds"
  container_is_owned "$CONTAINER_ID" "$CONTAINER_NAME" "$CONTAINER_OPERATION" \
    || fail "frontend quality artifact source container ownership could not be verified"
  HEXDNS_FRONTEND_WATCH_ROOT="$ARTIFACT_ROOT" run_phase copy-artifacts-out 120 \
    env PYTHONDONTWRITEBYTECODE=1 python3 \
      scripts/quality/copy_frontend_quality_artifacts.py \
      --container-id "$CONTAINER_ID" --artifact-root "$ARTIFACT_ROOT"
  validate_artifact_bounds || fail "frontend quality output artifacts exceed bounds"
  [ "$phase_status" -eq 0 ] || return "$phase_status"
  container_is_owned "$CONTAINER_ID" "$CONTAINER_NAME" "$CONTAINER_OPERATION" \
    || fail "completed frontend quality container ownership could not be verified"
  run_phase remove 120 docker rm -f "$CONTAINER_ID" >/dev/null
  remaining=$(docker ps -aq \
    --filter "label=com.hexdns.frontend-quality.run=$RUN_ID") \
    || fail "could not verify frontend quality container removal"
  [ -z "$remaining" ] || fail "frontend quality container removal was incomplete"
  CONTAINER_ID=""
}

for tool in date docker git id python3 rg sha256sum stat; do
  require_tool "$tool"
done

for name in E2E_ADMIN_USERNAME E2E_ADMIN_PASSWORD E2E_PACKAGE_RUNNER E2E_API_BASE_URL E2E_BASE_URL E2E_MOCK_BASE_URL E2E_ARTIFACT_ROOT E2E_ROUTE_ARTIFACT_DIR E2E_DISCOVERED_COUNT_FILE HEXDNS_FRONTEND_WATCH_ROOT; do
  [ -z "${!name:-}" ] || fail "ambient $name is forbidden"
done

[ "$#" -eq 1 ] || fail "usage: scripts/quality/frontend-docker.sh OPERATION"
operation=$1
case "$operation" in
  image-ref|image-id|build-image|manager-image-ref|manager-image-id|build-manager-image|approve-postgres-image|postgres-image-id|preflight|build|lint|playwright-prepare|contract|all) ;;
  *) fail "unsupported frontend quality operation" ;;
esac

prepare_identity
prepare_host_identity
if [ "$operation" = image-ref ]; then
  printf '%s\n' "$QUALITY_IMAGE"
  exit 0
fi
if [ "$operation" = manager-image-ref ]; then
  printf '%s\n' "$MANAGER_IMAGE"
  exit 0
fi
prepare_work_root
if [ "$operation" = image-id ]; then
  verify_quality_image
  printf '%s\n' "$QUALITY_IMAGE_ID"
  exit 0
fi
if [ "$operation" = manager-image-id ]; then
  verify_manager_image
  exit 0
fi
if [ "$operation" = postgres-image-id ]; then
  verify_postgres_image
  exit 0
fi
if [ "$operation" = approve-postgres-image ]; then
  postgres_id=$(docker image inspect --format '{{.Id}}' "$POSTGRES_IMAGE_REF" 2>/dev/null) \
    || fail "local PostgreSQL fixture image is absent; acquire it explicitly before approval"
  postgres_platform=$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$POSTGRES_IMAGE_REF")
  [ "$postgres_platform" = "$EXPECTED_PLATFORM" ] || fail "PostgreSQL fixture image platform does not match"
  mkdir -p "$(dirname -- "$POSTGRES_APPROVAL_FILE")"
  [ ! -L "$(dirname -- "$POSTGRES_APPROVAL_FILE")" ] || fail "PostgreSQL approval directory must not be a symbolic link"
  postgres_approval_tmp="$POSTGRES_APPROVAL_FILE.tmp.$$"
  path_is_absent "$postgres_approval_tmp" || fail "PostgreSQL approval temporary path already exists"
  printf '%s %s %s\n' "$postgres_id" "$EXPECTED_PLATFORM" "$POSTGRES_IMAGE_REF" >"$postgres_approval_tmp"
  chmod 0600 "$postgres_approval_tmp"
  mv -f -- "$postgres_approval_tmp" "$POSTGRES_APPROVAL_FILE"
  info "PASS approve-postgres-image id=$postgres_id"
  exit 0
fi
if [ "$operation" = build-manager-image ]; then
  before=$SOURCE_FINGERPRINT
  BUILD_CONTEXT_ROOT="$WORK_ROOT/frontend-manager-context-$$-${RANDOM}"
  path_is_absent "$BUILD_CONTEXT_ROOT" || fail "generated Manager build-context path already exists"
  trap cleanup_build_context EXIT HUP INT TERM
  BUILD_CONTEXT_SHA256=$(run_phase prepare-manager-context 300 env PYTHONDONTWRITEBYTECODE=1 python3 \
    scripts/quality/prepare_frontend_quality_context.py --kind manager \
    --repo-root "$REPO_ROOT" --output "$BUILD_CONTEXT_ROOT") \
    || fail "could not prepare exact reviewed Manager fixture context"
  info "building current frontend Manager fixture image $MANAGER_IMAGE"
  run_phase build-manager-image 1800 env BUILDX_GIT_INFO=false docker build \
    --provenance=false --pull=false --platform "$EXPECTED_PLATFORM" \
    --file "$BUILD_CONTEXT_ROOT/deploy/onprem/images/manager-api.Dockerfile" \
    --build-arg "VERSION=$PRODUCT_VERSION" \
    --tag "$MANAGER_IMAGE" "$BUILD_CONTEXT_ROOT"
  after=$(run_phase source-fingerprint-after-manager-build 120 env PYTHONDONTWRITEBYTECODE=1 \
    python3 scripts/quality/incremental_worktree_fingerprint.py --root .) \
    || fail "could not fingerprint source after Manager fixture build"
  [ "$after" = "$before" ] || fail "Manager fixture build changed reviewed source"
  manager_id=$(docker image inspect --format '{{.Id}}' "$MANAGER_IMAGE") \
    || fail "could not inspect built Manager fixture image"
  manager_platform=$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$MANAGER_IMAGE")
  [ "$manager_platform" = "$EXPECTED_PLATFORM" ] || fail "built Manager fixture platform does not match"
  manager_label=$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.version"}}' "$MANAGER_IMAGE")
  [ "$manager_label" = "$PRODUCT_VERSION" ] || fail "built Manager fixture version label does not match"
  rm -rf -- "$BUILD_CONTEXT_ROOT"
  path_is_absent "$BUILD_CONTEXT_ROOT" || fail "exact Manager build-context cleanup could not be confirmed"
  BUILD_CONTEXT_ROOT=""
  trap - EXIT HUP INT TERM
  mkdir -p "$(dirname -- "$MANAGER_APPROVAL_FILE")"
  [ ! -L "$(dirname -- "$MANAGER_APPROVAL_FILE")" ] || fail "Manager fixture approval directory must not be a symbolic link"
  manager_approval_tmp="$MANAGER_APPROVAL_FILE.tmp.$$"
  path_is_absent "$manager_approval_tmp" || fail "Manager approval temporary path already exists"
  printf '%s %s %s\n' "$manager_id" "$EXPECTED_PLATFORM" "$SOURCE_FINGERPRINT" >"$manager_approval_tmp"
  chmod 0600 "$manager_approval_tmp"
  mv -f -- "$manager_approval_tmp" "$MANAGER_APPROVAL_FILE"
  info "PASS build-manager-image id=$manager_id"
  exit 0
fi

if [ "$operation" = build-image ]; then
  require_build_base_images
  before=$SOURCE_FINGERPRINT
  BUILD_CONTEXT_ROOT="$WORK_ROOT/frontend-quality-context-$$-${RANDOM}"
  path_is_absent "$BUILD_CONTEXT_ROOT" || fail "generated build-context path already exists"
  trap cleanup_build_context EXIT HUP INT TERM
  BUILD_CONTEXT_SHA256=$(run_phase prepare-frontend-context 300 env PYTHONDONTWRITEBYTECODE=1 python3 \
    scripts/quality/prepare_frontend_quality_context.py \
    --repo-root "$REPO_ROOT" --output "$BUILD_CONTEXT_ROOT") \
    || fail "could not prepare exact reviewed frontend quality context"
  case "$BUILD_CONTEXT_SHA256" in *[!0-9a-f]*|'') fail "frontend quality context digest is invalid" ;; esac
  [ "${#BUILD_CONTEXT_SHA256}" -eq 64 ] || fail "frontend quality context digest is invalid"
  info "building current frontend quality image $QUALITY_IMAGE"
  run_phase build-image 1800 env BUILDX_GIT_INFO=false docker build --provenance=false --pull=false \
    --platform "$EXPECTED_PLATFORM" \
    --file "$BUILD_CONTEXT_ROOT/hexdns-console/Dockerfile.quality" \
    --build-arg "VERSION=$PRODUCT_VERSION" \
    --build-arg "BUN_LOCK_SHA256=$LOCK_SHA256" \
    --build-arg "SOURCE_FINGERPRINT=$SOURCE_FINGERPRINT" \
    --build-arg "CONTEXT_SHA256=$BUILD_CONTEXT_SHA256" \
    --build-arg "TARGET_PLATFORM=$EXPECTED_PLATFORM" \
    --tag "$QUALITY_IMAGE" "$BUILD_CONTEXT_ROOT"
  after=$(run_phase source-fingerprint-after-frontend-build 120 env PYTHONDONTWRITEBYTECODE=1 \
    python3 scripts/quality/incremental_worktree_fingerprint.py --root .) \
    || fail "could not fingerprint source after image build"
  [ "$after" = "$before" ] || fail "image build changed reviewed source"
  verify_quality_image_metadata "$BUILD_CONTEXT_SHA256"
  rm -rf -- "$BUILD_CONTEXT_ROOT"
  path_is_absent "$BUILD_CONTEXT_ROOT" || fail "exact build-context cleanup could not be confirmed"
  BUILD_CONTEXT_ROOT=""
  trap - EXIT HUP INT TERM
  mkdir -p "$(dirname -- "$APPROVAL_FILE")"
  [ ! -L "$(dirname -- "$APPROVAL_FILE")" ] || fail "frontend quality approval directory must not be a symbolic link"
  approval_tmp="$APPROVAL_FILE.tmp.$$"
  path_is_absent "$approval_tmp" || fail "frontend quality approval temporary path already exists"
  printf '%s %s %s\n' "$QUALITY_IMAGE_ID" "$EXPECTED_PLATFORM" "$BUILD_CONTEXT_SHA256" >"$approval_tmp"
  chmod 0600 "$approval_tmp"
  mv -f -- "$approval_tmp" "$APPROVAL_FILE"
  info "PASS build-image id=$QUALITY_IMAGE_ID"
  exit 0
fi

verify_quality_image
RUN_ID="t0395-$(git rev-parse --short=8 HEAD)-$$-${RANDOM}"
case "$RUN_ID" in *[!A-Za-z0-9_.-]*) fail "generated run identifier is invalid" ;; esac
prepare_artifact_root
trap cleanup EXIT HUP INT TERM
write_run_manifest "$operation"

case "$operation" in
  preflight) run_container preflight 120 ;;
  build) run_container build 720 preflight build ;;
  lint) run_container lint 720 preflight lint ;;
  playwright-prepare) run_container playwright-prepare 720 preflight playwright-prepare ;;
  contract)
    run_container contract-prepare 720 preflight playwright-prepare
    scan_contract_handoff || fail "frontend quality contract handoff scan failed"
    run_container contract 1200 contract
    ;;
  all)
    run_container all-prepare 1920 preflight build lint playwright-prepare
    scan_contract_handoff || fail "frontend quality contract handoff scan failed"
    run_container all-contract 1200 contract
    ;;
esac

scan_artifacts_once || fail "frontend quality artifact scan failed"
info "PASS $operation image=$QUALITY_IMAGE_ID"
