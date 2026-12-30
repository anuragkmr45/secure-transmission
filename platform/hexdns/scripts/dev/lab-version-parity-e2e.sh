#!/usr/bin/env bash
set -euo pipefail
umask 077

REPO_ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$REPO_ROOT"
WORK_ROOT="$REPO_ROOT/.hexdns-airgap-work"

BASE_COMPOSE_FILE="deploy/lab/docker-compose.yml"
FRONTEND_COMPOSE_FILE="deploy/lab/docker-compose.frontend-quality.yml"
ACTIVE_COMPOSE_FILE="$BASE_COMPOSE_FILE"
MANAGER_URL="http://127.0.0.1:18080"
E2E_HOST_VALUE="127.0.0.1"
LAB_ADMIN_USERNAME="lab-admin"
LAB_ADMIN_PASSWORD="hexdns-lab-admin-change-me"
PRODUCT_VERSION=""
PROJECT_NAME=""
AGENT_HOSTNAME=""
AGENT_CONTAINER_NAME=""
AGENT_IMAGE_ID=""
MANAGER_CONTAINER_ID=""
QUALITY_CONTAINER_ID=""
FRONTEND_NETWORK=""
FRONTEND_RUN_ROOT=""
FRONTEND_RUN_OWNED=false
POSTGRES_IMAGE_ID=""
WORKTREE_BEFORE=""
SUITE_MODE="${1:-focused}"
EXTERNAL_RUN_ID="${2:-}"
FRONTEND_OPERATION="${3:-}"
BROWSER_SCRIPT="e2e:version-parity"
FRONTEND_QUALITY_MODE=false
BROWSER_SCAN_ATTEMPTED=false
BROWSER_SCAN_STATUS=0
BROWSER_ARTIFACT_ROOT="$REPO_ROOT/hexdns-console"
CREDENTIAL_ROOT=""
RETAINED_EVIDENCE_ROOT=""
RETAINED_EVIDENCE_STAGING=""
RETAINED_EVIDENCE_READY=false
RETAINED_EVIDENCE_RESULT=""
RETAINED_EVIDENCE_SHA256=""
TEST_RESULTS_DIR="$BROWSER_ARTIFACT_ROOT/test-results"
PLAYWRIGHT_REPORT_DIR="$BROWSER_ARTIFACT_ROOT/playwright-report"
PLAYWRIGHT_STATE_DIR="$BROWSER_ARTIFACT_ROOT/.playwright"
ROUTE_ARTIFACT_DIR="$BROWSER_ARTIFACT_ROOT/e2e/artifacts"

fail() {
  printf 'lab-version-parity-e2e: ERROR: %s\n' "$*" >&2
  exit 1
}

info() {
  printf 'lab-version-parity-e2e: %s\n' "$*"
}

require_tool() {
  command -v "$1" >/dev/null 2>&1 || fail "required tool '$1' is missing"
}

path_is_absent() {
  [ ! -e "$1" ] && [ ! -L "$1" ]
}

path_mode() {
  local value
  if value=$(stat -f '%Lp' "$1" 2>/dev/null); then
    printf '%s\n' "$value"
    return
  fi
  stat -c '%a' "$1" 2>/dev/null
}

path_owner() {
  local value
  if value=$(stat -f '%u' "$1" 2>/dev/null); then
    printf '%s\n' "$value"
    return
  fi
  stat -c '%u' "$1" 2>/dev/null
}

prepare_work_root() {
  local current owner mode
  current=$(id -u) || fail "could not determine the invoking user ID"
  [ "$current" -gt 0 ] || fail "frontend quality must not run as host root"
  if path_is_absent "$WORK_ROOT"; then
    mkdir "$WORK_ROOT" || fail "could not create the owned work root"
  else
    [ -d "$WORK_ROOT" ] && [ ! -L "$WORK_ROOT" ] \
      || fail "owned work root must be a real directory"
    owner=$(path_owner "$WORK_ROOT") \
      || fail "could not inspect owned work-root ownership"
    [ "$owner" = "$current" ] \
      || fail "owned work root must belong to the invoking user"
    chmod 0700 "$WORK_ROOT" || fail "could not make the owned work root private"
  fi
  owner=$(path_owner "$WORK_ROOT") \
    || fail "could not inspect owned work-root ownership"
  mode=$(path_mode "$WORK_ROOT") \
    || fail "could not inspect owned work-root permissions"
  [ "$owner" = "$current" ] && [ "$mode" = 700 ] \
    || fail "owned work root ownership or permissions are invalid"
}

remove_browser_artifacts() {
  if [ "$FRONTEND_QUALITY_MODE" = true ]; then
    if [ "$FRONTEND_RUN_OWNED" = true ] && [ -n "$FRONTEND_RUN_ROOT" ]; then
      rm -rf -- "$FRONTEND_RUN_ROOT"
      path_is_absent "$FRONTEND_RUN_ROOT" || return 1
    fi
    return
  fi
  rm -rf \
    "$TEST_RESULTS_DIR" \
    "$PLAYWRIGHT_REPORT_DIR" \
    "$PLAYWRIGHT_STATE_DIR" \
    "$ROUTE_ARTIFACT_DIR"
}

scan_browser_artifacts_once() {
  if [ "$BROWSER_SCAN_ATTEMPTED" = true ]; then
    return "$BROWSER_SCAN_STATUS"
  fi
  BROWSER_SCAN_ATTEMPTED=true
  if [ "$FRONTEND_QUALITY_MODE" = true ]; then
    if scripts/ci/scan-browser-artifacts.sh "$BROWSER_ARTIFACT_ROOT"; then
      BROWSER_SCAN_STATUS=0
    else
      BROWSER_SCAN_STATUS=$?
    fi
    return "$BROWSER_SCAN_STATUS"
  fi
  if scripts/ci/scan-browser-artifacts.sh \
    "$TEST_RESULTS_DIR" \
    "$PLAYWRIGHT_REPORT_DIR" \
    "$PLAYWRIGHT_STATE_DIR" \
    "$ROUTE_ARTIFACT_DIR"; then
    BROWSER_SCAN_STATUS=0
  else
    BROWSER_SCAN_STATUS=$?
  fi
  return "$BROWSER_SCAN_STATUS"
}

cleanup() {
  local status=$?
  local cleanup_status=0
  local remaining=""
  trap - EXIT HUP INT TERM
  if [ -n "$PROJECT_NAME" ]; then
    if ! remaining=$(docker ps -aq --filter "label=com.hexdns.evidence.project=$PROJECT_NAME" 2>/dev/null); then
      cleanup_status=1
      remaining=""
    fi
    for container_id in $remaining; do
      docker rm -f "$container_id" >/dev/null 2>&1 || cleanup_status=1
    done
    if [ "$FRONTEND_QUALITY_MODE" = true ]; then
      docker compose -p "$PROJECT_NAME" -f "$ACTIVE_COMPOSE_FILE" \
        down --volumes --remove-orphans --timeout 30 >/dev/null 2>&1 || cleanup_status=1
    else
      docker compose -p "$PROJECT_NAME" -f "$ACTIVE_COMPOSE_FILE" --profile manager --profile agent --profile ha \
        down --volumes --remove-orphans --timeout 30 >/dev/null 2>&1 || cleanup_status=1
    fi
    scripts/ci/verify-project-cleanup.sh "$PROJECT_NAME" >/dev/null 2>&1 || cleanup_status=1
    if ! remaining=$(docker ps -aq --filter "label=com.hexdns.evidence.project=$PROJECT_NAME" 2>/dev/null); then
      cleanup_status=1
    elif [ -n "$remaining" ]; then
      cleanup_status=1
    fi
  fi
  scan_browser_artifacts_once || cleanup_status=1
  remove_browser_artifacts || cleanup_status=1
  if [ "$FRONTEND_QUALITY_MODE" != true ] && [ -n "$CREDENTIAL_ROOT" ]; then
    rm -rf -- "$CREDENTIAL_ROOT" || cleanup_status=1
    path_is_absent "$CREDENTIAL_ROOT" || cleanup_status=1
  fi
  if [ "$FRONTEND_QUALITY_MODE" = true ] && [ "$FRONTEND_OPERATION" = all ]; then
    if [ "$status" -eq 0 ] && [ "$cleanup_status" -eq 0 ] && [ "$RETAINED_EVIDENCE_READY" = true ]; then
      if ! RETAINED_EVIDENCE_RESULT=$(python3 scripts/quality/retain_frontend_quality_evidence.py \
        publish --repo-root "$REPO_ROOT" --run-id "$EXTERNAL_RUN_ID" \
        --sha256 "$RETAINED_EVIDENCE_SHA256"); then
        cleanup_status=1
        python3 scripts/quality/retain_frontend_quality_evidence.py \
          discard --repo-root "$REPO_ROOT" --run-id "$EXTERNAL_RUN_ID" \
          || cleanup_status=1
      fi
    else
      python3 scripts/quality/retain_frontend_quality_evidence.py \
        discard --repo-root "$REPO_ROOT" --run-id "$EXTERNAL_RUN_ID" \
        || cleanup_status=1
    fi
  fi
  if [ "$cleanup_status" -ne 0 ]; then
    printf 'lab-version-parity-e2e: ERROR: exact cleanup could not be confirmed\n' >&2
    status=1
  elif [ -n "$RETAINED_EVIDENCE_RESULT" ]; then
    info "retained evidence $RETAINED_EVIDENCE_RESULT"
  fi
  exit "$status"
}

require_tool docker
require_tool curl
require_tool python3
require_tool rg
require_tool id
require_tool stat

case "$SUITE_MODE" in
  focused)
    [ "$#" -le 1 ] || fail "focused mode accepts no run identifier"
    [ -z "${HEXDNS_EVIDENCE_RUN_ID:-}" ] \
      || fail "ambient evidence run identifier is forbidden in focused mode"
    ;;
  regression)
    [ "$#" -eq 2 ] || fail "regression mode requires one generated run identifier"
    case "$EXTERNAL_RUN_ID" in
      [!a-z0-9]*|*[!a-z0-9.-]*) fail "regression run identifier is invalid" ;;
    esac
    [ "${#EXTERNAL_RUN_ID}" -le 64 ] || fail "regression run identifier is invalid"
    [ "${HEXDNS_EVIDENCE_RUN_ID:-}" = "$EXTERNAL_RUN_ID" ] \
      || fail "regression evidence run identifier does not match its argument"
    BROWSER_ARTIFACT_ROOT="${HEXDNS_VERSION_REGRESSION_ARTIFACT_ROOT:-}"
    [ -n "$BROWSER_ARTIFACT_ROOT" ] \
      || fail "regression browser artifact root is required"
    BROWSER_ARTIFACT_ROOT=$(python3 scripts/airgap/resolve-output-path.py \
      --repo-root "$REPO_ROOT" \
      --root "$WORK_ROOT" \
      --path "$BROWSER_ARTIFACT_ROOT" \
      --scope repo \
      --kind work) \
      || fail "regression browser artifact root is outside the owned work root"
    TEST_RESULTS_DIR="$BROWSER_ARTIFACT_ROOT/test-results"
    PLAYWRIGHT_REPORT_DIR="$BROWSER_ARTIFACT_ROOT/playwright-report"
    PLAYWRIGHT_STATE_DIR="$BROWSER_ARTIFACT_ROOT/.playwright"
    ROUTE_ARTIFACT_DIR="$BROWSER_ARTIFACT_ROOT/e2e-artifacts"
    BROWSER_SCRIPT="e2e:version-regression"
    ;;
  frontend-quality)
    [ "$#" -eq 3 ] || fail "frontend-quality mode requires a run identifier and operation"
    case "$EXTERNAL_RUN_ID" in
      [!a-z0-9]*|*[!a-z0-9.-]*) fail "frontend-quality run identifier is invalid" ;;
    esac
    [ "${#EXTERNAL_RUN_ID}" -le 64 ] || fail "frontend-quality run identifier is invalid"
    [ "${HEXDNS_EVIDENCE_RUN_ID:-}" = "$EXTERNAL_RUN_ID" ] \
      || fail "frontend-quality evidence run identifier does not match its argument"
    FRONTEND_QUALITY_MODE=true
    case "$FRONTEND_OPERATION" in contract|all) ;; *) fail "frontend-quality operation must be contract or all" ;; esac
    ACTIVE_COMPOSE_FILE="$FRONTEND_COMPOSE_FILE"
    FRONTEND_RUN_ROOT="$WORK_ROOT/frontend-quality-$EXTERNAL_RUN_ID"
    BROWSER_ARTIFACT_ROOT="$FRONTEND_RUN_ROOT/artifacts"
    CREDENTIAL_ROOT="$FRONTEND_RUN_ROOT/credentials"
    TEST_RESULTS_DIR="$BROWSER_ARTIFACT_ROOT/test-results"
    PLAYWRIGHT_REPORT_DIR="$BROWSER_ARTIFACT_ROOT/playwright-report"
    PLAYWRIGHT_STATE_DIR="$BROWSER_ARTIFACT_ROOT/.playwright"
    ROUTE_ARTIFACT_DIR="$BROWSER_ARTIFACT_ROOT/e2e-artifacts"
    ;;
  *) fail "suite mode must be focused, regression, or frontend-quality" ;;
esac

if [ "$FRONTEND_QUALITY_MODE" != true ]; then
  require_tool npm
fi

if [ -n "${COMPOSE_PROJECT_NAME:-}" ]; then
  fail "ambient COMPOSE_PROJECT_NAME is forbidden; use the isolated generated project"
fi
for name in E2E_API_BASE_URL E2E_BASE_URL E2E_MOCK_BASE_URL E2E_HOST E2E_API_PORT E2E_MOCK_PORT E2E_REUSE_SERVER E2E_EXPECTED_AGENT_HOSTNAME E2E_ARTIFACT_ROOT E2E_ROUTE_ARTIFACT_DIR E2E_IGNORE_HTTPS_ERRORS E2E_ADMIN_USERNAME E2E_ADMIN_PASSWORD E2E_ADMIN_USERNAME_FILE E2E_ADMIN_PASSWORD_FILE; do
  if [ -n "${!name:-}" ]; then
    fail "ambient $name is forbidden for canonical evidence"
  fi
done

PRODUCT_VERSION=$(python3 scripts/release/product_version.py) || fail "canonical product version is invalid"
fingerprint_script=scripts/quality/worktree_fingerprint.py
if [ "$FRONTEND_QUALITY_MODE" = true ]; then
  fingerprint_script=scripts/quality/incremental_worktree_fingerprint.py
fi
WORKTREE_BEFORE=$(PYTHONDONTWRITEBYTECODE=1 python3 "$fingerprint_script" --root .) \
  || fail "could not fingerprint the reviewed worktree"
baseline=$(git rev-parse --short=8 HEAD)
if [ "$SUITE_MODE" = regression ]; then
  PROJECT_NAME="hexdns_version_${baseline}_${EXTERNAL_RUN_ID}"
  AGENT_HOSTNAME="version-agent-${baseline}-${EXTERNAL_RUN_ID}"
elif [ "$FRONTEND_QUALITY_MODE" = true ]; then
  PROJECT_NAME="hexdns_frontend_${baseline}_${EXTERNAL_RUN_ID}"
  AGENT_HOSTNAME="frontend-agent-${baseline}-${EXTERNAL_RUN_ID}"
else
  PROJECT_NAME="hexdns_version_${baseline}_$$_${RANDOM}"
  AGENT_HOSTNAME="version-agent-${baseline}-${RANDOM}"
fi
AGENT_CONTAINER_NAME="${PROJECT_NAME}-agent"
case "$PROJECT_NAME" in ''|*[!A-Za-z0-9_.-]*) fail "generated Compose project name is invalid" ;; esac
case "$AGENT_HOSTNAME" in ''|*[!A-Za-z0-9.-]*) fail "generated Agent hostname is invalid" ;; esac

if [ "$FRONTEND_QUALITY_MODE" = true ]; then
  prepare_work_root
  path_is_absent "$FRONTEND_RUN_ROOT" || fail "frontend quality run root must be absent"
  if [ "$FRONTEND_OPERATION" = all ]; then
    python3 scripts/quality/retain_frontend_quality_evidence.py \
      preflight --repo-root "$REPO_ROOT" --run-id "$EXTERNAL_RUN_ID" >/dev/null \
      || fail "retained frontend quality evidence preflight failed"
    RETAINED_EVIDENCE_ROOT="$WORK_ROOT/frontend-quality-evidence"
    RETAINED_EVIDENCE_STAGING="$RETAINED_EVIDENCE_ROOT/.staging-$EXTERNAL_RUN_ID"
  fi
fi

if [ "$FRONTEND_QUALITY_MODE" = true ]; then
  FRONTEND_NETWORK="${PROJECT_NAME}_frontend_quality"
  MANAGER_CONTAINER_ID=$(scripts/quality/frontend-docker.sh manager-image-id) \
    || fail "approved local frontend Manager fixture image is unavailable"
  QUALITY_CONTAINER_ID=$(scripts/quality/frontend-docker.sh image-id) \
    || fail "approved local frontend quality image is unavailable"
  POSTGRES_IMAGE_ID=$(scripts/quality/frontend-docker.sh postgres-image-id) \
    || fail "approved local PostgreSQL fixture image is unavailable"
  export HEXDNS_FRONTEND_MANAGER_IMAGE_ID="$MANAGER_CONTAINER_ID"
  export HEXDNS_FRONTEND_QUALITY_IMAGE_ID="$QUALITY_CONTAINER_ID"
  export HEXDNS_FRONTEND_POSTGRES_IMAGE_ID="$POSTGRES_IMAGE_ID"
  export HEXDNS_FRONTEND_NETWORK="$FRONTEND_NETWORK"
else
  AGENT_IMAGE_ID=$(docker image inspect --format '{{.Id}}' golang:1.22-alpine) \
    || fail "required local Agent builder image is unavailable"
  case "$AGENT_IMAGE_ID" in sha256:*) ;; *) fail "Agent builder image lacks an immutable local ID" ;; esac
fi

export COMPOSE_PROJECT_NAME="$PROJECT_NAME"
export HEXDNS_LAB_NETWORK="${PROJECT_NAME}_lab"

if [ "$FRONTEND_QUALITY_MODE" != true ]; then
  remove_browser_artifacts
fi
scripts/ci/verify-project-cleanup.sh "$PROJECT_NAME" >/dev/null
remaining=$(docker ps -aq --filter "name=^${AGENT_CONTAINER_NAME}$") \
  || fail "could not inventory generated Agent container name"
[ -z "$remaining" ] || fail "generated Agent container name already exists"
trap cleanup EXIT HUP INT TERM
if [ "$FRONTEND_QUALITY_MODE" = true ]; then
  mkdir "$FRONTEND_RUN_ROOT"
  FRONTEND_RUN_OWNED=true
  mkdir "$CREDENTIAL_ROOT"
else
  CREDENTIAL_ROOT="$(mktemp -d)" || fail "could not create browser credential root"
fi
printf '%s\n' "$LAB_ADMIN_USERNAME" >"$CREDENTIAL_ROOT/admin-username"
printf '%s\n' "$LAB_ADMIN_PASSWORD" >"$CREDENTIAL_ROOT/admin-password"
chmod 0600 "$CREDENTIAL_ROOT/admin-username" "$CREDENTIAL_ROOT/admin-password"

info "starting isolated base lab project $PROJECT_NAME"
if [ "$FRONTEND_QUALITY_MODE" = true ]; then
  docker compose -p "$PROJECT_NAME" -f "$ACTIVE_COMPOSE_FILE" \
    up --pull never -d --wait --wait-timeout 120 >/dev/null
else
  docker compose -p "$PROJECT_NAME" -f "$ACTIVE_COMPOSE_FILE" \
    up -d --wait --wait-timeout 120 >/dev/null
fi

if [ "$FRONTEND_QUALITY_MODE" != true ]; then
  info "enrolling canonical-version Agent over the lab HTTP bearer path (not mTLS proof)"
  KEEP_MANAGER_RUNNING=true \
    AGENT_HOSTNAME="$AGENT_HOSTNAME" \
    AGENT_CONTAINER_NAME="$AGENT_CONTAINER_NAME" \
    AGENT_EVIDENCE_PROJECT="$PROJECT_NAME" \
    AGENT_RUN_TIMEOUT_SECONDS=180 \
    CONFIG_VERSION="version-parity-${baseline}-$$" \
    GO_IMAGE="$AGENT_IMAGE_ID" \
    MANAGER_URL="$MANAGER_URL" \
    HEXDNS_LAB_ADMIN_USERNAME="$LAB_ADMIN_USERNAME" \
    HEXDNS_LAB_ADMIN_PASSWORD="$LAB_ADMIN_PASSWORD" \
    scripts/dev/lab-agent-secure-smoke.sh
fi

if [ "$FRONTEND_QUALITY_MODE" = true ]; then
  info "running encrypted shared BFF session-store QA against fresh PostgreSQL"
  docker compose -p "$PROJECT_NAME" -f "$ACTIVE_COMPOSE_FILE" \
    --profile bff-store-qa run --pull never --rm --no-deps bff-store-qa
  info "running Dockerized exact frontend contract against the isolated Manager fixture"
    HEXDNS_FRONTEND_ARTIFACT_ROOT="$BROWSER_ARTIFACT_ROOT" \
    HEXDNS_FRONTEND_PROJECT="$PROJECT_NAME" \
    HEXDNS_FRONTEND_NETWORK="$FRONTEND_NETWORK" \
    HEXDNS_FRONTEND_EVIDENCE_RUN_ID="$EXTERNAL_RUN_ID" \
    HEXDNS_FRONTEND_USERNAME_FILE="$CREDENTIAL_ROOT/admin-username" \
    HEXDNS_FRONTEND_PASSWORD_FILE="$CREDENTIAL_ROOT/admin-password" \
    scripts/quality/frontend-docker.sh "$FRONTEND_OPERATION"
elif [ "$SUITE_MODE" = regression ]; then
  export E2E_ARTIFACT_ROOT="$BROWSER_ARTIFACT_ROOT"
  export E2E_ROUTE_ARTIFACT_DIR="$ROUTE_ARTIFACT_DIR"
  info "running impacted real-API, mock, and exact-version browser regression"
else
  info "running focused real-API and mock browser parity"
fi
if [ "$FRONTEND_QUALITY_MODE" != true ]; then
  (
    cd hexdns-console
    HEXDNS_PRODUCT_VERSION="$PRODUCT_VERSION" \
      VITE_HEXDNS_APP_VERSION="$PRODUCT_VERSION" \
      E2E_API_BASE_URL="$MANAGER_URL" \
      E2E_HOST="$E2E_HOST_VALUE" \
      E2E_API_PORT=6173 \
      E2E_MOCK_PORT=6174 \
      E2E_REUSE_SERVER=false \
      E2E_EXPECTED_AGENT_HOSTNAME="$AGENT_HOSTNAME" \
      E2E_ADMIN_USERNAME_FILE="$CREDENTIAL_ROOT/admin-username" \
      E2E_ADMIN_PASSWORD_FILE="$CREDENTIAL_ROOT/admin-password" \
      CI= npm run "$BROWSER_SCRIPT"
  )
fi

if [ "$FRONTEND_QUALITY_MODE" = true ]; then
  [ -f "$BROWSER_ARTIFACT_ROOT/playwright-results.json" ] \
    || fail "expected Playwright JSON result is missing"
  [ -f "$BROWSER_ARTIFACT_ROOT/browser-self-check.json" ] \
    || fail "expected browser identity evidence is missing"
else
  [ -d "$PLAYWRIGHT_REPORT_DIR" ] \
    || fail "expected Playwright report directory is missing"
fi
scan_browser_artifacts_once || fail "browser artifact security scan failed"

WORKTREE_AFTER=$(PYTHONDONTWRITEBYTECODE=1 python3 "$fingerprint_script" --root .) \
  || fail "could not fingerprint the post-test worktree"
if [ "$WORKTREE_AFTER" != "$WORKTREE_BEFORE" ]; then
  fail "reviewed worktree changed during version-parity execution"
fi

if [ "$FRONTEND_QUALITY_MODE" = true ] && [ "$FRONTEND_OPERATION" = all ]; then
  RETAINED_EVIDENCE_SHA256=$(python3 scripts/quality/retain_frontend_quality_evidence.py stage \
    --repo-root "$REPO_ROOT" \
    --run-id "$EXTERNAL_RUN_ID" \
    --artifact-root "$BROWSER_ARTIFACT_ROOT" \
    --project "$PROJECT_NAME" \
    --manager-image "$MANAGER_CONTAINER_ID" \
    --postgres-image "$POSTGRES_IMAGE_ID") \
    || fail "could not stage retained frontend quality evidence"
  case "$RETAINED_EVIDENCE_SHA256" in
    ''|*[!0-9a-f]*) fail "staged frontend quality evidence digest is invalid" ;;
  esac
  [ "${#RETAINED_EVIDENCE_SHA256}" -eq 64 ] \
    || fail "staged frontend quality evidence digest is invalid"
  python3 scripts/quality/scan_frontend_quality_artifacts.py \
    --artifact-root "$RETAINED_EVIDENCE_STAGING" \
    --secret-file "$CREDENTIAL_ROOT/admin-username" \
    --secret-file "$CREDENTIAL_ROOT/admin-password" \
    || fail "retained frontend quality evidence contains a credential"
  scripts/ci/scan-browser-artifacts.sh "$RETAINED_EVIDENCE_STAGING" \
    || fail "retained frontend quality evidence failed its pattern scan"
  RETAINED_EVIDENCE_READY=true
fi

info "PASS version $PRODUCT_VERSION with Agent $AGENT_HOSTNAME fingerprint $WORKTREE_BEFORE"
