#!/usr/bin/env bash

set -Eeuo pipefail
IFS=$'\n\t'

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=scripts/lib/common.sh
source "${SCRIPT_DIR}/../lib/common.sh"

skip_backup=false
skip_smoke=false
connect_address=""
verified_marker=""
trusted_public=""
traffic_started=false
previous_version=""
previous_env_snapshot=""
previous_release_root=""
lock_held=false

while (($#)); do
  case "$1" in
    --env-file)
      ENV_FILE="$(resolve_path "${2:?--env-file requires a path}")"
      shift 2
      ;;
    --skip-backup)
      skip_backup=true
      shift
      ;;
    --skip-smoke)
      skip_smoke=true
      shift
      ;;
    --connect-address)
      connect_address="${2:?--connect-address requires a value}"
      shift 2
      ;;
    --verified-marker)
      verified_marker="$(resolve_path "${2:?--verified-marker requires a path}")"
      shift 2
      ;;
    --trusted-public-key)
      trusted_public="$(resolve_path "${2:?--trusted-public-key requires a path}")"
      shift 2
      ;;
    --lock-held)
      lock_held=true
      shift
      ;;
    -h|--help)
      cat <<'EOF'
Usage: scripts/operations/deploy.sh [options]
  --env-file PATH
  --skip-backup
  --skip-smoke
  --connect-address IP
  --verified-marker PATH
  --trusted-public-key PATH

Every deployment re-verifies the signed release and binds loaded image content
IDs to its manifest. Skip flags require separately recorded change evidence.
EOF
      exit 0
      ;;
    *) die "Unknown argument: $1" ;;
  esac
done

if [[ "$lock_held" == true ]]; then
  [[ "${DEPLOYMENT_LOCK_HELD:-}" == 1 ]] || die "--lock-held is reserved for a parent deployment/recovery workflow"
fi
version="$(release_version)"
prepare_target_deployment_context
if [[ "$lock_held" == true ]]; then
  refresh_runtime_paths
else
  acquire_deployment_lock
fi
discover_active_release_context

if [[ -n "$ACTIVE_RELEASE_VERSION" ]]; then
  previous_version="$ACTIVE_RELEASE_VERSION"
  previous_env_snapshot="$ACTIVE_ENV_SNAPSHOT"
  previous_release_root="$ACTIVE_RELEASE_ROOT"
  [[ -x "${previous_release_root}/scripts/operations/backup.sh" ]] \
    || die "Previous immutable release is incomplete: $previous_release_root"
fi

capture_failed_deploy() {
  local evidence
  evidence="${STATE_DIR}/failed-deploy-${version}-$(date -u +'%Y%m%dT%H%M%SZ').txt"
  {
    printf 'failed_at=%s\nrelease=%s\ntraffic_started=%s\n\n' "$(timestamp)" "$version" "$traffic_started"
    compose ps --all
  } >"$evidence" 2>&1 || true
  chmod 0600 "$evidence" 2>/dev/null || true
  warn "Deployment failure evidence retained at $evidence"
}

handle_deploy_error() {
  local status=$?
  trap - ERR
  capture_failed_deploy
  if [[ "$traffic_started" == true ]]; then
    warn "Post-start deployment validation failed; stopping web and API traffic without rolling back the database"
    compose stop web api-a api-b \
      || warn "Automatic traffic stop failed; isolate the HTTPS listener immediately"
  fi
  if [[ -n "$previous_version" && -f "$previous_env_snapshot" && -d "$previous_release_root" ]]; then
    if ! (
      trap - ERR
      ENV_FILE="$previous_env_snapshot"
      activate_canonical_release "$previous_release_root" "$previous_env_snapshot" "$previous_env_snapshot"
    ); then
      warn "Canonical release activation could not be reverted automatically"
    fi
  fi
  exit "$status"
}
trap handle_deploy_error ERR

[[ -n "$verified_marker" ]] || verified_marker="$(release_verification_marker)"
verify_runtime_release "$ROOT_DIR" "$verified_marker" "$trusted_public"

preflight_args=(--env-file "$ENV_FILE" --allow-port-in-use)
"${SCRIPT_DIR}/preflight.sh" "${preflight_args[@]}"

ensure_private_directory "$BACKUP_DIR"
ensure_private_directory "$STATE_DIR"

if [[ "$skip_backup" != true && -n "$previous_version" ]]; then
  info "Taking mandatory pre-change backup with the still-active previous release"
  DEPLOYMENT_LOCK_HELD=1 "${previous_release_root}/scripts/operations/backup.sh" --lock-held \
    --env-file "$previous_env_snapshot" --reason "pre-deploy-${version}"
elif [[ "$skip_backup" == true ]]; then
  warn "Pre-change backup explicitly skipped; record this exception in change evidence"
fi

info "Preparing target database access for release $version"
start_local_database_if_configured

info "Applying database migrations as an explicit one-shot job"
compose_operations run --rm migrate

info "Starting redundant API processes and NGINX"
traffic_started=true
compose up -d --remove-orphans --wait api-a api-b web

if [[ "$skip_smoke" != true ]]; then
  smoke_args=(--env-file "$ENV_FILE")
  [[ -z "$connect_address" ]] || smoke_args+=(--connect-address "$connect_address")
  "${SCRIPT_DIR}/smoke.sh" "${smoke_args[@]}"
else
  warn "Post-deployment smoke test explicitly skipped"
fi

trap - ERR
set +e
(
  set -Eeuo pipefail
  trap - ERR
  activate_and_record_successful_release "$ROOT_DIR" "$ENV_FILE" "$previous_env_snapshot"
)
activation_status=$?
set -e
trap handle_deploy_error ERR
if ((activation_status != 0)); then
  warn "Canonical release activation or success-state recording failed"
  false
fi
trap - ERR
compose ps
info "Release $version deployed successfully"
warn "This Compose topology has process redundancy on one host only; it is not host-level HA"
