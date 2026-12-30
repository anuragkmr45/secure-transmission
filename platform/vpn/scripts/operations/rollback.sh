#!/usr/bin/env bash

set -Eeuo pipefail
IFS=$'\n\t'

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=scripts/lib/common.sh
source "${SCRIPT_DIR}/../lib/common.sh"

target_version=""
restore_backup=""
confirm_compatible=false
confirmation=""
resume_recovery=false

while (($#)); do
  case "$1" in
    --env-file)
      ENV_FILE="$(resolve_path "${2:?--env-file requires a path}")"
      shift 2
      ;;
    --to-version)
      target_version="${2:?--to-version requires a version}"
      shift 2
      ;;
    --restore-backup)
      restore_backup="$(resolve_path "${2:?--restore-backup requires a file}")"
      shift 2
      ;;
    --confirm-db-compatible)
      confirm_compatible=true
      shift
      ;;
    --confirm-rollback)
      confirmation=--confirm-rollback
      shift
      ;;
    --resume-recovery)
      resume_recovery=true
      shift
      ;;
    -h|--help)
      cat <<'EOF'
Usage: scripts/operations/rollback.sh --confirm-rollback [options]
  --env-file PATH            Use the commissioned current environment file.
  --to-version VERSION       Defaults to deploy/state/previous-release.
  --confirm-db-compatible    Required for code-only rollback; signed migration
                             set must also be exactly identical.
  --restore-backup FILE      Restore a matching pre-deploy backup instead.
  --resume-recovery          Resume only the exact pending rollback/backup pair.

Code rollback never attempts a down-migration. Either prove schema compatibility
or restore the database backup made for the target release.
EOF
      exit 0
      ;;
    *) die "Unknown argument: $1" ;;
  esac
done

confirm_flag_present "$confirmation" --confirm-rollback
require_canonical_runtime_environment
refresh_runtime_paths
operation_state_dir="$STATE_DIR"
operation_backup_dir="$BACKUP_DIR"
operation_releases_dir="$(cd -- "$(resolve_path "$(env_required RELEASES_DIR)")" && pwd -P)"
operation_current_link="$(resolve_path "$(env_required CURRENT_RELEASE_LINK)")"
operation_canonical_env="$(resolve_path "$(env_required CANONICAL_ENV_FILE)")"
if [[ "$resume_recovery" == true && -z "$target_version" ]]; then
  recovery_marker="$(recovery_marker_file)"
  [[ -f "$recovery_marker" && ! -L "$recovery_marker" ]] \
    || die "--resume-recovery requires a regular pending recovery marker"
  require_command jq
  target_version="$(jq -er 'select(.operation == "rollback-restore") | .target_release' "$recovery_marker")" \
    || die "Pending recovery marker is not a rollback restore"
fi
if [[ -z "$target_version" ]]; then
  [[ -s "$(previous_release_file)" ]] || die "No previous release is recorded"
  target_version="$(<"$(previous_release_file)")"
fi
[[ "$target_version" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ ]] || die "Unsafe target version"

target_env="${STATE_DIR}/releases/${target_version}.env"
[[ -f "$target_env" ]] || die "Target release environment snapshot not found: $target_env"
target_release="${operation_releases_dir}/${target_version}"
[[ -d "$target_release" && ! -L "$target_release" ]] \
  || die "Target immutable release directory is unavailable: $target_release"
[[ -x "${target_release}/scripts/operations/deploy.sh" && -f "${target_release}/deploy/release/manifest.json" ]] \
  || die "Target release is incomplete: $target_release"

current_env="$ENV_FILE"
ENV_FILE="$target_env"
prepare_target_deployment_context
refresh_runtime_paths
[[ "$STATE_DIR" == "$operation_state_dir" && "$BACKUP_DIR" == "$operation_backup_dir" ]] \
  || die "Target release changes persistent STATE_DIR/BACKUP_DIR; refusing an unsafe cross-store rollback"
[[ "$(cd -- "$(resolve_path "$(env_required RELEASES_DIR)")" && pwd -P)" == "$operation_releases_dir" \
  && "$(resolve_path "$(env_required CURRENT_RELEASE_LINK)")" == "$operation_current_link" \
  && "$(resolve_path "$(env_required CANONICAL_ENV_FILE)")" == "$operation_canonical_env" ]] \
  || die "Target release changes canonical activation paths; refusing unsafe rollback"
ENV_FILE="$current_env"
STATE_DIR="$operation_state_dir"
BACKUP_DIR="$operation_backup_dir"
RECOVERY_LOCK_ALLOWED=1
acquire_deployment_lock
discover_active_release_context
[[ "$ACTIVE_RELEASE_ROOT" == "$ROOT_DIR" ]] \
  || die "Rollback must run from the active canonical release"
if [[ -z "$restore_backup" ]]; then
  [[ "$resume_recovery" == false ]] || die "--resume-recovery requires --restore-backup"
  assert_no_recovery_pending
fi
verify_runtime_release "$ROOT_DIR"
source_release_root="$ROOT_DIR"
source_release_version="$(release_version)"
source_env_snapshot="${operation_state_dir}/releases/${source_release_version}.env"
[[ -f "$source_env_snapshot" && ! -L "$source_env_snapshot" ]] \
  || die "Current release environment snapshot is unavailable: $source_env_snapshot"
trusted_public="$(resolve_path "$(env_required RELEASE_TRUSTED_PUBLIC_KEY_FILE)")"
ENV_FILE="$target_env"
target_verified_marker="$(release_verification_marker)"
ENV_FILE="$current_env"
"${SCRIPT_DIR}/verify-release.sh" \
  --bundle-root "$target_release" \
  --trusted-public-key "$trusted_public" \
  --marker "$target_verified_marker"
ENV_FILE="$target_env"
assert_loaded_release_binding "$target_release"
ENV_FILE="$current_env"

if [[ -n "$restore_backup" ]]; then
  info "Rolling back release and database to $target_version"
  require_command jq
  require_command sha256sum
  [[ -f "$restore_backup" && ! -L "$restore_backup" ]] \
    || die "Rollback backup is missing or is a symlink: $restore_backup"
  restore_backup_hash="$(sha256sum "$restore_backup" | awk '{print $1}')"
  recovery_source_version="$source_release_version"
  recovery_marker="$(recovery_marker_file)"
  recovery_preexisting=false
  if [[ -e "$recovery_marker" || -L "$recovery_marker" ]]; then
    [[ "$resume_recovery" == true ]] \
      || die "A recovery is pending; use --resume-recovery only with the exact approved rollback backup"
    [[ -f "$recovery_marker" && ! -L "$recovery_marker" ]] || die "Pending recovery marker is unsafe"
    recovery_source_version="$(jq -er '.source_release' "$recovery_marker")" \
      || die "Pending recovery marker has no source release"
    begin_or_resume_recovery_operation rollback-restore "$recovery_source_version" \
      "$target_version" "$restore_backup_hash" true
    [[ "$source_release_version" == "$recovery_source_version" \
      || "$source_release_version" == "$target_version" ]] \
      || die "Active release is neither the pending recovery source nor target"
    recovery_preexisting=true
  else
    [[ "$resume_recovery" == false ]] \
      || die "--resume-recovery was supplied but no pending recovery marker exists"
    DEPLOYMENT_LOCK_HELD=1 "${SCRIPT_DIR}/backup.sh" --lock-held --env-file "$ENV_FILE" --reason pre-rollback
  fi

  restore_args=(
    --lock-held
    --parent-recovery
    --env-file "$target_env"
    --backup "$restore_backup"
    --confirm-destructive-restore
    --pre-restore-backup-completed
  )
  [[ "$recovery_preexisting" == false ]] || restore_args+=(--resume-recovery)
  DEPLOYMENT_LOCK_HELD=1 DEPLOYMENT_RECOVERY_PARENT=1 \
    RECOVERY_SOURCE_VERSION="$recovery_source_version" \
    "${target_release}/scripts/operations/restore.sh" "${restore_args[@]}"
  assert_recovery_operation rollback-restore "$recovery_source_version" \
    "$target_version" "$restore_backup_hash"

  # The target restore has validated its gated recovery edge. Keep canonical
  # activation in a handled subshell because die() exits the shell directly.
  set +e
  (
    set -Eeuo pipefail
    trap - ERR
    ENV_FILE="$target_env"
    activate_and_record_successful_release "$target_release" "$target_env" "$source_env_snapshot"
  )
  activation_status=$?
  set -e
  if ((activation_status == 0)); then
    ROOT_DIR="$target_release"
    COMPOSE_FILE="${target_release}/compose.yaml"
    ENV_FILE="$target_env"
    # Stop the statically token-gated edge before gate retirement so every
    # crash point is either durably resumable or safely restartable in normal
    # mode from the newly activated canonical release.
    compose stop web
    running_recovery_web="$(compose ps --status running --services web)"
    [[ -z "$running_recovery_web" ]] \
      || die "Recovery web edge is still running; refusing to retire its fail-closed gate"
    complete_recovery_operation rollback-restore "$recovery_source_version" \
      "$target_version" "$restore_backup_hash"
    if ! (
      set -Eeuo pipefail
      trap - ERR
      compose up -d --no-deps --force-recreate --wait web
      "${target_release}/scripts/operations/smoke.sh" --env-file "$target_env"
    ); then
      if ! (
        trap - ERR
        begin_or_resume_recovery_operation rollback-restore "$recovery_source_version" \
          "$target_version" "$restore_backup_hash" false
      ); then
        warn "Could not restore the fail-closed recovery marker after public validation failure; isolate the listener manually"
      fi
      compose stop web api-a api-b \
        || warn "Automatic target traffic stop failed; isolate the HTTPS listener immediately"
      die "Rollback activation is coherent, but public smoke failed; traffic was stopped; verify recovery gate state before resuming"
    fi
    info "Rollback with database restore to $target_version completed and validated"
    exit 0
  else
    evidence="${operation_state_dir}/failed-rollback-${target_version}-$(date -u +'%Y%m%dT%H%M%SZ').txt"
    ROOT_DIR="$target_release"
    COMPOSE_FILE="${target_release}/compose.yaml"
    ENV_FILE="$target_env"
    {
      printf 'failed_at=%s\ntarget_release=%s\nphase=post-restore-activation\n\n' "$(timestamp)" "$target_version"
      compose ps --all
    } >"$evidence" 2>&1 || true
    chmod 0600 "$evidence" 2>/dev/null || true
    warn "Rollback activation failed after database restore; evidence retained at $evidence"
    compose stop web api-a api-b \
      || warn "Automatic target traffic stop failed; isolate the HTTPS listener immediately"

    ROOT_DIR="$source_release_root"
    COMPOSE_FILE="${ROOT_DIR}/compose.yaml"
    ENV_FILE="$source_env_snapshot"
    rollback_previous_env="$source_env_snapshot"
    if [[ "$(readlink -f -- "$operation_current_link" 2>/dev/null || true)" == "$target_release" ]]; then
      rollback_previous_env="$target_env"
    fi
    if ! (
      ENV_FILE="$source_env_snapshot"
      activate_canonical_release "$ROOT_DIR" "$source_env_snapshot" "$rollback_previous_env"
    ); then
      warn "Prior canonical release activation could not be restored automatically"
    fi
    exit "$activation_status"
  fi
fi

[[ "$confirm_compatible" == true ]] \
  || die "Code-only rollback requires --confirm-db-compatible; no down-migration will be attempted"
current_schema_digest="$(jq -er '.schema.migration_set_sha256' "${ROOT_DIR}/deploy/release/manifest.json")" \
  || die "Current release lacks signed migration compatibility metadata; database restore is required"
target_schema_digest="$(jq -er '.schema.migration_set_sha256' "${target_release}/deploy/release/manifest.json")" \
  || die "Target release lacks signed migration compatibility metadata; database restore is required"
[[ "$current_schema_digest" == "$target_schema_digest" ]] \
  || die "Code-only rollback requires an exactly identical signed migration set; use --restore-backup"

info "Performing exact-schema-compatible code rollback to $target_version"
DEPLOYMENT_LOCK_HELD=1 "${target_release}/scripts/operations/deploy.sh" --lock-held \
  --env-file "$target_env" \
  --verified-marker "$target_verified_marker" \
  --trusted-public-key "$trusted_public" \
  --skip-backup
info "Rollback to $target_version completed"
