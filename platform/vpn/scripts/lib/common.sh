#!/usr/bin/env bash

set -Eeuo pipefail
IFS=$'\n\t'
umask 077

COMMON_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
ROOT_DIR="$(cd -- "${COMMON_DIR}/../.." && pwd -P)"
ENV_FILE="${ENV_FILE:-/etc/secure-transmission/production.env}"
COMPOSE_FILE="${COMPOSE_FILE:-${ROOT_DIR}/compose.yaml}"
STATE_DIR="${STATE_DIR:-${ROOT_DIR}/deploy/state}"
BACKUP_DIR="${BACKUP_DIR:-${ROOT_DIR}/deploy/backups}"

refresh_runtime_paths() {
  local configured_state configured_backup
  configured_state="$(env_get STATE_DIR || true)"
  configured_backup="$(env_get BACKUP_DIR || true)"
  STATE_DIR="$(resolve_path "${configured_state:-deploy/state}")"
  BACKUP_DIR="$(resolve_path "${configured_backup:-deploy/backups}")"
}

timestamp() {
  date -u +'%Y-%m-%dT%H:%M:%SZ'
}

log() {
  printf '%s [%s] %s\n' "$(timestamp)" "${1}" "${*:2}" >&2
}

info() { log INFO "$@"; }
warn() { log WARN "$@"; }
die() {
  log ERROR "$@"
  exit 1
}

require_command() {
  command -v "$1" >/dev/null 2>&1 || die "Required command not found: $1"
}

resolve_path() {
  local value="$1"
  if [[ "$value" = /* ]]; then
    printf '%s\n' "$value"
  else
    printf '%s/%s\n' "$ROOT_DIR" "$value"
  fi
}

env_get_from_file() {
  local file="$1" key="$2" line value
  [[ -f "$file" && ! -L "$file" ]] || return 1
  line="$(awk -v wanted="$key" '
    /^[[:space:]]*#/ || /^[[:space:]]*$/ { next }
    {
      candidate=$0
      sub(/^[[:space:]]*export[[:space:]]+/, "", candidate)
      split(candidate, parts, "=")
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", parts[1])
      if (parts[1] == wanted) found=candidate
    }
    END { if (found != "") print found }
  ' "$file")"
  [[ -n "$line" ]] || return 1
  value="${line#*=}"
  value="${value#"${value%%[![:space:]]*}"}"
  value="${value%"${value##*[![:space:]]}"}"
  if [[ "$value" =~ ^\".*\"$ || "$value" =~ ^\'.*\'$ ]]; then
    value="${value:1:${#value}-2}"
  fi
  printf '%s\n' "$value"
}

env_get() {
  env_get_from_file "$ENV_FILE" "$1"
}

env_required() {
  local value
  value="$(env_get "$1" || true)"
  [[ -n "$value" ]] || die "Required configuration is missing from ${ENV_FILE}: $1"
  printf '%s\n' "$value"
}

# Establish the immutable/persistent context for a candidate release before a
# deployment lock is taken. Candidate configuration must never be staged over
# the live systemd environment: the canonical file is changed only by the
# journaled activation transaction after migrations and smoke tests succeed.
prepare_target_deployment_context() {
  local canonical_env current_link active_value target_value key normalized_state normalized_backup
  [[ -f "$ENV_FILE" && ! -L "$ENV_FILE" ]] \
    || die "Candidate deployment environment must be a regular, non-symlink file: $ENV_FILE"

  canonical_env="$(resolve_path "$(env_required CANONICAL_ENV_FILE)")"
  current_link="$(resolve_path "$(env_required CURRENT_RELEASE_LINK)")"
  [[ "$canonical_env" == /etc/secure-transmission/production.env \
    && "$current_link" == /opt/secure-transmission/current ]] \
    || die "Candidate canonical paths do not match the supplied systemd unit"
  [[ "$(resolve_path "$ENV_FILE")" != "$canonical_env" ]] \
    || die "Install/deploy requires a separate candidate environment; never overwrite $canonical_env before activation"

  for key in STATE_DIR BACKUP_DIR RELEASES_DIR CURRENT_RELEASE_LINK CANONICAL_ENV_FILE; do
    target_value="$(env_required "$key")"
    [[ "$target_value" = /* ]] || die "$key must be an absolute persistent path"
  done
  refresh_runtime_paths
  require_command readlink
  normalized_state="$(readlink -m -- "$STATE_DIR")"
  normalized_backup="$(readlink -m -- "$BACKUP_DIR")"
  [[ "$normalized_state" != "$ROOT_DIR" && "$normalized_state" != "$ROOT_DIR"/* ]] \
    || die "STATE_DIR must be persistent and outside the immutable release tree"
  [[ "$normalized_backup" != "$ROOT_DIR" && "$normalized_backup" != "$ROOT_DIR"/* ]] \
    || die "BACKUP_DIR must be persistent and outside the immutable release tree"
  STATE_DIR="$normalized_state"
  BACKUP_DIR="$normalized_backup"

  if [[ -e "$current_link" || -L "$current_link" ]]; then
    [[ -L "$current_link" ]] || die "CURRENT_RELEASE_LINK is not a symbolic link: $current_link"
    [[ -f "$canonical_env" && ! -L "$canonical_env" ]] \
      || die "An active release exists but its canonical environment is unavailable: $canonical_env"
  elif [[ -e "$canonical_env" || -L "$canonical_env" ]]; then
    die "Canonical environment exists without an active release link; recover the interrupted installation before retrying"
  else
    return 0
  fi

  # These values define the lock, backup store, immutable release tree, local
  # database identity, and service account. Changing one is a separate site/data
  # migration, not an in-place software deployment.
  for key in \
    STATE_DIR BACKUP_DIR RELEASES_DIR CURRENT_RELEASE_LINK CANONICAL_ENV_FILE \
    COMPOSE_PROJECT_NAME DEPLOYMENT_USER DEPLOYMENT_GROUP DEPLOYMENT_UID DEPLOYMENT_GID \
    DATABASE_MODE DATABASE_HOST DATABASE_PORT DATABASE_NETWORK_INTERNAL DATABASE_SSL DATABASE_SSL_CA_FILE DATABASE_SSL_SERVER_NAME \
    POSTGRES_DB POSTGRES_USER POSTGRES_PASSWORD_FILE SESSION_SECRET_FILE FIELD_ENCRYPTION_KEY_FILE \
    POLICY_SIGNING_PRIVATE_KEY_FILE POLICY_SIGNING_PUBLIC_KEY_FILE POLICY_SIGNING_KEY_ID \
    BACKUP_AGE_RECIPIENT BACKUP_AGE_IDENTITY_FILE BACKUP_SIGNING_PRIVATE_KEY_FILE \
    BACKUP_SIGNING_PUBLIC_KEY_FILE BACKUP_SIGNING_KEY_ID SUPPORT_AGE_RECIPIENT \
    RELEASE_TRUSTED_PUBLIC_KEY_FILE SITE_CONFIG_FILE \
    PUBLIC_FQDN PUBLIC_BASE_URL HTTPS_BIND_ADDRESS HTTPS_PORT METRICS_ALLOW_CIDR ADMIN_PORTAL_ALLOW_CIDRS \
    TLS_CERT_FILE TLS_KEY_FILE TLS_CA_FILE TLS_PROTOCOLS ALLOW_TLS12; do
    active_value="$(env_get_from_file "$canonical_env" "$key" || true)"
    target_value="$(env_required "$key")"
    [[ -n "$active_value" && "$target_value" == "$active_value" ]] \
      || die "Candidate $key differs from the active site; use an approved site/data migration workflow"
  done
  for key in SMOKE_GATEWAY_TOKEN_FILE METRICS_TOKEN_FILE; do
    active_value="$(env_get_from_file "$canonical_env" "$key" || true)"
    target_value="$(env_get "$key" || true)"
    [[ "$target_value" == "$active_value" ]] \
      || die "Candidate $key differs from the active site; use an approved credential-rotation workflow"
  done
}

# Discover and validate the active release only after acquire_deployment_lock()
# has recovered (or rejected) any interrupted activation transaction.
discover_active_release_context() {
  local canonical_env current_link recorded_file previous_record_file recorded_version releases_dir current_target
  ACTIVE_RELEASE_VERSION=""
  ACTIVE_ENV_SNAPSHOT=""
  ACTIVE_RELEASE_ROOT=""
  canonical_env="$(resolve_path "$(env_required CANONICAL_ENV_FILE)")"
  current_link="$(resolve_path "$(env_required CURRENT_RELEASE_LINK)")"
  refresh_runtime_paths
  require_command cmp
  require_command readlink
  recorded_file="$(current_release_file)"
  previous_record_file="$(previous_release_file)"

  if [[ ! -e "$current_link" && ! -L "$current_link" ]]; then
    [[ ! -e "$canonical_env" && ! -L "$canonical_env" ]] \
      || die "Canonical environment exists without an active release link"
    [[ ! -e "$recorded_file" && ! -L "$recorded_file" ]] \
      || die "Release state exists without an active release link"
    [[ ! -e "$previous_record_file" && ! -L "$previous_record_file" ]] \
      || die "Previous-release state exists without an active release link"
    return 0
  fi

  [[ -L "$current_link" ]] || die "CURRENT_RELEASE_LINK is not a symbolic link: $current_link"
  [[ -f "$canonical_env" && ! -L "$canonical_env" ]] \
    || die "Active canonical environment is unavailable: $canonical_env"
  [[ -f "$recorded_file" && ! -L "$recorded_file" ]] \
    || die "Active release state is unavailable: $recorded_file"
  ACTIVE_RELEASE_VERSION="$(env_get_from_file "$canonical_env" RELEASE_VERSION || true)"
  recorded_version="$(<"$recorded_file")"
  [[ "$ACTIVE_RELEASE_VERSION" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ \
    && "$recorded_version" == "$ACTIVE_RELEASE_VERSION" ]] \
    || die "Active link, canonical environment, and release state do not name one release"
  releases_dir="$(env_get_from_file "$canonical_env" RELEASES_DIR || true)"
  [[ "$releases_dir" = /* ]] || die "Active RELEASES_DIR is not an absolute path"
  ACTIVE_RELEASE_ROOT="${releases_dir}/${ACTIVE_RELEASE_VERSION}"
  current_target="$(readlink -f -- "$current_link" 2>/dev/null || true)"
  [[ "$current_target" == "$ACTIVE_RELEASE_ROOT" \
    && -d "$ACTIVE_RELEASE_ROOT" && ! -L "$ACTIVE_RELEASE_ROOT" ]] \
    || die "Active release link does not match the recorded immutable release"
  ACTIVE_ENV_SNAPSHOT="${STATE_DIR}/releases/${ACTIVE_RELEASE_VERSION}.env"
  [[ -f "$ACTIVE_ENV_SNAPSHOT" && ! -L "$ACTIVE_ENV_SNAPSHOT" ]] \
    || die "Active release environment snapshot is unavailable: $ACTIVE_ENV_SNAPSHOT"
  cmp -s -- "$canonical_env" "$ACTIVE_ENV_SNAPSHOT" \
    || die "Canonical environment drifted from the active release snapshot; restore it under change control"
}

compose() {
  local args=(
    docker compose
    --project-directory "$ROOT_DIR"
    --env-file "$ENV_FILE"
    -f "$COMPOSE_FILE"
  )
  if [[ "$(env_get DATABASE_MODE || printf local)" == local ]]; then
    args+=(--profile local-db)
  fi
  "${args[@]}" "$@"
}

compose_operations() {
  compose --profile operations "$@"
}

database_mode() {
  env_get DATABASE_MODE || printf 'local\n'
}

start_local_database_if_configured() {
  if [[ "$(database_mode)" == local ]]; then
    compose up -d --wait database
  else
    info "Using commissioned external PostgreSQL endpoint $(env_required DATABASE_HOST):$(env_required DATABASE_PORT)"
  fi
}

ensure_private_directory() {
  local directory="$1"
  mkdir -p -- "$directory"
  [[ -d "$directory" && ! -L "$directory" ]] \
    || die "Private directory must not be a symbolic link: $directory"
  chmod 0700 -- "$directory"
  set_deployment_ownership "$directory"
}

set_deployment_ownership() {
  local path="$1" deployment_user deployment_group
  ((EUID == 0)) || return 0
  deployment_user="$(env_get DEPLOYMENT_USER || true)"
  deployment_group="$(env_get DEPLOYMENT_GROUP || true)"
  [[ -n "$deployment_user" && -n "$deployment_group" ]] || return 0
  [[ "$deployment_user" =~ ^[A-Za-z_][A-Za-z0-9_.-]{0,63}$ \
    && "$deployment_group" =~ ^[A-Za-z_][A-Za-z0-9_.-]{0,63}$ ]] \
    || die "DEPLOYMENT_USER or DEPLOYMENT_GROUP has an unsafe format"
  chown -- "${deployment_user}:${deployment_group}" "$path" \
    || die "Could not assign deployment ownership to $path"
}

release_verification_marker() {
  local directory version
  refresh_runtime_paths
  directory="${STATE_DIR}/release-verification"
  ensure_private_directory "$directory"
  version="$(release_version)"
  [[ "$version" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ ]] || die "Unsafe release version"
  printf '%s/%s.verified\n' "$directory" "$version"
}

recovery_marker_file() {
  refresh_runtime_paths
  printf '%s/gates/recovery.pending.json\n' "$STATE_DIR"
}

recovery_validation_token_file() {
  refresh_runtime_paths
  printf '%s/gates/recovery.validation-token\n' "$STATE_DIR"
}

assert_no_recovery_pending() {
  local marker token_file
  marker="$(recovery_marker_file)"
  token_file="$(recovery_validation_token_file)"
  [[ ! -e "$marker" && ! -L "$marker" && ! -e "$token_file" && ! -L "$token_file" ]] \
    || die "Destructive database recovery is pending or incompletely retired under ${STATE_DIR}/gates; keep traffic isolated and resume the exact approved recovery"
}

assert_recovery_operation() {
  local operation="$1" source_version="$2" target_version="$3" backup_hash="$4" marker token_file token token_mode
  marker="$(recovery_marker_file)"
  token_file="$(recovery_validation_token_file)"
  [[ -f "$marker" && ! -L "$marker" ]] || die "Recovery marker is missing or unsafe: $marker"
  [[ -f "$token_file" && ! -L "$token_file" ]] || die "Recovery validation token is missing or unsafe"
  require_command stat
  require_command tr
  token_mode="$(stat -c '%a' "$token_file")"
  (( (8#$token_mode & 8#077) == 0 )) || die "Recovery validation token must have mode 0600 or stricter"
  token="$(tr -d '\r\n' <"$token_file")"
  [[ "$token" =~ ^[a-f0-9]{64}$ ]] || die "Recovery validation token is malformed"
  require_command jq
  jq -e \
    --arg operation "$operation" \
    --arg source_version "$source_version" \
    --arg target_version "$target_version" \
    --arg backup_hash "$backup_hash" '
      .format == 1 and
      .operation == $operation and
      .source_release == $source_version and
      .target_release == $target_version and
      .backup_sha256 == $backup_hash and
      (.started_at | type == "string")
    ' "$marker" >/dev/null \
    || die "Pending recovery does not match this exact operation, release pair, and backup"
}

begin_or_resume_recovery_operation() {
  local operation="$1" source_version="$2" target_version="$3" backup_hash="$4" resume="$5"
  local marker marker_tmp token_file token_tmp
  [[ "$operation" == restore || "$operation" == rollback-restore ]] || die "Unsafe recovery operation type"
  [[ "$source_version" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ \
    && "$target_version" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ \
    && "$backup_hash" =~ ^[a-f0-9]{64}$ ]] || die "Unsafe recovery operation identity"
  [[ "$resume" == true || "$resume" == false ]] || die "Invalid recovery resume mode"
  refresh_runtime_paths
  ensure_private_directory "$STATE_DIR"
  ensure_private_directory "${STATE_DIR}/gates"
  marker="$(recovery_marker_file)"
  token_file="$(recovery_validation_token_file)"
  if [[ -e "$marker" || -L "$marker" ]]; then
    [[ "$resume" == true ]] \
      || die "A destructive recovery is already pending; use --resume-recovery only with the exact approved backup"
    assert_recovery_operation "$operation" "$source_version" "$target_version" "$backup_hash"
    info "Resuming pending $operation recovery to release $target_version"
    return 0
  fi
  [[ "$resume" == false ]] || die "--resume-recovery was supplied but no pending recovery marker exists"
  require_command jq
  require_command openssl
  require_command sync
  [[ ! -e "$token_file" && ! -L "$token_file" ]] \
    || die "A recovery validation token exists without its marker; keep traffic isolated and reconcile ${STATE_DIR}/gates"
  token_tmp="${token_file}.tmp.$$"
  if ! openssl rand -hex 32 >"$token_tmp" \
    || ! chmod 0600 "$token_tmp" \
    || ! set_deployment_ownership "$token_tmp" \
    || ! mv -f -- "$token_tmp" "$token_file"; then
    rm -f -- "$token_tmp"
    die "Could not create the private recovery validation token"
  fi
  marker_tmp="${marker}.tmp.$$"
  if ! jq -n \
      --arg operation "$operation" \
      --arg source_release "$source_version" \
      --arg target_release "$target_version" \
      --arg backup_sha256 "$backup_hash" \
      --arg started_at "$(timestamp)" \
      '{format: 1, operation: $operation, source_release: $source_release, target_release: $target_release, backup_sha256: $backup_sha256, started_at: $started_at}' \
      >"$marker_tmp" \
    || ! chmod 0600 "$marker_tmp" \
    || ! set_deployment_ownership "$marker_tmp" \
    || ! mv -f -- "$marker_tmp" "$marker" \
    || ! sync -f "$STATE_DIR"; then
    rm -f -- "$marker_tmp" "$token_file"
    sync -f "$STATE_DIR" 2>/dev/null || true
    die "Could not durably create the destructive recovery marker"
  fi
  info "Created fail-closed $operation recovery marker for release $target_version"
}

complete_recovery_operation() {
  local operation="$1" source_version="$2" target_version="$3" backup_hash="$4" marker token_file
  assert_recovery_operation "$operation" "$source_version" "$target_version" "$backup_hash"
  marker="$(recovery_marker_file)"
  token_file="$(recovery_validation_token_file)"
  require_command sync
  rm -f -- "$marker" "$token_file" || die "Recovery is validated but its fail-closed gate could not be retired"
  sync -f "$STATE_DIR" \
    || warn "Recovery marker retirement could not be flushed; a reboot may safely require explicit recovery reconciliation"
  info "Retired fail-closed recovery marker for release $target_version"
}

require_canonical_runtime_environment() {
  local canonical_env canonical_mode canonical_owner canonical_path=/etc/secure-transmission/production.env
  [[ "$(resolve_path "$ENV_FILE")" == "$canonical_path" ]] \
    || die "This runtime/recovery command requires the canonical systemd environment: $canonical_path"
  [[ -f "$canonical_path" && ! -L "$canonical_path" ]] \
    || die "Canonical systemd environment is missing, not regular, or a symbolic link: $canonical_path"
  require_command stat
  canonical_mode="$(stat -c '%a' "$canonical_path")"
  (( (8#$canonical_mode & 8#077) == 0 )) \
    || die "Canonical systemd environment must have mode 0600 or stricter: $canonical_path"
  canonical_owner="$(stat -c '%U:%G' "$canonical_path")"
  [[ "$canonical_owner" == secure-transmission:secure-transmission ]] \
    || die "Canonical systemd environment must be owned by secure-transmission:secure-transmission"
  canonical_env="$(resolve_path "$(env_required CANONICAL_ENV_FILE)")"
  [[ "$canonical_env" == "$canonical_path" ]] \
    || die "Canonical environment identity is invalid: $canonical_path"
}

acquire_deployment_lock() {
  local normalized_state
  require_command flock
  require_command readlink
  refresh_runtime_paths
  normalized_state="$(readlink -m -- "$STATE_DIR")"
  [[ "$normalized_state" != "$ROOT_DIR" && "$normalized_state" != "$ROOT_DIR"/* ]] \
    || die "STATE_DIR must be persistent and outside the immutable release tree"
  STATE_DIR="$normalized_state"
  ensure_private_directory "$STATE_DIR"
  ensure_private_directory "${STATE_DIR}/gates"
  exec 9>"${STATE_DIR}/deployment.lock"
  chmod 0600 "${STATE_DIR}/deployment.lock"
  set_deployment_ownership "${STATE_DIR}/deployment.lock"
  flock -n 9 || die "Another deployment or recovery operation is already running"
  recover_pending_activation
  if [[ "${RECOVERY_LOCK_ALLOWED:-0}" != 1 ]]; then
    assert_no_recovery_pending
  fi
}

confirm_flag_present() {
  local actual="$1" expected="$2"
  [[ "$actual" == "$expected" ]] || die "Destructive operation requires explicit flag: $expected"
}

release_version() {
  env_required RELEASE_VERSION
}

current_release_file() {
  refresh_runtime_paths
  printf '%s/current-release\n' "$STATE_DIR"
}

previous_release_file() {
  refresh_runtime_paths
  printf '%s/previous-release\n' "$STATE_DIR"
}

record_successful_release() {
  local version="$1" current previous snapshots snapshot_tmp current_tmp previous_tmp
  refresh_runtime_paths
  ensure_private_directory "$STATE_DIR"
  snapshots="${STATE_DIR}/releases"
  ensure_private_directory "$snapshots"
  snapshot_tmp="${snapshots}/.${version}.env.tmp.$$"
  cp --preserve=mode,ownership -- "$ENV_FILE" "$snapshot_tmp"
  chmod 0600 "$snapshot_tmp"
  set_deployment_ownership "$snapshot_tmp"
  mv -f -- "$snapshot_tmp" "${snapshots}/${version}.env"
  current="$(current_release_file)"
  previous="$(previous_release_file)"
  if [[ -s "$current" ]] && [[ "$(<"$current")" != "$version" ]]; then
    previous_tmp="${previous}.tmp.$$"
    cp --preserve=mode,ownership -- "$current" "$previous_tmp"
    chmod 0600 "$previous_tmp"
    set_deployment_ownership "$previous_tmp"
    mv -f -- "$previous_tmp" "$previous"
  fi
  current_tmp="${current}.tmp.$$"
  printf '%s\n' "$version" >"$current_tmp"
  chmod 0600 "$current_tmp"
  set_deployment_ownership "$current_tmp"
  mv -f -- "$current_tmp" "$current"
}

assert_loaded_release_binding() {
  local bundle_root="${1:-$ROOT_DIR}" manifest manifest_version accepted_exception required_exception exception_expiry
  local label env_key reference expected_id actual_id expected_platform actual_platform host_os host_arch host_platform
  require_command docker
  require_command jq
  manifest="${bundle_root}/deploy/release/manifest.json"
  [[ -f "$manifest" && ! -L "$manifest" ]] || die "Verified release manifest is unavailable: $manifest"
  manifest_version="$(jq -er '.version | strings' "$manifest")" || die "Release manifest has no version"
  [[ "$manifest_version" == "$(release_version)" ]] \
    || die "Commissioned RELEASE_VERSION does not match the signed release manifest"

  required_exception="$(jq -r '.release_gates.exception_id // empty' "$manifest")"
  accepted_exception="$(env_get ACCEPT_BUILD_EXCEPTION_ID || true)"
  if [[ -n "$required_exception" ]]; then
    [[ "$accepted_exception" == "$required_exception" ]] \
      || die "Release requires explicit ACCEPT_BUILD_EXCEPTION_ID=${required_exception}"
    exception_expiry="$(jq -er '.expires_at' "${bundle_root}/deploy/release/build-exception.json")" \
      || die "Signed build exception lacks an expiry"
    [[ "$exception_expiry" > "$(timestamp)" ]] || die "Accepted build exception $required_exception is expired"
  else
    [[ -z "$accepted_exception" ]] \
      || die "ACCEPT_BUILD_EXCEPTION_ID is set but this release has no skipped build gate"
  fi

  for binding in api:API_IMAGE web:WEB_IMAGE postgres:POSTGRES_IMAGE; do
    label="${binding%%:*}"
    env_key="${binding#*:}"
    reference="$(jq -er --arg label "$label" '.images[$label].reference | strings' "$manifest")" \
      || die "Release manifest lacks the $label image reference"
    expected_id="$(jq -er --arg label "$label" '.images[$label].id | strings' "$manifest")" \
      || die "Release manifest lacks the $label image ID"
    [[ "$reference" == "$(env_required "$env_key")" ]] \
      || die "$env_key differs from the signed release manifest"
    actual_id="$(docker image inspect --format '{{.Id}}' "$reference" 2>/dev/null || true)"
    [[ "$actual_id" == "$expected_id" ]] \
      || die "Loaded $label image does not match the signed content ID"
  done

  expected_platform="$(jq -er '.target_platform.os + "/" + .target_platform.architecture' "$manifest")"
  host_os="$(docker info --format '{{.OSType}}')"
  host_arch="$(docker info --format '{{.Architecture}}')"
  case "$host_arch" in
    x86_64) host_arch=amd64 ;;
    aarch64) host_arch=arm64 ;;
  esac
  host_platform="${host_os}/${host_arch}"
  [[ "$host_platform" == "$expected_platform" ]] \
    || die "Docker host platform $host_platform does not match signed target $expected_platform"
  for env_key in API_IMAGE WEB_IMAGE POSTGRES_IMAGE; do
    reference="$(env_required "$env_key")"
    actual_platform="$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$reference")"
    [[ "$actual_platform" == "$expected_platform" ]] \
      || die "$env_key targets $actual_platform instead of signed platform $expected_platform"
  done
}

verify_runtime_release() {
  local bundle_root="${1:-$ROOT_DIR}" marker="${2:-}" trusted_public="${3:-}"
  [[ -n "$marker" ]] || marker="$(release_verification_marker)"
  if [[ -z "$trusted_public" ]]; then
    trusted_public="$(resolve_path "$(env_required RELEASE_TRUSTED_PUBLIC_KEY_FILE)")"
  fi
  "${bundle_root}/scripts/operations/verify-release.sh" \
    --bundle-root "$bundle_root" \
    --trusted-public-key "$trusted_public" \
    --marker "$marker"
  assert_loaded_release_binding "$bundle_root"
}

atomic_private_copy() {
  local source="$1" destination="$2" temporary
  [[ -f "$source" && ! -L "$source" ]] || return 1
  [[ -d "$(dirname -- "$destination")" ]] || return 1
  temporary="${destination}.tmp.$$"
  rm -f -- "$temporary"
  if ! cp --preserve=mode,ownership -- "$source" "$temporary" \
    || ! chmod 0600 "$temporary" \
    || ! set_deployment_ownership "$temporary" \
    || ! mv -f -- "$temporary" "$destination"; then
    rm -f -- "$temporary"
    return 1
  fi
}

atomic_release_link_switch() {
  local current_link="$1" target="$2" link_tmp
  [[ "$current_link" = /* && "$target" = /* && -d "$target" && ! -L "$target" ]] || return 1
  [[ -d "$(dirname -- "$current_link")" ]] || return 1
  link_tmp="${current_link}.tmp.$$"
  rm -f -- "$link_tmp"
  if ! ln -s -- "$target" "$link_tmp" || ! mv -Tf -- "$link_tmp" "$current_link"; then
    rm -f -- "$link_tmp"
    return 1
  fi
}

restore_activation_file() {
  local staged="$1" destination="$2" existed="$3"
  if [[ "$existed" == true ]]; then
    atomic_private_copy "$staged" "$destination" || return 1
    cmp -s -- "$staged" "$destination" || return 1
  else
    [[ ! -e "$destination" || ( -f "$destination" && ! -L "$destination" ) ]] || return 1
    rm -f -- "$destination" || return 1
  fi
}

revert_pending_activation() {
  local journal="${STATE_DIR}/activation.pending.json"
  local pending_env="${STATE_DIR}/activation.pending.env"
  local previous_env="${STATE_DIR}/activation.previous.env"
  local prior_current="${STATE_DIR}/activation.previous.current-release"
  local prior_previous="${STATE_DIR}/activation.previous.previous-release"
  local prior_snapshot="${STATE_DIR}/activation.previous.target-snapshot"
  local format version current_link canonical_env previous_target had_previous_env record_state
  local current_state previous_state target_snapshot had_current_state had_previous_state had_target_snapshot
  [[ -f "$journal" && ! -L "$journal" ]] || return 1
  require_command cmp
  require_command jq
  require_command sync
  jq -e '
    (.format == 1 or .format == 2) and
    (.version | type == "string") and
    (.current_link | type == "string") and
    (.canonical_env | type == "string") and
    (.previous_target | type == "string") and
    (.had_previous_env | type == "boolean") and
    (if .format == 2 then
      (.record_state | type == "boolean") and
      (.current_state | type == "string") and
      (.previous_state | type == "string") and
      (.target_snapshot | type == "string") and
      (.had_current_state | type == "boolean") and
      (.had_previous_state | type == "boolean") and
      (.had_target_snapshot | type == "boolean")
    else true end)
  ' "$journal" >/dev/null || return 1
  format="$(jq -er '.format' "$journal")"
  version="$(jq -er '.version' "$journal")"
  current_link="$(jq -er '.current_link' "$journal")"
  canonical_env="$(jq -er '.canonical_env' "$journal")"
  previous_target="$(jq -er '.previous_target' "$journal")"
  had_previous_env="$(jq -r '.had_previous_env' "$journal")"
  [[ "$version" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ \
    && "$current_link" == "$(resolve_path "$(env_required CURRENT_RELEASE_LINK)")" \
    && "$canonical_env" == "$(resolve_path "$(env_required CANONICAL_ENV_FILE)")" ]] || return 1

  if [[ -n "$previous_target" ]]; then
    [[ "$previous_target" = /* && -d "$previous_target" && ! -L "$previous_target" ]] || return 1
    atomic_release_link_switch "$current_link" "$previous_target" || return 1
  else
    [[ ! -e "$current_link" || -L "$current_link" ]] || return 1
    rm -f -- "$current_link" || return 1
  fi
  restore_activation_file "$previous_env" "$canonical_env" "$had_previous_env" || return 1

  record_state=false
  if [[ "$format" == 2 ]]; then
    record_state="$(jq -r '.record_state' "$journal")"
  fi
  if [[ "$record_state" == true ]]; then
    current_state="$(jq -er '.current_state' "$journal")"
    previous_state="$(jq -er '.previous_state' "$journal")"
    target_snapshot="$(jq -er '.target_snapshot' "$journal")"
    had_current_state="$(jq -r '.had_current_state' "$journal")"
    had_previous_state="$(jq -r '.had_previous_state' "$journal")"
    had_target_snapshot="$(jq -r '.had_target_snapshot' "$journal")"
    [[ "$current_state" == "$(current_release_file)" \
      && "$previous_state" == "$(previous_release_file)" \
      && "$target_snapshot" == "${STATE_DIR}/releases/${version}.env" ]] || return 1
    restore_activation_file "$prior_current" "$current_state" "$had_current_state" || return 1
    restore_activation_file "$prior_previous" "$previous_state" "$had_previous_state" || return 1
    restore_activation_file "$prior_snapshot" "$target_snapshot" "$had_target_snapshot" || return 1
  fi

  if [[ -n "$previous_target" ]]; then
    [[ "$(readlink -- "$current_link")" == "$previous_target" ]] || return 1
  else
    [[ ! -e "$current_link" && ! -L "$current_link" ]] || return 1
  fi
  sync -f "$STATE_DIR" || return 1
  sync -f "$(dirname -- "$canonical_env")" || return 1
  sync -f "$(dirname -- "$current_link")" || return 1
  rm -f -- "$journal" || return 1
  if sync -f "$STATE_DIR"; then
    rm -f -- "$pending_env" "$previous_env" "$prior_current" "$prior_previous" "$prior_snapshot" \
      || warn "Recovered activation left harmless private staging files in $STATE_DIR"
  else
    warn "Recovered activation is coherent, but journal retirement could not be flushed; private recovery staging was retained"
  fi
}

recover_pending_activation() {
  local journal="${STATE_DIR}/activation.pending.json"
  [[ ! -e "$journal" && ! -L "$journal" ]] && return 0
  warn "An interrupted canonical release activation was detected; reverting it before any service action"
  if revert_pending_activation; then
    die "Interrupted activation was reverted. Re-run the approved install, deploy, or rollback command."
  fi
  die "Interrupted activation could not be reverted safely; keep traffic isolated and repair ${journal} under recovery control"
}

activate_release_transaction() {
  local release_root="$1" source_env="$2" previous_env_source="${3:-}" record_state="${4:-false}"
  local version releases_dir current_link canonical_env journal pending_env previous_env journal_tmp previous_target="" had_previous_env=false
  local current_state previous_state target_snapshot prior_current prior_previous prior_snapshot
  local had_current_state=false had_previous_state=false had_target_snapshot=false
  [[ "$record_state" == true || "$record_state" == false ]] || die "Invalid activation record-state mode"
  version="$(release_version)"
  refresh_runtime_paths
  ensure_private_directory "$STATE_DIR"
  require_command jq
  require_command sync
  releases_dir="$(cd -- "$(resolve_path "$(env_required RELEASES_DIR)")" && pwd -P)"
  current_link="$(resolve_path "$(env_required CURRENT_RELEASE_LINK)")"
  canonical_env="$(resolve_path "$(env_required CANONICAL_ENV_FILE)")"
  [[ "$releases_dir" = /* && "$current_link" = /* && "$canonical_env" = /* ]] \
    || die "RELEASES_DIR, CURRENT_RELEASE_LINK, and CANONICAL_ENV_FILE must be absolute"
  [[ "$release_root" == "${releases_dir}/${version}" && -d "$release_root" && ! -L "$release_root" ]] \
    || die "Release root must be the immutable version directory ${releases_dir}/${version}"
  if [[ -e "$current_link" || -L "$current_link" ]]; then
    [[ -L "$current_link" ]] || die "CURRENT_RELEASE_LINK exists but is not a symbolic link: $current_link"
    previous_target="$(readlink -- "$current_link")"
    if [[ "$previous_target" != /* ]]; then
      previous_target="$(cd -- "$(dirname -- "$current_link")" && cd -- "$previous_target" && pwd -P)"
    fi
  fi
  [[ -d "$(dirname -- "$current_link")" ]] || die "Current-release link parent does not exist: $(dirname -- "$current_link")"
  [[ -d "$(dirname -- "$canonical_env")" ]] || die "Canonical environment parent does not exist: $(dirname -- "$canonical_env")"

  journal="${STATE_DIR}/activation.pending.json"
  pending_env="${STATE_DIR}/activation.pending.env"
  previous_env="${STATE_DIR}/activation.previous.env"
  current_state="$(current_release_file)"
  previous_state="$(previous_release_file)"
  target_snapshot="${STATE_DIR}/releases/${version}.env"
  prior_current="${STATE_DIR}/activation.previous.current-release"
  prior_previous="${STATE_DIR}/activation.previous.previous-release"
  prior_snapshot="${STATE_DIR}/activation.previous.target-snapshot"
  [[ ! -e "$journal" && ! -L "$journal" ]] \
    || die "A pending activation transaction must be recovered before another activation"
  atomic_private_copy "$source_env" "$pending_env" \
    || die "Could not stage the new canonical environment"
  if [[ -n "$previous_target" && -n "$previous_env_source" ]]; then
    [[ -f "$previous_env_source" && ! -L "$previous_env_source" ]] \
      || die "Prior release environment snapshot is invalid: $previous_env_source"
    atomic_private_copy "$previous_env_source" "$previous_env" \
      || die "Could not stage the prior release environment for activation recovery"
    had_previous_env=true
  elif [[ -e "$canonical_env" || -L "$canonical_env" ]]; then
    [[ -f "$canonical_env" && ! -L "$canonical_env" ]] \
      || die "Canonical environment must be a regular, non-symlink file: $canonical_env"
    atomic_private_copy "$canonical_env" "$previous_env" \
      || die "Could not snapshot the previous canonical environment"
    had_previous_env=true
  fi

  if [[ "$record_state" == true ]]; then
    ensure_private_directory "${STATE_DIR}/releases"
    if [[ -e "$current_state" || -L "$current_state" ]]; then
      [[ -f "$current_state" && ! -L "$current_state" ]] || die "Current release state is not a regular file"
      atomic_private_copy "$current_state" "$prior_current" || die "Could not stage current release state"
      had_current_state=true
    fi
    if [[ -e "$previous_state" || -L "$previous_state" ]]; then
      [[ -f "$previous_state" && ! -L "$previous_state" ]] || die "Previous release state is not a regular file"
      atomic_private_copy "$previous_state" "$prior_previous" || die "Could not stage previous release state"
      had_previous_state=true
    fi
    if [[ -e "$target_snapshot" || -L "$target_snapshot" ]]; then
      [[ -f "$target_snapshot" && ! -L "$target_snapshot" ]] || die "Target environment snapshot is not a regular file"
      atomic_private_copy "$target_snapshot" "$prior_snapshot" || die "Could not stage target environment snapshot"
      had_target_snapshot=true
    fi
  fi

  journal_tmp="${journal}.tmp.$$"
  if ! jq -n \
    --arg version "$version" \
    --arg release_root "$release_root" \
    --arg current_link "$current_link" \
    --arg canonical_env "$canonical_env" \
    --arg previous_target "$previous_target" \
    --argjson had_previous_env "$had_previous_env" \
    --argjson record_state "$record_state" \
    --arg current_state "$current_state" \
    --arg previous_state "$previous_state" \
    --arg target_snapshot "$target_snapshot" \
    --argjson had_current_state "$had_current_state" \
    --argjson had_previous_state "$had_previous_state" \
    --argjson had_target_snapshot "$had_target_snapshot" \
    '{format: 2, version: $version, release_root: $release_root, current_link: $current_link, canonical_env: $canonical_env, previous_target: $previous_target, had_previous_env: $had_previous_env, record_state: $record_state, current_state: $current_state, previous_state: $previous_state, target_snapshot: $target_snapshot, had_current_state: $had_current_state, had_previous_state: $had_previous_state, had_target_snapshot: $had_target_snapshot}' \
    >"$journal_tmp" \
    || ! chmod 0600 "$journal_tmp" \
    || ! set_deployment_ownership "$journal_tmp" \
    || ! mv -f -- "$journal_tmp" "$journal"; then
    rm -f -- "$journal_tmp" "$pending_env" "$previous_env" "$prior_current" "$prior_previous" "$prior_snapshot"
    die "Could not persist the canonical activation transaction"
  fi
  sync -f "$STATE_DIR" || die "Could not durably persist the activation journal"

  if ! atomic_release_link_switch "$current_link" "$release_root" \
    || ! atomic_private_copy "$pending_env" "$canonical_env" \
    || [[ "$(readlink -- "$current_link")" != "$release_root" ]] \
    || ! cmp -s -- "$pending_env" "$canonical_env"; then
    warn "Canonical activation failed; reverting the current link and environment"
    if revert_pending_activation; then
      return 1
    fi
    die "Canonical activation and automatic reversion both failed; recover ${journal} before restarting traffic"
  fi

  if [[ "$record_state" == true ]]; then
    if ! (
      set -Eeuo pipefail
      trap - ERR
      record_successful_release "$version"
      [[ "$(<"$current_state")" == "$version" ]]
      cmp -s -- "$pending_env" "$target_snapshot"
    ); then
      warn "Release-state commit failed; reverting the complete activation transaction"
      if revert_pending_activation; then
        return 1
      fi
      die "Activation state commit and automatic reversion both failed; recover ${journal}"
    fi
  fi
  sync -f "$STATE_DIR" || die "Could not durably commit release state"
  sync -f "$(dirname -- "$canonical_env")" || die "Could not durably commit the canonical environment"
  sync -f "$(dirname -- "$current_link")" || die "Could not durably commit the current-release link"
  rm -f -- "$journal" || die "Activation committed but its recovery journal could not be retired"
  if sync -f "$STATE_DIR"; then
    rm -f -- "$pending_env" "$previous_env" "$prior_current" "$prior_previous" "$prior_snapshot" \
      || warn "Activation committed with harmless private staging files retained in $STATE_DIR"
  else
    warn "Activation is coherent, but journal retirement could not be flushed; private recovery staging was retained"
  fi
  info "Activated release $version at $current_link with canonical environment $canonical_env (record_state=$record_state)"
}

activate_canonical_release() {
  activate_release_transaction "$1" "$2" "${3:-}" false
}

activate_and_record_successful_release() {
  activate_release_transaction "$1" "$2" "${3:-}" true
}

redacted_environment() {
  awk '
    /^[[:space:]]*#/ || /^[[:space:]]*$/ { print; next }
    {
      split($0, p, "=")
      key=p[1]
      if (key ~ /(PASSWORD|SECRET|TOKEN|PRIVATE|IDENTITY)/) print key "=<redacted>"
      else print
    }
  ' "$ENV_FILE"
}
