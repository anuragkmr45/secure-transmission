#!/usr/bin/env bash

set -Eeuo pipefail
IFS=$'\n\t'

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=scripts/lib/common.sh
source "${SCRIPT_DIR}/../lib/common.sh"

backup_file=""
identity_file=""
confirmation=""
skip_safety_backup=false
safety_backup_completed=false
skip_smoke=false
confirm_release_compatible=false
lock_held=false
resume_recovery=false
parent_recovery=false

while (($#)); do
  case "$1" in
    --env-file)
      ENV_FILE="$(resolve_path "${2:?--env-file requires a path}")"
      shift 2
      ;;
    --backup)
      backup_file="$(resolve_path "${2:?--backup requires a path}")"
      shift 2
      ;;
    --identity)
      identity_file="$(resolve_path "${2:?--identity requires a path}")"
      shift 2
      ;;
    --confirm-destructive-restore)
      confirmation=--confirm-destructive-restore
      shift
      ;;
    --skip-safety-backup)
      skip_safety_backup=true
      shift
      ;;
    --pre-restore-backup-completed)
      safety_backup_completed=true
      shift
      ;;
    --skip-smoke)
      skip_smoke=true
      shift
      ;;
    --confirm-release-compatible)
      confirm_release_compatible=true
      shift
      ;;
    --lock-held)
      lock_held=true
      shift
      ;;
    --resume-recovery)
      resume_recovery=true
      shift
      ;;
    --parent-recovery)
      parent_recovery=true
      shift
      ;;
    -h|--help)
      cat <<'EOF'
Usage: scripts/operations/restore.sh --backup FILE --confirm-destructive-restore [options]
  --env-file PATH          Use the commissioned environment file.
  --identity PATH          age private identity; defaults to BACKUP_AGE_IDENTITY_FILE.
  --skip-safety-backup     Requires an approved recovery exception.
  --pre-restore-backup-completed
                           Internal handoff when rollback already made one.
  --skip-smoke             Skip public smoke phases only; mandatory private
                           recovery validation still runs. Requires approval.
  --confirm-release-compatible
                            Permit restore into a different release only after review.
  --resume-recovery         Re-run the exact backup/release operation named by a
                            durable pending recovery marker.
EOF
      exit 0
      ;;
    *) die "Unknown argument: $1" ;;
  esac
done

confirm_flag_present "$confirmation" --confirm-destructive-restore
[[ -n "$backup_file" && -f "$backup_file" ]] || die "Encrypted backup file not found"
attestation="${backup_file}.attestation"
signature="${attestation}.sig"
[[ -f "$attestation" ]] || die "Signed backup attestation is missing: $attestation"
[[ -f "$signature" ]] || die "Backup attestation signature is missing: $signature"

if [[ -z "$identity_file" ]]; then
  identity_file="$(resolve_path "$(env_required BACKUP_AGE_IDENTITY_FILE)")"
fi
[[ -f "$identity_file" && ! -L "$identity_file" ]] || die "age identity file is missing or is a symlink"
identity_mode="$(stat -c '%a' "$identity_file")"
(( (8#$identity_mode & 8#077) == 0 )) || die "age identity must have mode 0600 or stricter"

require_command age
require_command docker
require_command jq
require_command grep
require_command openssl
require_command sha256sum
require_command tar
if [[ "$parent_recovery" != true ]]; then
  require_canonical_runtime_environment
fi
if [[ "$lock_held" == true ]]; then
  [[ "${DEPLOYMENT_LOCK_HELD:-}" == 1 ]] || die "--lock-held is reserved for a parent rollback workflow"
else
  RECOVERY_LOCK_ALLOWED=1
  acquire_deployment_lock
fi
if [[ "$parent_recovery" == true ]]; then
  [[ "$lock_held" == true && "${DEPLOYMENT_RECOVERY_PARENT:-}" == 1 ]] \
    || die "--parent-recovery is reserved for the rollback recovery workflow"
fi
if [[ "$safety_backup_completed" == true && "$parent_recovery" != true ]]; then
  die "--pre-restore-backup-completed is reserved for the parent rollback recovery workflow"
fi
if [[ "$parent_recovery" != true ]]; then
  discover_active_release_context
  [[ "$ACTIVE_RELEASE_ROOT" == "$ROOT_DIR" ]] \
    || die "Standalone restore must run from the active canonical release"
fi
verify_runtime_release "$ROOT_DIR"
"${SCRIPT_DIR}/preflight.sh" --env-file "$ENV_FILE" --allow-port-in-use

backup_signing_public="$(resolve_path "$(env_required BACKUP_SIGNING_PUBLIC_KEY_FILE)")"
openssl pkeyutl -verify -rawin -pubin \
  -inkey "$backup_signing_public" \
  -in "$attestation" \
  -sigfile "$signature" >/dev/null 2>&1 \
  || die "Backup attestation signature is invalid"

attested_file="$(awk -F= '$1=="file" {print substr($0,index($0,"=")+1)}' "$attestation")"
attested_hash="$(awk -F= '$1=="sha256" {print $2}' "$attestation")"
attested_key_id="$(awk -F= '$1=="key_id" {print substr($0,index($0,"=")+1)}' "$attestation")"
[[ "$attested_file" == "$(basename -- "$backup_file")" ]] || die "Backup attestation names a different archive"
[[ "$attested_hash" =~ ^[a-f0-9]{64}$ ]] || die "Backup attestation hash is malformed"
[[ "$attested_key_id" == "$(env_required BACKUP_SIGNING_KEY_ID)" ]] || die "Backup signing key ID is not trusted"
[[ "$(sha256sum "$backup_file" | awk '{print $1}')" == "$attested_hash" ]] \
  || die "Backup ciphertext hash does not match its signed attestation"

if [[ "$(env_get BACKUP_ATTESTATION_V2_ENABLED || printf false)" == true ]]; then
  require_command node
  attestation_v2="${backup_file}.attestation.v2.json"
  [[ -f "$attestation_v2" && ! -L "$attestation_v2" ]] \
    || die "SignedEnvelopeV2 backup attestation is missing: $attestation_v2"
  backup_attestation_state="$(resolve_path "$(env_required BACKUP_ATTESTATION_STATE_FILE)")"
  backup_ml_dsa65_provider_command="$(env_required BACKUP_ML_DSA65_PROVIDER_COMMAND_JSON)"
  backup_ml_dsa65_key_id="$(env_required BACKUP_ML_DSA65_KEY_ID)"
  backup_attestation_minimum_generation="$(env_get BACKUP_ATTESTATION_MINIMUM_GENERATION_EXCLUSIVE || true)"
  backup_attestation_v2_args=(
    verify
    --backup "$backup_file"
    --attestation "$attestation_v2"
    --ed25519-public-key "$backup_signing_public"
    --accepted-ed25519-key-id "$(env_required BACKUP_SIGNING_KEY_ID)"
    --accepted-ml-dsa65-key-id "$backup_ml_dsa65_key_id"
    --ml-dsa65-provider-command "$backup_ml_dsa65_provider_command"
    --expected-database "$(env_required POSTGRES_DB)"
    --state-file "$backup_attestation_state"
  )
  if [[ "$confirm_release_compatible" != true ]]; then
    backup_attestation_v2_args+=(--expected-release-version "$(release_version)")
  else
    warn "Skipping exact SignedEnvelopeV2 backup release match because --confirm-release-compatible was supplied"
  fi
  if [[ -n "$backup_attestation_minimum_generation" ]]; then
    backup_attestation_v2_args+=(--minimum-generation-exclusive "$backup_attestation_minimum_generation")
  fi
  node "${SCRIPT_DIR}/backup-attestation-v2.mjs" "${backup_attestation_v2_args[@]}" >/dev/null
fi

tmp_dir="$(mktemp -d)"
cleanup() { rm -rf -- "$tmp_dir"; }
trap cleanup EXIT

age --decrypt --identity "$identity_file" --output "${tmp_dir}/payload.tar.gz" "$backup_file"
expected_entries="$(cat <<'EOF'
MANIFEST.sha256
compose.yaml
database.dump
environment.redacted
metadata.json
nginx-site.conf.template
nginx.conf
policy-signing-public.pem
site-config.yaml
tls-fullchain.pem
EOF
)"
actual_entries="$(tar -tzf "${tmp_dir}/payload.tar.gz" | LC_ALL=C sort)"
[[ "$actual_entries" == "$expected_entries" ]] || die "Backup archive entry allowlist mismatch"
if tar -tvzf "${tmp_dir}/payload.tar.gz" | awk 'substr($1,1,1) != "-" {bad=1} END {exit !bad}'; then
  die "Backup archive contains a non-regular entry"
fi
mkdir "${tmp_dir}/payload"
tar -xzf "${tmp_dir}/payload.tar.gz" -C "${tmp_dir}/payload"
(
  cd "${tmp_dir}/payload"
  sha256sum --check MANIFEST.sha256
) || die "Backup content integrity verification failed"
[[ -s "${tmp_dir}/payload/database.dump" ]] || die "Backup has no database dump"

metadata_db="$(jq -er '.database | strings' "${tmp_dir}/payload/metadata.json")" \
  || die "Backup metadata has no database identifier"
metadata_release="$(jq -er '.release_version | strings' "${tmp_dir}/payload/metadata.json")" \
  || die "Backup metadata has no release version"
metadata_schema="$(jq -er '.schema_migration | strings' "${tmp_dir}/payload/metadata.json")" \
  || die "Backup metadata has no schema migration"
[[ "$metadata_db" == "$(env_required POSTGRES_DB)" ]] || die "Backup database does not match configured POSTGRES_DB"
if [[ "$metadata_release" != "$(release_version)" && "$confirm_release_compatible" != true ]]; then
  die "Backup belongs to release $metadata_release; require --confirm-release-compatible after compatibility review"
fi
if [[ "$metadata_schema" != none ]]; then
  [[ "$metadata_schema" =~ ^[0-9]{3,}_[A-Za-z0-9._-]+\.sql$ ]] \
    || die "Backup schema migration identifier is unsafe"
  [[ -f "${ROOT_DIR}/server/migrations/${metadata_schema}" ]] \
    || die "Current release does not contain backup schema migration ${metadata_schema}"
fi

db_name="$(env_required POSTGRES_DB)"
db_user="$(env_required POSTGRES_USER)"
[[ "$db_name" =~ ^[A-Za-z_][A-Za-z0-9_]{0,62}$ ]] || die "Unsafe database name"
[[ "$(database_mode)" == local ]] \
  || die "Bundled restore supports DATABASE_MODE=local only; run the commissioned external-HA database recovery procedure"

target_release_version="$(release_version)"
source_release_version="$target_release_version"
recovery_operation=restore
if [[ "$parent_recovery" == true ]]; then
  source_release_version="${RECOVERY_SOURCE_VERSION:-}"
  [[ "$source_release_version" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ ]] \
    || die "Parent rollback did not provide a safe source release version"
  recovery_operation=rollback-restore
fi
recovery_marker="$(recovery_marker_file)"
recovery_marker_ready=false
if [[ -e "$recovery_marker" || -L "$recovery_marker" ]]; then
  begin_or_resume_recovery_operation "$recovery_operation" "$source_release_version" \
    "$target_release_version" "$attested_hash" "$resume_recovery"
  recovery_marker_ready=true
else
  [[ "$resume_recovery" == false ]] \
    || die "--resume-recovery was supplied but no pending recovery marker exists"
  if [[ "$safety_backup_completed" == true ]]; then
    info "Using the pre-restore safety backup completed by the rollback workflow"
  elif [[ "$skip_safety_backup" != true ]]; then
    info "Taking encrypted pre-restore safety backup"
    DEPLOYMENT_LOCK_HELD=1 "${SCRIPT_DIR}/backup.sh" --lock-held --env-file "$ENV_FILE" --reason pre-restore
  else
    warn "Pre-restore safety backup explicitly skipped; record the approved exception"
  fi
fi

info "Stopping application traffic before destructive database restore"
compose stop web api-a api-b
running_traffic="$(compose ps --status running --services web api-a api-b)"
[[ -z "$running_traffic" ]] \
  || die "Application traffic is still running after stop request: $running_traffic"
if [[ "$recovery_marker_ready" != true ]]; then
  begin_or_resume_recovery_operation "$recovery_operation" "$source_release_version" \
    "$target_release_version" "$attested_hash" false
  recovery_marker_ready=true
fi
start_local_database_if_configured

compose exec -T database psql \
  --username "$db_user" \
  --dbname postgres \
  --set ON_ERROR_STOP=1 \
  --command "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname='${db_name}' AND pid <> pg_backend_pid();" \
  >/dev/null

info "Restoring PostgreSQL database"
compose exec -T database pg_restore \
  --username "$db_user" \
  --dbname postgres \
  --clean \
  --if-exists \
  --create \
  --exit-on-error \
  <"${tmp_dir}/payload/database.dump"

info "Applying current release migrations after restore"
compose_operations run --rm migrate
handle_restore_validation_error() {
  local status=$?
  trap - ERR
  if [[ "${recovery_marker_retired:-false}" == true ]]; then
    if ! (
      trap - ERR
      begin_or_resume_recovery_operation "$recovery_operation" "$source_release_version" \
        "$target_release_version" "$attested_hash" false
    ); then
      warn "Could not restore the fail-closed recovery marker after validation failure; keep the listener isolated manually"
    fi
  fi
  if [[ "${restore_services_started:-false}" == true ]]; then
    warn "Post-restore validation failed; stopping web and API services without modifying the restored database"
    compose stop web api-a api-b \
      || warn "Automatic traffic stop failed; isolate the HTTPS listener immediately"
  fi
  exit "$status"
}
trap handle_restore_validation_error ERR
restore_services_started=true
compose up -d --remove-orphans --wait api-a api-b web
compose exec -T web wget -q -O /dev/null --no-check-certificate \
  https://127.0.0.1:9443/recovery/portal
recovery_readiness="$(compose exec -T web wget -q -O - --no-check-certificate \
  https://127.0.0.1:9443/recovery/ready)"
grep -Eq '"status"[[:space:]]*:[[:space:]]*"ready"' <<<"$recovery_readiness" \
  || die "Container-internal recovery readiness did not report ready"
info "Container-internal recovery edge, portal, API, database, and migration validation passed while public traffic remained gated"
if [[ "$skip_smoke" != true ]]; then
  "${SCRIPT_DIR}/smoke.sh" --env-file "$ENV_FILE" \
    --recovery-validation-token-file "$(recovery_validation_token_file)"
  info "Token-scoped public recovery smoke passed while all other public requests remained gated"
else
  warn "Public recovery smoke explicitly skipped; mandatory internal recovery validation passed"
fi

if [[ "$parent_recovery" == true ]]; then
  trap - ERR
  info "Target recovery stack is ready; parent rollback retains the fail-closed marker through canonical activation"
  exit 0
fi

# Quiesce the statically token-gated edge before retiring the durable gate. If
# this process is killed before retirement, the operation remains resumable; if
# it is killed after retirement, canonical start launches a fresh normal edge.
compose stop web
running_recovery_web="$(compose ps --status running --services web)"
[[ -z "$running_recovery_web" ]] \
  || die "Recovery web edge is still running; refusing to retire its fail-closed gate"
complete_recovery_operation "$recovery_operation" "$source_release_version" \
  "$target_release_version" "$attested_hash"
recovery_marker_retired=true
compose up -d --no-deps --force-recreate --wait web

if [[ "$skip_smoke" != true ]]; then
  "${SCRIPT_DIR}/smoke.sh" --env-file "$ENV_FILE"
fi

trap - ERR
info "Restore completed and validated"
