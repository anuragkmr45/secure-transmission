#!/usr/bin/env bash

set -Eeuo pipefail
IFS=$'\n\t'

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=scripts/lib/common.sh
source "${SCRIPT_DIR}/../lib/common.sh"

reason=scheduled
output_directory=""
lock_held=false

while (($#)); do
  case "$1" in
    --env-file)
      ENV_FILE="$(resolve_path "${2:?--env-file requires a path}")"
      shift 2
      ;;
    --output-directory)
      output_directory="$(resolve_path "${2:?--output-directory requires a path}")"
      shift 2
      ;;
    --reason)
      reason="${2:?--reason requires a value}"
      shift 2
      ;;
    --lock-held)
      lock_held=true
      shift
      ;;
    -h|--help)
      echo "Usage: $0 [--env-file PATH] [--output-directory PATH] [--reason TEXT]"
      exit 0
      ;;
    *) die "Unknown argument: $1" ;;
  esac
done

refresh_runtime_paths
[[ -n "$output_directory" ]] || output_directory="$BACKUP_DIR"
require_command readlink
output_directory="$(readlink -m -- "$output_directory")"
[[ "$output_directory" != "$ROOT_DIR" && "$output_directory" != "$ROOT_DIR"/* ]] \
  || die "Backup output must be persistent and outside the immutable release tree"
if [[ "$lock_held" == true ]]; then
  [[ "${DEPLOYMENT_LOCK_HELD:-}" == 1 ]] || die "--lock-held is reserved for a parent deployment/recovery workflow"
else
  require_canonical_runtime_environment
  acquire_deployment_lock
  discover_active_release_context
  [[ "$ACTIVE_RELEASE_ROOT" == "$ROOT_DIR" ]] \
    || die "Standalone backup must run from the active canonical release"
fi

require_command age
require_command docker
require_command openssl
require_command sha256sum
require_command tar
verify_runtime_release "$ROOT_DIR"

[[ "$reason" =~ ^[A-Za-z0-9._-]{1,64}$ ]] || die "Backup reason contains unsafe characters"
recipient="$(env_required BACKUP_AGE_RECIPIENT)"
[[ "$recipient" == age1* || "$recipient" == age-plugin-* ]] \
  || die "BACKUP_AGE_RECIPIENT is not a valid age recipient"

version="$(release_version)"
db_name="$(env_required POSTGRES_DB)"
db_user="$(env_required POSTGRES_USER)"
ensure_private_directory "$output_directory"

[[ "$(database_mode)" == local ]] \
  || die "Bundled backup supports DATABASE_MODE=local only; run the commissioned external-HA database backup procedure"
start_local_database_if_configured

tmp_dir="$(mktemp -d "${output_directory}/.backup.XXXXXX")"
cleanup() { rm -rf -- "$tmp_dir"; }
trap cleanup EXIT

info "Creating a transactionally consistent PostgreSQL custom-format dump"
compose exec -T database pg_dump \
  --username "$db_user" \
  --dbname "$db_name" \
  --format=custom \
  --compress=9 \
  --create \
  --clean \
  --if-exists \
  >"${tmp_dir}/database.dump"
[[ -s "${tmp_dir}/database.dump" ]] || die "Database dump is empty"

schema_migration="$(compose exec -T database psql \
  --username "$db_user" \
  --dbname "$db_name" \
  --tuples-only --no-align \
  --command 'SELECT version FROM schema_migrations ORDER BY applied_at DESC, version DESC LIMIT 1' \
  2>/dev/null || true)"
schema_migration="${schema_migration//$'\r'/}"
schema_migration="${schema_migration//$'\n'/}"
[[ -n "$schema_migration" ]] || schema_migration=none

created_at="$(timestamp)"
cat >"${tmp_dir}/metadata.json" <<EOF
{
  "format": 1,
  "created_at": "${created_at}",
  "release_version": "${version}",
  "database": "${db_name}",
  "schema_migration": "${schema_migration}",
  "reason": "${reason}",
  "encryption": "age"
}
EOF

redacted_environment >"${tmp_dir}/environment.redacted"
cp -- "$COMPOSE_FILE" "${tmp_dir}/compose.yaml"
cp -- "$ROOT_DIR/deploy/nginx/nginx.conf" "${tmp_dir}/nginx.conf"
cp -- "$ROOT_DIR/deploy/nginx/site.conf.template" "${tmp_dir}/nginx-site.conf.template"
site_config="$(resolve_path "$(env_required SITE_CONFIG_FILE)")"
cp -- "$site_config" "${tmp_dir}/site-config.yaml"
cp -- "$(resolve_path "$(env_required TLS_CERT_FILE)")" "${tmp_dir}/tls-fullchain.pem"
cp -- "$(resolve_path "$(env_required POLICY_SIGNING_PUBLIC_KEY_FILE)")" "${tmp_dir}/policy-signing-public.pem"

(
  cd "$tmp_dir"
  sha256sum database.dump metadata.json environment.redacted compose.yaml nginx.conf \
    nginx-site.conf.template site-config.yaml tls-fullchain.pem policy-signing-public.pem \
    >MANIFEST.sha256
)

archive_plain="${tmp_dir}/payload.tar.gz"
tar -C "$tmp_dir" \
  --exclude=payload.tar.gz \
  -czf "$archive_plain" \
  database.dump metadata.json environment.redacted compose.yaml nginx.conf \
  nginx-site.conf.template site-config.yaml tls-fullchain.pem policy-signing-public.pem MANIFEST.sha256

stamp="$(date -u +'%Y%m%dT%H%M%SZ')"
output_file="${output_directory}/secure-transmission_${stamp}_${version}_${reason}.tar.gz.age"
age --recipient "$recipient" --output "$output_file" "$archive_plain"
chmod 0600 "$output_file"
set_deployment_ownership "$output_file"
archive_hash="$(sha256sum "$output_file" | awk '{print $1}')"
attestation="${output_file}.attestation"
cat >"$attestation" <<EOF
format=1
file=$(basename -- "$output_file")
sha256=${archive_hash}
key_id=$(env_required BACKUP_SIGNING_KEY_ID)
release_version=${version}
created_at=${created_at}
EOF
chmod 0600 "$attestation"
set_deployment_ownership "$attestation"
backup_signing_private="$(resolve_path "$(env_required BACKUP_SIGNING_PRIVATE_KEY_FILE)")"
openssl pkeyutl -sign -rawin \
  -inkey "$backup_signing_private" \
  -in "$attestation" \
  -out "${attestation}.sig"
chmod 0600 "${attestation}.sig"
set_deployment_ownership "${attestation}.sig"

if [[ "$(env_get BACKUP_ATTESTATION_V2_ENABLED || printf false)" == true ]]; then
  require_command node
  backup_attestation_v2="${output_file}.attestation.v2.json"
  backup_attestation_generation="$(env_required BACKUP_ATTESTATION_GENERATION)"
  backup_attestation_previous_generation="$(env_get BACKUP_ATTESTATION_PREVIOUS_GENERATION || true)"
  backup_ml_dsa65_key_id="$(env_required BACKUP_ML_DSA65_KEY_ID)"
  backup_ml_dsa65_provider_command="$(env_required BACKUP_ML_DSA65_PROVIDER_COMMAND_JSON)"
  backup_attestation_v2_args=(
    create
    --backup "$output_file"
    --attestation "$backup_attestation_v2"
    --ed25519-private-key "$backup_signing_private"
    --ed25519-key-id "$(env_required BACKUP_SIGNING_KEY_ID)"
    --ml-dsa65-key-id "$backup_ml_dsa65_key_id"
    --ml-dsa65-provider-command "$backup_ml_dsa65_provider_command"
    --generation "$backup_attestation_generation"
    --release-version "$version"
    --database "$db_name"
    --schema-migration "$schema_migration"
    --reason "$reason"
    --created-at "$created_at"
  )
  if [[ -n "$backup_attestation_previous_generation" ]]; then
    backup_attestation_v2_args+=(--previous-generation "$backup_attestation_previous_generation")
  fi
  node "${SCRIPT_DIR}/backup-attestation-v2.mjs" "${backup_attestation_v2_args[@]}" >/dev/null
  chmod 0600 "$backup_attestation_v2"
  set_deployment_ownership "$backup_attestation_v2"
  info "SignedEnvelopeV2 backup attestation created: $backup_attestation_v2"
fi

info "Encrypted backup created: $output_file"
info "Signed backup attestation created: ${attestation}.sig"
info "Retention is operator-controlled (${BACKUP_RETENTION_DAYS:-$(env_get BACKUP_RETENTION_DAYS || printf 30)} days configured); this script never deletes backups"
