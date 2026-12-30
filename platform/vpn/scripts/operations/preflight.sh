#!/usr/bin/env bash

set -Eeuo pipefail
IFS=$'\n\t'

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=scripts/lib/common.sh
source "${SCRIPT_DIR}/../lib/common.sh"

allow_port_in_use=false
skip_image_check=false
skip_time_check=false

while (($#)); do
  case "$1" in
    --env-file)
      ENV_FILE="$(resolve_path "${2:?--env-file requires a path}")"
      shift 2
      ;;
    --allow-port-in-use)
      allow_port_in_use=true
      shift
      ;;
    --skip-image-check)
      skip_image_check=true
      shift
      ;;
    --skip-time-check)
      skip_time_check=true
      shift
      ;;
    -h|--help)
      cat <<'EOF'
Usage: scripts/operations/preflight.sh [options]
  --env-file PATH       Use a non-default environment file.
  --allow-port-in-use   Permit the HTTPS port to be occupied during upgrade.
  --skip-image-check    Build-station use only; do not require runtime images.
  --skip-time-check     Commissioning exception only; time must be proven separately.
EOF
      exit 0
      ;;
    *) die "Unknown argument: $1" ;;
  esac
done

[[ "$(uname -s)" == Linux ]] || die "Production deployment is supported only on hardened Linux hosts"
[[ -f "$ENV_FILE" && ! -L "$ENV_FILE" ]] || die "Missing or non-regular ${ENV_FILE}; commission a non-symlink candidate file"

require_command awk
require_command curl
require_command df
require_command docker
require_command grep
require_command getent
require_command jq
require_command openssl
require_command sha256sum
require_command stat

environment_mode="$(stat -c '%a' "$ENV_FILE")"
(( (8#$environment_mode & 8#077) == 0 )) \
  || die "Commissioned environment must have mode 0600 or stricter: $ENV_FILE"

if awk '/^[[:space:]]*#/ || /^[[:space:]]*$/ {next} /CHANGE_ME|CHANGEME|REPLACE_ME|<[^>]+>|TODO|TBD/ {found=1} END {exit !found}' "$ENV_FILE"; then
  die "Environment contains an unresolved placeholder"
fi

required_keys=(
  COMPOSE_PROJECT_NAME RELEASE_VERSION DEPLOYMENT_USER DEPLOYMENT_GROUP DEPLOYMENT_UID DEPLOYMENT_GID API_IMAGE WEB_IMAGE POSTGRES_IMAGE
  PUBLIC_FQDN PUBLIC_BASE_URL HTTPS_BIND_ADDRESS HTTPS_PORT METRICS_ALLOW_CIDR ADMIN_PORTAL_ALLOW_CIDRS TLS_CERT_FILE TLS_KEY_FILE TLS_CA_FILE
  POSTGRES_DB POSTGRES_USER DATABASE_MODE DATABASE_HOST DATABASE_PORT DATABASE_SSL
  DATABASE_NETWORK_INTERNAL
  DATABASE_SSL_CA_FILE DATABASE_SSL_SERVER_NAME POSTGRES_PASSWORD_FILE SESSION_SECRET_FILE
  FIELD_ENCRYPTION_KEY_FILE POLICY_SIGNING_PRIVATE_KEY_FILE
  POLICY_SIGNING_PUBLIC_KEY_FILE POLICY_SIGNING_KEY_ID BACKUP_AGE_RECIPIENT
  SUPPORT_AGE_RECIPIENT SITE_CONFIG_FILE
  BACKUP_SIGNING_PRIVATE_KEY_FILE BACKUP_SIGNING_PUBLIC_KEY_FILE BACKUP_SIGNING_KEY_ID
  RELEASE_TRUSTED_PUBLIC_KEY_FILE STATE_DIR BACKUP_DIR
  RELEASES_DIR CURRENT_RELEASE_LINK CANONICAL_ENV_FILE
)
for key in "${required_keys[@]}"; do
  env_required "$key" >/dev/null
done
deployment_user="$(env_required DEPLOYMENT_USER)"
deployment_group="$(env_required DEPLOYMENT_GROUP)"
deployment_uid="$(env_required DEPLOYMENT_UID)"
deployment_gid="$(env_required DEPLOYMENT_GID)"
[[ "$deployment_user" == secure-transmission && "$deployment_group" == secure-transmission ]] \
  || die "The supplied systemd unit requires DEPLOYMENT_USER/GROUP=secure-transmission"
[[ "$deployment_uid" =~ ^[1-9][0-9]{0,9}$ && "$deployment_gid" =~ ^[1-9][0-9]{0,9}$ ]] \
  || die "DEPLOYMENT_UID/GID must be non-root numeric IDs"
id -u "$deployment_user" >/dev/null 2>&1 || die "Deployment account does not exist: $deployment_user"
getent group "$deployment_group" >/dev/null 2>&1 || die "Deployment group does not exist: $deployment_group"
[[ "$(id -u "$deployment_user")" == "$deployment_uid" \
  && "$(getent group "$deployment_group" | awk -F: 'NR==1 {print $3}')" == "$deployment_gid" ]] \
  || die "DEPLOYMENT_UID/GID do not match the commissioned host account/group"
[[ "$(stat -c '%U:%G' "$ENV_FILE")" == "${deployment_user}:${deployment_group}" ]] \
  || die "Commissioned environment must be owned by ${deployment_user}:${deployment_group}"
refresh_runtime_paths
[[ "$(env_required STATE_DIR)" = /* && "$(env_required BACKUP_DIR)" = /* ]] \
  || die "STATE_DIR and BACKUP_DIR must be absolute paths"
[[ "$STATE_DIR" != "$ROOT_DIR" && "$STATE_DIR" != "$ROOT_DIR"/* \
  && "$BACKUP_DIR" != "$ROOT_DIR" && "$BACKUP_DIR" != "$ROOT_DIR"/* ]] \
  || die "STATE_DIR and BACKUP_DIR must be persistent and outside the immutable release tree"
for path_key in RELEASES_DIR CURRENT_RELEASE_LINK CANONICAL_ENV_FILE; do
  [[ "$(env_required "$path_key")" = /* ]] || die "$path_key must be an absolute path"
done
[[ "$(env_required CURRENT_RELEASE_LINK)" == /opt/secure-transmission/current \
  && "$(env_required CANONICAL_ENV_FILE)" == /etc/secure-transmission/production.env ]] \
  || die "CURRENT_RELEASE_LINK/CANONICAL_ENV_FILE must match the supplied systemd unit paths"
configured_releases_dir="$(cd -- "$(env_required RELEASES_DIR)" && pwd -P)"
configured_release_root="${configured_releases_dir}/$(env_required RELEASE_VERSION)"
[[ "$ROOT_DIR" == "$configured_release_root" ]] \
  || die "Run the release from its immutable version directory: $configured_release_root"
[[ -d "$(dirname -- "$(env_required CURRENT_RELEASE_LINK)")" \
  && -d "$(dirname -- "$(env_required CANONICAL_ENV_FILE)")" ]] \
  || die "Canonical release-link and environment parent directories must exist"
for writable_directory in \
  "$STATE_DIR" \
  "$BACKUP_DIR" \
  "$configured_releases_dir" \
  "$(dirname -- "$(env_required CURRENT_RELEASE_LINK)")" \
  "$(dirname -- "$(env_required CANONICAL_ENV_FILE)")"; do
  [[ -d "$writable_directory" && ! -L "$writable_directory" ]] \
    || die "Deployment writable path must be a regular directory: $writable_directory"
  [[ "$(stat -c '%U:%G' "$writable_directory")" == "${deployment_user}:${deployment_group}" ]] \
    || die "Deployment writable path must be owned by ${deployment_user}:${deployment_group}: $writable_directory"
  writable_mode="$(stat -c '%a' "$writable_directory")"
  (( (8#$writable_mode & 8#022) == 0 )) \
    || die "Deployment writable path must not be group/world writable: $writable_directory"
done
accepted_build_exception="$(env_get ACCEPT_BUILD_EXCEPTION_ID || true)"
[[ -z "$accepted_build_exception" || "$accepted_build_exception" =~ ^[A-Za-z0-9][A-Za-z0-9._:-]{2,127}$ ]] \
  || die "ACCEPT_BUILD_EXCEPTION_ID has an unsafe format"

for forbidden in DATABASE_PASSWORD SESSION_SECRET FIELD_ENCRYPTION_KEY BOOTSTRAP_TOKEN POLICY_SIGNING_PRIVATE_KEY; do
  if [[ -n "$(env_get "$forbidden" || true)" ]]; then
    die "$forbidden must not be stored directly in ${ENV_FILE}; use its *_FILE setting"
  fi
done

version="$(env_required RELEASE_VERSION)"
[[ "$version" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ ]] || die "RELEASE_VERSION has an unsafe format"

for image_key in API_IMAGE WEB_IMAGE POSTGRES_IMAGE; do
  image="$(env_required "$image_key")"
  [[ "$image" != *':latest' ]] || die "$image_key must be immutable and may not use :latest"
done

fqdn="$(env_required PUBLIC_FQDN)"
[[ "$fqdn" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ && "$fqdn" == *.* ]] || die "PUBLIC_FQDN is not a valid commissioned FQDN"

port="$(env_required HTTPS_PORT)"
[[ "$port" =~ ^[0-9]+$ ]] && ((port >= 1 && port <= 65535)) || die "HTTPS_PORT is invalid"
expected_public_url="https://${fqdn}"
[[ "$port" == 443 ]] || expected_public_url="${expected_public_url}:${port}"
[[ "$(env_required PUBLIC_BASE_URL)" == "$expected_public_url" ]] \
  || die "PUBLIC_BASE_URL must exactly match the commissioned FQDN and HTTPS port: $expected_public_url"
metrics_cidr="$(env_required METRICS_ALLOW_CIDR)"
[[ "$metrics_cidr" =~ ^[0-9A-Fa-f:.]+/[0-9]{1,3}$ ]] || die "METRICS_ALLOW_CIDR must be one commissioned CIDR"
admin_portal_cidrs="$(env_required ADMIN_PORTAL_ALLOW_CIDRS)"
printf '%s\n' "$admin_portal_cidrs" | tr ',;' '\n\n' | while IFS= read -r cidr; do
  cidr="$(printf '%s' "$cidr" | tr -d '[:space:]')"
  [[ -n "$cidr" ]] || continue
  [[ "$cidr" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}/([0-9]|[12][0-9]|3[0-2])$ ]] \
    || die "ADMIN_PORTAL_ALLOW_CIDRS contains an invalid IPv4 CIDR: $cidr"
done
[[ "$admin_portal_cidrs" != *"0.0.0.0/0"* ]] \
  || die "ADMIN_PORTAL_ALLOW_CIDRS must not allow all IPv4 sources"

db_name="$(env_required POSTGRES_DB)"
db_user="$(env_required POSTGRES_USER)"
[[ "$db_name" =~ ^[A-Za-z_][A-Za-z0-9_]{0,62}$ ]] || die "POSTGRES_DB is unsafe"
[[ "$db_user" =~ ^[A-Za-z_][A-Za-z0-9_]{0,62}$ ]] || die "POSTGRES_USER is unsafe"

db_mode="$(env_required DATABASE_MODE)"
[[ "$db_mode" == local || "$db_mode" == external ]] || die "DATABASE_MODE must be local or external"
db_ssl="$(env_required DATABASE_SSL)"
database_network_internal="$(env_required DATABASE_NETWORK_INTERNAL)"
[[ "$database_network_internal" == true || "$database_network_internal" == false ]] \
  || die "DATABASE_NETWORK_INTERNAL must be true or false"
[[ "$db_ssl" == disable || "$db_ssl" == require || "$db_ssl" == verify-ca || "$db_ssl" == verify-full ]] \
  || die "DATABASE_SSL must be disable, require, verify-ca, or verify-full"
database_ssl_server_name="$(env_required DATABASE_SSL_SERVER_NAME)"
[[ "$database_ssl_server_name" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ \
  || "$database_ssl_server_name" =~ ^[0-9A-Fa-f:]+$ ]] \
  || die "DATABASE_SSL_SERVER_NAME must be one exact DNS name or IP address"
if [[ "$db_mode" == external ]]; then
  [[ "$(env_required DATABASE_HOST)" != database ]] || die "External database mode requires a commissioned DATABASE_HOST"
  [[ "$db_ssl" == verify-full ]] || die "External database mode requires DATABASE_SSL=verify-full"
  [[ "$database_network_internal" == false ]] \
    || die "External database mode requires DATABASE_NETWORK_INTERNAL=false for commissioned DB egress"
else
  [[ "$database_network_internal" == true ]] \
    || die "Local database mode requires DATABASE_NETWORK_INTERNAL=true"
  warn "Bundled PostgreSQL is a single-host lab/pilot topology, not database HA"
fi

key_id="$(env_required POLICY_SIGNING_KEY_ID)"
[[ "$key_id" =~ ^[A-Za-z0-9][A-Za-z0-9._:-]{2,127}$ ]] || die "POLICY_SIGNING_KEY_ID is invalid"
[[ "${key_id,,}" != *change* && "${key_id,,}" != *replace* ]] || die "POLICY_SIGNING_KEY_ID is a placeholder"

backup_key_id="$(env_required BACKUP_SIGNING_KEY_ID)"
[[ "$backup_key_id" =~ ^[A-Za-z0-9][A-Za-z0-9._:-]{2,127}$ ]] || die "BACKUP_SIGNING_KEY_ID is invalid"
[[ "${backup_key_id,,}" != *change* && "${backup_key_id,,}" != *replace* ]] || die "BACKUP_SIGNING_KEY_ID is a placeholder"

backup_attestation_v2_enabled="$(env_get BACKUP_ATTESTATION_V2_ENABLED || printf false)"
[[ "$backup_attestation_v2_enabled" == true || "$backup_attestation_v2_enabled" == false ]] \
  || die "BACKUP_ATTESTATION_V2_ENABLED must be true or false"
if [[ "$backup_attestation_v2_enabled" == true ]]; then
  require_command node
  backup_attestation_generation="$(env_required BACKUP_ATTESTATION_GENERATION)"
  [[ "$backup_attestation_generation" =~ ^[1-9][0-9]{0,14}$ ]] \
    || die "BACKUP_ATTESTATION_GENERATION must be a positive safe integer"
  backup_attestation_previous_generation="$(env_get BACKUP_ATTESTATION_PREVIOUS_GENERATION || true)"
  if [[ -n "$backup_attestation_previous_generation" ]]; then
    [[ "$backup_attestation_previous_generation" =~ ^[1-9][0-9]{0,14}$ \
      && "$backup_attestation_previous_generation" -lt "$backup_attestation_generation" ]] \
      || die "BACKUP_ATTESTATION_PREVIOUS_GENERATION must be lower than BACKUP_ATTESTATION_GENERATION"
  fi
  backup_attestation_state_file="$(env_required BACKUP_ATTESTATION_STATE_FILE)"
  [[ "$backup_attestation_state_file" = /* ]] || die "BACKUP_ATTESTATION_STATE_FILE must be an absolute path"
  backup_ml_dsa65_key_id="$(env_required BACKUP_ML_DSA65_KEY_ID)"
  [[ "$backup_ml_dsa65_key_id" =~ ^[A-Za-z0-9][A-Za-z0-9._:-]{2,127}$ ]] \
    || die "BACKUP_ML_DSA65_KEY_ID is invalid"
  [[ -n "$(env_required BACKUP_ML_DSA65_PROVIDER_COMMAND_JSON)" ]] \
    || die "BACKUP_ML_DSA65_PROVIDER_COMMAND_JSON is required"
  backup_attestation_minimum_generation="$(env_get BACKUP_ATTESTATION_MINIMUM_GENERATION_EXCLUSIVE || true)"
  if [[ -n "$backup_attestation_minimum_generation" ]]; then
    [[ "$backup_attestation_minimum_generation" =~ ^[0-9]{1,15}$ ]] \
      || die "BACKUP_ATTESTATION_MINIMUM_GENERATION_EXCLUSIVE must be a non-negative safe integer"
  fi
fi

tls_protocols="$(env_get TLS_PROTOCOLS || printf 'TLSv1.3')"
allow_tls12="$(env_get ALLOW_TLS12 || printf false)"
case "$tls_protocols" in
  TLSv1.3)
    [[ "$allow_tls12" == false ]] || die "ALLOW_TLS12 must be false when TLS_PROTOCOLS is TLSv1.3"
    ;;
  'TLSv1.2 TLSv1.3')
    [[ "$allow_tls12" == true ]] \
      || die "The only TLS 1.2 compatibility set requires ALLOW_TLS12=true"
    warn "TLSv1.2 compatibility is enabled; record the time-bound exception in the site workbook"
    ;;
  *)
    die "TLS_PROTOCOLS must be exactly TLSv1.3 or, by approved exception, 'TLSv1.2 TLSv1.3'"
    ;;
esac

site_config="$(resolve_path "$(env_required SITE_CONFIG_FILE)")"
[[ -f "$site_config" && ! -L "$site_config" ]] || die "Commissioned site workbook must be a regular, non-symlink file: $site_config"
site_config_mode="$(stat -c '%a' "$site_config")"
(( (8#$site_config_mode & 8#022) == 0 )) \
  || die "Commissioned site workbook must not be group/world writable: $site_config"
[[ "$(stat -c '%U:%G' "$site_config")" == "${deployment_user}:${deployment_group}" ]] \
  || die "Commissioned site workbook must be owned by ${deployment_user}:${deployment_group}"
if awk '/^[[:space:]]*#/ || /^[[:space:]]*$/ {next} /CHANGE_ME|CHANGEME|REPLACE_ME|TODO|TBD/ {found=1} END {exit !found}' "$site_config"; then
  die "Site workbook contains unresolved placeholders: $site_config"
fi
site_database_mode=local_compose_postgresql
if [[ "$db_mode" == external ]]; then site_database_mode=external_ha_postgresql; fi
site_database_endpoint="$(env_required DATABASE_HOST):$(env_required DATABASE_PORT)"
site_database_tls="$(env_required DATABASE_SSL)"
site_database_tls_server_name="$(env_required DATABASE_SSL_SERVER_NAME)"
bind_address="$(env_required HTTPS_BIND_ADDRESS)"
current_time="$(timestamp)"
jq -e \
  --arg fqdn "$fqdn" \
  --argjson https_port "$port" \
  --arg bind_address "$bind_address" \
  --arg database_mode "$site_database_mode" \
  --arg database_endpoint "$site_database_endpoint" \
  --arg database_tls "$site_database_tls" \
  --arg database_tls_server_name "$site_database_tls_server_name" \
  --arg tls_protocols "$tls_protocols" \
  --arg allow_tls12 "$allow_tls12" \
  --arg now "$current_time" '
    .schema_version == 1 and
    .site.environment == "production" and
    (.site.id | type == "string" and length >= 3) and
    (.site.maintenance_window | type == "string" and length >= 3) and
    .network.public_fqdn == $fqdn and
    .network.https_port == $https_port and
    .network.tls_protocols == $tls_protocols and
    (.network.bind_addresses | type == "array" and index($bind_address) != null) and
    .database.mode == $database_mode and
    .database.endpoint == $database_endpoint and
    .database.tls_mode == $database_tls and
    .database.tls_server_name == $database_tls_server_name and
    (.availability.mode == "single_host_process_redundancy" or .availability.mode == "external_failure_domains") and
    (if .availability.mode == "single_host_process_redundancy" then
      (.availability.production_exception_id | type == "string" and length >= 3 and (test("^(none|not[_ -]?applicable)$"; "i") | not)) and
      (.availability.production_exception_expires_at | type == "string" and test("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$") and . > $now)
     else
      .availability.production_exception_id == "not_applicable" and
      .availability.production_exception_expires_at == "not_applicable" and
      (.availability.external_load_balancer | type == "string" and length >= 3 and (test("^none$"; "i") | not)) and
      (.availability.second_failure_domain | type == "string" and length >= 3 and (test("^none$"; "i") | not))
     end) and
    (if $allow_tls12 == "true" then
      (.network.tls12_exception_id | type == "string" and length >= 3 and (test("^(none|not[_ -]?applicable)$"; "i") | not)) and
      (.network.tls12_exception_expires_at | type == "string" and test("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$") and . > $now)
     else
      .network.tls12_exception_id == "not_applicable" and
      .network.tls12_exception_expires_at == "not_applicable"
     end) and
    (if $database_mode == "local_compose_postgresql" then
      .availability.mode == "single_host_process_redundancy"
     else true end) and
    (if $database_mode == "external_ha_postgresql" then
      (.database.external_ha_owner | type == "string" and length >= 3 and (test("not[_ -]?applicable"; "i") | not)) and
      (.database.replication_and_failover_runbook | type == "string" and length >= 3 and (test("not[_ -]?applicable"; "i") | not))
     else true end) and
    (.approvals.network_owner | type == "string" and length >= 3) and
    (.approvals.security_owner | type == "string" and length >= 3) and
    (.approvals.application_owner | type == "string" and length >= 3) and
    (.approvals.operations_owner | type == "string" and length >= 3) and
    (.approvals.change_id | type == "string" and length >= 3) and
    (.approvals.approved_at | type == "string" and test("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$") and . <= $now)
  ' "$site_config" >/dev/null \
  || die "Site workbook is not valid JSON-compatible YAML or does not match the commissioned environment/approval requirements"

check_private_mode() {
  local file="$1" label="$2" mode permissions
  [[ -f "$file" && ! -L "$file" ]] || die "$label must be a regular, non-symlink file: $file"
  mode="$(stat -c '%a' "$file")"
  permissions=$((8#$mode & 8#077))
  ((permissions == 0)) || die "$label must not grant group/other permissions (current mode $mode): $file"
  [[ "$(stat -c '%U:%G' "$file")" == "${deployment_user}:${deployment_group}" ]] \
    || die "$label must be owned by ${deployment_user}:${deployment_group}: $file"
}

check_public_mode() {
  local file="$1" label="$2" mode permissions
  [[ -f "$file" && ! -L "$file" ]] || die "$label must be a regular, non-symlink file: $file"
  mode="$(stat -c '%a' "$file")"
  permissions=$((8#$mode & 8#022))
  ((permissions == 0)) || die "$label must not be group/world writable (current mode $mode): $file"
  [[ "$(stat -c '%U:%G' "$file")" == "${deployment_user}:${deployment_group}" ]] \
    || die "$label must be owned by ${deployment_user}:${deployment_group}: $file"
}

check_secret_length() {
  local file="$1" label="$2" minimum="$3" length
  length="$(tr -d '\r\n' <"$file" | wc -c | tr -d ' ')"
  ((length >= minimum)) || die "$label is too short; require at least $minimum characters"
}

postgres_secret="$(resolve_path "$(env_required POSTGRES_PASSWORD_FILE)")"
session_secret="$(resolve_path "$(env_required SESSION_SECRET_FILE)")"
field_secret="$(resolve_path "$(env_required FIELD_ENCRYPTION_KEY_FILE)")"
signing_private="$(resolve_path "$(env_required POLICY_SIGNING_PRIVATE_KEY_FILE)")"
signing_public="$(resolve_path "$(env_required POLICY_SIGNING_PUBLIC_KEY_FILE)")"
tls_cert="$(resolve_path "$(env_required TLS_CERT_FILE)")"
tls_key="$(resolve_path "$(env_required TLS_KEY_FILE)")"
tls_ca="$(resolve_path "$(env_required TLS_CA_FILE)")"
database_ca="$(resolve_path "$(env_required DATABASE_SSL_CA_FILE)")"
backup_signing_private="$(resolve_path "$(env_required BACKUP_SIGNING_PRIVATE_KEY_FILE)")"
backup_signing_public="$(resolve_path "$(env_required BACKUP_SIGNING_PUBLIC_KEY_FILE)")"
release_trusted_public="$(resolve_path "$(env_required RELEASE_TRUSTED_PUBLIC_KEY_FILE)")"

for secret_spec in \
  "$postgres_secret|database password|32" \
  "$session_secret|session secret|32" \
  "$field_secret|field-encryption key|32"; do
  IFS='|' read -r path label minimum <<<"$secret_spec"
  check_private_mode "$path" "$label"
  check_secret_length "$path" "$label" "$minimum"
done

check_private_mode "$signing_private" "policy signing private key"
check_public_mode "$signing_public" "policy signing public key"
check_private_mode "$tls_key" "TLS private key"
check_public_mode "$tls_cert" "TLS certificate"
check_public_mode "$tls_ca" "TLS CA bundle"
check_public_mode "$database_ca" "database CA bundle"
check_private_mode "$backup_signing_private" "backup signing private key"
check_public_mode "$backup_signing_public" "backup signing public key"
check_public_mode "$release_trusted_public" "trusted release signing public key"

openssl pkey -in "$signing_private" -noout -text 2>/dev/null | grep -qi ED25519 \
  || die "Policy signing private key is not an Ed25519 PKCS#8 PEM key"
openssl pkey -pubin -in "$signing_public" -noout -text 2>/dev/null | grep -qi ED25519 \
  || die "Policy signing public key is not an Ed25519 SPKI PEM key"

tmp_dir="$(mktemp -d)"
trap 'rm -rf -- "$tmp_dir"' EXIT
openssl pkey -in "$signing_private" -pubout -outform DER >"${tmp_dir}/derived-public.der"
openssl pkey -pubin -in "$signing_public" -outform DER >"${tmp_dir}/provided-public.der"
cmp -s "${tmp_dir}/derived-public.der" "${tmp_dir}/provided-public.der" \
  || die "Policy signing public/private keys do not match"

openssl pkey -in "$backup_signing_private" -noout -text 2>/dev/null | grep -qi ED25519 \
  || die "Backup signing private key is not Ed25519 PKCS#8 PEM"
openssl pkey -pubin -in "$backup_signing_public" -noout -text 2>/dev/null | grep -qi ED25519 \
  || die "Backup signing public key is not Ed25519 SPKI PEM"
openssl pkey -in "$backup_signing_private" -pubout -outform DER >"${tmp_dir}/backup-derived.der"
openssl pkey -pubin -in "$backup_signing_public" -outform DER >"${tmp_dir}/backup-provided.der"
cmp -s "${tmp_dir}/backup-derived.der" "${tmp_dir}/backup-provided.der" \
  || die "Backup signing public/private keys do not match"

openssl x509 -in "$tls_cert" -noout >/dev/null 2>&1 || die "TLS certificate is not valid PEM"
openssl pkey -in "$tls_key" -noout >/dev/null 2>&1 || die "TLS private key is not valid PEM"
openssl x509 -in "$tls_cert" -checkhost "$fqdn" -noout >/dev/null 2>&1 \
  || die "TLS certificate does not cover PUBLIC_FQDN $fqdn"
openssl x509 -in "$tls_cert" -checkend 1209600 -noout >/dev/null 2>&1 \
  || die "TLS certificate expires in fewer than 14 days"
openssl verify -CAfile "$tls_ca" "$tls_cert" >/dev/null 2>&1 \
  || die "TLS certificate does not verify against TLS_CA_FILE"
openssl x509 -in "$tls_cert" -pubkey -noout >"${tmp_dir}/tls-cert-public.pem"
openssl pkey -in "$tls_key" -pubout >"${tmp_dir}/tls-key-public.pem"
cmp -s "${tmp_dir}/tls-cert-public.pem" "${tmp_dir}/tls-key-public.pem" \
  || die "TLS certificate and private key do not match"

release_manifest="${ROOT_DIR}/deploy/release/manifest.json"
[[ -f "$release_manifest" ]] || die "Signed release manifest is missing"
manifest_min_memory_mb="$(jq -er '.supported_minimums.memory_mb | numbers' "$release_manifest")"
manifest_min_disk_gb="$(jq -er '.supported_minimums.free_disk_gb | numbers' "$release_manifest")"
manifest_min_compose="$(jq -er '.supported_minimums.docker_compose | strings' "$release_manifest")"
min_memory_mb="$(env_get MIN_MEMORY_MB || printf '%s' "$manifest_min_memory_mb")"
[[ "$min_memory_mb" =~ ^[0-9]+$ && "$min_memory_mb" -ge "$manifest_min_memory_mb" ]] \
  || die "MIN_MEMORY_MB cannot be below the signed release minimum ${manifest_min_memory_mb}MB"
available_memory_mb="$(awk '/MemTotal:/ {print int($2/1024)}' /proc/meminfo)"
((available_memory_mb >= min_memory_mb)) \
  || die "Host memory ${available_memory_mb}MB is below required ${min_memory_mb}MB"

min_disk_gb="$(env_get MIN_FREE_DISK_GB || printf '%s' "$manifest_min_disk_gb")"
[[ "$min_disk_gb" =~ ^[0-9]+$ && "$min_disk_gb" -ge "$manifest_min_disk_gb" ]] \
  || die "MIN_FREE_DISK_GB cannot be below the signed release minimum ${manifest_min_disk_gb}GB"
available_disk_gb="$(df -Pk "$ROOT_DIR" | awk 'NR==2 {print int($4/1024/1024)}')"
((available_disk_gb >= min_disk_gb)) \
  || die "Free disk ${available_disk_gb}GB is below required ${min_disk_gb}GB"

if [[ "$skip_time_check" != true ]]; then
  require_command timedatectl
  [[ "$(timedatectl show -p NTPSynchronized --value 2>/dev/null)" == yes ]] \
    || die "Host clock is not synchronized to an approved local NTP source"
fi

docker info >/dev/null 2>&1 || die "Docker daemon is unavailable to this deployment account"
secret_probe_image="$(env_required API_IMAGE)"
for probe_spec in \
  "$postgres_secret|database password" \
  "$session_secret|session secret" \
  "$field_secret|field-encryption key" \
  "$signing_private|policy signing private key" \
  "$signing_public|policy signing public key" \
  "$tls_key|TLS private key" \
  "$tls_cert|TLS certificate" \
  "$tls_ca|TLS CA bundle" \
  "$database_ca|database CA bundle"; do
  IFS='|' read -r probe_file probe_label <<<"$probe_spec"
  docker run --rm --pull never --network none --read-only \
    --user "${deployment_uid}:${deployment_gid}" \
    --volume "${probe_file}:/run/secret-probe:ro" \
    --entrypoint /bin/sh "$secret_probe_image" \
    -ec 'test -r /run/secret-probe' >/dev/null 2>&1 \
    || die "Container UID/GID cannot read $probe_label; check userns/rootless mapping, SELinux/AppArmor policy, ownership, and labels"
done
gate_directory="${STATE_DIR}/gates"
ensure_private_directory "$gate_directory"
gate_probe="${gate_directory}/.preflight-observation.$$"
gate_probe_name="${gate_probe##*/}"
printf 'recovery-gate-observable\n' >"$gate_probe"
chmod 0600 "$gate_probe"
set_deployment_ownership "$gate_probe"
web_probe_image="$(env_required WEB_IMAGE)"
if ! docker run --rm --pull never --network none --read-only \
    --user "${deployment_uid}:${deployment_gid}" \
    --volume "${gate_directory}:/run/secure-transmission-gates:ro" \
    --env "PROBE_NAME=${gate_probe_name}" \
    --entrypoint /bin/sh "$web_probe_image" \
    -ec 'test -r "/run/secure-transmission-gates/${PROBE_NAME}" && grep -qx recovery-gate-observable "/run/secure-transmission-gates/${PROBE_NAME}"' \
    >/dev/null 2>&1; then
  rm -f -- "$gate_probe"
  die "Web container cannot observe the recovery gate; check UID mapping, SELinux/AppArmor bind policy, ownership, and labels"
fi
rm -f -- "$gate_probe"
compose_version="$(docker compose version --short 2>/dev/null | sed 's/^v//')"
minimum_compose="$manifest_min_compose"
[[ "$(printf '%s\n%s\n' "$minimum_compose" "$compose_version" | sort -V | head -n1)" == "$minimum_compose" ]] \
  || die "Docker Compose $minimum_compose or newer is required (found $compose_version)"

if [[ "$allow_port_in_use" != true ]] && command -v ss >/dev/null 2>&1; then
  if ss -H -ltn | awk -v suffix=":${port}" '$4 ~ suffix "$" {found=1} END {exit !found}'; then
    die "HTTPS port $port is already in use"
  fi
fi

if [[ "$skip_image_check" != true ]]; then
  for image_key in API_IMAGE WEB_IMAGE POSTGRES_IMAGE; do
    image="$(env_required "$image_key")"
    docker image inspect "$image" >/dev/null 2>&1 || die "Required offline image is not loaded: $image"
  done
fi

compose_operations config --quiet >/dev/null
info "Preflight passed for release $version and host $fqdn"
