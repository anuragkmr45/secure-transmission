#!/usr/bin/env bash

set -Eeuo pipefail
IFS=$'\n\t'

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=scripts/lib/common.sh
source "${SCRIPT_DIR}/../lib/common.sh"

username=""
display_name=""
password_file=""
mfa_enrollment_output_file=""

while (($#)); do
  case "$1" in
    --env-file)
      ENV_FILE="$(resolve_path "${2:?--env-file requires a path}")"
      shift 2
      ;;
    --username)
      username="${2:?--username requires a value}"
      shift 2
      ;;
    --display-name)
      display_name="${2:?--display-name requires a value}"
      shift 2
      ;;
    --password-file)
      password_file="$(resolve_path "${2:?--password-file requires a path}")"
      shift 2
      ;;
    --mfa-enrollment-output-file)
      mfa_enrollment_output_file="$(resolve_path "${2:?--mfa-enrollment-output-file requires a path}")"
      shift 2
      ;;
    -h|--help)
      cat <<'EOF'
Usage: scripts/operations/bootstrap-admin.sh --username NAME --display-name NAME \
  --password-file FILE --mfa-enrollment-output-file FILE [--env-file PATH]

Creates exactly one named administrator and fails if it already exists. The
password is streamed over stdin and is never mounted persistently. The generated
MFA enrollment JSON is written to the requested new file with a protected mode;
scan it during the approved ceremony and do not store it in tickets or chat.
EOF
      exit 0
      ;;
    *) die "Unknown argument: $1" ;;
  esac
done

[[ "$username" =~ ^[A-Za-z0-9][A-Za-z0-9._@-]{1,127}$ ]] || die "A safe --username is required"
[[ -n "$display_name" && ${#display_name} -le 128 ]] || die "A display name of at most 128 characters is required"
[[ -f "$password_file" && ! -L "$password_file" ]] || die "Admin password file is missing or a symlink"
[[ -n "$mfa_enrollment_output_file" ]] || die "--mfa-enrollment-output-file is required"
mfa_enrollment_output_dir="$(dirname -- "$mfa_enrollment_output_file")"
mfa_enrollment_output_name="$(basename -- "$mfa_enrollment_output_file")"
[[ "$mfa_enrollment_output_name" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.json$ ]] \
  || die "MFA enrollment output filename must be a safe .json basename"
[[ -d "$mfa_enrollment_output_dir" && ! -L "$mfa_enrollment_output_dir" ]] \
  || die "MFA enrollment output directory is missing or a symlink"
[[ ! -e "$mfa_enrollment_output_file" && ! -L "$mfa_enrollment_output_file" ]] \
  || die "MFA enrollment output file already exists"
mfa_enrollment_output_dir_mode="$(stat -c '%a' "$mfa_enrollment_output_dir")"
(( (8#$mfa_enrollment_output_dir_mode & 8#077) == 0 )) \
  || die "MFA enrollment output directory must have mode 0700 or stricter"
password_mode="$(stat -c '%a' "$password_file")"
(( (8#$password_mode & 8#077) == 0 )) || die "Admin password file must have mode 0600 or stricter"
password_length="$(tr -d '\r\n' <"$password_file" | wc -c | tr -d ' ')"
((password_length >= 16)) || die "Admin password must contain at least 16 characters"

require_canonical_runtime_environment
acquire_deployment_lock
discover_active_release_context
[[ "$ACTIVE_RELEASE_ROOT" == "$ROOT_DIR" ]] \
  || die "Administrator bootstrap must run from the active canonical release"
verify_runtime_release "$ROOT_DIR"
start_local_database_if_configured
compose_operations run --rm -T \
  --volume "${mfa_enrollment_output_dir}:/run/bootstrap-output" \
  migrate \
  node dist/cli/bootstrap.js \
  admin \
  --username "$username" \
  --display-name "$display_name" \
  --password-file /dev/stdin \
  --mfa-enrollment-output-file "/run/bootstrap-output/${mfa_enrollment_output_name}" \
  <"$password_file"
[[ -f "$mfa_enrollment_output_file" && ! -L "$mfa_enrollment_output_file" ]] \
  || die "Administrator bootstrap did not write the MFA enrollment output file"
chmod 0600 "$mfa_enrollment_output_file"

info "Named administrator created. MFA enrollment JSON written to: $mfa_enrollment_output_file"
info "The command is intentionally non-idempotent and must not be repeated."
