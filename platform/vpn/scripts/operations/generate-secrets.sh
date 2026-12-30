#!/usr/bin/env bash

set -Eeuo pipefail
IFS=$'\n\t'

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=scripts/lib/common.sh
source "${SCRIPT_DIR}/../lib/common.sh"

while (($#)); do
  case "$1" in
    --env-file)
      ENV_FILE="$(resolve_path "${2:?--env-file requires a path}")"
      shift 2
      ;;
    -h|--help)
      echo "Usage: $0 [--env-file PATH]"
      echo "Creates DB/session/field secrets only and never overwrites an existing key."
      exit 0
      ;;
    *) die "Unknown argument: $1" ;;
  esac
done

require_command openssl
[[ -f "$ENV_FILE" ]] || die "Create ${ENV_FILE} from .env.example first"
umask 077

generate_secret() {
  local env_key="$1" kind="$2" configured path tmp
  configured="$(env_required "$env_key")"
  path="$(resolve_path "$configured")"
  ensure_private_directory "$(dirname -- "$path")"
  [[ ! -e "$path" && ! -L "$path" ]] || die "$path already exists; refusing to overwrite key material"
  tmp="$(mktemp "${path}.tmp.XXXXXX")"
  case "$kind" in
    base64) openssl rand -base64 48 | tr -d '\n' >"$tmp" ;;
    hex) openssl rand -hex 32 | tr -d '\n' >"$tmp" ;;
    *) die "Unsupported secret type: $kind" ;;
  esac
  printf '\n' >>"$tmp"
  chmod 0600 "$tmp"
  set_deployment_ownership "$tmp"
  if ! ln -- "$tmp" "$path" 2>/dev/null; then
    rm -f -- "$tmp"
    die "$path appeared during secret generation; refusing to overwrite key material"
  fi
  rm -f -- "$tmp"
  info "Generated $env_key at $path"
}

for secret_key in POSTGRES_PASSWORD_FILE SESSION_SECRET_FILE FIELD_ENCRYPTION_KEY_FILE; do
  secret_path="$(resolve_path "$(env_required "$secret_key")")"
  [[ ! -e "$secret_path" && ! -L "$secret_path" ]] \
    || die "$secret_path already exists; no secrets were generated"
done

generate_secret POSTGRES_PASSWORD_FILE base64
generate_secret SESSION_SECRET_FILE base64
generate_secret FIELD_ENCRYPTION_KEY_FILE hex
info "Signing keys were not generated. Follow the offline dual-control ceremony in Docs/OPERATIONS.md."
