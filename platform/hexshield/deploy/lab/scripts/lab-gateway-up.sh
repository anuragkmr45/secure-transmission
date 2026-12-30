#!/usr/bin/env sh
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../../.." && pwd)
env_file=${HEXSHIELD_LAB_ENV_FILE:-$repo_root/.env}
mode=${1:-full}
output_file=${HEXSHIELD_LAB_GATEWAY_CONFIG_OUTPUT:-/tmp/hexshield-lab-gateway-compose.yml}

compose() {
  if docker compose version >/dev/null 2>&1; then
    docker compose "$@"
  elif command -v docker-compose >/dev/null 2>&1; then
    docker-compose "$@"
  else
    printf '%s\n' "ERROR: Docker Compose is required. Install Docker Compose v2 or docker-compose." >&2
    exit 2
  fi
}

check_docker_access() {
  if ! docker info >/dev/null 2>&1; then
    cat >&2 <<EOF
ERROR: this user cannot access the Docker daemon.

Fix on this VM:
  sudo usermod -aG docker $(id -un)
  newgrp docker

Then rerun:
  ./deploy/lab/scripts/lab-gateway-up.sh
EOF
    exit 2
  fi
}

load_env() {
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
      ''|\#*) continue ;;
    esac
    key=${line%%=*}
    value=${line#*=}
    case "$key" in
      ''|*[!A-Za-z0-9_]*|[0-9]*)
        continue
        ;;
    esac
    export "$key=$value"
  done < "$env_file"
}

require_secret_file() {
  secret_path=$1
  label=$2
  if [ -z "$secret_path" ]; then
    printf 'ERROR: %s path is not configured in %s\n' "$label" "$env_file" >&2
    exit 2
  fi
  if [ -L "$secret_path" ] || [ ! -f "$secret_path" ]; then
    printf 'ERROR: %s file is missing or is a symlink: %s\n' "$label" "$secret_path" >&2
    exit 2
  fi
}

if [ ! -f "$env_file" ]; then
  cp "$repo_root/.env.example" "$env_file"
  printf 'Created %s from .env.example\n' "$env_file"
fi

load_env

dns01_secret=${HEXDNS_DNS01_TOKEN_FILE_ON_HOST:-}
app_record_secret=${HEXDNS_APPLICATION_RECORD_TOKEN_FILE_ON_HOST:-}

require_secret_file "$dns01_secret" "HexDNS DNS-01 token"

case "$mode" in
  full)
    require_secret_file "$app_record_secret" "HexDNS application-record token"
    token_overlay=deploy/compose/docker-compose.hexdns-host-secrets-lab.yml
    ;;
  --dns01-only|dns01-only)
    token_overlay=deploy/compose/docker-compose.hexdns-dns01-host-secret-lab.yml
    ;;
  *)
    printf 'ERROR: usage: %s [full|--dns01-only]\n' "$0" >&2
    exit 2
    ;;
esac

cd "$repo_root"
check_docker_access

compose \
  -f deploy/compose/docker-compose.yml \
  -f deploy/compose/docker-compose.hexdns-external-gateway-lab.yml \
  -f "$token_overlay" \
  -f deploy/compose/docker-compose.gateway-lan-lab.yml \
  --profile gateway \
  config >"$output_file"

compose \
  -f deploy/compose/docker-compose.yml \
  -f deploy/compose/docker-compose.hexdns-external-gateway-lab.yml \
  -f "$token_overlay" \
  -f deploy/compose/docker-compose.gateway-lan-lab.yml \
  --profile gateway \
  up -d

printf 'HexShield gateway lab started with mode=%s. Rendered config: %s\n' "$mode" "$output_file"
