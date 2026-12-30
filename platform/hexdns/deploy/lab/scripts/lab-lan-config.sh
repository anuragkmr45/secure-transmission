#!/usr/bin/env sh
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
lab_dir=$(CDPATH= cd -- "$script_dir/.." && pwd)
repo_root=$(CDPATH= cd -- "$lab_dir/../.." && pwd)
env_file=${HEXDNS_LAB_ENV_FILE:-$lab_dir/.env}
output_file=${HEXDNS_LAB_CONFIG_OUTPUT:-/tmp/hexdns-lab-lan-compose.yml}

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

if [ ! -f "$env_file" ]; then
  cp "$lab_dir/.env.example" "$env_file"
  printf 'Created %s from .env.example\n' "$env_file"
fi

load_env
cd "$repo_root"

compose \
  -f "$lab_dir/docker-compose.yml" \
  -f "$lab_dir/docker-compose.lan.yml" \
  --profile manager \
  config >"$output_file"

printf 'HexDNS LAN Compose config rendered: %s\n' "$output_file"
