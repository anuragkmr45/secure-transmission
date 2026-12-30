#!/usr/bin/env sh
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
lab_dir=$(CDPATH= cd -- "$script_dir/.." && pwd)
repo_root=$(CDPATH= cd -- "$lab_dir/../.." && pwd)
env_file=${HEXDNS_LAB_ENV_FILE:-$lab_dir/.env}
volume_flag=

if [ "${1:-}" = "--delete-volumes" ]; then
  volume_flag="-v"
fi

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
  ./deploy/lab/scripts/lab-lan-down.sh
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

if [ ! -f "$env_file" ]; then
  printf 'ERROR: missing env file: %s\n' "$env_file" >&2
  exit 2
fi

load_env

cd "$repo_root"
check_docker_access

# shellcheck disable=SC2086
compose \
  -f "$lab_dir/docker-compose.yml" \
  -f "$lab_dir/docker-compose.lan.yml" \
  --profile manager \
  down $volume_flag

if [ -n "$volume_flag" ]; then
  printf 'HexDNS LAN lab stopped and volumes were deleted.\n'
else
  printf 'HexDNS LAN lab stopped. Volumes were preserved.\n'
fi
