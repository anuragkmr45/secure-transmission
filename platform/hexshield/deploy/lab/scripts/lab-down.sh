#!/usr/bin/env sh
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../../.." && pwd)
env_file=${HEXSHIELD_LAB_ENV_FILE:-$repo_root/.env}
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
  ./deploy/lab/scripts/lab-down.sh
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

cd "$repo_root"

if [ -f "$env_file" ]; then
  load_env
fi
check_docker_access

# shellcheck disable=SC2086
compose -f deploy/compose/docker-compose.yml --profile pki --profile gateway --profile ha --profile observability down $volume_flag

if [ -n "$volume_flag" ]; then
  printf 'HexShield lab stopped and volumes were deleted.\n'
else
  printf 'HexShield lab stopped. Volumes were preserved.\n'
fi
