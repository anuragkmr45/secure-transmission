#!/usr/bin/env sh
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../../.." && pwd)
env_file=${HEXSHIELD_LAB_ENV_FILE:-$repo_root/.env}
config_output=${HEXSHIELD_LAB_CONFIG_OUTPUT:-${TMPDIR:-/tmp}/hexshield-lab-compose.$$.yml}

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
  ./deploy/lab/scripts/lab-up.sh

If the docker group does not exist, create it first:
  sudo groupadd docker
  sudo usermod -aG docker $(id -un)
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
  cp "$repo_root/.env.example" "$env_file"
  printf 'Created %s from .env.example\n' "$env_file"
fi

load_env

cd "$repo_root"
check_docker_access

compose -f deploy/compose/docker-compose.yml config >"$config_output"
compose -f deploy/compose/docker-compose.yml up -d hexshield-db
compose -f deploy/compose/docker-compose.yml up -d hexshield-api hexshield-worker

api_port=${HEXSHIELD_COMPOSE_API_PORT:-18080}

if command -v curl >/dev/null 2>&1; then
  printf 'Waiting for HexShield API readiness at http://127.0.0.1:%s/readyz\n' "$api_port"
  i=0
  while [ "$i" -lt 60 ]; do
    if curl -fsS "http://127.0.0.1:$api_port/readyz" >/dev/null 2>&1; then
      printf 'HexShield lab is ready: http://127.0.0.1:%s/dashboard\n' "$api_port"
      exit 0
    fi
    i=$((i + 1))
    sleep 2
  done
  printf 'ERROR: HexShield API did not become ready at http://127.0.0.1:%s/readyz\n' "$api_port" >&2
  printf 'Run: %s/lab-logs.sh\n' "$script_dir" >&2
  exit 1
fi

printf 'HexShield lab is ready: http://127.0.0.1:%s/dashboard\n' "$api_port"
