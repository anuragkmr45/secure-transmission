#!/usr/bin/env sh
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
lab_dir=$(CDPATH= cd -- "$script_dir/.." && pwd)
repo_root=$(CDPATH= cd -- "$lab_dir/../.." && pwd)
env_file=${HEXDNS_LAB_ENV_FILE:-$lab_dir/.env}
config_output=${HEXDNS_LAB_CONFIG_OUTPUT:-${TMPDIR:-/tmp}/hexdns-lab-lan-compose.$$.yml}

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
  ./deploy/lab/scripts/lab-lan-up.sh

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
  cp "$lab_dir/.env.example" "$env_file"
  printf 'Created %s from .env.example\n' "$env_file"
fi

load_env

lan_ip=${HEXDNS_LAN_IP:-172.22.128.114}
manager_port=${HEXDNS_MANAGER_EXPOSE_PORT:-18080}

if command -v ip >/dev/null 2>&1 && ! ip addr show | grep -qw "$lan_ip"; then
  printf 'WARNING: %s is not visible on this host from `ip addr show`.\n' "$lan_ip" >&2
  printf '         If this is not the HexDNS host IP, update HEXDNS_LAN_IP in %s.\n' "$env_file" >&2
fi

cd "$repo_root"
check_docker_access

compose \
  -f "$lab_dir/docker-compose.yml" \
  -f "$lab_dir/docker-compose.lan.yml" \
  --profile manager \
  config >"$config_output"

compose \
  -f "$lab_dir/docker-compose.yml" \
  -f "$lab_dir/docker-compose.lan.yml" \
  --profile manager \
  up -d

if command -v curl >/dev/null 2>&1; then
  printf 'Waiting for HexDNS Manager readiness at http://%s:%s/readyz\n' "$lan_ip" "$manager_port"
  i=0
  while [ "$i" -lt 60 ]; do
    if curl -fsS "http://$lan_ip:$manager_port/readyz" >/dev/null 2>&1; then
      printf 'HexDNS LAN lab is ready: http://%s:%s/readyz\n' "$lan_ip" "$manager_port"
      exit 0
    fi
    i=$((i + 1))
    sleep 2
  done
  printf 'ERROR: HexDNS Manager did not become ready at http://%s:%s/readyz\n' "$lan_ip" "$manager_port" >&2
  printf 'Run: %s/lab-lan-logs.sh\n' "$script_dir" >&2
  exit 1
fi

printf 'HexDNS LAN lab started. Check: http://%s:%s/readyz\n' "$lan_ip" "$manager_port"
