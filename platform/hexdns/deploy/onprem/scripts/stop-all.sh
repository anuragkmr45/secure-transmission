#!/usr/bin/env sh
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
onprem_dir=$(CDPATH= cd -- "$script_dir/.." && pwd)
env_file=${HEXDNS_ENV_FILE:-$onprem_dir/.env}

usage() {
  cat <<'USAGE'
Usage: stop-all.sh [options]

Stops the single-host on-prem/dev stack in reverse dependency order.

Options:
  --volumes       Also remove named Docker volumes. This deletes local data.
  -h, --help      Show this help.
USAGE
}

if [ ! -f "$env_file" ]; then
  echo "missing env file: $env_file" >&2
  echo "copy deploy/onprem/.env.example to deploy/onprem/.env and fill it first" >&2
  exit 1
fi

set -a
# shellcheck disable=SC1090
. "$env_file"
set +a
project_prefix=${HEXDNS_COMPOSE_PROJECT_PREFIX:-${COMPOSE_PROJECT_NAME:-hexdns}}

remove_volumes=false
while [ "$#" -gt 0 ]; do
  case "$1" in
    --volumes)
      remove_volumes=true
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
  shift
done

down_args="down"
if [ "$remove_volumes" = true ]; then
  down_args="$down_args --volumes"
fi

run_down() {
  compose_file=$1
  label=$2
  echo "stopping $label"
  # Intentionally split down_args into Docker Compose arguments.
  # shellcheck disable=SC2086
  docker compose --env-file "$env_file" -p "$(compose_project "$compose_file")" -f "$compose_file" $down_args
}

compose_project() {
  case "$1" in
    docker-compose.vm1-management.yml)
      printf '%s-vm1-management' "$project_prefix"
      ;;
    docker-compose.vm2-database.yml)
      printf '%s-vm2-database' "$project_prefix"
      ;;
    docker-compose.vm3-dns-data-plane.yml)
      printf '%s-vm3-dns-data-plane' "$project_prefix"
      ;;
    docker-compose.vm4-trust-ca.yml)
      printf '%s-vm4-trust-ca' "$project_prefix"
      ;;
    *)
      printf '%s' "$project_prefix"
      ;;
  esac
}

cd "$onprem_dir"

run_down docker-compose.vm4-trust-ca.yml "VM4 trust/CA containers"
run_down docker-compose.vm1-management.yml "VM1 management containers"
run_down docker-compose.vm3-dns-data-plane.yml "VM3 DNS data-plane containers"
run_down docker-compose.vm2-database.yml "VM2 database containers"

echo "HexDNS single-host stack stopped"
