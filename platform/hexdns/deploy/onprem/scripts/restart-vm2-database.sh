#!/usr/bin/env sh
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
onprem_dir=$(CDPATH= cd -- "$script_dir/.." && pwd)
env_file=${HEXDNS_ENV_FILE:-$onprem_dir/.env}

usage() {
  cat <<'USAGE'
Usage: restart-vm2-database.sh

Restarts VM2 Database containers only:
  - manager-db
  - pdns-db

Docker volumes are preserved. This script never removes database volumes.

Options:
  -h, --help  Show this help.
USAGE
}

while [ "$#" -gt 0 ]; do
  case "$1" in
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
done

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

cd "$onprem_dir"

echo "stopping VM2 database containers; Docker volumes will be preserved"
docker compose --env-file "$env_file" -p "$project_prefix-vm2-database" -f docker-compose.vm2-database.yml down

echo "starting VM2 database containers"
docker compose --env-file "$env_file" -p "$project_prefix-vm2-database" -f docker-compose.vm2-database.yml up -d

echo "VM2 database restart complete"
