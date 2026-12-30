#!/usr/bin/env sh
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
onprem_dir=$(CDPATH= cd -- "$script_dir/.." && pwd)
env_file=${HEXDNS_ENV_FILE:-$onprem_dir/.env}

usage() {
  cat <<'USAGE'
Usage: restart-vm1-management.sh [options]

Restarts VM1 Management containers only:
  - manager-migrate
  - manager-api
  - admin-console

Docker volumes are preserved.

Options:
  --skip-build      Do not rebuild Manager/Console images; useful for env-only changes.
  --no-force-build  Build only missing images instead of rebuilding existing tags.
  -h, --help        Show this help.
USAGE
}

build_images=true
force_build=true

while [ "$#" -gt 0 ]; do
  case "$1" in
    --skip-build)
      build_images=false
      ;;
    --no-force-build)
      force_build=false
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

echo "stopping VM1 management containers; Docker volumes will be preserved"
docker compose --env-file "$env_file" -p "$project_prefix-vm1-management" -f docker-compose.vm1-management.yml down

if [ "$build_images" = true ]; then
  if [ "$force_build" = true ]; then
    echo "rebuilding local HexDNS dev images for VM1 source changes"
    "$script_dir/build-dev-images.sh" --force
  else
    echo "building missing local HexDNS dev images"
    "$script_dir/build-dev-images.sh"
  fi
else
  echo "skipping image rebuild"
fi

echo "starting VM1 management containers"
docker compose --env-file "$env_file" -p "$project_prefix-vm1-management" -f docker-compose.vm1-management.yml up -d manager-migrate
docker compose --env-file "$env_file" -p "$project_prefix-vm1-management" -f docker-compose.vm1-management.yml up -d manager-api admin-console

echo "VM1 management restart complete"
