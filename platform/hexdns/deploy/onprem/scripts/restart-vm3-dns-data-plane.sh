#!/usr/bin/env sh
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
onprem_dir=$(CDPATH= cd -- "$script_dir/.." && pwd)
env_file=${HEXDNS_ENV_FILE:-$onprem_dir/.env}

usage() {
  cat <<'USAGE'
Usage: restart-vm3-dns-data-plane.sh [options]

Restarts VM3 DNS Data Plane containers only:
  - pdns-auth
  - unbound
  - dnsdist
  - optional agent / zone-writer / resolver-cache-broker profile services

Docker volumes are preserved.

Options:
  --profile agent       Include the Agent profile.
  --profile zone-writer Include the zone-writer profile.
  --skip-build          Do not rebuild Agent/writer/broker images; useful for env-only changes.
  --no-force-build      Build only missing images instead of rebuilding existing tags.
  -h, --help            Show this help.
USAGE
}

build_images=true
force_build=true
profile_args=""

while [ "$#" -gt 0 ]; do
  case "$1" in
    --profile)
      if [ "$#" -lt 2 ]; then
        echo "--profile requires a value" >&2
        usage >&2
        exit 2
      fi
      case "$2" in
        agent|zone-writer)
          profile_args="$profile_args --profile $2"
          ;;
        *)
          echo "unsupported VM3 profile: $2" >&2
          usage >&2
          exit 2
          ;;
      esac
      shift
      ;;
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

echo "stopping VM3 DNS data-plane containers; Docker volumes will be preserved"
# Intentionally split profile_args into Docker Compose arguments.
# shellcheck disable=SC2086
docker compose --env-file "$env_file" -p "$project_prefix-vm3-dns-data-plane" -f docker-compose.vm3-dns-data-plane.yml $profile_args down

if [ "$build_images" = true ]; then
  if [ "$force_build" = true ]; then
    echo "rebuilding local HexDNS dev images for VM3 source changes"
    "$script_dir/build-dev-images.sh" --force
  else
    echo "building missing local HexDNS dev images"
    "$script_dir/build-dev-images.sh"
  fi
else
  echo "skipping image rebuild"
fi

echo "starting VM3 DNS data-plane containers"
# Intentionally split profile_args into Docker Compose arguments.
# shellcheck disable=SC2086
docker compose --env-file "$env_file" -p "$project_prefix-vm3-dns-data-plane" -f docker-compose.vm3-dns-data-plane.yml $profile_args up -d

echo "VM3 DNS data-plane restart complete"
