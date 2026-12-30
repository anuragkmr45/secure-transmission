#!/usr/bin/env sh
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
onprem_dir=$(CDPATH= cd -- "$script_dir/.." && pwd)
repo_dir=$(CDPATH= cd -- "$onprem_dir/../.." && pwd)
env_file=${HEXDNS_ENV_FILE:-$onprem_dir/.env}

usage() {
  cat <<'USAGE'
Usage: build-dev-images.sh [options]

Builds local HexDNS images used by the single-host on-prem/dev compose stack.

Options:
  --force      Rebuild even when the image tags already exist locally.
  -h, --help   Show this help.
USAGE
}

if [ ! -f "$env_file" ]; then
  echo "missing env file: $env_file" >&2
  exit 1
fi

force=false
while [ "$#" -gt 0 ]; do
  case "$1" in
    --force)
      force=true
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

set -a
# shellcheck disable=SC1090
. "$env_file"
set +a

version=$(python3 "$repo_dir/scripts/release/product_version.py")
manager_image=${HEXDNS_MANAGER_IMAGE:-hexdns/manager-api:$version}
console_image=${HEXDNS_CONSOLE_IMAGE:-hexdns/console:$version}
agent_image=${HEXDNS_AGENT_IMAGE:-hexdns/agent:$version}
zone_writer_image=${HEXDNS_ZONE_WRITER_IMAGE:-hexdns/zone-writer:$version}
unbound_broker_image=${HEXDNS_UNBOUND_BROKER_IMAGE:-hexdns/unbound-broker:$version}
manager_fqdn=${HEXDNS_MANAGER_FQDN:-hexdns-manager.lan.internal}
manager_port=${HEXDNS_MANAGER_PORT:-8443}

build_if_missing() {
  image=$1
  dockerfile=$2
  shift 2
  if [ "$force" = false ] && docker image inspect "$image" >/dev/null 2>&1; then
    echo "image already present: $image"
    return
  fi
  echo "building image: $image"
  docker build -f "$dockerfile" -t "$image" "$@" "$repo_dir"
}

build_if_missing "$manager_image" "$onprem_dir/images/manager-api.Dockerfile" \
  --build-arg VERSION="$version"

build_if_missing "$console_image" "$onprem_dir/images/console.Dockerfile" \
  --build-arg VERSION="$version" \
  --build-arg VITE_HEXDNS_API_MODE=api \
  --build-arg VITE_HEXDNS_USE_MOCKS=false \
  --build-arg VITE_HEXDNS_API_BASE_URL=/ \
  --build-arg VITE_HEXDNS_API_TIMEOUT_MS="${VITE_HEXDNS_API_TIMEOUT_MS:-15000}" \
  --build-arg VITE_HEXDNS_APP_VERSION="$version" \
  --build-arg VITE_HEXDNS_ENVIRONMENT="${VITE_HEXDNS_ENVIRONMENT:-onprem-dev}"

build_if_missing "$agent_image" "$repo_dir/services/agent/Dockerfile" \
  --build-arg VERSION="${version}"

build_if_missing "$zone_writer_image" "$repo_dir/services/agent/Dockerfile.writer" \
  --build-arg VERSION="${version}"

build_if_missing "$unbound_broker_image" "$repo_dir/services/agent/Dockerfile.broker" \
  --build-arg VERSION="${version}"
