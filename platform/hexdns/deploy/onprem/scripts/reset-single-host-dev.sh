#!/usr/bin/env sh
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
onprem_dir=$(CDPATH= cd -- "$script_dir/.." && pwd)
repo_dir=$(CDPATH= cd -- "$onprem_dir/../.." && pwd)
env_file=${HEXDNS_ENV_FILE:-$onprem_dir/.env}

usage() {
  cat <<'USAGE'
Usage: reset-single-host-dev.sh --confirm-delete-data [options]

Permanently removes the HexDNS single-host development containers, networks,
database volumes, generated TLS files, and frontend hot-reload configuration.

Required:
  --confirm-delete-data  Acknowledge that HexDNS database data will be deleted.

Options:
  --remove-config        Also remove deploy/onprem/.env.
  --remove-images        Also remove the configured local Manager and Console images.
  -h, --help             Show this help.

This script does not modify /etc, router settings, browser settings, source
files, dependency caches, or Docker resources owned by other projects.
USAGE
}

confirmed=false
remove_config=false
remove_images=false

while [ "$#" -gt 0 ]; do
  case "$1" in
    --confirm-delete-data)
      confirmed=true
      ;;
    --remove-config)
      remove_config=true
      ;;
    --remove-images)
      remove_images=true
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

if [ "$confirmed" != true ]; then
  echo "refusing to delete data without --confirm-delete-data" >&2
  usage >&2
  exit 2
fi

if command -v lsof >/dev/null 2>&1 && lsof -tiTCP:5173 -sTCP:LISTEN >/dev/null 2>&1; then
  echo "port 5173 is still in use; stop the Vite terminal with Ctrl+C before resetting" >&2
  exit 1
fi

if [ ! -f "$env_file" ]; then
  echo "missing env file: $env_file" >&2
  echo "the existing .env is required to identify this HexDNS Compose project safely" >&2
  exit 1
fi

set -a
# shellcheck disable=SC1090
. "$env_file"
set +a

if [ "$remove_images" = true ]; then
  version=$(python3 "$repo_dir/scripts/release/product_version.py")
  manager_image=${HEXDNS_MANAGER_IMAGE:-hexdns/manager-api:$version}
  console_image=${HEXDNS_CONSOLE_IMAGE:-hexdns/console:$version}
fi

"$script_dir/stop-all.sh" --volumes

rm -rf "$onprem_dir/.local"
rm -f "$repo_dir/hexdns-console/.env.local"

if [ "$remove_images" = true ]; then
  docker image rm "$manager_image" "$console_image" >/dev/null 2>&1 || true
  echo "removed configured HexDNS application images"
fi

if [ "$remove_config" = true ]; then
  rm -f "$env_file"
  echo "removed local on-prem configuration"
fi

echo "HexDNS single-host development state removed"
echo "system resolver, /etc/hosts, browser, and router settings were not changed"
