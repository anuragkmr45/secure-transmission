#!/usr/bin/env sh
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
onprem_dir=$(CDPATH= cd -- "$script_dir/.." && pwd)
env_file=${HEXDNS_ENV_FILE:-$onprem_dir/.env}

usage() {
  cat <<'USAGE'
Usage: restart-all.sh [options] [zone]

Restarts the single-host four-VM on-prem/dev stack after code or env changes.
Docker volumes are preserved.

Default behavior:
  1. Stop VM4, VM1, VM3, and VM2 containers without deleting volumes.
  2. Rebuild local HexDNS dev images with --force so source-code changes apply.
  3. Start VM2, VM3, VM1, optional zone registration, and VM4.
  4. Run health-check.sh.

Options:
  --skip-build     Do not rebuild images; useful for env-only changes.
  --no-force-build Build only missing images instead of rebuilding existing tags.
  --skip-register Do not call register-domain.sh after Manager startup.
  --skip-trust    Do not start VM4 trust/CA containers.
  --skip-health   Do not run health-check.sh at the end.
  -h, --help      Show this help.

The optional zone argument is forwarded to start-all.sh.
USAGE
}

build_images=true
force_build=true
start_args=""
zone_arg=""

while [ "$#" -gt 0 ]; do
  case "$1" in
    --skip-build)
      build_images=false
      ;;
    --no-force-build)
      force_build=false
      ;;
    --skip-register|--skip-trust|--skip-health)
      start_args="$start_args $1"
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    --*)
      echo "unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
    *)
      if [ -n "$zone_arg" ]; then
        echo "only one zone argument is supported" >&2
        usage >&2
        exit 2
      fi
      zone_arg=$1
      ;;
  esac
  shift
done

if [ ! -f "$env_file" ]; then
  echo "missing env file: $env_file" >&2
  echo "copy deploy/onprem/.env.example to deploy/onprem/.env and fill it first" >&2
  exit 1
fi

echo "stopping four-VM on-prem/dev stack; Docker volumes will be preserved"
"$script_dir/stop-all.sh"

if [ "$build_images" = true ]; then
  if [ "$force_build" = true ]; then
    echo "rebuilding local HexDNS dev images from current source"
    "$script_dir/build-dev-images.sh" --force
  else
    echo "building missing local HexDNS dev images"
    "$script_dir/build-dev-images.sh"
  fi
else
  echo "skipping image rebuild"
fi

echo "starting four-VM on-prem/dev stack"
if [ -n "$zone_arg" ]; then
  # Intentionally split start_args into script arguments.
  # shellcheck disable=SC2086
  HEXDNS_AUTO_BUILD_DEV_IMAGES=false "$script_dir/start-all.sh" $start_args "$zone_arg"
else
  # Intentionally split start_args into script arguments.
  # shellcheck disable=SC2086
  HEXDNS_AUTO_BUILD_DEV_IMAGES=false "$script_dir/start-all.sh" $start_args
fi

echo "HexDNS four-VM on-prem/dev restart complete"
