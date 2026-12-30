#!/usr/bin/env bash

set -Eeuo pipefail
IFS=$'\n\t'

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=scripts/lib/common.sh
source "${SCRIPT_DIR}/../lib/common.sh"

while (($#)); do
  case "$1" in
    --env-file)
      ENV_FILE="$(resolve_path "${2:?--env-file requires a path}")"
      shift 2
      ;;
    -h|--help)
      echo "Usage: $0 [--env-file PATH]"
      exit 0
      ;;
    *) die "Unknown argument: $1" ;;
  esac
done

require_canonical_runtime_environment
acquire_deployment_lock
discover_active_release_context
[[ "$ACTIVE_RELEASE_ROOT" == "$ROOT_DIR" ]] \
  || die "Canonical release state does not match the immutable release invoked by systemd"
verify_runtime_release "$ROOT_DIR"
"${SCRIPT_DIR}/preflight.sh" --env-file "$ENV_FILE" --allow-port-in-use
start_local_database_if_configured
compose up -d --wait api-a api-b web
info "Current release started; migrations are intentionally not run at boot"
