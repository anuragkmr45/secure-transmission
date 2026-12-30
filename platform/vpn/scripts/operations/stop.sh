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
RECOVERY_LOCK_ALLOWED=1
acquire_deployment_lock
discover_active_release_context
# Lock acquisition can finish reverting an interrupted activation after this
# script was resolved through the old `current` link. Always stop the canonical
# release discovered after recovery, rather than aborting with traffic running.
ROOT_DIR="$ACTIVE_RELEASE_ROOT"
COMPOSE_FILE="${ACTIVE_RELEASE_ROOT}/compose.yaml"
compose stop web api-a api-b
if [[ "$(database_mode)" == local ]]; then
  compose stop database
fi
info "Secure Transmission services stopped"
