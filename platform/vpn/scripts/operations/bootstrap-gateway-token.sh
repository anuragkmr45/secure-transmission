#!/usr/bin/env bash

set -Eeuo pipefail
IFS=$'\n\t'

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=scripts/lib/common.sh
source "${SCRIPT_DIR}/../lib/common.sh"

token_name=""
expires_days=""
gateway_id=""
gateway_certificate_thumbprint=""

while (($#)); do
  case "$1" in
    --env-file)
      ENV_FILE="$(resolve_path "${2:?--env-file requires a path}")"
      shift 2
      ;;
    --name)
      token_name="${2:?--name requires a value}"
      shift 2
      ;;
    --expires-in-days)
      expires_days="${2:?--expires-in-days requires a value}"
      shift 2
      ;;
    --gateway-id)
      gateway_id="${2:?--gateway-id requires a value}"
      shift 2
      ;;
    --certificate-thumbprint-sha256)
      gateway_certificate_thumbprint="${2:?--certificate-thumbprint-sha256 requires a value}"
      shift 2
      ;;
    -h|--help)
      cat <<'EOF'
Usage: scripts/operations/bootstrap-gateway-token.sh --name NAME --expires-in-days DAYS [--gateway-id ID --certificate-thumbprint-sha256 HEX] [--env-file PATH]

Without --gateway-id, creates the legacy policy:decide integration token. With
--gateway-id, creates a credential bound to exactly that gateway with the
tunnel redeem/heartbeat/events/policy/terminate permissions and the
commissioned gateway mTLS certificate SHA-256 thumbprint. The token is printed
once. Run with umask 077 and redirect stdout directly into the gateway's
protected secret store. Reusing a name fails. Lifetime is 1-365 days.
EOF
      exit 0
      ;;
    *) die "Unknown argument: $1" ;;
  esac
done

[[ "$token_name" =~ ^[A-Za-z0-9][A-Za-z0-9._:-]{2,127}$ ]] || die "A safe token --name is required"
[[ "$expires_days" =~ ^[0-9]+$ ]] && ((expires_days >= 1 && expires_days <= 365)) \
  || die "--expires-in-days must be from 1 through 365"
[[ -z "$gateway_id" || "$gateway_id" =~ ^[A-Za-z0-9][A-Za-z0-9._:-]{2,99}$ ]] \
  || die "--gateway-id is invalid"
if [[ -n "$gateway_id" ]]; then
  [[ "$gateway_certificate_thumbprint" =~ ^[A-Fa-f0-9:]{64,95}$ ]] \
    || die "--certificate-thumbprint-sha256 is required and invalid"
elif [[ -n "$gateway_certificate_thumbprint" ]]; then
  die "--certificate-thumbprint-sha256 is valid only with --gateway-id"
fi

require_command jq
require_canonical_runtime_environment
acquire_deployment_lock
discover_active_release_context
[[ "$ACTIVE_RELEASE_ROOT" == "$ROOT_DIR" ]] \
  || die "Gateway token bootstrap must run from the active canonical release"
verify_runtime_release "$ROOT_DIR"
start_local_database_if_configured
gateway_args=(gateway-token --name "$token_name" --expires-in-days "$expires_days")
[[ -z "$gateway_id" ]] || gateway_args+=(
  --gateway-id "$gateway_id"
  --certificate-thumbprint-sha256 "$gateway_certificate_thumbprint"
)
gateway_record="$(compose_operations run --rm -T migrate \
  node dist/cli/bootstrap.js "${gateway_args[@]}")"
gateway_token="$(jq -er '.token | strings' <<<"$gateway_record")" \
  || die "Gateway bootstrap did not return a valid token record"
printf '%s\n' "$gateway_token"
unset gateway_token gateway_record
