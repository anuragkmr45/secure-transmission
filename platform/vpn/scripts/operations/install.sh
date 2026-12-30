#!/usr/bin/env bash

set -Eeuo pipefail
IFS=$'\n\t'

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=scripts/lib/common.sh
source "${SCRIPT_DIR}/../lib/common.sh"

image_archive="${ROOT_DIR}/deploy/release/images.tar"
verified_marker=""
connect_address=""
trusted_public=""

while (($#)); do
  case "$1" in
    --env-file)
      ENV_FILE="$(resolve_path "${2:?--env-file requires a path}")"
      shift 2
      ;;
    --image-archive)
      image_archive="$(resolve_path "${2:?--image-archive requires a path}")"
      shift 2
      ;;
    --verified-marker)
      verified_marker="$(resolve_path "${2:?--verified-marker requires a path}")"
      shift 2
      ;;
    --trusted-public-key)
      trusted_public="$(resolve_path "${2:?--trusted-public-key requires a path}")"
      shift 2
      ;;
    --connect-address)
      connect_address="${2:?--connect-address requires a value}"
      shift 2
      ;;
    -h|--help)
      cat <<'EOF'
Usage: scripts/operations/install.sh [options]
  --env-file PATH
  --image-archive PATH
  --verified-marker PATH
  --trusted-public-key PATH
  --connect-address IP

Installation verifies the signed bundle itself and refuses unbound runtime images.
EOF
      exit 0
      ;;
    *) die "Unknown argument: $1" ;;
  esac
done

require_command docker
[[ -f "$image_archive" ]] || die "Offline image archive not found: $image_archive"
prepare_target_deployment_context
acquire_deployment_lock
[[ -n "$verified_marker" ]] || verified_marker="$(release_verification_marker)"

if [[ -z "$trusted_public" ]]; then
  trusted_public="$(resolve_path "$(env_required RELEASE_TRUSTED_PUBLIC_KEY_FILE)")"
fi
"${SCRIPT_DIR}/verify-release.sh" \
  --bundle-root "$ROOT_DIR" \
  --trusted-public-key "$trusted_public" \
  --marker "$verified_marker"

marker_version="$(awk -F= '$1=="version" {print $2}' "$verified_marker")"
[[ "$marker_version" == "$(release_version)" ]] \
  || die "Commissioned RELEASE_VERSION does not match the cryptographically verified bundle"
marker_images_hash="$(awk -F= '$1=="images_sha256" {print $2}' "$verified_marker")"
[[ "$marker_images_hash" == "$(sha256sum "$image_archive" | awk '{print $1}')" ]] \
  || die "Verification marker is not bound to this exact image archive"

info "Loading verified offline runtime images"
docker load --input "$image_archive"

deploy_args=(
  --env-file "$ENV_FILE"
  --verified-marker "$verified_marker"
  --trusted-public-key "$trusted_public"
  --lock-held
)
[[ -z "$connect_address" ]] || deploy_args+=(--connect-address "$connect_address")
DEPLOYMENT_LOCK_HELD=1 "${SCRIPT_DIR}/deploy.sh" "${deploy_args[@]}"
