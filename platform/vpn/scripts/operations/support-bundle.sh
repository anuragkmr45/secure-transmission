#!/usr/bin/env bash

set -Eeuo pipefail
IFS=$'\n\t'

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=scripts/lib/common.sh
source "${SCRIPT_DIR}/../lib/common.sh"

output_directory=""
since=24h

while (($#)); do
  case "$1" in
    --env-file)
      ENV_FILE="$(resolve_path "${2:?--env-file requires a path}")"
      shift 2
      ;;
    --output-directory)
      output_directory="$(resolve_path "${2:?--output-directory requires a path}")"
      shift 2
      ;;
    --since)
      since="${2:?--since requires a Docker duration such as 24h}"
      shift 2
      ;;
    -h|--help)
      echo "Usage: $0 [--env-file PATH] [--output-directory PATH] [--since 24h]"
      exit 0
      ;;
    *) die "Unknown argument: $1" ;;
  esac
done

[[ "$since" =~ ^[0-9]+[mhd]$ ]] || die "--since must be a duration such as 30m, 24h, or 7d"
refresh_runtime_paths
if [[ -z "$output_directory" ]]; then
  [[ "$STATE_DIR" = /* ]] || die "STATE_DIR must resolve to an absolute path"
  [[ "$STATE_DIR" != "$ROOT_DIR" && "$STATE_DIR" != "$ROOT_DIR"/* ]] \
    || die "STATE_DIR must be outside the immutable release tree"
  ensure_private_directory "$STATE_DIR"
  output_directory="${STATE_DIR%/}/support-bundles"
fi
require_command readlink
output_directory="$(readlink -m -- "$output_directory")"
[[ "$output_directory" != "$ROOT_DIR" && "$output_directory" != "$ROOT_DIR"/* ]] \
  || die "Support output must be persistent and outside the immutable release tree"

require_command age
require_command docker
require_command sed
require_command sha256sum
require_command tar

recipient="$(env_required SUPPORT_AGE_RECIPIENT)"
[[ "$recipient" == age1* || "$recipient" == age-plugin-* ]] \
  || die "SUPPORT_AGE_RECIPIENT is not a valid age recipient"
ensure_private_directory "$output_directory"

tmp_dir="$(mktemp -d "${output_directory}/.support.XXXXXX")"
cleanup() { rm -rf -- "$tmp_dir"; }
trap cleanup EXIT

capture() {
  local output="$1"
  shift
  {
    printf 'captured_at=%s\ncommand=' "$(timestamp)"
    printf '%q ' "$@"
    printf '\n\n'
    "$@"
  } >"${tmp_dir}/${output}" 2>&1 || printf '\ncommand_failed=true\n' >>"${tmp_dir}/${output}"
}

capture uname.txt uname -a
capture os-release.txt sh -c 'test -r /etc/os-release && grep -Ev "(PASSWORD|TOKEN|SECRET)" /etc/os-release || true'
capture docker-version.txt docker version
capture compose-version.txt docker compose version
capture compose-ps.txt compose ps --all
capture compose-images.txt compose images
capture disk.txt df -h
if command -v free >/dev/null 2>&1; then capture memory.txt free -m; fi
if command -v ss >/dev/null 2>&1; then capture listening-ports.txt ss -lnt; fi
if command -v timedatectl >/dev/null 2>&1; then capture time-sync.txt timedatectl status; fi

compose logs --no-color --timestamps --since "$since" database api-a api-b web 2>&1 \
  | sed -E \
      -e 's/(authorization: *(bearer|basic) +)[^ ]+/\1<redacted>/Ig' \
      -e 's/(cookie: *)[^ ]+/\1<redacted>/Ig' \
      -e 's/((password|secret|token|private_key)["=: ]+)[^ ,}]+/\1<redacted>/Ig' \
  >"${tmp_dir}/service-logs.redacted.txt" || true

redacted_environment >"${tmp_dir}/environment.redacted"
cp -- "$COMPOSE_FILE" "${tmp_dir}/compose.yaml"
cp -- "$ROOT_DIR/deploy/nginx/nginx.conf" "${tmp_dir}/nginx.conf"
cp -- "$ROOT_DIR/deploy/nginx/site.conf.template" "${tmp_dir}/nginx-site.conf.template"

cat >"${tmp_dir}/NOTICE.txt" <<'EOF'
This encrypted support bundle intentionally excludes secret files, TLS private
keys, signing private keys, database rows, and raw environment secrets. Logs and
site metadata can still contain sensitive internal identifiers. Share only via
the customer's approved incident channel and apply the configured retention.
EOF

(
  cd "$tmp_dir"
  find . -maxdepth 1 -type f ! -name MANIFEST.sha256 -print0 \
    | sort -z \
    | xargs -0 sha256sum >MANIFEST.sha256
)

plain_archive="${tmp_dir}/support.tar.gz"
tar -C "$tmp_dir" --exclude=support.tar.gz -czf "$plain_archive" .
stamp="$(date -u +'%Y%m%dT%H%M%SZ')"
output_file="${output_directory}/secure-transmission-support_${stamp}.tar.gz.age"
age --recipient "$recipient" --output "$output_file" "$plain_archive"
chmod 0600 "$output_file"
set_deployment_ownership "$output_file"
(
  cd "$output_directory"
  sha256sum "$(basename -- "$output_file")" >"$(basename -- "$output_file").sha256"
)
chmod 0600 "${output_file}.sha256"
set_deployment_ownership "${output_file}.sha256"
info "Encrypted support bundle created: $output_file"
