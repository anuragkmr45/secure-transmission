#!/usr/bin/env bash

set -Eeuo pipefail
IFS=$'\n\t'

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=scripts/lib/common.sh
source "${SCRIPT_DIR}/../lib/common.sh"

connect_address=""
check_metrics=false
metrics_token_file_setting=""
recovery_token_file_setting=""

while (($#)); do
  case "$1" in
    --env-file)
      ENV_FILE="$(resolve_path "${2:?--env-file requires a path}")"
      shift 2
      ;;
    --connect-address)
      connect_address="${2:?--connect-address requires an IP or hostname}"
      shift 2
      ;;
    --check-metrics)
      check_metrics=true
      shift
      ;;
    --metrics-token-file)
      metrics_token_file_setting="${2:?--metrics-token-file requires a path}"
      check_metrics=true
      shift 2
      ;;
    --recovery-validation-token-file)
      recovery_token_file_setting="${2:?--recovery-validation-token-file requires a path}"
      shift 2
      ;;
    -h|--help)
      echo "Usage: $0 [--env-file PATH] [--connect-address IP] [--check-metrics] [--metrics-token-file PATH] [--recovery-validation-token-file PATH]"
      exit 0
      ;;
    *) die "Unknown argument: $1" ;;
  esac
done

require_command curl
require_command grep
require_command openssl

fqdn="$(env_required PUBLIC_FQDN)"
port="$(env_required HTTPS_PORT)"
tls_ca="$(resolve_path "$(env_required TLS_CA_FILE)")"
[[ -f "$tls_ca" ]] || die "TLS CA bundle not found: $tls_ca"

if [[ -z "$connect_address" ]]; then
  connect_address="$(env_required HTTPS_BIND_ADDRESS)"
  case "$connect_address" in
    0.0.0.0|'::') connect_address=127.0.0.1 ;;
  esac
fi

base_url="https://${fqdn}"
[[ "$port" == 443 ]] || base_url="${base_url}:${port}"
resolve_rule="${fqdn}:${port}:${connect_address}"
curl_common=(
  --silent --show-error --fail
  --connect-timeout 5 --max-time 20
  --cacert "$tls_ca"
  --resolve "$resolve_rule"
)
curl_status_common=(
  --silent --show-error
  --connect-timeout 5 --max-time 20
  --cacert "$tls_ca"
  --resolve "$resolve_rule"
)
if [[ -n "$recovery_token_file_setting" ]]; then
  recovery_token_file="$(resolve_path "$recovery_token_file_setting")"
  [[ -f "$recovery_token_file" && ! -L "$recovery_token_file" ]] \
    || die "Recovery validation token file is missing or a symlink"
  recovery_token_mode="$(stat -c '%a' "$recovery_token_file")"
  (( (8#$recovery_token_mode & 8#077) == 0 )) \
    || die "Recovery validation token file must have mode 0600 or stricter"
  recovery_token="$(tr -d '\r\n' <"$recovery_token_file")"
  [[ "$recovery_token" =~ ^[a-f0-9]{64}$ ]] || die "Recovery validation token is malformed"
  curl_common+=(--header "X-Recovery-Validation-Token: ${recovery_token}")
  curl_status_common+=(--header "X-Recovery-Validation-Token: ${recovery_token}")
fi

check_url() {
  local path="$1" label="$2"
  curl "${curl_common[@]}" -o /dev/null "${base_url}${path}" \
    || die "Smoke check failed: $label ($path)"
  info "Passed: $label"
}

check_url / "web portal"
check_url /api/v1/health/live "API liveness"
check_url /api/v1/health/ready "API readiness"
if [[ "$check_metrics" == true ]]; then
  if [[ -z "$metrics_token_file_setting" ]]; then
    metrics_token_file_setting="$(env_get METRICS_TOKEN_FILE || true)"
  fi
  [[ -n "$metrics_token_file_setting" ]] \
    || die "Metrics smoke requires --metrics-token-file or METRICS_TOKEN_FILE with only metrics:read permission"
  metrics_token_file="$(resolve_path "$metrics_token_file_setting")"
  [[ -f "$metrics_token_file" && ! -L "$metrics_token_file" ]] \
    || die "Metrics token file is missing or a symlink"
  metrics_token_mode="$(stat -c '%a' "$metrics_token_file")"
  (( (8#$metrics_token_mode & 8#077) == 0 )) || die "Metrics token file must have mode 0600 or stricter"
  metrics_token="$(tr -d '\r\n' <"$metrics_token_file")"
  [[ ${#metrics_token} -ge 32 ]] || die "Metrics token is malformed"
  curl "${curl_common[@]}" \
    -H "Authorization: Bearer ${metrics_token}" \
    -o /dev/null "${base_url}/api/v1/metrics" \
    || die "Smoke check failed: authenticated metrics endpoint"
  unset metrics_token
  info "Passed: authenticated metrics endpoint"
fi

unauthenticated_status="$(curl "${curl_status_common[@]}" \
  -o /dev/null -w '%{http_code}' "${base_url}/api/v1/applications")"
[[ "$unauthenticated_status" == 401 || "$unauthenticated_status" == 403 ]] \
  || die "Unauthenticated registry request was not denied (HTTP $unauthenticated_status)"
info "Passed: unauthenticated registry access denied"

smoke_gateway_token_setting="$(env_get SMOKE_GATEWAY_TOKEN_FILE || true)"
if [[ -n "$smoke_gateway_token_setting" ]]; then
  smoke_gateway_token_file="$(resolve_path "$smoke_gateway_token_setting")"
  [[ -f "$smoke_gateway_token_file" && ! -L "$smoke_gateway_token_file" ]] \
    || die "SMOKE_GATEWAY_TOKEN_FILE is missing or a symlink"
  token_mode="$(stat -c '%a' "$smoke_gateway_token_file")"
  (( (8#$token_mode & 8#077) == 0 )) || die "Gateway smoke token must have mode 0600 or stricter"
  gateway_token="$(tr -d '\r\n' <"$smoke_gateway_token_file")"
  policy_body='{"identity_id":"00000000-0000-4000-8000-000000000001","device_id":"00000000-0000-4000-8000-000000000002","application_fqdn":"absent.invalid","source_zone":"deployment-smoke","posture_state":"compliant","certificate_serial":"00","mfa":true,"tunnel_id":"deployment-smoke"}'
  policy_response="$(curl "${curl_common[@]}" \
    -H "Authorization: Bearer ${gateway_token}" \
    -H 'Content-Type: application/json' \
    --data "$policy_body" \
    "${base_url}/api/v1/policy/decide")"
  unset gateway_token
  grep -Eq '"decision"[[:space:]]*:[[:space:]]*"deny"' <<<"$policy_response" \
    || die "Unknown identity/device/application policy case did not default-deny"
  info "Passed: narrow gateway token received default-deny; API commits its audit event before this response"
else
  warn "Gateway policy/audit smoke skipped because SMOKE_GATEWAY_TOKEN_FILE is not commissioned"
fi

tmp_dir="$(mktemp -d)"
trap 'rm -rf -- "$tmp_dir"' EXIT
curl "${curl_common[@]}" -D "${tmp_dir}/headers" -o /dev/null "${base_url}/index.html"

for required_header in \
  '^strict-transport-security:' \
  '^content-security-policy:' \
  '^referrer-policy:' \
  '^permissions-policy:' \
  '^x-content-type-options:' \
  '^x-frame-options:'; do
  grep -Eiq "$required_header" "${tmp_dir}/headers" \
    || die "Required response security header missing: ${required_header#^}"
done
grep -Eiq '^cache-control:.*no-store' "${tmp_dir}/headers" \
  || die "index.html must be served with Cache-Control: no-store"
info "Passed: browser security and cache headers"

unknown_host="invalid-host.example.invalid"
unknown_url="https://${unknown_host}"
[[ "$port" == 443 ]] || unknown_url="${unknown_url}:${port}"
if curl --silent --insecure --connect-timeout 5 --max-time 10 \
  --resolve "${unknown_host}:${port}:${connect_address}" \
  -o /dev/null "$unknown_url"; then
  die "NGINX accepted an uncommissioned Host/SNI value"
fi
info "Passed: uncommissioned Host/SNI rejected"

if [[ "$(env_get ALLOW_TLS12 || printf false)" != true ]]; then
  if printf '' | openssl s_client -connect "${connect_address}:${port}" -servername "$fqdn" -tls1_2 2>&1 \
      | grep -Eq 'Protocol *: *TLSv1\.2|Protocol version: TLSv1\.2'; then
    die "TLS 1.2 handshake succeeded without an approved compatibility exception"
  fi
  info "Passed: TLS 1.2 disabled"
fi

info "All smoke checks passed for ${base_url} via ${connect_address}"
unset recovery_token 2>/dev/null || true
