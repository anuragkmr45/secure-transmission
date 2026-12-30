#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

exclude_path() {
  case "$1" in
    */.git/*|*/hexdns-console/*|*/.hexdns-airgap-bundles/*|*/.hexdns-airgap-work/*|*/.hexdns-backups/*|*/.hexdns-support/*)
      return 0
      ;;
    */deploy/onprem/.env|*/deploy/onprem/.local/*)
      return 0
      ;;
    */node_modules/*|*/dist/*|*/build/*|*/tmp/*)
      return 0
      ;;
  esac
  return 1
}

allowed_finding() {
  local file="$1" line="$2"
  case "${file#"$ROOT_DIR"/}" in
    services/manager-api/internal/observability/observability_test.go)
      return 0
      ;;
    deploy/onprem/scripts/configure-single-host-dev.sh)
      case "$line" in
        *'HEXDNS_MANAGER_DB_PASSWORD=$manager_db_password'\
        |*'HEXDNS_PDNS_DB_PASSWORD=$pdns_db_password'\
        |*'HEXDNS_POWERDNS_API_KEY=$powerdns_api_key')
          return 0
          ;;
      esac
      ;;
    scripts/dev/secret-scan.sh|scripts/airgap/scan-bundle-secrets.sh)
      return 0
      ;;
  esac
  case "$line" in
    *'HEXDNS_POWERDNS_API_KEY ?='*|*'HEXDNS_POWERDNS_API_KEY="$(HEXDNS_POWERDNS_API_KEY)"'*|*'HEXDNS_POWERDNS_API_KEY='*'<set from secret source>'*|*'HEXDNS_POWERDNS_API_KEY='*'<lab-only key from local secret source>'*|*'LAB_HA_POWERDNS_API_KEY='*'lab-api-key'*)
      return 0
      ;;
    *'API_KEY='*'placeholder'*|*'DB_PASSWORD='*'placeholder'*)
      return 0
      ;;
  esac
  return 1
}

findings=0
while IFS= read -r -d '' file; do
  if exclude_path "$file"; then
    continue
  fi
  case "$file" in
    *.png|*.jpg|*.jpeg|*.gif|*.webp|*.ico|*.woff|*.woff2|*.ttf|*.tar|*.tgz|*.gz|*.zip)
      continue
      ;;
  esac
  while IFS=: read -r line_no line; do
    lower="$(printf '%s' "$line" | tr '[:upper:]' '[:lower:]')"
    kind=""
    case "$lower" in
      *"-----begin private key-----"*|*"-----begin rsa private key-----"*|*"-----begin ec private key-----"*) kind="private-key" ;;
      *"authorization: bearer "*"."*"."*) kind="bearer-token" ;;
      *"hexdns_node_credential="*) kind="node-credential" ;;
      *"hexdns_enrollment_token="*) kind="enrollment-token" ;;
      *"hexdns_tsig_secret="*) kind="tsig-secret" ;;
      *"db_password="*) kind="db-password" ;;
      *"api_key="*) kind="api-key" ;;
    esac
    if [[ -n "$kind" ]]; then
      if allowed_finding "$file" "$line"; then
        continue
      fi
      printf 'SECRET_SCAN_FINDING %s:%s %s\n' "${file#"$ROOT_DIR"/}" "$line_no" "$kind"
      findings=$((findings + 1))
    fi
  done < <(grep -nE -- 'BEGIN (RSA |EC )?PRIVATE KEY|Authorization: Bearer [A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+|HEXDNS_(NODE_CREDENTIAL|ENROLLMENT_TOKEN|TSIG_SECRET)=|DB_PASSWORD=|API_KEY=' "$file" 2>/dev/null || true)
# Prune paths that `exclude_path` would reject before walking them. This keeps
# the scan fail-closed while avoiding Git objects, generated bundles, and
# dependency trees that can make a source-only scan appear hung.
done < <(
  find "$ROOT_DIR" \
    \( -type d \( \
      -name .git \
      -o -name hexdns-console \
      -o -name .hexdns-airgap-bundles \
      -o -name .hexdns-airgap-work \
      -o -name .hexdns-backups \
      -o -name .hexdns-support \
      -o -name node_modules \
      -o -name dist \
      -o -name build \
      -o -name tmp \
    \) \) -prune \
    -o -type f -print0
)

if [[ "$findings" -gt 0 ]]; then
  printf 'FAIL secret scan found %s high-confidence finding(s)\n' "$findings" >&2
  exit 1
fi

printf 'PASS secret scan found no high-confidence secrets\n'
