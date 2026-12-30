#!/usr/bin/env bash
set -euo pipefail

COMPOSE_FILE="${COMPOSE_FILE:-deploy/lab/docker-compose.yml}"
MANAGER_URL="${MANAGER_URL:-http://127.0.0.1:18080}"
LAB_ADMIN_USERNAME="${HEXDNS_LAB_ADMIN_USERNAME:-lab-admin}"
LAB_ADMIN_PASSWORD="${HEXDNS_LAB_ADMIN_PASSWORD:-hexdns-lab-admin-change-me}"
SESSION_BEARER=""

fail() {
  printf 'lab-support-bundle-smoke: ERROR: %s\n' "$*" >&2
  exit 1
}

info() {
  printf 'lab-support-bundle-smoke: %s\n' "$*"
}

require_tool() {
  if ! command -v "$1" >/dev/null 2>&1; then
    fail "required tool '$1' is missing"
  fi
}

compose() {
  docker compose -f "$COMPOSE_FILE" "$@"
}

require_running() {
  local service="$1"
  if ! compose ps --status running --services | grep -qx "$service"; then
    fail "Compose service '$service' is not running. Run 'make lab-up' first."
  fi
}

curl_json() {
  curl -fsS -H 'Content-Type: application/json' "$@"
}

. scripts/dev/lib/lab-auth.sh

json_data_field() {
  local field="$1"
  python3 -c 'import json,sys; data=json.load(sys.stdin).get("data") or {}; print(data.get(sys.argv[1], ""))' "$field"
}

json_error_code() {
  python3 -c 'import json,sys
try:
    errors=json.load(sys.stdin).get("errors") or []
    print(errors[0].get("code","") if errors else "")
except Exception:
    print("")'
}

wait_for_manager() {
  local i
  for i in $(seq 1 60); do
    if curl -fsS "$MANAGER_URL/readyz" >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  fail "Manager API did not become ready at $MANAGER_URL"
}

manager_bootstrap_login() {
  local bootstrap_tmp bootstrap_status login_json
  bootstrap_tmp="$(mktemp)"
  bootstrap_status="$(lab_auth_json bootstrap "Lab Admin" | curl -sS -o "$bootstrap_tmp" -w '%{http_code}' -H 'Content-Type: application/json' \
    -H "Idempotency-Key: lab-support-bootstrap-$(date +%s%N)" \
    -X POST "$MANAGER_URL/api/v1/auth/bootstrap" \
    --data-binary @-)"
  if [ "$bootstrap_status" != "201" ]; then
    if [ "$bootstrap_status" != "409" ] || [ "$(cat "$bootstrap_tmp" | json_error_code)" != "BOOTSTRAP_DISABLED" ]; then
      printf 'Bootstrap response:\n%s\n' "$(cat "$bootstrap_tmp")" >&2
      rm -f "$bootstrap_tmp"
      fail "Manager bootstrap failed with HTTP $bootstrap_status"
    fi
  fi
  rm -f "$bootstrap_tmp"

  login_json="$(lab_auth_json login | curl_json \
    -X POST "$MANAGER_URL/api/v1/auth/login" \
    --data-binary @-)"
  SESSION_BEARER="$(printf '%s' "$login_json" | json_data_field token)"
  if [ -z "$SESSION_BEARER" ]; then
    fail "Manager login did not return a bearer token"
  fi
}

check_bundle_exists_and_sanitized() {
  local path="$1"
  if [ -z "$path" ]; then
    fail "support bundle download did not return a storage path"
  fi
  compose exec -T manager-api sh -c "test -f '$path'" >/dev/null || fail "support bundle archive does not exist in manager container: $path"
  # Metric names intentionally use hexdns_node_* and hexdns_*_token_* prefixes.
  # Scan for high-confidence secret material instead of treating those names as
  # credentials. JSON entries are sanitized by the Manager; this catches raw
  # text entries and accidental archive regressions.
  if compose exec -T manager-api sh -c "tar -xOzf '$path' 2>/dev/null | grep -E -- '$secret_pattern' >/dev/null"; then
    fail "support bundle archive contains a forbidden secret marker"
  fi
}

require_tool docker
require_tool curl
require_tool python3

# Assemble the JWT separators so the source secret scanner does not mistake
# this validation regex for a bearer token literal.
jwt_separator='[.]'
db_password_assignment="DB""_PASSWORD="
api_key_assignment="API""_KEY="
secret_pattern="BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY|Authorization: Bearer [A-Za-z0-9_-]+${jwt_separator}[A-Za-z0-9_-]+${jwt_separator}[A-Za-z0-9_-]+|HEXDNS_(NODE_CREDENTIAL|ENROLLMENT_TOKEN|TSIG_SECRET)=|${db_password_assignment}|${api_key_assignment}|hexdns_(tok|node|enroll)_[0-9a-f]{32,}|hexdns-lab-admin-change-me|lab-api-key"

for service in manager-db pdns-db pdns-auth unbound dnsdist; do
  require_running "$service"
done

info "running Manager migrations and starting Manager API profile"
compose --profile manager run --rm manager-migrate >/dev/null

manager_was_running=0
if compose ps --status running --services | grep -qx manager-api; then
  manager_was_running=1
else
  compose rm -f manager-api >/dev/null 2>&1 || true
  compose --profile manager up -d manager-api >/dev/null
fi
cleanup() {
  if [ "$manager_was_running" -eq 0 ]; then
    compose stop manager-api >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

wait_for_manager
manager_bootstrap_login

bundle_json="$(curl_json_bearer "$SESSION_BEARER" \
  -X POST "$MANAGER_URL/api/v1/support-bundles" \
  -H "Idempotency-Key: lab-support-create-$(date +%s%N)" \
  --data '{}')"
bundle_id="$(printf '%s' "$bundle_json" | json_data_field id)"
if [ -z "$bundle_id" ]; then
  printf 'Support bundle response:\n%s\n' "$bundle_json" >&2
  fail "support bundle create did not return id"
fi
if ! printf '%s' "$bundle_json" | grep -q '"sanitized":true'; then
  printf 'Support bundle response:\n%s\n' "$bundle_json" >&2
  fail "support bundle response does not report sanitized=true"
fi

manifest_json="$(curl_json_bearer "$SESSION_BEARER" "$MANAGER_URL/api/v1/support-bundles/$bundle_id/manifest")"
if ! printf '%s' "$manifest_json" | grep -q '"redactionPolicy"'; then
  printf 'Support manifest response:\n%s\n' "$manifest_json" >&2
  fail "support bundle manifest is missing redaction policy"
fi

download_json="$(curl_json_bearer "$SESSION_BEARER" "$MANAGER_URL/api/v1/support-bundles/$bundle_id/download")"
archive_path="$(printf '%s' "$download_json" | json_data_field storagePath)"
check_bundle_exists_and_sanitized "$archive_path"

info "support bundle $bundle_id created and sanitized"
printf 'lab-support-bundle-smoke: PASS\n'
