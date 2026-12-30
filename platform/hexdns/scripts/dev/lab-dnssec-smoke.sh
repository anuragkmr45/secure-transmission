#!/usr/bin/env bash
set -euo pipefail

COMPOSE_FILE="${COMPOSE_FILE:-deploy/lab/docker-compose.yml}"
MANAGER_URL="${MANAGER_URL:-http://127.0.0.1:18080}"
ZONE_NAME="${ZONE_NAME:-corp.internal}"
LAB_ADMIN_USERNAME="${HEXDNS_LAB_ADMIN_USERNAME:-lab-admin}"
LAB_ADMIN_PASSWORD="${HEXDNS_LAB_ADMIN_PASSWORD:-hexdns-lab-admin-change-me}"
SESSION_BEARER=""

fail() {
  printf 'lab-dnssec-smoke: ERROR: %s\n' "$*" >&2
  exit 1
}

info() {
  printf 'lab-dnssec-smoke: %s\n' "$*"
}

require_tool() {
  if ! command -v "$1" >/dev/null 2>&1; then
    fail "required tool '$1' is missing"
  fi
}

compose() {
  docker compose -f "$COMPOSE_FILE" "$@"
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

json_find_zone_id() {
  local zone="$1"
  python3 -c 'import json,sys
zone=sys.argv[1].rstrip(".")
for item in json.load(sys.stdin).get("data") or []:
    if str(item.get("name","")).rstrip(".") == zone:
        print(item.get("id",""))
        break' "$zone"
}

ensure_manager_zone() {
  local zones_json zone_id create_json
  zones_json="$(curl_json_bearer "$SESSION_BEARER" "$MANAGER_URL/api/v1/zones")"
  zone_id="$(printf '%s' "$zones_json" | json_find_zone_id "$ZONE_NAME")"
  if [ -n "$zone_id" ]; then
    printf '%s' "$zone_id"
    return 0
  fi

  create_json="$(curl_json_bearer "$SESSION_BEARER" \
    -X POST "$MANAGER_URL/api/v1/zones" \
    -H "Idempotency-Key: lab-dnssec-zone-$(date +%s%N)" \
    --data "{\"name\":\"${ZONE_NAME%.}\",\"type\":\"primary\",\"defaultTtl\":300,\"owner\":\"lab-dnssec\"}")"
  printf '%s' "$create_json" | json_data_field id
}

json_nested_data_field() {
  local path="$1"
  python3 -c 'import json,sys
value=json.load(sys.stdin).get("data") or {}
for part in sys.argv[1].split("."):
    if isinstance(value, dict):
        value=value.get(part, "")
    else:
        value=""
print(value if value is not None else "")' "$path"
}

wait_for_manager() {
  for _ in $(seq 1 60); do
    curl -fsS "$MANAGER_URL/readyz" >/dev/null 2>&1 && return 0
    sleep 1
  done
  fail "Manager API did not become ready at $MANAGER_URL"
}

bootstrap_login() {
  local tmp status login_json
  tmp="$(mktemp)"
  status="$(lab_auth_json bootstrap "Lab Admin" | curl -sS -o "$tmp" -w '%{http_code}' -H 'Content-Type: application/json' \
    -H "Idempotency-Key: lab-dnssec-bootstrap-$(date +%s%N)" \
    -X POST "$MANAGER_URL/api/v1/auth/bootstrap" \
    --data-binary @-)"
  if [ "$status" != "201" ] && { [ "$status" != "409" ] || [ "$(cat "$tmp" | json_error_code)" != "BOOTSTRAP_DISABLED" ]; }; then
    printf 'Bootstrap response:\n%s\n' "$(cat "$tmp")" >&2
    rm -f "$tmp"
    fail "Manager bootstrap failed with HTTP $status"
  fi
  rm -f "$tmp"

  login_json="$(lab_auth_json login | curl_json -X POST "$MANAGER_URL/api/v1/auth/login" --data-binary @-)"
  SESSION_BEARER="$(printf '%s' "$login_json" | json_data_field token)"
  [ -n "$SESSION_BEARER" ] || fail "Manager login did not return a bearer token"
}

assert_no_private_dnssec_material() {
  local label="$1"
  local content="$2"
  if printf '%s' "$content" | grep -Eiq 'BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY|private_key|dnssec_private|ksk_private|zsk_private'; then
    printf '%s\n' "$content" >&2
    fail "$label leaked private DNSSEC key material"
  fi
}

require_tool docker
require_tool curl
require_tool python3

info "starting Manager API for DNSSEC control-plane smoke"
compose --profile manager run --rm manager-migrate >/dev/null
compose rm -f -s manager-api >/dev/null 2>&1 || true
compose --profile manager up -d manager-api >/dev/null
wait_for_manager
bootstrap_login

zone_id="$(ensure_manager_zone)"
[ -n "$zone_id" ] || fail "zone $ZONE_NAME not found"

status_json="$(curl_json_bearer "$SESSION_BEARER" "$MANAGER_URL/api/v1/zones/$zone_id/dnssec")"
assert_no_private_dnssec_material "DNSSEC status response" "$status_json"
printf '%s' "$status_json" | grep -q '"enabled":false' || fail "DNSSEC should be disabled by default"

plan_json="$(curl_json_bearer "$SESSION_BEARER" \
  -X POST "$MANAGER_URL/api/v1/zones/$zone_id/dnssec/plan" \
  --data '{"algorithm":"ecdsa256","nsecMode":"nsec"}')"
assert_no_private_dnssec_material "DNSSEC plan response" "$plan_json"
printf '%s' "$plan_json" | grep -q '"configEnabled":false' || fail "DNSSEC plan should show configEnabled=false by default"

tmp="$(mktemp)"
enable_status="$(printf 'Authorization: Bearer %s\n' "$SESSION_BEARER" | curl -sS -o "$tmp" -w '%{http_code}' -H 'Content-Type: application/json' \
  --header @- \
  -H "Idempotency-Key: lab-dnssec-enable-$(date +%s%N)" \
  -X POST "$MANAGER_URL/api/v1/zones/$zone_id/dnssec/enable")"
if [ "$enable_status" != "409" ] || [ "$(cat "$tmp" | json_error_code)" != "DNSSEC_DISABLED" ]; then
  printf 'Enable response:\n%s\n' "$(cat "$tmp")" >&2
  rm -f "$tmp"
  fail "DNSSEC enable should be explicitly blocked by default"
fi
rm -f "$tmp"

validate_json="$(curl_json_bearer "$SESSION_BEARER" \
  -H "Idempotency-Key: lab-dnssec-validate-$(date +%s%N)" \
  -X POST "$MANAGER_URL/api/v1/zones/$zone_id/dnssec/validate")"
assert_no_private_dnssec_material "DNSSEC validation response" "$validate_json"
validation_status="$(printf '%s' "$validate_json" | json_nested_data_field validation.status)"
provider="$(printf '%s' "$validate_json" | json_nested_data_field validation.provider)"
supported="$(printf '%s' "$validate_json" | json_nested_data_field validation.supported)"
case "$validation_status" in
  valid|not_signed|unsupported|failed)
    info "DNSSEC validation status=$validation_status provider=$provider supported=$supported"
    ;;
  *)
    printf '%s\n' "$validate_json" >&2
    fail "unexpected DNSSEC validation status '$validation_status'"
    ;;
esac

metrics="$(curl -fsS "$MANAGER_URL/metrics")"
printf '%s' "$metrics" | grep -q 'hexdns_dnssec_zones_total' || fail "metrics missing DNSSEC zone metric"
assert_no_private_dnssec_material "DNSSEC metrics" "$metrics"

printf 'lab-dnssec-smoke: PASS status=%s provider=%s supported=%s\n' "$validation_status" "$provider" "$supported"
