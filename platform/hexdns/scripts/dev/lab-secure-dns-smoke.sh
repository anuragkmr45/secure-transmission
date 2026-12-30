#!/usr/bin/env bash
set -euo pipefail

COMPOSE_FILE="${COMPOSE_FILE:-deploy/lab/docker-compose.yml}"
MANAGER_URL="${MANAGER_URL:-http://127.0.0.1:18080}"
DNSDIST_ADDR="${DNSDIST_ADDR:-127.0.0.1}"
DNSDIST_PORT="${DNSDIST_PORT:-5302}"
LAB_ADMIN_USERNAME="${HEXDNS_LAB_ADMIN_USERNAME:-lab-admin}"
LAB_ADMIN_PASSWORD="${HEXDNS_LAB_ADMIN_PASSWORD:-hexdns-lab-admin-change-me}"
SESSION_BEARER=""

fail() {
  printf 'lab-secure-dns-smoke: ERROR: %s\n' "$*" >&2
  exit 1
}

info() {
  printf 'lab-secure-dns-smoke: %s\n' "$*"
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

json_listener_id() {
  python3 -c 'import json,sys
data=json.load(sys.stdin).get("data") or {}
print(data.get("id",""))'
}

assert_no_private_material() {
  local label="$1"
  local content="$2"
  if printf '%s' "$content" | grep -Eiq 'BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY|private_key|node_credential|enrollment_token|api_key|bearer [A-Za-z0-9._-]+'; then
    printf '%s\n' "$content" >&2
    fail "$label leaked secret/private-key material"
  fi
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
    -H "Idempotency-Key: lab-secure-dns-bootstrap-$(date +%s%N)" \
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

dig_status() {
  local name="$1"
  dig @"$DNSDIST_ADDR" -p "$DNSDIST_PORT" "$name" A +time=2 +tries=1 +noall +answer +comments
}

require_tool docker
require_tool curl
require_tool python3
require_tool dig

info "starting default lab DNS path and Manager API"
compose up -d manager-db pdns-db pdns-auth unbound dnsdist >/dev/null
compose --profile manager run --rm manager-migrate >/dev/null
compose rm -f -s manager-api >/dev/null 2>&1 || true
compose --profile manager up -d manager-api >/dev/null
wait_for_manager
bootstrap_login

classic="$(dig_status repo.corp.internal.)"
printf '%s\n' "$classic" | grep -q '10.20.4.11' || {
  printf '%s\n' "$classic" >&2
  fail "classic DNS through dnsdist did not resolve repo.corp.internal."
}

external="$(dig @"$DNSDIST_ADDR" -p "$DNSDIST_PORT" example.com A +time=2 +tries=1 +noall +comments || true)"
if printf '%s\n' "$external" | grep -Eq 'status: NOERROR|[[:space:]]IN[[:space:]]A[[:space:]]'; then
  printf '%s\n' "$external" >&2
  fail "external recursion unexpectedly returned an answer"
fi

status_json="$(curl_json_bearer "$SESSION_BEARER" "$MANAGER_URL/api/v1/secure-dns/status")"
assert_no_private_material "secure DNS status response" "$status_json"
printf '%s' "$status_json" | grep -q '"enabled":false' || fail "secure DNS should be disabled by default"

policy_json="$(curl_json_bearer "$SESSION_BEARER" \
  -H "Idempotency-Key: lab-secure-dns-policy-$(date +%s%N)" \
  -X POST "$MANAGER_URL/api/v1/secure-dns/policies" \
  --data '{"name":"lab-secure-dns-planning","enabled":false,"mode":"lab","protocols":["dot","doh","doq"],"caMode":"internal-ca"}')"
assert_no_private_material "secure DNS policy response" "$policy_json"

dot_json="$(curl_json_bearer "$SESSION_BEARER" \
  -H "Idempotency-Key: lab-secure-dns-dot-$(date +%s%N)" \
  -X POST "$MANAGER_URL/api/v1/secure-dns/listeners" \
  --data '{"name":"lab-dot","protocol":"dot","service":"dnsdist","address":"0.0.0.0","port":1853,"enabled":false,"certFile":"/etc/hexdns/certs/dnsdist.pem","keyFile":"/etc/hexdns/private/dnsdist.key"}')"
assert_no_private_material "DoT listener response" "$dot_json"

doh_json="$(curl_json_bearer "$SESSION_BEARER" \
  -H "Idempotency-Key: lab-secure-dns-doh-$(date +%s%N)" \
  -X POST "$MANAGER_URL/api/v1/secure-dns/listeners" \
  --data '{"name":"lab-doh","protocol":"doh","service":"dnsdist","address":"0.0.0.0","port":18443,"path":"/dns-query","enabled":false,"certFile":"/etc/hexdns/certs/dnsdist.pem","keyFile":"/etc/hexdns/private/dnsdist.key"}')"
assert_no_private_material "DoH listener response" "$doh_json"

doq_json="$(curl_json_bearer "$SESSION_BEARER" \
  -H "Idempotency-Key: lab-secure-dns-doq-$(date +%s%N)" \
  -X POST "$MANAGER_URL/api/v1/secure-dns/listeners" \
  --data '{"name":"lab-doq","protocol":"doq","service":"dnsdist","address":"0.0.0.0","port":1853,"enabled":false}')"
assert_no_private_material "DoQ listener response" "$doq_json"
doq_id="$(printf '%s' "$doq_json" | json_listener_id)"
[ -n "$doq_id" ] || fail "DoQ listener create did not return an id"

validate_json="$(curl_json_bearer "$SESSION_BEARER" \
  -H "Idempotency-Key: lab-secure-dns-doq-validate-$(date +%s%N)" \
  -X POST "$MANAGER_URL/api/v1/secure-dns/listeners/$doq_id/validate")"
assert_no_private_material "DoQ validation response" "$validate_json"
doq_status="$(printf '%s' "$validate_json" | json_nested_data_field result.status)"
if [ "$doq_status" != "unsupported" ]; then
  printf '%s\n' "$validate_json" >&2
  fail "DoQ should report unsupported honestly"
fi

metrics="$(curl -fsS "$MANAGER_URL/metrics")"
printf '%s' "$metrics" | grep -q 'hexdns_secure_dns_listeners_total' || fail "metrics missing secure DNS listener metric"
assert_no_private_material "secure DNS metrics" "$metrics"

printf 'lab-secure-dns-smoke: PASS classic_dns=ok external_refused_or_blocked=ok dot=planned doh=planned doq=DOQ_UNSUPPORTED_DOCUMENTED\n'
