#!/usr/bin/env bash
set -euo pipefail

COMPOSE_FILE="${COMPOSE_FILE:-deploy/lab/docker-compose.yml}"
MANAGER_URL="${MANAGER_URL:-http://127.0.0.1:18080}"
LAB_ADMIN_USERNAME="${HEXDNS_LAB_ADMIN_USERNAME:-lab-admin}"
LAB_ADMIN_PASSWORD="${HEXDNS_LAB_ADMIN_PASSWORD:-hexdns-lab-admin-change-me}"
TOKEN=""
tmpdir="$(mktemp -d "${TMPDIR:-/tmp}/hexdns-deployment-plan.XXXXXX")"
payload_file="$tmpdir/deployment-payload.json"
apply_blocked_file="$tmpdir/topology-apply-blocked.json"

cleanup() {
  rm -rf "$tmpdir"
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

fail() { printf 'lab-deployment-plan-smoke: ERROR: %s\n' "$*" >&2; exit 1; }
info() { printf 'lab-deployment-plan-smoke: %s\n' "$*"; }
require_tool() { command -v "$1" >/dev/null 2>&1 || fail "required tool '$1' is missing"; }
compose() { docker compose -f "$COMPOSE_FILE" "$@"; }
curl_json() { curl -fsS -H 'Content-Type: application/json' "$@"; }
. scripts/dev/lib/lab-auth.sh
json_data_field() { python3 -c 'import json,sys; data=json.load(sys.stdin).get("data") or {}; print(data.get(sys.argv[1], ""))' "$1"; }
json_error_code() {
  python3 -c 'import json,sys
try:
    errors=json.load(sys.stdin).get("errors") or []
    print(errors[0].get("code","") if errors else "")
except Exception:
    print("")'
}

auth_curl() {
  printf 'Authorization: Bearer %s\n' "$TOKEN" | curl -fsS --header @- "$@"
}

auth_curl_json() {
  printf 'Authorization: Bearer %s\n' "$TOKEN" | curl -fsS -H 'Content-Type: application/json' --header @- "$@"
}

wait_for_manager() {
  local i
  for i in $(seq 1 60); do
    curl -fsS "$MANAGER_URL/readyz" >/dev/null 2>&1 && return 0
    sleep 1
  done
  fail "Manager API did not become ready"
}
bootstrap_and_token() {
  local tmp status login_json session_token
  tmp="$(mktemp)"
  status="$(lab_auth_json bootstrap "Lab Admin" | curl -sS -o "$tmp" -w '%{http_code}' -H 'Content-Type: application/json' \
    -H "Idempotency-Key: deployment-bootstrap-$(date +%s%N)" \
    -X POST "$MANAGER_URL/api/v1/auth/bootstrap" \
    --data-binary @-)"
  if [ "$status" != "201" ]; then
    if [ "$status" != "409" ] || [ "$(cat "$tmp" | json_error_code)" != "BOOTSTRAP_DISABLED" ]; then
      cat "$tmp" >&2; rm -f "$tmp"; fail "bootstrap failed with HTTP $status"
    fi
  fi
  rm -f "$tmp"
  login_json="$(lab_auth_json login | curl_json -X POST "$MANAGER_URL/api/v1/auth/login" --data-binary @-)"
  session_token="$(printf '%s' "$login_json" | json_data_field token)"
  [ -n "$session_token" ] || fail "login did not return session token"
  TOKEN="$session_token"
}

cat > "$payload_file" <<'JSON'
{"inventory":{"name":"prod-two-site","environment":"production","trustedCidrs":["10.20.0.0/16","10.30.0.0/16"],"strictAirgap":true,"bundleVersion":"dev","installMode":"compose","sites":[{"code":"DC1","production":true},{"code":"DC2","production":true}],"nodes":[{"hostname":"manager-dc1","site":"DC1","roles":["manager"]},{"hostname":"pdns-primary-dc1","site":"DC1","roles":["auth-primary"],"hiddenPrimary":true},{"hostname":"pdns-secondary-dc1","site":"DC1","roles":["auth-secondary"],"clientFacing":true},{"hostname":"pdns-secondary-dc2","site":"DC2","roles":["auth-secondary"],"clientFacing":true},{"hostname":"resolver-dc1-a","site":"DC1","roles":["resolver"]},{"hostname":"resolver-dc1-b","site":"DC1","roles":["resolver"]},{"hostname":"resolver-dc2-a","site":"DC2","roles":["resolver"]},{"hostname":"resolver-dc2-b","site":"DC2","roles":["resolver"]},{"hostname":"edge-dc1-a","site":"DC1","roles":["edge"]},{"hostname":"edge-dc2-a","site":"DC2","roles":["edge"]}],"tsigPolicy":{"required":true,"algorithm":"hmac-sha256","custodyMode":"file-key","encryptionEnabled":true,"rotationDays":90},"backupRequirement":{"required":true,"mode":"pre-deployment"},"supportBundleRequirement":{"required":true,"mode":"pre-and-post"},"acceptanceRequirements":{"required":true,"checks":["manager-ready","dns-probes","replication-slo","external-recursion-blocked"]},"rollbackPolicy":{"required":true,"mode":"last-known-good","lastKnownGood":true,"operatorApproval":true},"replicationSlo":{"enabled":true,"warningSeconds":300,"criticalSeconds":900},"maintenanceWindow":"2026-06-10T22:00:00Z/PT2H","desiredStateSigningEnabled":true,"agentPkiMode":"external-ca","imageMirrorRequired":true,"packageMirrorRequired":true,"observabilityAssetsAvailable":true,"ports":{"siteAEdge":1153,"siteBEdge":1253}}}
JSON

require_tool docker
require_tool curl
require_tool python3

info "running Manager migrations and starting Manager API profile"
compose --profile manager run --rm manager-migrate >/dev/null
compose --profile manager up -d --force-recreate manager-api >/dev/null
wait_for_manager
bootstrap_and_token

validation="$(auth_curl_json -X POST "$MANAGER_URL/api/v1/deployments/validate" --data @"$payload_file")"
printf '%s\n' "$validation" | grep -q '"status":"pass"' || { printf '%s\n' "$validation" >&2; fail "deployment validation did not pass"; }

plan_json="$(auth_curl_json \
  -H "Idempotency-Key: deployment-plan-$(date +%s%N)" \
  -X POST "$MANAGER_URL/api/v1/deployments/plan" --data @"$payload_file")"
plan_id="$(printf '%s' "$plan_json" | json_data_field id)"
[ -n "$plan_id" ] || { printf '%s\n' "$plan_json" >&2; fail "deployment plan did not return id"; }
printf '%s\n' "$plan_json" | grep -q 'authoritative-secondaries' || fail "plan missing authoritative secondary wave"
printf '%s\n' "$plan_json" | grep -q 'hidden-primary' || fail "plan missing hidden primary wave"
if printf '%s\n' "$plan_json" | grep -E 'tsig-secret|BEGIN PRIVATE KEY|lab-api-key' >/dev/null; then
  fail "deployment plan leaked secret marker"
fi

simulate_json="$(auth_curl -H "Idempotency-Key: deployment-sim-$(date +%s%N)" \
  -X POST "$MANAGER_URL/api/v1/deployments/plans/$plan_id/simulate")"
printf '%s\n' "$simulate_json" | grep -q 'simulated only' || fail "simulation did not report dry-run semantics"

rollback_json="$(auth_curl "$MANAGER_URL/api/v1/deployments/plans/$plan_id/rollback-plan")"
printf '%s\n' "$rollback_json" | grep -q 'reverse-waves-last-known-good' || fail "rollback plan missing reverse strategy"

apply_status="$(printf 'Authorization: Bearer %s\n' "$TOKEN" | curl -sS -o "$apply_blocked_file" -w '%{http_code}' \
  -H 'Content-Type: application/json' --header @- -H "Idempotency-Key: prod-topology-apply-$(date +%s%N)" \
  -X POST "$MANAGER_URL/api/v1/topology/apply" --data '{"mode":"production"}')"
[ "$apply_status" = "409" ] || { cat "$apply_blocked_file" >&2; fail "production topology apply was not blocked by default"; }
grep -q 'TOPOLOGY_APPLY_DISABLED\|PRODUCTION_TOPOLOGY_APPLY_DISABLED' "$apply_blocked_file" || fail "blocked apply response did not include expected code"

info "deployment plan $plan_id validated, simulated, rollback-planned, and topology apply blocked by default"
info "PASS"
