#!/usr/bin/env sh
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
onprem_dir=$(CDPATH= cd -- "$script_dir/.." && pwd)
env_file=${HEXDNS_ENV_FILE:-$onprem_dir/.env}

usage() {
  cat <<'USAGE'
Usage: acme-dns01-preflight.sh [options]

Checks the HexDNS on-prem prerequisites that must be ready before HexShield
certificate reconciliation can rely on DNS-01 publication.

Options:
  --zone ZONE          Zone to validate, for example hexmon.internal.
  --static-only        Skip live Manager capabilities and DNS SOA probes.
  --require-manager    Fail if the live Manager capabilities check cannot run.
  --env-file PATH      Source a specific on-prem env file.
  -h, --help           Show this help.

Live Manager probing uses the first non-empty token from:
  HEXDNS_ACME_DNS01_TOKEN, HEXDNS_HEXSHIELD_TOKEN, HEXSHIELD_HEXDNS_TOKEN
USAGE
}

zone=""
static_only=false
require_manager=false

while [ "$#" -gt 0 ]; do
  case "$1" in
    --zone)
      [ "$#" -gt 1 ] || { echo "missing value for --zone" >&2; exit 2; }
      zone=$2
      shift
      ;;
    --static-only)
      static_only=true
      ;;
    --require-manager)
      require_manager=true
      ;;
    --env-file)
      [ "$#" -gt 1 ] || { echo "missing value for --env-file" >&2; exit 2; }
      env_file=$2
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
  shift
done

if [ ! -f "$env_file" ]; then
  echo "missing env file: $env_file" >&2
  echo "copy deploy/onprem/.env.example to deploy/onprem/.env and fill it first" >&2
  exit 1
fi

set -a
# shellcheck disable=SC1090
. "$env_file"
set +a

failures=0
warnings=0

pass() {
  printf 'PASS %-38s %s\n' "$1" "$2"
}

warn() {
  warnings=$((warnings + 1))
  printf 'WARN %-38s %s\n' "$1" "$2" >&2
}

fail() {
  failures=$((failures + 1))
  printf 'FAIL %-38s %s\n' "$1" "$2" >&2
}

require_bool_true() {
  name=$1
  value=${2:-}
  if [ "$value" = "true" ]; then
    pass "config:$name" "true"
  else
    fail "config:$name" "expected true, got ${value:-unset}"
  fi
}

require_bool_false() {
  name=$1
  value=${2:-}
  if [ "$value" = "false" ]; then
    pass "config:$name" "false"
  else
    fail "config:$name" "expected false, got ${value:-unset}"
  fi
}

file_mode() {
  stat -c '%a' "$1" 2>/dev/null || stat -f '%Lp' "$1" 2>/dev/null || true
}

container_file_to_host() {
  container_path=$1
  host_dir=$2
  mount_path=$3
  prefix=$mount_path/
  case "$container_path" in
    "$prefix"*)
      rel=${container_path#"$prefix"}
      printf '%s/%s' "${host_dir%/}" "$rel"
      ;;
    *)
      printf '%s' "$container_path"
      ;;
  esac
}

require_file() {
  label=$1
  path=$2
  allowed_modes=$3
  if [ ! -f "$path" ]; then
    fail "$label" "missing file: $path"
    return
  fi
  if [ ! -s "$path" ]; then
    fail "$label" "empty file: $path"
    return
  fi
  mode=$(file_mode "$path")
  if [ -n "$allowed_modes" ] && [ -n "$mode" ]; then
    case " $allowed_modes " in
      *" $mode "*)
        pass "$label" "$path mode=$mode"
        ;;
      *)
        fail "$label" "$path mode=$mode, expected one of: $allowed_modes"
        ;;
    esac
  else
    pass "$label" "$path"
  fi
}

positive_integer() {
  case "$1" in
    ''|*[!0-9]*)
      return 1
      ;;
    *)
      [ "$1" -gt 0 ]
      ;;
  esac
}

urlencode() {
  python3 -c 'import sys, urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$1"
}

manager_curl() {
  url=$1
  output_file=$2
  token=$3
  manager_host=${HEXDNS_MANAGER_FQDN:-${HEXDNS_MANAGEMENT_IP:-10.20.10.10}}
  manager_ip=${HEXDNS_MANAGEMENT_IP:-10.20.10.10}
  manager_port=${HEXDNS_MANAGER_PORT:-8443}
  manager_scheme=${HEXDNS_MANAGER_SCHEME:-https}
  set -- curl -sS --max-time 10
  if [ "$manager_host" != "$manager_ip" ]; then
    set -- "$@" --resolve "$manager_host:$manager_port:$manager_ip"
  fi
  if [ "$manager_scheme" = "https" ]; then
    manager_tls_dir=${HEXDNS_MANAGER_TLS_DIR:-/etc/hexdns/manager-tls}
    manager_ca=${HEXDNS_MANAGER_CA_FILE:-$manager_tls_dir/ca.crt}
    if [ ! -f "$manager_ca" ]; then
      fail "manager:tls-ca" "missing CA bundle: $manager_ca"
      return 1
    fi
    set -- "$@" --cacert "$manager_ca"
    manager_cert=${HEXDNS_MANAGER_CLIENT_CERT_FILE:-$manager_tls_dir/client.crt}
    manager_key=${HEXDNS_MANAGER_CLIENT_KEY_FILE:-$manager_tls_dir/client.key}
    if [ -f "$manager_cert" ] && [ -f "$manager_key" ]; then
      set -- "$@" --cert "$manager_cert" --key "$manager_key"
    elif [ "${HEXDNS_MANAGER_TLS_REQUIRE_CLIENT_CERT:-true}" = "true" ]; then
      fail "manager:mtls-client" "missing client cert/key: $manager_cert $manager_key"
      return 1
    fi
  elif [ "$manager_scheme" != "http" ]; then
    fail "manager:url" "unsupported scheme: $manager_scheme"
    return 1
  fi
  printf 'Authorization: Bearer %s\n' "$token" \
    | "$@" -o "$output_file" -w '%{http_code}' -H 'Accept: application/json' --header @- "$url"
}

probe_authoritative_soa() {
  probe_zone=$1
  server=${HEXDNS_ACME_DNS01_AUTHORITATIVE_SERVER:-}
  if [ -z "$server" ]; then
    server=${HEXDNS_DNS_IP:-10.20.10.30}
  fi
  port=${HEXDNS_ACME_DNS01_AUTHORITATIVE_PORT:-53}
  protocol=${HEXDNS_ACME_DNS01_AUTHORITATIVE_PROTOCOL:-tcp}
  timeout_ms=${HEXDNS_ACME_DNS01_AUTHORITATIVE_TIMEOUT_MS:-2000}
  timeout_seconds=$(( (timeout_ms + 999) / 1000 ))
  [ "$timeout_seconds" -gt 0 ] || timeout_seconds=1
  if ! command -v dig >/dev/null 2>&1; then
    warn "dns:authoritative-soa" "dig not found; skipped live SOA probe"
    return
  fi
  dig_args="+time=$timeout_seconds +tries=1 +short"
  if [ "$protocol" = "tcp" ]; then
    dig_args="$dig_args +tcp"
  fi
  if answer=$(dig @"$server" -p "$port" "$probe_zone" SOA $dig_args 2>/dev/null | sed -n '1p') && [ -n "$answer" ]; then
    pass "dns:authoritative-soa" "@$server:$port $probe_zone SOA"
  else
    fail "dns:authoritative-soa" "@$server:$port $probe_zone SOA returned no answer"
  fi
}

probe_manager_capabilities() {
  capability_zone=$1
  token=${HEXDNS_ACME_DNS01_TOKEN:-${HEXDNS_HEXSHIELD_TOKEN:-${HEXSHIELD_HEXDNS_TOKEN:-}}}
  if [ -z "$token" ]; then
    if [ "$require_manager" = "true" ]; then
      fail "manager:acme-dns01-capabilities" "missing HEXDNS_ACME_DNS01_TOKEN, HEXDNS_HEXSHIELD_TOKEN, or HEXSHIELD_HEXDNS_TOKEN"
    else
      warn "manager:acme-dns01-capabilities" "no token supplied; skipped live readiness query"
    fi
    return
  fi
  if ! command -v python3 >/dev/null 2>&1; then
    fail "manager:acme-dns01-capabilities" "python3 is required to parse the response"
    return
  fi
  manager_host=${HEXDNS_MANAGER_FQDN:-${HEXDNS_MANAGEMENT_IP:-10.20.10.10}}
  manager_port=${HEXDNS_MANAGER_PORT:-8443}
  manager_scheme=${HEXDNS_MANAGER_SCHEME:-https}
  query=""
  if [ -n "$capability_zone" ]; then
    query="?zone=$(urlencode "$capability_zone")"
  fi
  url="$manager_scheme://$manager_host:$manager_port/api/v1/integrations/acme-dns01/capabilities$query"
  response_file=$(mktemp "${TMPDIR:-/tmp}/hexdns-acme-dns01-capabilities.XXXXXX")
  if ! status=$(manager_curl "$url" "$response_file" "$token"); then
    if [ -n "$status" ]; then
      fail "manager:acme-dns01-capabilities" "HTTP $status from $url"
    fi
    rm -f "$response_file"
    return
  fi
  if [ "$status" != "200" ]; then
    fail "manager:acme-dns01-capabilities" "HTTP $status from $url"
    rm -f "$response_file"
    return
  fi
  if python3 - "$response_file" <<'PY'
import json
import sys

path = sys.argv[1]
with open(path, "r", encoding="utf-8") as handle:
    doc = json.load(handle)
data = doc.get("data") or doc
status = data.get("status")
mutation = data.get("mutationPath")
blockers = data.get("blockingRequirements") or []
agent = data.get("agentPublication") or {}
print(f"status={status} mutationPath={mutation} agentPublication={agent.get('status')} blockers={','.join(blockers) or 'none'}")
if status != "ready_with_agent_publication" or mutation != "fenced-agent-publication" or blockers:
    sys.exit(1)
PY
  then
    pass "manager:acme-dns01-capabilities" "ready_with_agent_publication"
  else
    fail "manager:acme-dns01-capabilities" "not ready; see status/mutation/blockers above"
  fi
  rm -f "$response_file"
}

if [ -z "$zone" ]; then
  zone=${HEXDNS_BOOTSTRAP_ZONE:-corp.internal.}
fi
case "$zone" in
  *.) ;;
  *) zone=$zone. ;;
esac

echo "== Static ACME DNS-01 publication prerequisites =="
require_bool_true HEXDNS_REQUIRE_AGENT_ZONE_DELIVERY_FENCES "${HEXDNS_REQUIRE_AGENT_ZONE_DELIVERY_FENCES:-}"
require_bool_true HEXDNS_ENABLE_AGENT_ZONE_RECORD_SETS "${HEXDNS_ENABLE_AGENT_ZONE_RECORD_SETS:-}"
require_bool_true HEXDNS_DESIRED_STATE_EXPIRY_ENFORCED "${HEXDNS_DESIRED_STATE_EXPIRY_ENFORCED:-}"
if positive_integer "${HEXDNS_DESIRED_STATE_MAX_AGE_SECONDS:-}"; then
  pass "config:HEXDNS_DESIRED_STATE_MAX_AGE_SECONDS" "${HEXDNS_DESIRED_STATE_MAX_AGE_SECONDS}"
else
  fail "config:HEXDNS_DESIRED_STATE_MAX_AGE_SECONDS" "expected positive integer, got ${HEXDNS_DESIRED_STATE_MAX_AGE_SECONDS:-unset}"
fi

signing_dir=${HEXDNS_MANAGER_SIGNING_KEY_DIR:-/etc/hexdns/manager-signing}
private_file=$(container_file_to_host "${HEXDNS_DESIRED_STATE_SIGNING_PRIVATE_KEY_FILE:-/manager-signing/manager-signing.key}" "$signing_dir" /manager-signing)
public_file=$(container_file_to_host "${HEXDNS_DESIRED_STATE_SIGNING_PUBLIC_KEY_FILE:-/manager-signing/manager-signing.pub}" "$signing_dir" /manager-signing)
require_file "file:desired-state-private-key" "$private_file" "400 600"
require_file "file:desired-state-public-key" "$public_file" "400 444 600 644"

snapshot_signing_dir=${HEXDNS_SNAPSHOT_SIGNING_KEY_DIR:-/etc/hexdns/snapshot-signing}
snapshot_private_file=$(container_file_to_host "${HEXDNS_SECURE_TRANSMISSION_SNAPSHOT_SIGNING_PRIVATE_KEY_FILE:-/snapshot-signing/snapshot-signing.key}" "$snapshot_signing_dir" /snapshot-signing)
snapshot_public_file=$(container_file_to_host "${HEXDNS_SECURE_TRANSMISSION_SNAPSHOT_SIGNING_PUBLIC_KEY_FILE:-/snapshot-signing/snapshot-signing.pub}" "$snapshot_signing_dir" /snapshot-signing)
require_file "file:secure-transmission-snapshot-private-key" "$snapshot_private_file" "400 600"
require_file "file:secure-transmission-snapshot-public-key" "$snapshot_public_file" "400 444 600 644"
if [ "$snapshot_private_file" = "$private_file" ] || [ "$snapshot_public_file" = "$public_file" ]; then
  fail "config:secure-transmission-snapshot-signing-purpose" "snapshot and desired-state signing paths must differ"
else
  pass "config:secure-transmission-snapshot-signing-purpose" "purpose-separated paths"
fi
case "${HEXDNS_SECURE_TRANSMISSION_SNAPSHOT_CLIENT_CERT_SHA256:-}" in
  *[!0-9a-f,]*|"" ) fail "config:HEXDNS_SECURE_TRANSMISSION_SNAPSHOT_CLIENT_CERT_SHA256" "expected comma-separated lowercase SHA-256 fingerprints" ;;
  *) pass "config:HEXDNS_SECURE_TRANSMISSION_SNAPSHOT_CLIENT_CERT_SHA256" "configured" ;;
esac

require_bool_true HEXDNS_AGENT_REQUIRE_ZONE_DELIVERY_FENCES "${HEXDNS_AGENT_REQUIRE_ZONE_DELIVERY_FENCES:-}"
require_bool_true HEXDNS_AGENT_ALLOW_APPLY "${HEXDNS_AGENT_ALLOW_APPLY:-}"
require_bool_true HEXDNS_AGENT_ZONE_WRITER_ENABLED "${HEXDNS_AGENT_ZONE_WRITER_ENABLED:-}"
case "${HEXDNS_AGENT_ZONE_WRITER_SOCKET_PATH:-}" in
  /*) pass "config:HEXDNS_AGENT_ZONE_WRITER_SOCKET_PATH" "${HEXDNS_AGENT_ZONE_WRITER_SOCKET_PATH}" ;;
  *) fail "config:HEXDNS_AGENT_ZONE_WRITER_SOCKET_PATH" "expected absolute path, got ${HEXDNS_AGENT_ZONE_WRITER_SOCKET_PATH:-unset}" ;;
esac

require_bool_true HEXDNS_ACME_DNS01_REQUIRE_AUTHORITATIVE "${HEXDNS_ACME_DNS01_REQUIRE_AUTHORITATIVE:-}"
case "${HEXDNS_ACME_DNS01_AUTHORITATIVE_PROTOCOL:-tcp}" in
  udp|tcp) pass "config:HEXDNS_ACME_DNS01_AUTHORITATIVE_PROTOCOL" "${HEXDNS_ACME_DNS01_AUTHORITATIVE_PROTOCOL:-tcp}" ;;
  *) fail "config:HEXDNS_ACME_DNS01_AUTHORITATIVE_PROTOCOL" "expected udp or tcp, got ${HEXDNS_ACME_DNS01_AUTHORITATIVE_PROTOCOL:-unset}" ;;
esac
if positive_integer "${HEXDNS_ACME_DNS01_AUTHORITATIVE_PORT:-53}"; then
  pass "config:HEXDNS_ACME_DNS01_AUTHORITATIVE_PORT" "${HEXDNS_ACME_DNS01_AUTHORITATIVE_PORT:-53}"
else
  fail "config:HEXDNS_ACME_DNS01_AUTHORITATIVE_PORT" "expected positive integer, got ${HEXDNS_ACME_DNS01_AUTHORITATIVE_PORT:-unset}"
fi

require_bool_false HEXDNS_SECRETS_DEV_AUTO_CREATE "${HEXDNS_SECRETS_DEV_AUTO_CREATE:-}"
if [ "${HEXDNS_SECRETS_ENCRYPTION_MODE:-}" = "file-key" ]; then
  pass "config:HEXDNS_SECRETS_ENCRYPTION_MODE" "file-key"
else
  fail "config:HEXDNS_SECRETS_ENCRYPTION_MODE" "expected file-key, got ${HEXDNS_SECRETS_ENCRYPTION_MODE:-unset}"
fi
secrets_dir=${HEXDNS_MANAGER_SECRETS_DIR:-/etc/hexdns/manager-secrets}
secret_file=$(container_file_to_host "${HEXDNS_SECRETS_KEY_FILE:-/manager-secrets/secrets.key}" "$secrets_dir" /manager-secrets)
require_file "file:secrets-key" "$secret_file" "400 600"

if [ "$static_only" = "false" ]; then
  echo
  echo "== Live non-mutating DNS and Manager readiness =="
  probe_authoritative_soa "$zone"
  probe_manager_capabilities "$zone"
fi

echo
if [ "$failures" -gt 0 ]; then
  echo "ACME DNS-01 preflight failed: $failures failure(s), $warnings warning(s)" >&2
  exit 1
fi

echo "ACME DNS-01 preflight passed: $warnings warning(s)"
