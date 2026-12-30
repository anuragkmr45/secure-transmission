#!/usr/bin/env sh
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
onprem_dir=$(CDPATH= cd -- "$script_dir/.." && pwd)
env_file=${HEXDNS_ENV_FILE:-$onprem_dir/.env}

if [ ! -f "$env_file" ]; then
  echo "missing env file: $env_file" >&2
  echo "copy deploy/onprem/.env.example to deploy/onprem/.env and fill it first" >&2
  exit 1
fi

set -a
# shellcheck disable=SC1090
. "$env_file"
set +a

domain=${1:-${HEXDNS_BOOTSTRAP_ZONE:-corp.internal.}}
domain=$(printf '%s' "$domain" | sed 's/[.]$//')
owner=${HEXDNS_BOOTSTRAP_ZONE_OWNER:-platform}
ttl=${HEXDNS_BOOTSTRAP_ZONE_TTL:-300}

manager_scheme=${HEXDNS_MANAGER_SCHEME:-https}
manager_host=${HEXDNS_MANAGER_FQDN:-${HEXDNS_MANAGEMENT_IP:-127.0.0.1}}
manager_port=${HEXDNS_MANAGER_PORT:-8443}
manager_url=${HEXDNS_MANAGER_URL:-$manager_scheme://$manager_host:$manager_port}
manager_ip=${HEXDNS_MANAGEMENT_IP:-127.0.0.1}

admin_username=${HEXDNS_BOOTSTRAP_ADMIN_USERNAME:-admin}
admin_display_name=${HEXDNS_BOOTSTRAP_ADMIN_DISPLAY_NAME:-Platform Admin}
admin_password=${HEXDNS_BOOTSTRAP_ADMIN_PASSWORD:-}

curl_common=""
if [ "$manager_host" != "$manager_ip" ]; then
  curl_common="$curl_common --resolve $manager_host:$manager_port:$manager_ip"
fi
if [ "${HEXDNS_MANAGER_SCHEME:-https}" = "https" ]; then
  if [ -n "${HEXDNS_MANAGER_CA_FILE:-}" ]; then
    curl_common="$curl_common --cacert $HEXDNS_MANAGER_CA_FILE"
  elif [ -f "${HEXDNS_MANAGER_TLS_DIR:-/etc/hexdns/tls}/ca.crt" ]; then
    curl_common="$curl_common --cacert ${HEXDNS_MANAGER_TLS_DIR:-/etc/hexdns/tls}/ca.crt"
  fi
  if [ -n "${HEXDNS_MANAGER_CLIENT_CERT_FILE:-}" ] && [ -n "${HEXDNS_MANAGER_CLIENT_KEY_FILE:-}" ]; then
    curl_common="$curl_common --cert $HEXDNS_MANAGER_CLIENT_CERT_FILE --key $HEXDNS_MANAGER_CLIENT_KEY_FILE"
  elif [ -f "${HEXDNS_MANAGER_TLS_DIR:-/etc/hexdns/tls}/client.crt" ] && [ -f "${HEXDNS_MANAGER_TLS_DIR:-/etc/hexdns/tls}/client.key" ]; then
    curl_common="$curl_common --cert ${HEXDNS_MANAGER_TLS_DIR:-/etc/hexdns/tls}/client.crt --key ${HEXDNS_MANAGER_TLS_DIR:-/etc/hexdns/tls}/client.key"
  fi
fi

if [ -z "$admin_password" ]; then
  printf 'Enter HexDNS bootstrap/admin password: ' >&2
  stty -echo
  IFS= read -r admin_password
  stty echo
  printf '\n' >&2
fi

tmp=$(mktemp)
body_file=$(mktemp)
auth_header_file=$(mktemp)
cleanup() {
  rm -f "$tmp" "$body_file" "$auth_header_file"
}
trap cleanup EXIT INT TERM

request() {
  method=$1
  path=$2
  body=${3:-}
  shift 3 || true
  if [ -n "$body" ]; then
    # Keep credentials and request bodies out of curl's process argv. The
    # temporary file is mode 0600 by mktemp and is removed on every exit.
    printf '%s' "$body" >"$body_file"
    # Intentionally split curl_common so operators can pass cert flags from env.
    # shellcheck disable=SC2086
    curl -sS -o "$tmp" -w '%{http_code}' $curl_common \
      -H 'Content-Type: application/json' \
      "$@" \
      -X "$method" "$manager_url$path" \
      --data-binary "@$body_file"
  else
    # shellcheck disable=SC2086
    curl -sS -o "$tmp" -w '%{http_code}' $curl_common \
      -H 'Content-Type: application/json' \
      "$@" \
      -X "$method" "$manager_url$path"
  fi
}

json_get_token() {
  node -e 'let s="";process.stdin.on("data",d=>s+=d);process.stdin.on("end",()=>{const j=JSON.parse(s);process.stdout.write((j.data&&j.data.token)||j.token||"")})'
}

json_find_zone_id() {
  node -e 'const name=process.argv[1].replace(/[.]$/,"");let s="";process.stdin.on("data",d=>s+=d);process.stdin.on("end",()=>{const j=JSON.parse(s);const zones=Array.isArray(j.data)?j.data:(Array.isArray(j)?j:[]);const z=zones.find(x => String(x.name||"").replace(/[.]$/,"")===name);process.stdout.write(z?String(z.id||""):"")})' "$domain"
}

json_has_zone_name() {
  node -e 'const name=process.argv[1].replace(/[.]$/,"");let s="";process.stdin.on("data",d=>s+=d);process.stdin.on("end",()=>{const j=JSON.parse(s);const zones=Array.isArray(j.data)?j.data:(Array.isArray(j)?j:[]);const z=zones.find(x => String(x.name||"").replace(/[.]$/,"")===name);process.stdout.write(z?String(z.name||""):"")})' "$domain"
}

json_get_id() {
  node -e 'let s="";process.stdin.on("data",d=>s+=d);process.stdin.on("end",()=>{const j=JSON.parse(s);process.stdout.write(String((j.data&&j.data.id)||j.id||""))})'
}

bootstrap_body=$(printf '%s\0%s\0%s' "$admin_username" "$admin_password" "$admin_display_name" | node -e 'let b=[];process.stdin.on("data",d=>b.push(d));process.stdin.on("end",()=>{const [username,password,displayName]=Buffer.concat(b).toString().split("\0");process.stdout.write(JSON.stringify({username,password,displayName}))})')
status=$(request POST /api/v1/auth/bootstrap "$bootstrap_body" -H "Idempotency-Key: onprem-bootstrap-$(date +%s)")
if [ "$status" != "201" ] && [ "$status" != "409" ]; then
  echo "bootstrap failed with HTTP $status" >&2
  cat "$tmp" >&2
  exit 1
fi

login_body=$(printf '%s\0%s' "$admin_username" "$admin_password" | node -e 'let b=[];process.stdin.on("data",d=>b.push(d));process.stdin.on("end",()=>{const [username,password]=Buffer.concat(b).toString().split("\0");process.stdout.write(JSON.stringify({username,password}))})')
status=$(request POST /api/v1/auth/login "$login_body")
if [ "$status" != "200" ]; then
  echo "login failed with HTTP $status" >&2
  cat "$tmp" >&2
  exit 1
fi
bearer=$(cat "$tmp" | json_get_token)
if [ -z "$bearer" ]; then
  echo "login response did not include a token" >&2
  exit 1
fi
printf 'Authorization: Bearer %s\n' "$bearer" >"$auth_header_file"

status=$(request GET /api/v1/zones '' -H "@$auth_header_file")
if [ "$status" != "200" ]; then
  echo "zone list failed with HTTP $status" >&2
  cat "$tmp" >&2
  exit 1
fi
zone_id=$(cat "$tmp" | json_find_zone_id)
if [ -n "$zone_id" ]; then
  echo "zone already registered: $domain id=$zone_id"
else
  zone_body=$(node -e 'console.log(JSON.stringify({name:process.argv[1],type:"primary",defaultTtl:Number(process.argv[2]),owner:process.argv[3]}))' "$domain" "$ttl" "$owner")
  status=$(request POST /api/v1/zones "$zone_body" -H "@$auth_header_file" -H "Idempotency-Key: onprem-zone-$domain-$(date +%s)")
  if [ "$status" != "201" ]; then
    echo "zone create failed with HTTP $status" >&2
    cat "$tmp" >&2
    exit 1
  fi

  zone_id=$(cat "$tmp" | json_get_id)
  echo "zone registered through Manager API: $domain id=$zone_id"
fi

status=$(request GET /api/v1/dns/provider/zones '' -H "@$auth_header_file")
if [ "$status" = "200" ] && [ -n "$(cat "$tmp" | json_has_zone_name)" ]; then
  echo "zone already present in DNS provider: $domain"
  exit 0
fi

if [ "${HEXDNS_ALLOW_DIRECT_DNS_APPLY:-false}" != "true" ]; then
  echo "zone not applied to DNS provider because HEXDNS_ALLOW_DIRECT_DNS_APPLY is not true" >&2
  exit 1
fi

apply_body=$(node -e 'console.log(JSON.stringify({operation:"create_zone",zoneId:process.argv[1],reason:"on-prem bootstrap zone registration"}))' "$zone_id")
status=$(request POST /api/v1/dns/apply "$apply_body" -H "@$auth_header_file" -H "Idempotency-Key: onprem-zone-apply-$domain-$(date +%s)")
if [ "$status" != "200" ]; then
  echo "zone DNS apply failed with HTTP $status" >&2
  cat "$tmp" >&2
  exit 1
fi

echo "zone applied to DNS provider: $domain"
