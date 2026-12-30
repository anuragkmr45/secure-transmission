#!/usr/bin/env sh
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
onprem_dir=$(CDPATH= cd -- "$script_dir/.." && pwd)
repo_dir=$(CDPATH= cd -- "$onprem_dir/../.." && pwd)
env_file=$onprem_dir/.env
console_env_file=$repo_dir/hexdns-console/.env.local

usage() {
  cat <<'USAGE'
Usage: configure-single-host-dev.sh [--force] <host-ip>

Creates the ignored local configuration for a single-machine HexDNS lab.
The host IP must be this machine's stable LAN address, for example 192.168.0.7.

Options:
  --force       Replace existing local .env files.
  -h, --help    Show this help.
USAGE
}

force=false
host_ip=""

while [ "$#" -gt 0 ]; do
  case "$1" in
    --force)
      force=true
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    --*)
      echo "unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
    *)
      if [ -n "$host_ip" ]; then
        echo "only one host IP is supported" >&2
        usage >&2
        exit 2
      fi
      host_ip=$1
      ;;
  esac
  shift
done

if [ -z "$host_ip" ]; then
  echo "host IP is required" >&2
  usage >&2
  exit 2
fi

if ! printf '%s\n' "$host_ip" | awk -F. '
  NF != 4 { exit 1 }
  {
    for (i = 1; i <= 4; i++) {
      if ($i !~ /^[0-9]+$/ || $i < 0 || $i > 255) exit 1
    }
  }
'; then
  echo "invalid IPv4 address: $host_ip" >&2
  exit 2
fi

if [ "$force" != true ] && { [ -e "$env_file" ] || [ -e "$console_env_file" ]; }; then
  echo "local configuration already exists; use --force only when replacement is intended" >&2
  exit 1
fi

if ! command -v openssl >/dev/null 2>&1; then
  echo "openssl is required to generate local development secrets" >&2
  exit 1
fi

restore_terminal() {
  if [ -t 0 ]; then
    stty echo 2>/dev/null || true
  fi
}
trap restore_terminal EXIT INT TERM

if [ -n "${HEXDNS_BOOTSTRAP_ADMIN_PASSWORD:-}" ]; then
  admin_password=$HEXDNS_BOOTSTRAP_ADMIN_PASSWORD
elif [ -t 0 ]; then
  printf 'Choose the HexDNS admin password: ' >&2
  stty -echo
  IFS= read -r admin_password
  stty echo
  printf '\nRepeat the HexDNS admin password: ' >&2
  stty -echo
  IFS= read -r admin_password_repeat
  stty echo
  printf '\n' >&2
  if [ "$admin_password" != "$admin_password_repeat" ]; then
    echo "passwords do not match" >&2
    exit 1
  fi
else
  echo "run this script from an interactive terminal so the admin password can be entered" >&2
  exit 1
fi

if [ "${#admin_password}" -lt 12 ]; then
  echo "admin password must contain at least 12 characters" >&2
  exit 1
fi
case "$admin_password" in
  *[!A-Za-z0-9._@-]*)
    echo "admin password may contain only letters, numbers, dot, underscore, @, and hyphen" >&2
    exit 1
    ;;
esac

manager_db_password=$(openssl rand -hex 24)
pdns_db_password=$(openssl rand -hex 24)
powerdns_api_key=$(openssl rand -hex 32)
version=$(python3 "$repo_dir/scripts/release/product_version.py")

umask 077
env_tmp=$(mktemp "$onprem_dir/.env.tmp.XXXXXX")
console_env_tmp=$(mktemp "$repo_dir/hexdns-console/.env.local.tmp.XXXXXX")
cleanup() {
  rm -f "$env_tmp" "$console_env_tmp"
  restore_terminal
}
trap cleanup EXIT INT TERM

cat >"$env_tmp" <<EOF
HEXDNS_COMPOSE_PROJECT_PREFIX=hexdns

HEXDNS_MANAGEMENT_IP=$host_ip
HEXDNS_DATABASE_IP=$host_ip
HEXDNS_DNS_IP=$host_ip
HEXDNS_TRUST_IP=$host_ip

HEXDNS_MANAGER_IMAGE=hexdns/manager-api:$version
HEXDNS_CONSOLE_IMAGE=hexdns/console:$version
HEXDNS_POSTGRES_IMAGE=postgres:16-alpine
HEXDNS_PDNS_AUTH_IMAGE=powerdns/pdns-auth-49:latest
HEXDNS_UNBOUND_IMAGE=mvance/unbound:latest
HEXDNS_DNSDIST_IMAGE=powerdns/dnsdist-20:2.0.7
HEXDNS_AUTO_BUILD_DEV_IMAGES=true

HEXDNS_MANAGER_DB_NAME=hexdns_manager
HEXDNS_MANAGER_DB_USER=hexdns
HEXDNS_MANAGER_DB_PASSWORD=$manager_db_password
HEXDNS_PDNS_DB_NAME=pdns
HEXDNS_PDNS_DB_USER=pdns
HEXDNS_PDNS_DB_PASSWORD=$pdns_db_password
HEXDNS_PDNS_DB_PORT=5434
HEXDNS_MANAGER_DB_SSLMODE=disable
HEXDNS_POWERDNS_API_KEY=$powerdns_api_key

HEXDNS_MANAGER_FQDN=hexdns-manager.lan.internal
HEXDNS_MANAGER_TLS_DIR=./.local/tls
HEXDNS_CONSOLE_TLS_DIR=./.local/tls
HEXDNS_MANAGER_TLS_REQUIRE_CLIENT_CERT=false
HEXDNS_MANAGER_SCHEME=https
HEXDNS_MANAGER_PORT=8443
HEXDNS_CORS_ALLOWED_ORIGINS=https://hexdns-manager.lan.internal,https://$host_ip,http://$host_ip:5173,http://hexdns-manager.lan.internal:5173,http://localhost:5173,http://127.0.0.1:5173

HEXDNS_BOOTSTRAP_ZONE=lan.internal.
HEXDNS_BOOTSTRAP_ZONE_OWNER=platform
HEXDNS_BOOTSTRAP_ZONE_TTL=300
HEXDNS_BOOTSTRAP_ADMIN_USERNAME=admin
HEXDNS_BOOTSTRAP_ADMIN_DISPLAY_NAME=Platform Admin
HEXDNS_BOOTSTRAP_ADMIN_PASSWORD=$admin_password
HEXDNS_ALLOW_DIRECT_DNS_APPLY=true
EOF

cat >"$console_env_tmp" <<EOF
VITE_HEXDNS_API_MODE=api
VITE_HEXDNS_API_BASE_URL=/
VITE_HEXDNS_USE_MOCKS=false
VITE_HEXDNS_API_TIMEOUT_MS=15000
VITE_HEXDNS_APP_VERSION=$version
VITE_HEXDNS_ENVIRONMENT=development
VITE_HEXDNS_DEV_PROXY_TARGET=https://$host_ip:8443
VITE_HEXDNS_DEV_PROXY_CA_FILE=../deploy/onprem/.local/tls/ca.crt
HEXDNS_BFF_MANAGER_URL=https://$host_ip:8443
HEXDNS_BFF_PUBLIC_ORIGIN=http://$host_ip:5173
EOF

mv "$env_tmp" "$env_file"
mv "$console_env_tmp" "$console_env_file"
chmod 0600 "$env_file" "$console_env_file"
trap restore_terminal EXIT INT TERM

echo "created: $env_file"
echo "created: $console_env_file"
echo "admin username: admin"
echo "admin password: the value entered at the prompt"
echo "next: run ./scripts/generate-dev-tls.sh"
