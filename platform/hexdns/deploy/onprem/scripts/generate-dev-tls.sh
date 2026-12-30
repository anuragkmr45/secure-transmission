#!/usr/bin/env sh
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
onprem_dir=$(CDPATH= cd -- "$script_dir/.." && pwd)
env_file=${HEXDNS_ENV_FILE:-$onprem_dir/.env}

if [ ! -f "$env_file" ]; then
  echo "missing env file: $env_file" >&2
  exit 1
fi

set -a
# shellcheck disable=SC1090
. "$env_file"
set +a

tls_dir=${HEXDNS_DEV_TLS_DIR:-${HEXDNS_MANAGER_TLS_DIR:-$onprem_dir/.local/tls}}
case "$tls_dir" in
  /*) ;;
  *) tls_dir="$onprem_dir/$tls_dir" ;;
esac
manager_fqdn=${HEXDNS_MANAGER_FQDN:-hexdns-manager.lan.internal}
manager_ip=${HEXDNS_MANAGEMENT_IP:-127.0.0.1}

mkdir -p "$tls_dir"

openssl genrsa -out "$tls_dir/ca.key" 2048 >/dev/null 2>&1
openssl req -x509 -new -nodes \
  -key "$tls_dir/ca.key" \
  -sha256 \
  -days 3650 \
  -subj "/CN=HexDNS Dev CA" \
  -out "$tls_dir/ca.crt" >/dev/null 2>&1

cat > "$tls_dir/server.ext" <<EOF
subjectAltName=DNS:$manager_fqdn,IP:$manager_ip
extendedKeyUsage=serverAuth
EOF

openssl genrsa -out "$tls_dir/server.key" 2048 >/dev/null 2>&1
openssl req -new \
  -key "$tls_dir/server.key" \
  -subj "/CN=$manager_fqdn" \
  -out "$tls_dir/server.csr" >/dev/null 2>&1
openssl x509 -req \
  -in "$tls_dir/server.csr" \
  -CA "$tls_dir/ca.crt" \
  -CAkey "$tls_dir/ca.key" \
  -CAcreateserial \
  -out "$tls_dir/server.crt" \
  -days 825 \
  -sha256 \
  -extfile "$tls_dir/server.ext" >/dev/null 2>&1

cat > "$tls_dir/client.ext" <<EOF
extendedKeyUsage=clientAuth
EOF

openssl genrsa -out "$tls_dir/client.key" 2048 >/dev/null 2>&1
openssl req -new \
  -key "$tls_dir/client.key" \
  -subj "/CN=hexdns-dev-client" \
  -out "$tls_dir/client.csr" >/dev/null 2>&1
openssl x509 -req \
  -in "$tls_dir/client.csr" \
  -CA "$tls_dir/ca.crt" \
  -CAkey "$tls_dir/ca.key" \
  -CAcreateserial \
  -out "$tls_dir/client.crt" \
  -days 825 \
  -sha256 \
  -extfile "$tls_dir/client.ext" >/dev/null 2>&1

# Dev-only readability for Docker Desktop bind mounts.
chmod 0644 "$tls_dir"/*

echo "generated dev TLS bundle: $tls_dir"
echo "server SAN: DNS:$manager_fqdn, IP:$manager_ip"
echo "if VM1 is already running, restart manager-api and admin-console so they load the new certificate"
