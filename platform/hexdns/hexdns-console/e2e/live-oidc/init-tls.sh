#!/usr/bin/env bash
set -euo pipefail
umask 077

: "${HEXDNS_LIVE_OIDC_KEYSTORE_PASSWORD:?keystore password is required}"
: "${HEXDNS_LIVE_OIDC_TLS_ROLE:?TLS role is required}"
: "${HEXDNS_LIVE_OIDC_TLS_DIRECTORY:?TLS directory is required}"

case "${#HEXDNS_LIVE_OIDC_KEYSTORE_PASSWORD}" in
  3[2-9]|[4-9][0-9]|1[01][0-9]|12[0-8]) ;;
  *) printf '%s\n' 'live-oidc-tls: invalid keystore password length' >&2; exit 2 ;;
esac

readonly TLS_DIR="$HEXDNS_LIVE_OIDC_TLS_DIRECTORY"

if [ ! -d "$TLS_DIR" ] || [ -L "$TLS_DIR" ]; then
  printf '%s\n' 'live-oidc-tls: TLS directory is unavailable' >&2
  exit 2
fi

create_keycloak_tls() {
  local ca_store="$TLS_DIR/hexdns-live-ca.p12"
  local ca_cert="$TLS_DIR/ca.crt"
  local store="$TLS_DIR/keycloak.p12"
  local request="$TLS_DIR/keycloak.csr"
  local certificate="$TLS_DIR/keycloak.crt"

  for path in "$ca_store" "$ca_cert" "$store" "$request" "$certificate"; do
    if [ -e "$path" ] || [ -L "$path" ]; then
      printf '%s\n' 'live-oidc-tls: Keycloak TLS output path already exists' >&2
      exit 2
    fi
  done

  keytool -genkeypair -noprompt \
    -alias hexdns-live-ca \
    -dname "CN=HexDNS Live OIDC QA CA" \
    -keyalg RSA -keysize 3072 -sigalg SHA256withRSA \
    -validity 2 -ext bc:c \
    -storetype PKCS12 -keystore "$ca_store" \
    -storepass "$HEXDNS_LIVE_OIDC_KEYSTORE_PASSWORD" \
    -keypass "$HEXDNS_LIVE_OIDC_KEYSTORE_PASSWORD" >/dev/null

  keytool -exportcert -rfc \
    -alias hexdns-live-ca \
    -keystore "$ca_store" \
    -storepass "$HEXDNS_LIVE_OIDC_KEYSTORE_PASSWORD" \
    -file "$ca_cert" >/dev/null

  keytool -genkeypair -noprompt \
    -alias keycloak \
    -dname "CN=keycloak" \
    -keyalg RSA -keysize 3072 -sigalg SHA256withRSA \
    -validity 2 -ext "SAN=dns:keycloak" \
    -storetype PKCS12 -keystore "$store" \
    -storepass "$HEXDNS_LIVE_OIDC_KEYSTORE_PASSWORD" \
    -keypass "$HEXDNS_LIVE_OIDC_KEYSTORE_PASSWORD" >/dev/null

  keytool -certreq \
    -alias keycloak \
    -keystore "$store" \
    -storepass "$HEXDNS_LIVE_OIDC_KEYSTORE_PASSWORD" \
    -file "$request" >/dev/null

  keytool -gencert -rfc \
    -alias hexdns-live-ca \
    -keystore "$ca_store" \
    -storepass "$HEXDNS_LIVE_OIDC_KEYSTORE_PASSWORD" \
    -infile "$request" \
    -outfile "$certificate" \
    -validity 2 \
    -ext "SAN=dns:keycloak" \
    -ext KU=digitalSignature,keyEncipherment \
    -ext EKU=serverAuth >/dev/null

  keytool -importcert -noprompt \
    -alias hexdns-live-ca \
    -keystore "$store" \
    -storepass "$HEXDNS_LIVE_OIDC_KEYSTORE_PASSWORD" \
    -file "$ca_cert" >/dev/null

  keytool -importcert -noprompt \
    -alias keycloak \
    -keystore "$store" \
    -storepass "$HEXDNS_LIVE_OIDC_KEYSTORE_PASSWORD" \
    -file "$certificate" >/dev/null

  rm -f -- "$ca_store" "$request" "$certificate"
  chmod 0444 "$ca_cert"
  chmod 0400 "$store"
}

create_bff_tls() {
  local key="$TLS_DIR/bff.key"
  local certificate="$TLS_DIR/bff.crt"
  local store="$TLS_DIR/bff.p12"

  for path in "$key" "$certificate" "$store"; do
    if [ -e "$path" ] || [ -L "$path" ]; then
      printf '%s\n' 'live-oidc-tls: BFF TLS output path already exists' >&2
      exit 2
    fi
  done

  openssl req -x509 -newkey rsa:3072 -sha256 -days 2 -nodes \
    -subj /CN=bff \
    -addext subjectAltName=DNS:bff \
    -addext keyUsage=critical,digitalSignature,keyEncipherment \
    -addext extendedKeyUsage=serverAuth \
    -keyout "$key" -out "$certificate" >/dev/null 2>&1
  openssl pkcs12 -export -name bff \
    -inkey "$key" -in "$certificate" -out "$store" \
    -passout env:HEXDNS_LIVE_OIDC_KEYSTORE_PASSWORD >/dev/null 2>&1

  rm -f -- "$key" "$certificate"
  chmod 0400 "$store"
}

create_manager_tls() {
  : "${HEXDNS_LIVE_OIDC_MANAGER_CLIENT_TLS_DIRECTORY:?Manager client TLS directory is required}"
  local client_tls_dir="$HEXDNS_LIVE_OIDC_MANAGER_CLIENT_TLS_DIRECTORY"
  if [ ! -d "$client_tls_dir" ] || [ -L "$client_tls_dir" ]; then
    printf '%s\n' 'live-oidc-tls: Manager client TLS directory is unavailable' >&2
    exit 2
  fi
  if [ "$client_tls_dir" = "$TLS_DIR" ]; then
    printf '%s\n' 'live-oidc-tls: Manager server and client TLS directories must be separate' >&2
    exit 2
  fi

  local ca_key="$TLS_DIR/manager-ca.key"
  local ca_cert="$TLS_DIR/manager-ca.crt"
  local client_ca_cert="$client_tls_dir/manager-ca.crt"
  local manager_key="$TLS_DIR/manager.key"
  local manager_request="$TLS_DIR/manager.csr"
  local manager_certificate="$TLS_DIR/manager.crt"
  local manager_extensions="$TLS_DIR/manager.ext"
  local client_key="$client_tls_dir/bff-manager-client.key"
  local client_request="$client_tls_dir/bff-manager-client.csr"
  local client_certificate="$client_tls_dir/bff-manager-client.crt"
  local client_extensions="$client_tls_dir/bff-manager-client.ext"
  local ca_serial="$TLS_DIR/manager-ca.srl"

  for path in \
    "$ca_key" "$ca_cert" "$client_ca_cert" "$manager_key" "$manager_request" \
    "$manager_certificate" "$manager_extensions" "$client_key" \
    "$client_request" "$client_certificate" "$client_extensions" "$ca_serial"; do
    if [ -e "$path" ] || [ -L "$path" ]; then
      printf '%s\n' 'live-oidc-tls: Manager TLS output path already exists' >&2
      exit 2
    fi
  done

  openssl req -x509 -newkey rsa:3072 -sha256 -days 2 -nodes \
    -subj /CN=HexDNS-Live-Manager-CA \
    -addext basicConstraints=critical,CA:TRUE,pathlen:0 \
    -addext keyUsage=critical,keyCertSign,cRLSign \
    -keyout "$ca_key" -out "$ca_cert" >/dev/null 2>&1

  openssl req -new -newkey rsa:3072 -sha256 -nodes \
    -subj /CN=manager \
    -keyout "$manager_key" -out "$manager_request" >/dev/null 2>&1
  printf '%s\n' \
    'subjectAltName=DNS:manager' \
    'keyUsage=critical,digitalSignature,keyEncipherment' \
    'extendedKeyUsage=serverAuth' >"$manager_extensions"
  openssl x509 -req -sha256 -days 2 \
    -in "$manager_request" -CA "$ca_cert" -CAkey "$ca_key" -CAcreateserial \
    -extfile "$manager_extensions" -out "$manager_certificate" >/dev/null 2>&1

  openssl req -new -newkey rsa:3072 -sha256 -nodes \
    -subj /CN=hexdns-console-bff \
    -keyout "$client_key" -out "$client_request" >/dev/null 2>&1
  printf '%s\n' \
    'keyUsage=critical,digitalSignature' \
    'extendedKeyUsage=clientAuth' >"$client_extensions"
  openssl x509 -req -sha256 -days 2 \
    -in "$client_request" -CA "$ca_cert" -CAkey "$ca_key" -CAserial "$ca_serial" \
    -extfile "$client_extensions" -out "$client_certificate" >/dev/null 2>&1
  install -m 0444 "$ca_cert" "$client_ca_cert"

  rm -f -- \
    "$ca_key" "$manager_request" "$manager_extensions" \
    "$client_request" "$client_extensions" "$ca_serial"
  chmod 0444 "$ca_cert" "$manager_certificate"
  chmod 0400 "$manager_key"
  chmod 0444 "$client_ca_cert" "$client_certificate"
  chmod 0400 "$client_key"
}

case "$HEXDNS_LIVE_OIDC_TLS_ROLE" in
  keycloak) create_keycloak_tls ;;
  bff) create_bff_tls ;;
  manager) create_manager_tls ;;
  *) printf '%s\n' 'live-oidc-tls: unsupported TLS role' >&2; exit 2 ;;
esac

printf 'live-oidc-tls: PASS role=%s\n' "$HEXDNS_LIVE_OIDC_TLS_ROLE"
