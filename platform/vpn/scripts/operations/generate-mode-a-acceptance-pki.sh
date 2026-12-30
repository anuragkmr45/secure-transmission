#!/usr/bin/env bash

set -Eeuo pipefail
IFS=$'\n\t'

usage() {
  cat <<'EOF'
Usage: generate-mode-a-acceptance-pki.sh --output-directory ABSOLUTE_PATH [options]

Creates an isolated, non-production Secure Transmission Mode-A PKI without
network access. The output directory must not already exist.

Options:
  --domain NAME          Lab suffix (default: securetransmission.local)
  --postgres-ip IPV4     PostgreSQL address (default: 10.60.60.65)
  --gateway ID=IPV4      Repeat once per gateway. Defaults to st-gw01..04 at
                         10.60.40.11..14 when omitted.
  --leaf-days N          Leaf lifetime, 1..397 days (default: 90)
  -h, --help             Show this help.

This script creates acceptance-only software CA keys. It does not provide HSM,
independent RA, OCSP, trusted attestation, HA, or production key custody.
EOF
}

die() {
  printf 'ERROR: %s\n' "$*" >&2
  exit 1
}

require_command() {
  command -v "$1" >/dev/null 2>&1 || die "required command is missing: $1"
}

validate_ipv4() {
  printf '%s\n' "$1" | awk -F. '
    NF != 4 { exit 1 }
    {
      for (i = 1; i <= 4; i++) {
        if ($i !~ /^[0-9]+$/ || $i < 0 || $i > 255) exit 1
        if (length($i) > 1 && substr($i, 1, 1) == "0") exit 1
      }
    }
  '
}

output_directory=""
domain="securetransmission.local"
postgres_ip="10.60.60.65"
leaf_days=90
gateways=()

while (($#)); do
  case "$1" in
    --output-directory)
      output_directory="${2:?--output-directory requires a value}"
      shift 2
      ;;
    --domain)
      domain="${2:?--domain requires a value}"
      shift 2
      ;;
    --postgres-ip)
      postgres_ip="${2:?--postgres-ip requires a value}"
      shift 2
      ;;
    --gateway)
      gateways+=("${2:?--gateway requires ID=IPV4}")
      shift 2
      ;;
    --leaf-days)
      leaf_days="${2:?--leaf-days requires a value}"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *) die "unknown argument: $1" ;;
  esac
done

require_command awk
require_command cmp
require_command find
require_command openssl
require_command sha256sum

[[ -n "$output_directory" ]] || die "--output-directory is required"
[[ "$output_directory" = /* ]] || die "--output-directory must be absolute"
[[ "$output_directory" != *[[:space:]]* ]] \
  || die "--output-directory must not contain whitespace"
[[ ! -e "$output_directory" && ! -L "$output_directory" ]] \
  || die "output directory already exists; refusing to overwrite it"
[[ "$domain" =~ ^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$ ]] \
  || die "--domain must be a lowercase DNS name"
validate_ipv4 "$postgres_ip" || die "--postgres-ip must be canonical IPv4"
[[ "$leaf_days" =~ ^[0-9]+$ ]] \
  && ((leaf_days >= 1 && leaf_days <= 397)) \
  || die "--leaf-days must be an integer from 1 through 397"

if ((${#gateways[@]} == 0)); then
  gateways=(
    "st-gw01=10.60.40.11"
    "st-gw02=10.60.40.12"
    "st-gw03=10.60.40.13"
    "st-gw04=10.60.40.14"
  )
fi

declare -A seen_gateway_ids=()
declare -A seen_gateway_ips=()
for gateway in "${gateways[@]}"; do
  [[ "$gateway" == *=* ]] || die "gateway must use ID=IPV4: $gateway"
  gateway_id="${gateway%%=*}"
  gateway_ip="${gateway#*=}"
  [[ "$gateway_id" =~ ^[a-z0-9][a-z0-9-]{2,62}$ ]] \
    || die "gateway ID is invalid: $gateway_id"
  validate_ipv4 "$gateway_ip" || die "gateway IP is invalid: $gateway_ip"
  [[ -z "${seen_gateway_ids[$gateway_id]:-}" ]] \
    || die "duplicate gateway ID: $gateway_id"
  [[ -z "${seen_gateway_ips[$gateway_ip]:-}" ]] \
    || die "duplicate gateway IP: $gateway_ip"
  seen_gateway_ids[$gateway_id]=1
  seen_gateway_ips[$gateway_ip]=1
done
unset gateway gateway_id gateway_ip

umask 077
private_directory="$output_directory/private"
public_directory="$output_directory/public"
kubernetes_directory="$output_directory/kubernetes"
transfer_directory="$output_directory/transfer"
evidence_directory="$output_directory/evidence"
mkdir -p "$private_directory" "$public_directory" \
  "$kubernetes_directory" "$transfer_directory" "$evidence_directory"

make_ca() {
  local ca_name="$1" ca_subject="$2"
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 \
    -out "$private_directory/$ca_name.key"
  openssl req -new -x509 -sha384 -days 730 \
    -key "$private_directory/$ca_name.key" \
    -subj "/CN=$ca_subject" \
    -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' \
    -addext 'keyUsage=critical,keyCertSign,cRLSign' \
    -addext 'subjectKeyIdentifier=hash' \
    -out "$public_directory/$ca_name.pem"
}

make_ca st-server-ca "Secure Transmission Mode A Server CA"
make_ca st-device-ca "Secure Transmission Mode A Device CA"
make_ca st-broker-client-ca "Secure Transmission Mode A Broker Client CA"

issue_server_leaf() {
  local leaf="$1" common_name="$2" subject_alt_name="$3"
  local csr="$private_directory/$leaf.csr"
  local extension_file="$private_directory/$leaf.ext"
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 \
    -out "$private_directory/$leaf.key"
  openssl req -new -sha384 -key "$private_directory/$leaf.key" \
    -subj "/CN=$common_name" -out "$csr"
  {
    printf 'basicConstraints=critical,CA:FALSE\n'
    printf 'keyUsage=critical,digitalSignature,keyEncipherment\n'
    printf 'extendedKeyUsage=serverAuth\n'
    printf 'subjectAltName=%s\n' "$subject_alt_name"
    printf 'subjectKeyIdentifier=hash\n'
    printf 'authorityKeyIdentifier=keyid,issuer\n'
  } >"$extension_file"
  openssl x509 -req -sha384 -days "$leaf_days" \
    -in "$csr" \
    -CA "$public_directory/st-server-ca.pem" \
    -CAkey "$private_directory/st-server-ca.key" \
    -CAcreateserial -extfile "$extension_file" \
    -out "$public_directory/$leaf.pem"
  openssl verify -CAfile "$public_directory/st-server-ca.pem" \
    "$public_directory/$leaf.pem" >/dev/null
  cmp \
    <(openssl x509 -in "$public_directory/$leaf.pem" -pubkey -noout) \
    <(openssl pkey -in "$private_directory/$leaf.key" -pubout) >/dev/null
  rm -f -- "$csr" "$extension_file"
}

issue_server_leaf st-portal "$domain" "DNS:$domain,DNS:broker.$domain"
issue_server_leaf st-postgres "st-postgres.$domain" \
  "DNS:st-postgres.$domain,IP:$postgres_ip"

for gateway in "${gateways[@]}"; do
  gateway_id="${gateway%%=*}"
  gateway_ip="${gateway#*=}"
  issue_server_leaf "$gateway_id" "$gateway_id.$domain" \
    "DNS:$gateway_id.$domain,IP:$gateway_ip,URI:urn:secure-transmission:gateway:$gateway_id"
  issue_server_leaf "$gateway_id-admission" "$gateway_id" \
    "IP:$gateway_ip,URI:urn:secure-transmission:gateway:$gateway_id"
done

init_crl_ca() {
  local ca_name="$1"
  local database_directory="$private_directory/$ca_name-db"
  mkdir -p "$database_directory/newcerts"
  : >"$database_directory/index.txt"
  printf 'unique_subject = no\n' >"$database_directory/index.txt.attr"
  printf '1000\n' >"$database_directory/serial"
  printf '1000\n' >"$database_directory/crlnumber"
  cat >"$private_directory/$ca_name.cnf" <<EOF
[ ca ]
default_ca = CA_default
[ CA_default ]
dir = $database_directory
database = \$dir/index.txt
new_certs_dir = \$dir/newcerts
certificate = $public_directory/$ca_name.pem
private_key = $private_directory/$ca_name.key
serial = \$dir/serial
crlnumber = \$dir/crlnumber
default_md = sha384
default_days = $leaf_days
default_crl_days = 1
policy = policy_exact
unique_subject = no
[ policy_exact ]
commonName = supplied
EOF
}

init_crl_ca st-device-ca
init_crl_ca st-broker-client-ca

issue_broker_client() {
  local gateway_id="$1"
  local csr="$private_directory/$gateway_id-broker-client.csr"
  local extension_file="$private_directory/$gateway_id-broker-client.ext"
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 \
    -out "$private_directory/$gateway_id-broker-client.key"
  openssl req -new -sha384 \
    -key "$private_directory/$gateway_id-broker-client.key" \
    -subj "/CN=$gateway_id" -out "$csr"
  cat >"$extension_file" <<EOF
[ leaf ]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=clientAuth
subjectAltName=URI:urn:secure-transmission:gateway:$gateway_id
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
EOF
  openssl ca -batch -notext \
    -config "$private_directory/st-broker-client-ca.cnf" \
    -extensions leaf -extfile "$extension_file" \
    -in "$csr" -out "$public_directory/$gateway_id-broker-client.pem"
  openssl verify -CAfile "$public_directory/st-broker-client-ca.pem" \
    "$public_directory/$gateway_id-broker-client.pem" >/dev/null
  cmp \
    <(openssl x509 -in "$public_directory/$gateway_id-broker-client.pem" -pubkey -noout) \
    <(openssl pkey -in "$private_directory/$gateway_id-broker-client.key" -pubout) >/dev/null
  rm -f -- "$csr" "$extension_file"
}

for gateway in "${gateways[@]}"; do
  issue_broker_client "${gateway%%=*}"
done

openssl ca -gencrl -config "$private_directory/st-device-ca.cnf" \
  -out "$public_directory/st-device-ca.crl.pem"
openssl ca -gencrl -config "$private_directory/st-broker-client-ca.cnf" \
  -out "$public_directory/st-broker-client-ca.crl.pem"

cp "$public_directory/st-device-ca.pem" \
  "$kubernetes_directory/device-certificate-ca.pem"
cp "$private_directory/st-device-ca.key" \
  "$kubernetes_directory/device-certificate-ca.key"
openssl rand -base64 48 \
  >"$kubernetes_directory/device-certificate-bootstrap-hmac-secret"
cat "$public_directory/st-device-ca.pem" \
  "$public_directory/st-broker-client-ca.pem" \
  >"$kubernetes_directory/tunnel-client-ca.pem"
cat "$public_directory/st-device-ca.crl.pem" \
  "$public_directory/st-broker-client-ca.crl.pem" \
  >"$kubernetes_directory/tunnel-client-crl.pem"
cp "$public_directory/st-portal.pem" "$kubernetes_directory/tls.crt"
cp "$private_directory/st-portal.key" "$kubernetes_directory/tls.key"
cp "$public_directory/st-server-ca.pem" "$kubernetes_directory/portal-ca.pem"
cp "$public_directory/st-server-ca.pem" "$kubernetes_directory/database-ca.crt"

cp "$public_directory/st-server-ca.pem" "$transfer_directory/st-control-plane-ca.pem"
cp "$public_directory/st-server-ca.pem" "$transfer_directory/st-postgres-ca.pem"
cp "$public_directory/st-postgres.pem" "$transfer_directory/st-postgres.crt"
cp "$private_directory/st-postgres.key" "$transfer_directory/st-postgres.key"
cp "$public_directory/st-device-ca.pem" "$transfer_directory/device-client-ca.pem"
cp "$public_directory/st-device-ca.pem" "$transfer_directory/tunnel-client-ca.pem"
cp "$public_directory/st-device-ca.crl.pem" "$transfer_directory/tunnel-client-crl.pem"

for gateway in "${gateways[@]}"; do
  gateway_id="${gateway%%=*}"
  cp "$public_directory/$gateway_id.pem" \
    "$transfer_directory/$gateway_id.pem"
  cp "$private_directory/$gateway_id.key" \
    "$transfer_directory/$gateway_id.key"
  cp "$public_directory/$gateway_id-admission.pem" \
    "$transfer_directory/$gateway_id-admission.pem"
  cp "$private_directory/$gateway_id-admission.key" \
    "$transfer_directory/$gateway_id-admission.key"
  cp "$public_directory/$gateway_id-broker-client.pem" \
    "$transfer_directory/$gateway_id-broker-client.pem"
  cp "$private_directory/$gateway_id-broker-client.key" \
    "$transfer_directory/$gateway_id-broker-client.key"
done

find "$output_directory" -type d -exec chmod 0700 {} +
find "$output_directory" -type f -exec chmod 0600 {} +
find "$public_directory" -type f -exec chmod 0644 {} +
find "$kubernetes_directory" -type f -name '*.pem' -exec chmod 0644 {} +
find "$transfer_directory" -type f -name '*.pem' -exec chmod 0644 {} +

for certificate in "$public_directory"/*.pem; do
  case "$certificate" in
    *.crl.pem) continue ;;
  esac
  openssl x509 -in "$certificate" -checkend 86400 -noout >/dev/null
done
openssl crl -in "$public_directory/st-device-ca.crl.pem" \
  -noout -issuer -lastupdate -nextupdate \
  >"$evidence_directory/device-crl.txt"
openssl crl -in "$public_directory/st-broker-client-ca.crl.pem" \
  -noout -issuer -lastupdate -nextupdate \
  >"$evidence_directory/broker-client-crl.txt"

(
  cd "$output_directory"
  find public kubernetes transfer -type f -print0 \
    | sort -z \
    | xargs -0 sha256sum
) >"$evidence_directory/artifacts.sha256"
chmod 0600 "$evidence_directory"/*

printf 'Mode-A acceptance PKI created at %s\n' "$output_directory"
printf 'Private CA workspace: %s\n' "$private_directory"
printf 'Kubernetes inputs: %s\n' "$kubernetes_directory"
printf 'Gateway/database transfer inputs: %s\n' "$transfer_directory"
printf 'This output is acceptance-only; seal or destroy private CA material after use.\n'
