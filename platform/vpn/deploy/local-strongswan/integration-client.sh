#!/bin/sh
set -eu
umask 077

required_file() {
  if [ ! -s "$1" ]; then
    echo "Required IKE integration input is unavailable: $1" >&2
    exit 78
  fi
}

required_file /run/secrets/tunnel_ca
required_file /run/secrets/tunnel_ca_key

if curl \
  --connect-timeout 2 \
  --max-time 3 \
  --silent \
  --show-error \
  --cacert /run/secrets/tunnel_ca \
  --resolve restricted-app.campus.internal:8444:10.81.0.10 \
  https://restricted-app.campus.internal:8444/ \
  >/dev/null 2>&1; then
  echo "Protected application was directly reachable before IKE." >&2
  exit 78
fi

install -d -m 0755 \
  /etc/swanctl \
  /etc/swanctl/x509 \
  /etc/swanctl/x509ca \
  /etc/swanctl/private \
  /run/charon \
  /run/secure-transmission
install -m 0644 \
  /opt/secure-transmission/swanctl.integration-client.conf \
  /etc/swanctl/swanctl.conf
install -m 0644 \
  /run/secrets/tunnel_ca \
  /etc/swanctl/x509ca/tunnel-ca.pem

openssl genpkey \
  -algorithm RSA \
  -pkeyopt rsa_keygen_bits:2048 \
  -out /etc/swanctl/private/integration-client-key.pem \
  2>/dev/null
openssl req \
  -new \
  -sha256 \
  -key /etc/swanctl/private/integration-client-key.pem \
  -out /run/secure-transmission/integration-client.csr \
  -subj "/CN=ike-integration-client.secure-transmission.local"
{
  echo "subjectAltName=DNS:ike-integration-client.secure-transmission.local"
  echo "basicConstraints=critical,CA:FALSE"
  echo "keyUsage=critical,digitalSignature"
  echo "extendedKeyUsage=clientAuth"
} > /run/secure-transmission/integration-client.ext
openssl x509 \
  -req \
  -sha256 \
  -days 1 \
  -set_serial "0x$(openssl rand -hex 16)" \
  -in /run/secure-transmission/integration-client.csr \
  -CA /run/secrets/tunnel_ca \
  -CAkey /run/secrets/tunnel_ca_key \
  -out /etc/swanctl/x509/integration-client.pem \
  -extfile /run/secure-transmission/integration-client.ext
openssl verify \
  -CAfile /run/secrets/tunnel_ca \
  /etc/swanctl/x509/integration-client.pem

/usr/lib/ipsec/charon 2>&1 &
charon_pid=$!
trap 'kill "$charon_pid" 2>/dev/null || true' EXIT INT TERM

attempt=0
until swanctl --stats >/dev/null 2>&1; do
  attempt=$((attempt + 1))
  if [ "$attempt" -ge 50 ] || ! kill -0 "$charon_pid" 2>/dev/null; then
    echo "Integration client charon did not become ready." >&2
    exit 75
  fi
  sleep 0.2
done

swanctl --load-all
swanctl \
  --initiate \
  --child restricted-app \
  --timeout 30

sa_output=$(swanctl --list-sas)
printf '%s\n' "$sa_output"
printf '%s\n' "$sa_output" | grep -q 'ESTABLISHED.*IKEv2'
printf '%s\n' "$sa_output" | grep -q 'AES_CBC-256/HMAC_SHA2_384_192/PRF_HMAC_SHA2_384/ECP_384'
printf '%s\n' "$sa_output" | grep -q 'ESP:AES_GCM_16-256'
printf '%s\n' "$sa_output" | grep -q 'TUNNEL-in-UDP'

assigned_address=$(
  printf '%s\n' "$sa_output" \
    | sed -n 's/.*\[\(10\.82\.[0-9][0-9]*\.[0-9][0-9]*\)\].*/\1/p' \
    | head -n 1
)
if [ -z "$assigned_address" ]; then
  echo "No commissioned virtual IPv4 address was assigned." >&2
  exit 78
fi

dns_answer=$(dig +short @10.81.0.53 restricted-app.campus.internal A)
if [ "$dns_answer" != "10.81.0.10" ]; then
  echo "Protected DNS returned an unexpected answer: $dns_answer" >&2
  exit 78
fi

if curl \
  --connect-timeout 2 \
  --max-time 3 \
  --silent \
  --show-error \
  --cacert /run/secrets/tunnel_ca \
  --resolve restricted-app.campus.internal:8444:10.81.0.10 \
  https://restricted-app.campus.internal:8444/ \
  >/dev/null 2>&1; then
  echo "Protected application forwarding bypassed the exact policy-tuple gate." >&2
  exit 78
fi

ip xfrm state
ip xfrm policy

printf '%s\n' \
  "PASS: strongSwan IKEv2 integration established with $assigned_address; protected DNS is tunnel-only and application forwarding remains closed without an exact authenticated policy tuple."
