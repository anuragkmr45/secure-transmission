#!/bin/sh
set -eu
umask 077

# Keep all tool output, including charon, OpenSSL subject lines and peer
# identities, off the report stream. Only fixed operator messages use fd 3.
exec 3>&1
exec >/dev/null 2>&1

required_file() {
  if [ ! -s "$1" ]; then
    echo "Required IKE integration input is unavailable." >&3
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
  echo "Protected application was directly reachable before IKE." >&3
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
    echo "Integration client charon did not become ready." >&3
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
  echo "No commissioned virtual IPv4 address was assigned." >&3
  exit 78
fi

dns_answer=$(dig +short @10.81.0.53 restricted-app.campus.internal A)
if [ "$dns_answer" != "10.81.0.10" ]; then
  echo "Protected DNS returned an unexpected answer." >&3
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
  echo "Protected application forwarding bypassed the exact policy-tuple gate." >&3
  exit 78
fi

# Aggregate metadata only. Never fall back to a state or policy dump.
sad=$(ip xfrm state count) || exit 78
spd=$(ip xfrm policy count) || exit 78
printf '%s\n' "$sad" | awk 'NR != 1 || NF != 3 || $1 != "SAD" || $2 != "count" || $3 !~ /^[1-9][0-9]*$/ {exit 1}' || exit 78
printf '%s\n' "$spd" | awk 'NR != 1 || NF != 7 || $1 != "SPD" || $2 != "IN" || $3 !~ /^[1-9][0-9]*$/ || $4 != "OUT" || $5 !~ /^[1-9][0-9]*$/ || $6 != "FWD" || $7 !~ /^[0-9]+$/ {exit 1}' || exit 78

printf '%s\n' \
  "PASS: strongSwan IKEv2 established; aggregate XFRM state and policy present; protected DNS works and the ungranted application remains closed." >&3
