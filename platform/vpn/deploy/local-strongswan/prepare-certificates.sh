#!/bin/sh
set -eu
umask 077

: "${DEMO_IP:?DEMO_IP is required}"

required_file() {
  if [ ! -s "$1" ]; then
    echo "Required local-validation PKI input is unavailable: $1" >&2
    exit 78
  fi
}

required_file /tls/demo-ca.pem
required_file /secrets/demo-ca-private.pem
required_file /tunnel/tunnel-ca.pem
required_file /tunnel/tunnel-ca-key.pem
required_file /trust/firewall-policy-signing-public.pem

work=/tmp/local-validation-pki
rm -rf "$work"
mkdir -p "$work"

issue_certificate() {
  name="$1"
  bits="$2"
  subject="$3"
  san="$4"
  ca_certificate="$5"
  ca_key="$6"
  extended_key_usage="$7"

  openssl genpkey \
    -algorithm RSA \
    -pkeyopt "rsa_keygen_bits:$bits" \
    -out "$work/$name-key.pem"
  openssl req \
    -new \
    -sha256 \
    -key "$work/$name-key.pem" \
    -out "$work/$name.csr" \
    -subj "/CN=$subject"
  {
    echo "subjectAltName=$san"
    echo "basicConstraints=critical,CA:FALSE"
    echo "keyUsage=critical,digitalSignature,keyEncipherment"
    echo "extendedKeyUsage=$extended_key_usage"
  } > "$work/$name.ext"
  openssl x509 \
    -req \
    -sha256 \
    -days 30 \
    -in "$work/$name.csr" \
    -CA "$ca_certificate" \
    -CAkey "$ca_key" \
    -CAcreateserial \
    -out "$work/$name.pem" \
    -extfile "$work/$name.ext"

  openssl verify -CAfile "$ca_certificate" "$work/$name.pem"
  openssl x509 -in "$work/$name.pem" -pubkey -noout \
    | openssl pkey -pubin -outform DER \
    | sha256sum > "$work/$name-cert-public.sha256"
  openssl pkey -in "$work/$name-key.pem" -pubout -outform DER \
    | sha256sum > "$work/$name-key-public.sha256"
  cmp "$work/$name-cert-public.sha256" "$work/$name-key-public.sha256"
}

certificate_matches_key() {
  certificate="$1"
  private_key="$2"
  openssl x509 -in "$certificate" -pubkey -noout \
    | openssl pkey -pubin -outform DER \
    | sha256sum > "$work/existing-cert-public.sha256"
  openssl pkey -in "$private_key" -pubout -outform DER \
    | sha256sum > "$work/existing-key-public.sha256"
  cmp "$work/existing-cert-public.sha256" "$work/existing-key-public.sha256"
}

issue_certificate \
  web \
  3072 \
  secure-transmission.local \
  "DNS:secure-transmission.local,IP:$DEMO_IP" \
  /tls/demo-ca.pem \
  /secrets/demo-ca-private.pem \
  serverAuth
issue_certificate \
  gateway \
  2048 \
  demo-gateway-1 \
  "DNS:restricted-app.campus.internal,IP:$DEMO_IP,URI:urn:secure-transmission:gateway:demo-gateway-1" \
  /tunnel/tunnel-ca.pem \
  /tunnel/tunnel-ca-key.pem \
  serverAuth
issue_certificate \
  app \
  2048 \
  restricted-app.campus.internal \
  "DNS:restricted-app.campus.internal,DNS:demo-app,IP:10.81.0.10" \
  /tunnel/tunnel-ca.pem \
  /tunnel/tunnel-ca-key.pem \
  serverAuth

# The broker credential is deliberately distinct from the IKE/admission
# server certificate and has clientAuth only. Keep it stable across routine
# demo restarts so its database-bound SHA-256 thumbprint remains valid.
if [ -s /tunnel/gateway-agent-client.pem ] \
  && [ -s /tunnel/gateway-agent-client-key.pem ] \
  && openssl verify -CAfile /tunnel/tunnel-ca.pem /tunnel/gateway-agent-client.pem >/dev/null 2>&1 \
  && openssl x509 -checkend 86400 -noout -in /tunnel/gateway-agent-client.pem >/dev/null 2>&1 \
  && openssl x509 -in /tunnel/gateway-agent-client.pem -purpose 2>/dev/null | grep -q 'SSL client : Yes' \
  && openssl x509 -in /tunnel/gateway-agent-client.pem -purpose 2>/dev/null | grep -q 'SSL server : No' \
  && certificate_matches_key /tunnel/gateway-agent-client.pem /tunnel/gateway-agent-client-key.pem; then
  install -m 0600 /tunnel/gateway-agent-client.pem "$work/gateway-agent-client.pem"
  install -m 0600 /tunnel/gateway-agent-client-key.pem "$work/gateway-agent-client-key.pem"
else
  issue_certificate \
    gateway-agent-client \
    2048 \
    demo-gateway-agent \
    "URI:urn:secure-transmission:gateway:demo-gateway-1" \
    /tunnel/tunnel-ca.pem \
    /tunnel/tunnel-ca-key.pem \
    clientAuth
fi

openssl x509 -in "$work/web.pem" -checkhost secure-transmission.local -noout
openssl x509 -in "$work/web.pem" -checkip "$DEMO_IP" -noout
openssl x509 -in "$work/gateway.pem" -checkip "$DEMO_IP" -noout
openssl x509 -in "$work/gateway.pem" -checkhost restricted-app.campus.internal -noout
openssl x509 -in "$work/gateway.pem" -noout -ext subjectAltName \
  | grep -q 'URI:urn:secure-transmission:gateway:demo-gateway-1'
openssl x509 -in "$work/app.pem" -checkhost restricted-app.campus.internal -noout
openssl x509 -in "$work/app.pem" -checkip 10.81.0.10 -noout
openssl x509 -in "$work/gateway-agent-client.pem" -purpose \
  | grep -q 'SSL client : Yes'
openssl x509 -in "$work/gateway-agent-client.pem" -purpose \
  | grep -q 'SSL server : No'

openssl x509 -in "$work/gateway-agent-client.pem" -outform DER \
  | sha256sum \
  | awk '{print $1}' > "$work/gateway-agent-client.sha256"

cat "$work/web.pem" /tls/demo-ca.pem > "$work/fullchain.pem"

# NGINX requires a parseable CRL before enabling its device-mTLS listener.
# This local CRL is an empty, short-lived TLS handshake input; authoritative
# device revocation is checked again by the API against the credential store
# on every managed-client request.
crl_work="$work/crl"
mkdir -p "$crl_work/newcerts"
: > "$crl_work/index.txt"
printf '1000\n' > "$crl_work/serial"
printf '1000\n' > "$crl_work/crlnumber"
cat > "$crl_work/openssl.cnf" <<EOF
[ ca ]
default_ca = demo_ca

[ demo_ca ]
database = $crl_work/index.txt
new_certs_dir = $crl_work/newcerts
certificate = /tunnel/tunnel-ca.pem
private_key = /tunnel/tunnel-ca-key.pem
serial = $crl_work/serial
crlnumber = $crl_work/crlnumber
default_md = sha256
default_days = 30
default_crl_days = 1
policy = policy_any
unique_subject = no

[ policy_any ]
commonName = supplied
EOF
openssl ca \
  -config "$crl_work/openssl.cnf" \
  -gencrl \
  -batch \
  -out "$work/tunnel-ca.crl.pem"
openssl crl -in "$work/tunnel-ca.crl.pem" -noout -nextupdate

install -m 0644 "$work/fullchain.pem" /tls/fullchain.pem
install -m 0644 "$work/web-key.pem" /tls/privkey.pem
install -m 0644 "$work/gateway.pem" /tunnel/gateway.pem
install -m 0644 "$work/gateway-key.pem" /tunnel/gateway-key.pem
install -m 0644 "$work/app.pem" /tunnel/app.pem
install -m 0644 "$work/app-key.pem" /tunnel/app-key.pem
install -m 0644 "$work/tunnel-ca.crl.pem" /tunnel/tunnel-ca.crl.pem
install -m 0644 "$work/gateway-agent-client.pem" /tunnel/gateway-agent-client.pem
install -m 0600 "$work/gateway-agent-client-key.pem" /tunnel/gateway-agent-client-key.pem
install -m 0644 "$work/gateway-agent-client.sha256" /tunnel/gateway-agent-client.sha256

if [ ! -s /secrets/firewall-ack-signing-private.pem ]; then
  openssl genpkey -algorithm ED25519 \
    -out /secrets/firewall-ack-signing-private.pem
fi
openssl pkey \
  -in /secrets/firewall-ack-signing-private.pem \
  -pubout \
  -out /trust/firewall-ack-signing-public.pem

policy_public_key=$(awk '{printf "%s\\n", $0}' /trust/firewall-policy-signing-public.pem)
ack_public_key=$(awk '{printf "%s\\n", $0}' /trust/firewall-ack-signing-public.pem)
cat > /trust/firewall-policy-keyring.json <<EOF
{"schemaVersion":1,"keys":[{"keyId":"demo-firewall-policy-2026-01","algorithm":"Ed25519","notBefore":"2026-01-01T00:00:00.000Z","notAfter":"2030-01-01T00:00:00.000Z","publicKeyPem":"$policy_public_key"}]}
EOF
cat > /trust/firewall-ack-keyring.json <<EOF
{"schemaVersion":1,"keys":[{"keyId":"demo-gateway-1-firewall-ack-2026-a","algorithm":"Ed25519","notBefore":"2026-01-01T00:00:00.000Z","notAfter":"2030-01-01T00:00:00.000Z","publicKeyPem":"$ack_public_key"}]}
EOF

# Compose can be rendered before the broker token is commissioned. The agent
# rejects this sentinel and stays fail-closed; the bootstrap command replaces
# it atomically with the one-time raw token without ever logging that token.
if [ ! -e /secrets/demo-gateway-agent-token ]; then
  printf '%s\n' UNCOMMISSIONED > /secrets/demo-gateway-agent-token
fi
chmod 0600 \
  /secrets/firewall-ack-signing-private.pem \
  /secrets/demo-gateway-agent-token
chmod 0644 \
  /trust/firewall-ack-signing-public.pem \
  /trust/firewall-policy-keyring.json \
  /trust/firewall-ack-keyring.json

# Docker Desktop implements Compose secrets as bind mounts. The non-root API
# and app processes therefore need container-readable source modes for this
# local demo. Production uses an external secret store, not these files.
chmod 0644 \
  /tunnel/tunnel-ca.pem \
  /tunnel/tunnel-ca-key.pem \
  /secrets/device-certificate-bootstrap-hmac

printf '%s\n' "Local IKEv2 validation certificates prepared and verified."
