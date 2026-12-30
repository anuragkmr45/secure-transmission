#!/bin/sh
set -eu
umask 077

: "${DEMO_IP:?DEMO_IP is required}"
: "${DEMO_FQDN:?DEMO_FQDN is required}"
: "${DEMO_GENERATE_ONLY_TLS:=false}"
: "${DEMO_EMIT_FILE_BUNDLE:=false}"

apk add --no-cache openssl >/dev/null
work=/tmp/demo-bootstrap
mkdir -p "$work"

openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$work/demo-ca-private.pem"
openssl req -x509 -new -sha256 -days 30 -key "$work/demo-ca-private.pem" -out "$work/demo-ca.pem" \
  -subj "/CN=Secure Transmission Demo CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$work/privkey.pem"
openssl req -new -sha256 -key "$work/privkey.pem" -out "$work/server.csr" -subj "/CN=$DEMO_FQDN"
{
  echo "subjectAltName=DNS:$DEMO_FQDN,IP:$DEMO_IP"
  echo "basicConstraints=critical,CA:FALSE"
  echo "keyUsage=critical,digitalSignature,keyEncipherment"
  echo "extendedKeyUsage=serverAuth"
} > "$work/server.ext"
openssl x509 -req -sha256 -days 30 -in "$work/server.csr" -CA "$work/demo-ca.pem" \
  -CAkey "$work/demo-ca-private.pem" -CAcreateserial -out "$work/server.pem" -extfile "$work/server.ext"
cat "$work/server.pem" "$work/demo-ca.pem" > "$work/fullchain.pem"

if [ "$DEMO_GENERATE_ONLY_TLS" != "true" ]; then
  openssl genpkey -algorithm ED25519 -out "$work/policy-signing-private.pem"
  openssl pkey -in "$work/policy-signing-private.pem" -pubout -out "$work/policy-signing-public.pem"
  openssl genpkey -algorithm ED25519 -out "$work/tunnel-assertion-private.pem"
  openssl pkey -in "$work/tunnel-assertion-private.pem" -pubout -out "$work/tunnel-assertion-public.pem"
  openssl genpkey -algorithm ED25519 -out "$work/firewall-policy-signing-private.pem"
  openssl pkey -in "$work/firewall-policy-signing-private.pem" -pubout -out "$work/firewall-policy-signing-public.pem"
fi

openssl x509 -in "$work/fullchain.pem" -noout -checkend 1 >/dev/null
openssl pkey -in "$work/privkey.pem" -noout >/dev/null

emit_file() {
  printf '__SECURE_TRANSMISSION_DEMO_FILE__%s\n' "$1"
  base64 "$2" | tr -d '\n'
  printf '\n__SECURE_TRANSMISSION_DEMO_END__\n'
}

if [ "$DEMO_EMIT_FILE_BUNDLE" = "true" ]; then
  emit_file "tls/demo-ca.pem" "$work/demo-ca.pem"
  emit_file "tls/fullchain.pem" "$work/fullchain.pem"
  emit_file "tls/privkey.pem" "$work/privkey.pem"
  emit_file "secrets/demo-ca-private.pem" "$work/demo-ca-private.pem"
  if [ "$DEMO_GENERATE_ONLY_TLS" != "true" ]; then
    emit_file "secrets/policy-signing-private.pem" "$work/policy-signing-private.pem"
    emit_file "trust/policy-signing-public.pem" "$work/policy-signing-public.pem"
    emit_file "secrets/tunnel-assertion-private.pem" "$work/tunnel-assertion-private.pem"
    emit_file "trust/tunnel-assertion-public.pem" "$work/tunnel-assertion-public.pem"
    emit_file "secrets/firewall-policy-signing-private.pem" "$work/firewall-policy-signing-private.pem"
    emit_file "trust/firewall-policy-signing-public.pem" "$work/firewall-policy-signing-public.pem"
  fi
  exit 0
fi

rm -f \
  /tls/demo-ca.pem \
  /tls/fullchain.pem \
  /tls/privkey.pem \
  /secrets/demo-ca-private.pem

cp -f "$work/demo-ca.pem" /tls/demo-ca.pem
cp -f "$work/fullchain.pem" /tls/fullchain.pem
cp -f "$work/privkey.pem" /tls/privkey.pem
cp -f "$work/demo-ca-private.pem" /secrets/demo-ca-private.pem
chmod 0644 \
  /tls/demo-ca.pem \
  /tls/fullchain.pem \
  /tls/privkey.pem \
  /secrets/demo-ca-private.pem

if [ "$DEMO_GENERATE_ONLY_TLS" != "true" ]; then
  rm -f \
    /secrets/policy-signing-private.pem \
    /trust/policy-signing-public.pem \
    /secrets/tunnel-assertion-private.pem \
    /trust/tunnel-assertion-public.pem \
    /secrets/firewall-policy-signing-private.pem \
    /trust/firewall-policy-signing-public.pem

  cp -f "$work/policy-signing-private.pem" /secrets/policy-signing-private.pem
  cp -f "$work/policy-signing-public.pem" /trust/policy-signing-public.pem
  cp -f "$work/tunnel-assertion-private.pem" /secrets/tunnel-assertion-private.pem
  cp -f "$work/tunnel-assertion-public.pem" /trust/tunnel-assertion-public.pem
  cp -f "$work/firewall-policy-signing-private.pem" /secrets/firewall-policy-signing-private.pem
  cp -f "$work/firewall-policy-signing-public.pem" /trust/firewall-policy-signing-public.pem
  chmod 0644 \
    /secrets/policy-signing-private.pem \
    /trust/policy-signing-public.pem \
    /secrets/tunnel-assertion-private.pem \
    /trust/tunnel-assertion-public.pem \
    /secrets/firewall-policy-signing-private.pem \
    /trust/firewall-policy-signing-public.pem
fi

test -s /tls/demo-ca.pem
test -s /tls/fullchain.pem
test -s /tls/privkey.pem
