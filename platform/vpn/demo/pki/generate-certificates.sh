#!/bin/sh
set -eu
umask 077

apk add --no-cache openssl >/dev/null

out=/out
clients="$out/clients"
mkdir -p "$clients"

write_bundle_manifest() {
  bundle="$1"
  (
    cd "$bundle"
    sha256sum \
      tunnel-ca.cer \
      device-client.pfx \
      device-client-compatible.pfx \
      demo-bundle-password.txt \
      install-secure-app-client.ps1 > client-bundle-manifest.sha256
  )
  chmod 0644 "$bundle/client-bundle-manifest.sha256"
}

if [ ! -s "$out/tunnel-ca-key.pem" ] || [ ! -s "$out/tunnel-ca.pem" ]; then
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$out/tunnel-ca-key.pem"
  openssl req -x509 -new -sha256 -days 365 -key "$out/tunnel-ca-key.pem" -out "$out/tunnel-ca.pem" \
    -subj "/CN=Secure Transmission Demo Tunnel CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign"
fi
openssl x509 -in "$out/tunnel-ca.pem" -outform DER -out "$out/tunnel-ca.cer"

issue_server() {
  name="$1"
  subject="$2"
  san="$3"
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$out/$name-key.pem"
  openssl req -new -sha256 -key "$out/$name-key.pem" -out "$out/$name.csr" -subj "/CN=$subject"
  {
    echo "subjectAltName=$san"
    echo "basicConstraints=critical,CA:FALSE"
    echo "keyUsage=critical,digitalSignature,keyEncipherment"
    echo "extendedKeyUsage=serverAuth"
  } > "$out/$name.ext"
  openssl x509 -req -sha256 -days 90 -in "$out/$name.csr" -CA "$out/tunnel-ca.pem" \
    -CAkey "$out/tunnel-ca-key.pem" -CAcreateserial -out "$out/$name.pem" -extfile "$out/$name.ext"
  rm -f "$out/$name.csr" "$out/$name.ext"
}

issue_server gateway "$DEMO_IP" "IP:$DEMO_IP"
issue_server app restricted-app.campus.internal \
  "DNS:restricted-app.campus.internal,DNS:demo-app,IP:10.81.0.10"

while IFS="	" read -r device_id external_id hostname serial; do
  serial=$(printf '%s' "$serial" | tr -d '\r')
  [ -n "$device_id" ] || continue
  bundle="$clients/$external_id"
  mkdir -p "$bundle"
  if [ -s "$bundle/device-client.pfx" ]; then
    # Normalize older bundles so neither PFX contains the trust anchor. A PFX
    # carrying its root can trigger an interactive Windows trust prompt before
    # the installer can apply the administrator/pre-provisioning gate.
    openssl pkcs12 -in "$bundle/device-client.pfx" -passin "file:$out/client-bundle-password.txt" \
      -clcerts -nodes -out "$bundle/device-client-normalize.pem"
    openssl pkcs12 -export -name "Secure Transmission - $hostname" \
      -in "$bundle/device-client-normalize.pem" \
      -out "$bundle/device-client.pfx.new" -passout "file:$out/client-bundle-password.txt"
    mv "$bundle/device-client.pfx.new" "$bundle/device-client.pfx"
    openssl pkcs12 -export -legacy -name "Secure Transmission - $hostname" \
      -in "$bundle/device-client-normalize.pem" \
      -out "$bundle/device-client-compatible.pfx" -passout "file:$out/client-bundle-password.txt"
    rm -f "$bundle/device-client-normalize.pem"
    cp "$out/tunnel-ca.cer" "$bundle/tunnel-ca.cer"
    cp "$out/client-bundle-password.txt" "$bundle/demo-bundle-password.txt"
    cp /templates/install-secure-app-client.ps1 "$bundle/install-secure-app-client.ps1"
    chmod 0600 "$bundle/demo-bundle-password.txt"
    write_bundle_manifest "$bundle"
    continue
  fi
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$bundle/device-key.pem"
  openssl req -new -sha256 -key "$bundle/device-key.pem" -out "$bundle/device.csr" \
    -subj "/CN=$device_id/OU=$external_id"
  {
    echo "basicConstraints=critical,CA:FALSE"
    echo "keyUsage=critical,digitalSignature"
    echo "extendedKeyUsage=clientAuth"
    echo "subjectAltName=URI:urn:secure-transmission:device:$device_id"
  } > "$bundle/device.ext"
  openssl x509 -req -sha256 -days 30 -set_serial "0x$serial" -in "$bundle/device.csr" \
    -CA "$out/tunnel-ca.pem" -CAkey "$out/tunnel-ca-key.pem" -out "$bundle/device-client.pem" -extfile "$bundle/device.ext"
  openssl pkcs12 -export -name "Secure Transmission - $hostname" \
    -inkey "$bundle/device-key.pem" -in "$bundle/device-client.pem" \
    -out "$bundle/device-client.pfx" -passout "file:$out/client-bundle-password.txt"
  openssl pkcs12 -export -legacy -name "Secure Transmission - $hostname" \
    -inkey "$bundle/device-key.pem" -in "$bundle/device-client.pem" \
    -out "$bundle/device-client-compatible.pfx" -passout "file:$out/client-bundle-password.txt"
  cp "$out/tunnel-ca.cer" "$bundle/tunnel-ca.cer"
  cp "$out/client-bundle-password.txt" "$bundle/demo-bundle-password.txt"
  cp /templates/install-secure-app-client.ps1 "$bundle/install-secure-app-client.ps1"
  chmod 0600 "$bundle/demo-bundle-password.txt"
  write_bundle_manifest "$bundle"
  rm -f "$bundle/device.csr" "$bundle/device.ext" "$bundle/device-key.pem" "$bundle/device-client.pem"
done < "$out/devices.tsv"

chmod 0600 "$out/client-bundle-password.txt"
# Docker Desktop bind-mounts the two service keys read-only into containers
# running as UID 10001, so container read permission is required on those files.
chmod 0644 "$out/tunnel-ca-key.pem" "$out/gateway-key.pem" "$out/app-key.pem" "$out/tunnel-ca.pem" "$out/tunnel-ca.cer" "$out/gateway.pem" "$out/app.pem"
