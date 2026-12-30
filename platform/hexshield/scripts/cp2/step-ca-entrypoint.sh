#!/bin/sh
set -eu

if [ ! -f /home/step/config/ca.json ]; then
  step ca init \
    --deployment-type standalone \
    --name "HexShield Development CA" \
    --dns hexshield-step-ca \
    --dns step-ca.hexshield.test \
    --dns localhost \
    --dns 127.0.0.1 \
    --address :9000 \
    --provisioner admin \
    --password-file /run/secrets/step_ca_password \
    --provisioner-password-file /run/secrets/step_ca_password \
    --with-ca-url https://hexshield-step-ca:9000 \
    --acme >/tmp/hexshield-step-ca-init.log 2>&1 || {
      echo "hexshield step-ca initialization failed; logs withheld to avoid secret disclosure" >&2
      exit 1
    }
  echo "hexshield step-ca development CA initialized"
fi

cp /run/secrets/step_ca_password /home/step/secrets/password
chmod 600 /home/step/secrets/password
chmod 755 /home/step /home/step/certs
chmod 644 /home/step/certs/root_ca.crt

exec /usr/local/bin/step-ca --password-file /home/step/secrets/password /home/step/config/ca.json
