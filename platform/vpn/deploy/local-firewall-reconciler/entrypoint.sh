#!/bin/sh
set -eu
umask 077

install -d -m 0700 /run/credentials /var/lib/secure-transmission-firewall

if [ ! -s /run/secrets/firewall_ack_private_key ]; then
  echo "Required firewall acknowledgement signing key is unavailable" >&2
  exit 78
fi
install -m 0600 \
  /run/secrets/firewall_ack_private_key \
  /run/credentials/firewall-ack-private-key.pem
if [ ! -s /run/secrets/firewall_policy_keyring ]; then
  echo "Required firewall policy verification keyring is unavailable" >&2
  exit 78
fi
install -m 0600 \
  /run/secrets/firewall_policy_keyring \
  /run/credentials/firewall-policy-keyring.json

exec "$@"
