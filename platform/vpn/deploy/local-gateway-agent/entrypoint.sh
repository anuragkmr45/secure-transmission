#!/bin/sh
set -eu
umask 077

install -d -m 0700 /run/credentials /var/lib/secure-transmission-gateway-agent

stage() {
  source_file="$1"
  destination_file="$2"
  if [ ! -s "$source_file" ]; then
    echo "Required gateway-agent credential is unavailable: $source_file" >&2
    exit 78
  fi
  install -m 0600 "$source_file" "$destination_file"
}

stage /run/secrets/demo_tls_ca /run/credentials/broker-ca.pem
stage /run/secrets/gateway_agent_client_certificate /run/credentials/broker-client-cert.pem
stage /run/secrets/gateway_agent_client_key /run/credentials/broker-client-key.pem
stage /run/secrets/gateway_agent_token /run/credentials/broker-token
stage /run/secrets/gateway_tls_certificate /run/credentials/admission-server-cert.pem
stage /run/secrets/gateway_tls_key /run/credentials/admission-server-key.pem
stage /run/secrets/tunnel_ca /run/credentials/admission-client-ca.pem
stage /run/secrets/firewall_ack_keyring /run/credentials/firewall-ack-keyring.json

exec "$@"
