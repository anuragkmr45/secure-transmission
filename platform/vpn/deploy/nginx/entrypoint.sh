#!/bin/sh
set -eu

umask 077
mkdir -p \
  /tmp/nginx/conf.d \
  /tmp/nginx/client_temp \
  /tmp/nginx/proxy_temp \
  /tmp/nginx/fastcgi_temp \
  /tmp/nginx/uwsgi_temp \
  /tmp/nginx/scgi_temp

recovery_marker=/run/secure-transmission-gates/recovery.pending.json
recovery_token_file=/run/secure-transmission-gates/recovery.validation-token
recovery_gate_include=/tmp/nginx/recovery-gate.conf
if [ -e "$recovery_marker" ] || [ -e "$recovery_token_file" ]; then
  [ -f "$recovery_marker" ] && [ ! -L "$recovery_marker" ] \
    && [ -f "$recovery_token_file" ] && [ ! -L "$recovery_token_file" ] \
    || { echo "Incomplete or unsafe destructive-recovery gate" >&2; exit 1; }
  recovery_token="$(tr -d '\r\n' <"$recovery_token_file")"
  case "$recovery_token" in
    *[!a-f0-9]*|'') echo "Malformed destructive-recovery validation token" >&2; exit 1 ;;
  esac
  [ "${#recovery_token}" -eq 64 ] \
    || { echo "Malformed destructive-recovery validation token" >&2; exit 1; }
  printf 'if ($http_x_recovery_validation_token != "%s") { return 503; }\n' \
    "$recovery_token" >"$recovery_gate_include"
  unset recovery_token
else
  {
    printf 'if (-f /run/secure-transmission-gates/recovery.pending.json) { return 503; }\n'
    printf 'if (-f /run/secure-transmission-gates/recovery.validation-token) { return 503; }\n'
  } >"$recovery_gate_include"
fi
chmod 0600 "$recovery_gate_include"

no_sni_policy_include=/tmp/nginx/no-sni-policy.conf
case "${ALLOW_IP_NO_SNI_DEMO:-false}" in
  false)
    printf 'ssl_reject_handshake on;\n' >"$no_sni_policy_include"
    ;;
  true)
    # Browsers omit SNI when the URL contains a literal IP address. This
    # exception exists only for the disposable single-host LAN demo. It is
    # forbidden whenever the VPN broker is enabled, because certificate
    # negotiation is selected during the TLS handshake rather than by Host.
    [ "${TUNNEL_MTLS_PROXY_ENABLED:-false}" = false ] \
      || { echo "ALLOW_IP_NO_SNI_DEMO cannot be used with the tunnel mTLS broker" >&2; exit 1; }
    printf '%s\n' "${PUBLIC_FQDN:-}" | awk -F. '
      NF != 4 { exit 1 }
      {
        for (i = 1; i <= 4; i++) {
          if ($i !~ /^[0-9]+$/ || $i < 0 || $i > 255) exit 1
        }
      }
    ' || { echo "ALLOW_IP_NO_SNI_DEMO requires PUBLIC_FQDN to be an IPv4 literal" >&2; exit 1; }
    printf 'ssl_reject_handshake off;\n' >"$no_sni_policy_include"
    ;;
  *)
    echo "ALLOW_IP_NO_SNI_DEMO must be true or false" >&2
    exit 1
    ;;
esac
chmod 0600 "$no_sni_policy_include"

# HAProxy cannot preserve the administrator's source address in the TCP source
# tuple when it opens a new backend connection. Kubernetes deployments may
# therefore opt in to PROXY protocol v2. Merely enabling the listen parameter
# is not enough: only canonical, explicitly commissioned immediate load-
# balancer CIDRs are trusted to replace $remote_addr. Compose remains off by
# default and does not accept a PROXY preamble on either edge listener.
edge_real_ip_include=/tmp/nginx/edge-real-ip.conf
edge_proxy_protocol_trusted_cidrs="${EDGE_PROXY_PROTOCOL_TRUSTED_CIDRS:-}"
case "${EDGE_PROXY_PROTOCOL_ENABLED:-false}" in
  true)
    export EDGE_PROXY_PROTOCOL_LISTEN_PARAMETER=proxy_protocol
    : >"$edge_real_ip_include"
    printf '%s\n' "$edge_proxy_protocol_trusted_cidrs" | tr ',;' '\n\n' | while IFS= read -r cidr; do
      cidr="$(printf '%s' "$cidr" | tr -d '[:space:]')"
      [ -n "$cidr" ] || continue
      [ "$cidr" != "0.0.0.0/0" ] \
        || { echo "EDGE_PROXY_PROTOCOL_TRUSTED_CIDRS must not trust all IPv4 sources" >&2; exit 1; }
      printf '%s\n' "$cidr" | awk -F/ '
        NF != 2 || $2 !~ /^([0-9]|[12][0-9]|3[0-2])$/ { exit 1 }
        {
          split($1, octets, ".")
          if (length(octets) != 4) exit 1
          for (i = 1; i <= 4; i++) {
            if (octets[i] !~ /^[0-9]+$/ || octets[i] < 0 || octets[i] > 255) exit 1
            if (length(octets[i]) > 1 && substr(octets[i], 1, 1) == "0") exit 1
          }
          address = (((octets[1] * 256) + octets[2]) * 256 + octets[3]) * 256 + octets[4]
          block = 2 ^ (32 - $2)
          if ((address % block) != 0) exit 1
        }
      ' || { echo "EDGE_PROXY_PROTOCOL_TRUSTED_CIDRS contains a non-canonical IPv4 CIDR: $cidr" >&2; exit 1; }
      printf 'set_real_ip_from %s;\n' "$cidr" >>"$edge_real_ip_include"
    done
    grep -q '^set_real_ip_from ' "$edge_real_ip_include" \
      || { echo "EDGE_PROXY_PROTOCOL_TRUSTED_CIDRS must contain at least one exact load-balancer CIDR" >&2; exit 1; }
    {
      printf 'real_ip_header proxy_protocol;\n'
      printf 'real_ip_recursive off;\n'
    } >>"$edge_real_ip_include"
    ;;
  false)
    export EDGE_PROXY_PROTOCOL_LISTEN_PARAMETER=
    : >"$edge_real_ip_include"
    ;;
  *)
    echo "EDGE_PROXY_PROTOCOL_ENABLED must be true or false" >&2
    exit 1
    ;;
esac
chmod 0600 "$edge_real_ip_include"

admin_portal_allow_include=/tmp/nginx/admin-portal-allow.conf
admin_portal_allow_cidrs="${ADMIN_PORTAL_ALLOW_CIDRS:-0.0.0.0/0}"
: >"$admin_portal_allow_include"
printf '%s\n' "$admin_portal_allow_cidrs" | tr ',;' '\n\n' | while IFS= read -r cidr; do
  cidr="$(printf '%s' "$cidr" | tr -d '[:space:]')"
  [ -n "$cidr" ] || continue
  printf '%s\n' "$cidr" | awk '
    $0 !~ /^([0-9]{1,3}\.){3}[0-9]{1,3}\/([0-9]|[12][0-9]|3[0-2])$/ { exit 1 }
    {
      split($0, parts, "/")
      split(parts[1], octets, ".")
      for (i = 1; i <= 4; i++) {
        if (octets[i] < 0 || octets[i] > 255) exit 1
      }
    }
  ' || { echo "ADMIN_PORTAL_ALLOW_CIDRS contains an invalid IPv4 CIDR: $cidr" >&2; exit 1; }
  printf 'allow %s;\n' "$cidr" >>"$admin_portal_allow_include"
done
grep -q '^allow ' "$admin_portal_allow_include" \
  || { echo "ADMIN_PORTAL_ALLOW_CIDRS must contain at least one IPv4 CIDR" >&2; exit 1; }
printf 'deny all;\n' >>"$admin_portal_allow_include"
chmod 0600 "$admin_portal_allow_include"

mtls_server_include=/tmp/nginx/mtls-server.conf
case "${TUNNEL_MTLS_PROXY_ENABLED:-false}" in
  true)
    test -s /run/secrets/tunnel_client_ca \
      || { echo "Tunnel mTLS client CA is missing" >&2; exit 1; }
    test -s /run/secrets/tunnel_client_crl \
      || { echo "Tunnel mTLS client CRL is missing" >&2; exit 1; }
    {
      printf 'ssl_client_certificate /run/secrets/tunnel_client_ca;\n'
      printf 'ssl_crl /run/secrets/tunnel_client_crl;\n'
      printf 'ssl_verify_client on;\n'
      printf 'ssl_verify_depth 4;\n'
    } >"$mtls_server_include"
    ;;
  false)
    {
      printf 'ssl_verify_client off;\n'
      printf 'return 503;\n'
    } >"$mtls_server_include"
    ;;
  *)
    echo "TUNNEL_MTLS_PROXY_ENABLED must be true or false" >&2
    exit 1
    ;;
esac
chmod 0600 "$mtls_server_include"

exec /docker-entrypoint.sh "$@"
