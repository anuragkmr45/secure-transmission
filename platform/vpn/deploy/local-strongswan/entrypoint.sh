#!/bin/sh
set -eu

required_file() {
  if [ ! -s "$1" ]; then
    echo "Required strongSwan credential is unavailable: $1" >&2
    exit 78
  fi
}

required_file /run/secrets/tunnel_ca
required_file /run/secrets/gateway_tls_certificate
required_file /run/secrets/gateway_tls_key
required_file /run/secrets/tunnel_client_crl

case "${DEMO_IP:-}" in
  ''|*[!0-9.]*)
    echo "DEMO_IP must be the commissioned IPv4 address" >&2
    exit 78
    ;;
esac

install -d -m 0755 \
  /etc/swanctl \
  /etc/swanctl/x509 \
  /etc/swanctl/x509ca \
  /etc/swanctl/x509crl \
  /etc/swanctl/private \
  /run/charon \
  /run/secure-transmission
sed "s/__DEMO_IP__/$DEMO_IP/g" \
  /opt/secure-transmission/swanctl.conf \
  > /etc/swanctl/swanctl.conf
chmod 0644 /etc/swanctl/swanctl.conf
install -m 0644 \
  /run/secrets/tunnel_ca \
  /etc/swanctl/x509ca/tunnel-ca.pem
install -m 0644 \
  /run/secrets/gateway_tls_certificate \
  /etc/swanctl/x509/gateway.pem
install -m 0600 \
  /run/secrets/gateway_tls_key \
  /etc/swanctl/private/gateway-key.pem
install -m 0644 \
  /run/secrets/tunnel_client_crl \
  /etc/swanctl/x509crl/tunnel-ca.crl.pem

required_sysctl() {
  actual=$(cat "$1")
  if [ "$actual" != "$2" ]; then
    echo "Required strongSwan sysctl $1 is $actual, expected $2" >&2
    exit 78
  fi
}

required_sysctl /proc/sys/net/ipv4/ip_forward 1
required_sysctl /proc/sys/net/ipv4/conf/all/accept_redirects 0
required_sysctl /proc/sys/net/ipv4/conf/all/send_redirects 0

ip link show dev stedge0 >/dev/null
ip link show dev stapp0 >/dev/null
ip -4 address show dev stapp0 | grep -q '10\.80\.0\.53/24'

if ! ip link show dev stxfrm0 >/dev/null 2>&1; then
  ip link add stxfrm0 type xfrm if_id 42
fi
ip link set dev stxfrm0 up
ip route replace 10.82.0.0/24 dev stxfrm0

# This bootstrap table is deliberately owned under the reconciler table name.
# It establishes fail-closed forwarding before the sidecar starts; the first
# atomic reconciliation replaces this complete table with exact user/device
# application tuples.
for table_spec in \
  'inet st_demo_gateway' \
  'inet st_demo_input' \
  'ip st_demo_nat'; do
  set -- $table_spec
  if nft list table "$1" "$2" >/dev/null 2>&1; then
    nft delete table "$1" "$2"
  fi
done
nft -f - <<'EOF'
table inet st_demo_gateway {
  chain forward {
    type filter hook forward priority -50; policy drop;
    counter drop comment "st-bootstrap-default-drop"
  }
}
table inet st_demo_input {
  chain input {
    type filter hook input priority -60; policy accept;
    iifname "stxfrm0" ip daddr 10.80.0.53 udp dport 53 counter accept comment "st-protected-dns-udp"
    iifname "stxfrm0" ip daddr 10.80.0.53 tcp dport 53 counter accept comment "st-protected-dns-tcp"
    iifname "stxfrm0" counter drop comment "st-tunnel-input-default-drop"
  }
}
table ip st_demo_nat {
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    ip saddr 10.82.0.0/24 ip daddr 10.80.0.10 tcp dport 9443 snat to 10.80.0.53 comment "st-proxy-return-path"
  }
}
EOF

/usr/lib/ipsec/charon 2>&1 &
charon_pid=$!

attempt=0
until swanctl --stats >/dev/null 2>&1; do
  attempt=$((attempt + 1))
  if [ "$attempt" -ge 50 ] || ! kill -0 "$charon_pid" 2>/dev/null; then
    echo "charon did not become ready" >&2
    exit 75
  fi
  sleep 0.2
done

swanctl --load-all
swanctl --list-conns
swanctl --list-pools

dnsmasq \
  --keep-in-foreground \
  --conf-file=/opt/secure-transmission/dnsmasq.conf \
  2>&1 &
dnsmasq_pid=$!

touch /run/secure-transmission/ready

while kill -0 "$charon_pid" 2>/dev/null \
  && kill -0 "$dnsmasq_pid" 2>/dev/null; do
  sleep 2
done

echo "strongSwan or protected DNS exited unexpectedly" >&2
exit 75
