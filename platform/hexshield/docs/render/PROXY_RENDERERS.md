# Proxy And Sidecar Renderers

S11 adds deterministic renderer foundations for Envoy, NGINX, HAProxy, and stunnel.

These renderers convert a validated HexShield config and explicit runtime endpoints into proxy configuration text. They do not reload proxies, open sockets, call step-ca, call HexDNS, call PowerDNS, write HexDNS PostgreSQL, or write zone files.

## Supported Targets

- `envoy`: downstream TLS/mTLS listener and verified TLS upstream cluster
- `nginx`: stream TLS/mTLS listener and verified TLS upstream proxy
- `haproxy`: TCP frontend with TLS/mTLS and verified TLS backend
- `stunnel`: legacy sidecar with loopback-only plaintext accept and TLS/mTLS upstream

## Security Rules

- Production proxy renderers require TLS policy enforcement.
- Generated production configs use TLS 1.3 by default.
- mTLS profiles require client certificate validation.
- stunnel rendering is allowed only for the `legacy-sidecar` profile.
- Legacy plaintext bind must be loopback-only.
- Rendered configs reference certificate, key, and trust bundle paths but never include private-key bytes.
- Raw DNS-01 TXT values, ACME challenge tokens, bearer tokens, passwords, and Authorization headers must not appear in rendered output or evidence.
- PQC TLS group rendering is evidence-scoped. NGINX may emit OpenSSL `ssl_conf_command Groups` only when `pq_tls` is explicitly configured; unsupported or uncertain targets emit comments/diagnostics instead of false support claims.

## Envoy Example

```bash
node cmd/hexshield/hexshield.js render envoy \
  --config examples/config/hexshield.prod-mtls.yaml \
  --listen-address 0.0.0.0 \
  --listen-port 8443 \
  --upstream-host signage-api.internal.prod.infra.local \
  --upstream-port 9443
```

Expected security properties:

- listener uses TLS 1.3 minimum
- mTLS profiles set client certificate required
- upstream TLS validates against the configured trust bundle

## NGINX Example

```bash
node cmd/hexshield/hexshield.js render nginx \
  --config examples/config/hexshield.prod-mtls.yaml \
  --listen-address 0.0.0.0 \
  --listen-port 8443 \
  --upstream-host signage-api.internal.prod.infra.local \
  --upstream-port 9443
```

Expected security properties:

- `ssl_protocols` is TLS 1.3
- `ssl_verify_client` is on for mTLS profiles
- upstream certificate verification is on
- if explicit `pq_tls` policy prefers hybrid groups, NGINX output can include `ssl_conf_command Groups "X25519MLKEM768:X25519";`

## HAProxy Example

```bash
node cmd/hexshield/hexshield.js render haproxy \
  --config examples/config/hexshield.prod-mtls.yaml \
  --listen-address 0.0.0.0 \
  --listen-port 8443 \
  --upstream-host signage-api.internal.prod.infra.local \
  --upstream-port 9443
```

Expected security properties:

- bind and server TLS minimum is TLS 1.3
- frontend client certificate verification is required for mTLS profiles
- backend server certificate verification is required
- PQC policy produces diagnostic comments unless HAProxy support is proven for the target runtime

## stunnel Legacy Sidecar Example

Use stunnel only when the HexShield profile is `legacy-sidecar` and the legacy plaintext boundary is loopback-only.

```bash
node cmd/hexshield/hexshield.js render stunnel \
  --config hexshield.legacy-sidecar.yaml \
  --local-bind 127.0.0.1:8080 \
  --upstream-host media-api.prod.infra.local \
  --upstream-port 443
```

Expected security properties:

- local plaintext accept is loopback-only
- network hop uses TLS/mTLS
- upstream certificate chain and hostname are verified
- PQC policy produces diagnostic comments unless stunnel/OpenSSL support is proven for the target runtime

## Verification

S11 dev verification uses golden assertions and CLI smoke tests. Live syntax validation with `envoy`, `nginx`, `haproxy`, and `stunnel` binaries is optional in this slice and should be recorded only when those tools are available locally.
