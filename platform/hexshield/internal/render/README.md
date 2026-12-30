# Render Package

S11 implements proxy and sidecar renderer foundations. S13 adds Kubernetes
cert-manager/HexDNS DNS01 webhook design rendering.

Implemented targets:

- Envoy TLS/mTLS gateway or sidecar foundation
- NGINX stream TLS/mTLS proxy foundation
- HAProxy TCP TLS/mTLS proxy foundation
- stunnel legacy sidecar foundation
- Kubernetes cert-manager DNS01 webhook design bundle

Security boundaries:

- Renderers require validated HexShield policy input.
- Production renderers require TLS 1.3 policy.
- mTLS profiles require client certificate validation.
- stunnel is restricted to the `legacy-sidecar` profile.
- Legacy plaintext binds must be loopback-only.
- Rendered configs reference certificate/key/trust paths but never include key bytes.
- Kubernetes output references Kubernetes Secret names and keys, never raw
  token values or DNS-01 TXT values.
- No renderer contacts step-ca, HexDNS, PowerDNS, PostgreSQL, Kubernetes, or
  zone files.

See `docs/render/PROXY_RENDERERS.md` for operator usage.
See `docs/kubernetes/CERT_MANAGER_DNS01_WEBHOOK_DESIGN.md` for the S13
Kubernetes design.
