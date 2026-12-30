# PQC TLS Policy

HexShield treats QRNG and post-quantum cryptography as separate controls.
QRNG improves entropy sourcing through the operating system. PQC changes TLS key establishment, signatures, certificate compatibility, runtime support, handshake behavior, and audit evidence.

HexShield does not implement ML-KEM, ML-DSA, SLH-DSA, TLS, or certificate algorithms. It validates policy, renders only safe hints where a target clearly supports them, and audits redacted capability evidence.

## Algorithm Roles

- ML-KEM is a key-encapsulation mechanism used for key establishment or hybrid TLS key exchange.
- `X25519MLKEM768` is a hybrid TLS 1.3 group combining classical X25519 with ML-KEM.
- ML-DSA is a post-quantum digital signature family for signing and certificates.
- SLH-DSA is a stateless hash-based signature family. It is useful for special high-assurance signing, root, or firmware cases, but it is not the first choice for high-volume traffic.

## OpenSSL 3.5 Boundary

OpenSSL 3.5 introduced OpenSSL-level support relevant to ML-KEM, ML-DSA, SLH-DSA, and hybrid TLS groups. A host having OpenSSL 3.5 installed does not prove that every app, proxy, CA, Kubernetes controller, HSM client, or VPN process uses it.

Before HexShield can report PQC runtime support, evidence must identify:

- OpenSSL binary path and version when inspected locally.
- Whether the runtime reports hybrid group support such as `X25519MLKEM768`.
- Whether ML-KEM, ML-DSA, and SLH-DSA are available.
- Which process or renderer actually uses that OpenSSL runtime.
- Whether live TLS negotiated a hybrid group, when strict policy requires negotiation evidence.

If evidence is missing, HexShield reports `NOT_VERIFIED` or fails strict policy instead of claiming support.

## Config Modes

`pq_tls.mode` controls behavior:

- `off`: PQC policy disabled.
- `audit-only`: report capability evidence if present; do not fail only because runtime evidence is missing.
- `prefer-hybrid`: prefer configured hybrid groups, allow classical fallback only when explicitly configured.
- `require-hybrid`: require TLS 1.3, hybrid group policy, no classical fallback, runtime capability evidence, and negotiated-group evidence when configured.

Example:

```yaml
hex_shield:
  profile: pq-tls-experimental
  pq_tls:
    enabled: true
    experimental: true
    mode: require-hybrid
    provider: openssl
    min_tls_version: TLSv1.3
    preferred_groups:
      - X25519MLKEM768
    allow_classical_fallback: false
    require_runtime_capability: true
    require_negotiated_group_evidence: true
    signature_algorithms:
      mode: audit-only
      allowed:
        - ML-DSA
        - SLH-DSA
    openssl:
      min_version: "3.5.0"
      require_default_provider: true
```

## Rendering Guidance

Renderer output must not make false PQC claims.

- NGINX/OpenSSL may receive `ssl_conf_command Groups` only when policy enables OpenSSL-backed hybrid groups.
- Unsupported or uncertain targets should emit audit warnings or comments, not asserted support.
- Envoy/BoringSSL must not be treated as OpenSSL 3.5 without target-specific evidence.
- Kubernetes and cert-manager output must not claim ML-DSA certificate issuance unless external issuer evidence proves it.

## Production Guidance

Production readiness for PQC is evidence-based:

- `audit-only` is acceptable for discovery.
- `prefer-hybrid` is acceptable only when fallback behavior is explicit.
- `require-hybrid` must fail or remain `NOT_VERIFIED` without runtime capability and negotiated group evidence.
- ML-DSA or SLH-DSA certificate claims require external CA/cert evidence.
