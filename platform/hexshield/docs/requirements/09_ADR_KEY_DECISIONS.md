# 09 - Architecture Decision Records: Key Decisions

Product: HexShield
Last updated: 2026-06-18

## ADR-001 - Use security profiles instead of raw SSL/TLS options

**Decision:** Developers choose approved profiles such as `tls-server`, `mtls-service`, and `legacy-sidecar`. They do not directly choose SSL/TLS versions or cipher lists in normal configs.

**Rationale:** Raw knobs allow unsafe combinations. Standards and current guidance require disabling SSL and legacy TLS, defaulting to modern TLS, and requiring verification.

**Consequence:** Platform/security teams own policy versioning. Developers get simpler and safer adoption.

## ADR-002 - Do not implement custom cryptography

**Decision:** HexShield configures standard TLS libraries and proven OSS components. It does not implement TLS, mTLS, PQ KEMs, random number generators, or certificate parsing itself except through trusted libraries.

**Rationale:** Cryptographic implementations are high-risk and require specialist review. The product value is orchestration, policy, adapters, and audit.

**Consequence:** Dependency management and version pinning become critical.

## ADR-003 - Keep existing DNS as source of truth

**Decision:** HexShield integrates with the existing on-prem DNS through an adapter.

**Rationale:** Replacing DNS increases risk and scope. Certificate automation needs only a small subset of DNS behavior, especially TXT records for DNS-01.

**Consequence:** A DNS discovery task is required before implementation. The first writable capability is TXT-only `_acme-challenge.*`.

## ADR-004 - Use private CA and ACME for internal certificate lifecycle

**Decision:** step-ca/internal ACME is the first private CA integration.

**Rationale:** ACME is widely supported and enables automated issuance/renewal. step-ca is open-source and designed for private infrastructure.

**Consequence:** Offline root and online intermediate CA design is mandatory for production.

## ADR-005 - Native protocol TLS preferred over universal tunneling

**Decision:** Use PostgreSQL, Valkey, MinIO/S3, and NATS/MQTT native TLS/mTLS when available.

**Rationale:** Native TLS preserves protocol semantics and avoids unnecessary tunneling complexity.

**Consequence:** Product needs protocol-specific helpers and audit rules.

## ADR-006 - Sidecar wrapping for legacy software only

**Decision:** Legacy plaintext may exist only on loopback/local pod boundaries and must be wrapped by Envoy/HAProxy/NGINX/stunnel before network transit.

**Rationale:** Some existing software cannot be modified quickly, but network plaintext must be eliminated.

**Consequence:** Runtime audit must verify no non-loopback plaintext listener is exposed.

## ADR-007 - Treat post-quantum TLS as experimental until mature

**Decision:** Add `pq-tls-experimental` profile, not production default.

**Rationale:** NIST PQC standards and TLS hybrid drafts are advancing, and OpenSSL 3.5 enables experiments, but interoperability and operational readiness must be proven.

**Consequence:** Design supports crypto agility without forcing premature production migration.
