# 04 - Non-Functional Requirements (NFR)

Product: HexShield
Last updated: 2026-06-18
Status: Draft for architecture, SRE, and security review

## 1. Purpose

The NFR document defines qualities and constraints HexShield must satisfy. For a security infrastructure product, NFRs are not secondary. Security, reliability, auditability, offline installability, maintainability, and operational readiness are core product features.

## 2. Non-functional requirements

| ID | Requirement | Priority | Verification |
|---|---|---|---|
| NFR-SEC-001 | Production profiles shall disable SSLv2, SSLv3, TLS 1.0, and TLS 1.1. | P0 | TLS scanner verifies unsupported legacy protocols. |
| NFR-SEC-002 | Production profiles shall default to TLS 1.3 and allow TLS 1.2 only by approved exception. | P0 | Policy gate fails TLS 1.2-only configs unless exception exists. |
| NFR-SEC-003 | Server identity verification shall be mandatory for clients. | P0 | No prod config may set insecureSkipVerify/rejectUnauthorized=false. |
| NFR-SEC-004 | mTLS private keys shall not be shared across devices or services. | P0 | Audit detects reused cert serial/key fingerprint across managed identities. |
| NFR-SEC-005 | Secrets and private keys shall have least-privilege file permissions. | P0 | Agent audit fails world-readable key files. |
| NFR-REL-001 | Managed certificate renewal shall begin before 70% of certificate lifetime is consumed or a configured threshold, whichever is safer. | P0 | Renewal tests demonstrate buffer and failure alerting. |
| NFR-REL-002 | CA outage shall not immediately break existing services. | P0 | Existing certs remain valid through lifetime; alert triggers before outage causes expiry risk. |
| NFR-REL-003 | Generated proxy configs shall support zero/low downtime reload where target proxy supports it. | P1 | Reload tests do not drop healthy traffic above accepted threshold. |
| NFR-PERF-001 | Sidecar/proxy overhead shall be measured and bounded per profile. | P1 | Benchmark report includes p50/p95 handshake and request latency. |
| NFR-SCALE-001 | The system shall support at least 10,000 managed certificates/devices in design. | P1 | Data model and renewal scheduler document scale limits. |
| NFR-OBS-001 | The system shall expose metrics for cert expiry, renewal success/failure, audit failures, and profile adoption. | P0 | Prometheus/textfile/JSON output exists. |
| NFR-OPS-001 | The product shall support offline installation and upgrade. | P0 | GA install bundle is tested in network-isolated environment. |
| NFR-OPS-002 | The product shall provide backup/restore runbooks for CA/DNS adapter state and policy config. | P0 | DR test completes within target RTO/RPO. |
| NFR-MAINT-001 | All generated configs shall include product/version metadata. | P1 | Rendered config contains comments/labels for traceability. |
| NFR-COMP-001 | The product shall run on Linux hosts and Kubernetes clusters used by the platform. | P0 | Supported OS/K8s matrix published and tested. |
| NFR-SUPPLY-001 | Release artifacts shall include SBOM and signatures. | P0 | Offline verifier validates signature and SBOM before install. |
| NFR-AUDIT-001 | Audit evidence shall be machine-readable and human-readable. | P1 | JSON and Markdown/HTML outputs generated. |
| NFR-USAB-001 | A developer shall be able to onboard a standard HTTPS API with no more than one config file and documented commands. | P1 | Usability test completes onboarding without security-team intervention. |
| NFR-PQC-001 | Post-quantum TLS support shall be isolated from standard production profiles until approved. | P2 | PQ profile cannot be accidentally enabled by default. |

## 3. Security quality model

| Area | Required quality |
|---|---|
| Protocol policy | TLS 1.3 default, TLS 1.2 exception-only, SSL/TLS legacy disabled |
| Identity | DNS SAN for server identity; SPIFFE/client cert for workload/device identity |
| Verification | Hostname verification required; client cert verification required for mTLS profiles |
| Key handling | private keys never logged; least privilege permissions; per-device/per-service keys |
| Revocation | compromised identities can be blocked without global outage |
| Audit | cert chain, SAN, issuer, expiry, mTLS, and plaintext exposure are auditable |
| DNS permissions | DNS-01 automation limited to `_acme-challenge.*` TXT |

## 4. Reliability and operations model

- Certificates must renew well before expiry.
- Renewal failure must be visible before customers/users are impacted.
- CA downtime must not instantly break runtime traffic.
- Proxy reload must be safe and observable.
- Offline root CA procedures must be documented separately from online intermediate CA operations.
- Policy changes must be rolled out gradually with audit-only mode before enforce mode where appropriate.

## 5. Performance model

Performance must be measured by profile:

| Profile | Metrics to measure |
|---|---|
| `tls-server` | TLS handshake latency, request latency, CPU per connection |
| `mtls-service` | handshake latency, certificate validation overhead, connection reuse impact |
| `mtls-device` | device enrollment time, renewal time, low-power device CPU impact if relevant |
| `legacy-sidecar` | proxy overhead, connection concurrency, reload behavior |
| `db-native-tls` | connection establishment, pooled connection behavior, query overhead |
| `pq-tls-experimental` | handshake size, handshake latency, interoperability failures |

## 6. Compatibility model

| Environment | Requirement |
|---|---|
| Kubernetes | cert-manager/trust-manager first; SPIFFE/SPIRE and service mesh optional |
| VM/bare metal | systemd agent and proxy templates |
| Docker Compose | compose templates for development and small deployments |
| Existing DNS | adapter mode based on discovery: API, RFC2136, database, zonefile, GitOps, readonly, or hybrid |
| Languages | Node.js first; Go/Python/Java/.NET later based on usage |
| Databases/caches | native TLS where supported; sidecar only for unsupported/custom protocols |

## 7. Air-gap and supply-chain requirements

- No production flow may require public internet access.
- All install artifacts must be mirrored and version-pinned.
- All open-source components must have license and version tracked.
- Release artifacts must include SBOM and signatures.
- Updates must support offline verification before installation.
- Vulnerability advisories must be reviewable from an internal mirror or imported feed.
