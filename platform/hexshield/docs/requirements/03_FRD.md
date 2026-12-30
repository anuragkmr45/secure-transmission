# 03 - Functional Requirements Document (FRD)

Product: HexShield
Last updated: 2026-06-18
Status: Draft for engineering and QA review

## 1. Purpose

This FRD defines what HexShield must do. Requirements are intentionally written as product/system behavior, not implementation tasks. Each requirement should be traceable to BRD/PRD/NFR/TRD and verifiable through tests, demos, or audits.

## 2. Functional requirement categories

| Category | Purpose |
|---|---|
| Configuration | Provide one reusable configuration contract. |
| Security profiles | Convert developer intent into safe TLS/mTLS policy. |
| CLI | Make adoption, rendering, validation, and audit simple. |
| CA/cert lifecycle | Issue, install, renew, revoke, and audit certificates. |
| DNS adapter | Work with existing on-prem DNS safely. |
| Proxy/sidecar | Secure HTTP/TCP/legacy communication without app rewrites. |
| SDK helpers | Make language-level integrations easy and safe. |
| Native protocol adapters | Support DB/cache/object-store/realtime protocols correctly. |
| Kubernetes | Integrate with cert-manager, trust-manager, and SPIFFE/SPIRE. |
| Audit/CI | Detect insecure configs before production. |
| Packaging | Support offline, air-gapped installation. |

## 3. Functional requirements

| ID | Requirement | Priority | Acceptance criteria |
|---|---|---|---|
| FR-CONFIG-001 | The system shall define a versioned `hexshield.yaml` schema. | P0 | Schema validation passes for valid configs and fails unknown/insecure fields. |
| FR-CONFIG-002 | The system shall support environment-specific overlays for dev, test, staging, and prod. | P1 | Prod overlay cannot inherit dev-local insecure allowances. |
| FR-CONFIG-003 | The system shall publish JSON Schema for CI validation and IDE hints. | P1 | Schema file validates through standard JSON Schema tooling. |
| FR-PROFILE-001 | The system shall provide approved security profiles instead of raw SSL/TLS selections. | P0 | Profiles map to explicit TLS/mTLS policies and reject SSL in prod. |
| FR-PROFILE-002 | The system shall support `tls-server`, `mtls-service`, `mtls-device`, `db-native-tls`, `legacy-sidecar`, `mesh-strict-mtls`, and `pq-tls-experimental`. | P0 | Each profile has documented policy, generated config, and audit checks. |
| FR-CLI-001 | The system shall provide `hexshield init` to create a baseline config and examples. | P0 | A new service repo can generate a working config from command line. |
| FR-CLI-002 | The system shall provide `hexshield validate` for local and CI validation. | P0 | Invalid TLS versions, http URLs, and missing SAN/DNS mappings fail validation. |
| FR-CLI-003 | The system shall provide `hexshield render` for supported deployment targets. | P0 | Renderer outputs config for Envoy, NGINX, HAProxy, stunnel, Docker Compose, systemd, and Kubernetes where supported. |
| FR-CLI-004 | The system shall provide `hexshield audit` to inspect runtime endpoints and configs. | P0 | Audit report includes TLS version, cert chain, SAN match, expiry, and mTLS status. |
| FR-CA-001 | The system shall integrate with a private CA for X.509 certificate issuance. | P0 | step-ca ACME flow can issue a server certificate in an air-gapped environment. |
| FR-CA-002 | The system shall support certificate renewal before expiry. | P0 | Renewal occurs before configured threshold and emits status/metrics. |
| FR-CA-003 | The system shall support revocation or denylist workflow for compromised certs/devices. | P1 | A compromised device identity can be blocked without rotating all device certs. |
| FR-DNS-001 | The system shall validate DNS names through the existing on-prem DNS. | P0 | Audit verifies configured FQDNs resolve to expected addresses. |
| FR-DNS-002 | The system shall provide a DNS adapter interface independent of DNS vendor. | P0 | Adapter supports list/get/upsert/delete/resolve/waitForPropagation contract. |
| FR-DNS-003 | The first writable DNS automation shall be limited to TXT records under `_acme-challenge.*`. | P0 | DNS adapter refuses A/CNAME writes in DNS-01 mode. |
| FR-PROXY-001 | The system shall render Envoy configuration for HTTPS and mTLS. | P0 | Generated Envoy config requires client certificate for mTLS profiles. |
| FR-PROXY-002 | The system shall render NGINX/HAProxy gateway and TCP proxy templates. | P1 | Generated configs pass syntax validation and enforce TLS policy. |
| FR-PROXY-003 | The system shall render stunnel configs for non-TLS legacy software. | P1 | Local plaintext bind is restricted to loopback; remote side is TLS/mTLS. |
| FR-SDK-001 | The system shall provide Node.js helper library for HTTPS server/client and mTLS client config. | P1 | Node sample connects to mTLS service without disabling verification. |
| FR-SDK-002 | The system shall define SDK patterns for Go, Python, Java, and .NET. | P2 | Language design notes exist and MVP extension path is defined. |
| FR-DB-001 | The system shall generate PostgreSQL TLS configuration guidance and connection options. | P1 | Generated DSN uses sslmode=verify-full for prod. |
| FR-CACHE-001 | The system shall generate Valkey TLS-only guidance. | P1 | Generated config disables non-TLS port and uses TLS client options. |
| FR-OBJ-001 | The system shall generate MinIO/S3 HTTPS endpoint and trust configuration guidance. | P1 | S3 client config rejects http endpoint in prod. |
| FR-MSG-001 | The system shall support realtime messaging TLS/mTLS patterns for NATS and MQTT. | P2 | NATS example requires client cert validation. |
| FR-K8S-001 | The system shall support cert-manager Issuer/Certificate templates. | P1 | A Kubernetes service obtains a cert through internal CA. |
| FR-K8S-002 | The system shall support trust-manager bundle templates. | P1 | CA bundle is distributed consistently to target namespaces. |
| FR-K8S-003 | The system shall support a future cert-manager DNS01 webhook for the existing DNS. | P1 | Webhook design includes Present, CleanUp, and propagation check. |
| FR-SPIFFE-001 | The system shall define SPIFFE ID naming policy for services and devices. | P1 | Service identities follow `spiffe://onprem.local/<project>/<env>/<service>` pattern. |
| FR-AUDIT-001 | The system shall fail audit when SSL/TLS 1.0/TLS 1.1 or disabled verification is detected. | P0 | Audit returns non-zero exit code and actionable remediation. |
| FR-AUDIT-002 | The system shall produce machine-readable JSON audit output. | P1 | CI can consume audit JSON for gates and dashboards. |
| FR-PQC-001 | The system shall expose post-quantum TLS only through an experimental profile. | P2 | Production profile cannot enable PQ TLS unless governance allows it. |
| FR-PACKAGE-001 | The system shall provide offline install bundles. | P0 | All artifacts and dependencies needed for install are available without internet. |

## 4. Functional workflows

### 4.1 New service onboarding

```text
Developer runs hexshield init
-> selects profile
-> config generated
-> validate locally
-> render gateway/sidecar/native config
-> CI audit passes
-> deploy
-> cert issued/installed
-> monitoring tracks expiry and policy status
```

### 4.2 Certificate renewal

```text
hexshield agent detects renewal window
-> validates DNS/SAN/policy
-> requests cert from internal CA
-> installs cert atomically
-> reloads proxy/app if needed
-> emits renewal event
-> audit confirms new expiry and chain
```

### 4.3 Legacy service wrapping

```text
Legacy app binds only 127.0.0.1
-> secure sidecar terminates/initiates TLS/mTLS
-> network traffic is encrypted/authenticated
-> audit checks no non-loopback plaintext listener exists
```

### 4.4 DNS-01 certificate issuance

```mermaid
sequenceDiagram
  participant App as App/Service Installer
  participant SCK as HexShield CLI/Agent
  participant DNS as Existing DNS via Adapter
  participant CA as step-ca Private ACME
  participant Proxy as Proxy/SDK/Native Client
  App->>SCK: hexshield enroll --profile mtls-service
  SCK->>DNS: create _acme-challenge TXT (DNS-01 only)
  SCK->>CA: request certificate via ACME
  CA->>DNS: validate DNS-01 TXT
  CA-->>SCK: issue certificate chain
  SCK->>Proxy: install cert/key/trust bundle atomically
  SCK->>DNS: cleanup _acme-challenge TXT
  SCK->>SCK: schedule renewal + audit expiry
```

## 5. Acceptance strategy

Functional requirements will be accepted through:

- Unit tests for schema, policy, and renderer output.
- Integration tests with local step-ca, fake/custom DNS adapter, Envoy/NGINX/HAProxy/stunnel containers.
- Protocol tests for Node HTTPS/mTLS, PostgreSQL TLS, Valkey TLS, MinIO HTTPS, and NATS mTLS.
- Air-gap install test from offline bundle.
- Security audit tests that intentionally include weak configs and confirm failure.
