# 00 - Research Survey and Product Discovery

Last updated: 2026-08-03

## 1. Research objective

The goal was to determine how to write the required documents and how to shape the product itself before writing BRD, PRD, FRD, NFR, TRD, production readiness, and design documents. The target product is a reusable, on-prem, air-gapped secure communication kit that can be adopted by many internal software systems without forcing each team to re-learn TLS, mTLS, certificate rotation, DNS validation, sidecar configuration, and audit policy.

## 2. Sources studied

The research grouped sources into five classes:

| Research area | Sources used | Product impact |
|---|---|---|
| Requirements quality | ISO/IEC/IEEE 29148, IEEE public summary, Volere-style fit criteria | Requirements in this pack are atomic, testable, traceable, and include acceptance/verification where possible. |
| Product requirements format | Atlassian PRD guidance and industry PRD practice | PRD focuses on purpose, users, features, success criteria, assumptions, and rollout. |
| Architecture documentation | ISO/IEC/IEEE 42010 and C4 model | Design doc uses stakeholders, concerns, views, and diagrams rather than one vague architecture picture. |
| Production readiness | Google SRE PRR, USENIX PRR discussion, AWS Well-Architected | GA readiness includes observability, incident response, reliability, security, DR, rollback, capacity, and operational ownership. |
| Security lifecycle | Microsoft SDL, threat modeling, NIST SSDF 1.1, OWASP ASVS 5.0.0, OWASP SAMM, SLSA 1.2 | Product requires threat modeling, secure defaults, supply-chain integrity, signed artifacts, a standards-conforming SBOM, and release gates. SSDF 1.2 remains draft material. |
| Transport security | NIST SP 800-52, RFC 9846, RFC 9325 as updated by RFC 9852 and RFC 10015, OWASP TLS | TLS policy defaults to TLS 1.3, disables SSL/TLS legacy, requires hostname verification, and treats TLS 1.2 as an approved exception. |
| Post-quantum readiness | NIST PQC standards, OpenSSL 3.5 hybrid ML-KEM, IETF hybrid TLS drafts | Product gets crypto agility and a post-quantum experimental profile, not a premature production default. |
| Open-source components | step-ca, cert-manager, trust-manager, SPIFFE/SPIRE, Envoy, OpenBao, NGINX, HAProxy, stunnel | Product should compose proven OSS instead of building cryptographic infrastructure from scratch. |
| Native protocol TLS | PostgreSQL, Valkey, MinIO, NATS docs | Product must support native TLS/mTLS for non-HTTP protocols, not force every protocol through HTTP. |

## 3. Document format findings

### 3.1 Requirement documents

ISO/IEC/IEEE 29148 emphasizes good requirement construction, attributes, and lifecycle requirements engineering. Therefore every important requirement in this pack uses a stable ID, priority, rationale, acceptance criteria, and verification method where practical.

Recommended requirement pattern:

```text
REQ-ID: FR-CA-001
Statement: The system shall issue X.509 server certificates through an internal private CA integration.
Rationale: Internal services need trusted HTTPS without public internet dependency.
Acceptance criteria: A test service can obtain, install, and renew a certificate whose SAN matches the service DNS name.
Verification: Integration test + audit command.
Priority: P0
```

### 3.2 BRD vs PRD vs FRD vs NFR vs TRD

| Document | Main question answered | Audience | Output |
|---|---|---|---|
| BRD | Why should the business/platform invest? | leadership, platform, security, product owner | business objectives, scope, value, risks, success metrics |
| PRD | What product are we building and for whom? | product, design, engineering, security, SRE | personas, use cases, features, roadmap, success metrics |
| FRD | What must the system do? | engineering, QA, security | functional requirements with acceptance criteria |
| NFR | How well and under what constraints must it work? | architecture, SRE, security, QA | security, reliability, performance, maintainability, compliance, compatibility |
| TRD | What technical capabilities and constraints must the implementation satisfy? | architects, senior engineers, SRE | technical components, interfaces, protocols, dependencies, data flows |
| Production GA | What proves the product is ready for production? | SRE, release managers, security, leadership | launch gates, operational runbooks, monitoring, DR, support, release criteria |
| Design doc | How will the system be built and why this design? | engineering, security, reviewers | architecture, flows, threat model, tradeoffs, decisions |

## 4. Current solution survey

No single fully open-source product was found that directly satisfies the full requirement across browser clients, signage devices, backend APIs, PostgreSQL, Valkey, MinIO/S3, messaging, legacy TCP/HTTP software, Kubernetes, VMs, bare metal, custom DNS, private CA, certificate rotation, audit, and future crypto agility.

The practical solution is a thin product layer that integrates proven OSS components.

| Capability | Strong OSS component | What it covers | Gap HexShield must fill |
|---|---|---|---|
| Private CA + ACME | step-ca | private CA, ACME, X.509, renewal | standard profiles, DNS adapter, install workflows, audit policy |
| K8s certificate automation | cert-manager | Kubernetes certificate issuance/renewal | opinionated ClusterIssuers, profile mapping, custom DNS01 webhook |
| Trust bundle distribution | trust-manager | CA bundles in Kubernetes | standard bundle names, app mount conventions, rotation tests |
| Workload identity | SPIFFE/SPIRE | cryptographic service identity, mTLS credentials | service naming policy, authorization mapping, SDK/proxy integration |
| Generic mTLS proxy | Envoy | HTTP/gRPC/TCP proxy, SDS, mTLS | generated configs, validation, fallback profiles |
| Simple ingress/TCP proxy | NGINX/HAProxy | TLS ingress and TCP stream proxying | standardized secure templates and audit gates |
| Legacy TLS wrapper | stunnel | TLS wrapping for non-TLS software | safe local-only pattern and generated systemd configs |
| Secrets management | OpenBao | secrets, certs, keys | optional integration; not a mandatory dependency for MVP |
| Database TLS | PostgreSQL native TLS | encrypted DB communication, client certs | DSN generator, sslmode enforcement, cert rotation playbook |
| Cache TLS | Valkey native TLS | TLS-only cache communication | config generation, non-TLS port disabled, client helper |
| Object storage TLS | MinIO/S3 HTTPS | HTTPS, trust CAs, cert reload | endpoint policy, client config, mTLS/cert-auth option |
| Messaging mTLS | NATS/MQTT | realtime secure messaging | standard profile, client identity mapping, test harness |
| Security release integrity | SLSA 1.2/OpenSSF tools | artifact provenance, CycloneDX 1.7 or SPDX 3.0.1 SBOM, checks | release gate and offline package verification |

## 5. Product conclusions

### 5.1 Shape of the product

HexShield should be shipped as a **toolkit**, not merely a library:

```text
HexShield = CLI + config schema + policy engine + adapters + proxy templates + SDK helpers + audit suite + install bundle
```

Reason: many required integrations are outside application code. Databases, object storage, Kubernetes, VMs, legacy services, and signage devices need certificate lifecycle and proxy configuration, not only a language library.

### 5.2 DNS integration conclusion

The product must remain **DNS-agnostic** and integrate with the existing on-prem air-gapped DNS. The first write capability should be minimal:

```text
TXT records only
_acme-challenge.* only
short TTL only
automatic cleanup required
audited service account required
```

This supports private ACME DNS-01 without handing broad DNS control to the product.

### 5.3 TLS/mTLS/SSL/Quantum SSL conclusion

The product should not expose raw unsafe choices such as `SSL` to developers. It should expose approved **security profiles**:

```text
dev-local
tls-server
mtls-service
mtls-device
db-native-tls
legacy-sidecar
mesh-strict-mtls
pq-tls-experimental
```

`SSL` should be rejected in production because SSL is obsolete. `Quantum SSL` should not be used as terminology. The future-facing term should be **post-quantum TLS** or **hybrid post-quantum TLS 1.3**, exposed as an experimental profile until interoperability and standards mature.

### 5.4 Crypto agility conclusion

Post-quantum migration is not simply changing random-key generation. It affects key exchange/KEMs, signatures, TLS libraries, certificate chains, handshake sizes, compatibility, test matrices, and downgrade protection. Therefore the product should support:

- Versioned crypto policies.
- A cryptographic bill of materials.
- Library capability detection.
- Safe policy rollout by profile.
- Experimental PQ TLS behind feature flags.
- No custom cryptographic implementation.

## 6. Recommended product direction

Build HexShield in phases:

| Phase | Goal | Deliverables |
|---|---|---|
| Phase 0 | Discovery and requirements | repo discovery prompts, DNS discovery, threat model, BRD/PRD/FRD/NFR/TRD |
| Phase 1 | MVP secure defaults | CLI, config schema, policy profiles, step-ca integration, read-only DNS validator, Envoy/NGINX/stunnel templates |
| Phase 2 | On-prem automation | TXT-only DNS-01 adapter, certificate issue/renew/revoke, Node helper, PostgreSQL/Valkey/MinIO helpers |
| Phase 3 | Kubernetes | cert-manager Issuer, trust-manager bundles, CSI driver option, custom DNS01 webhook |
| Phase 4 | Workload identity | SPIFFE/SPIRE integration, Envoy SDS, service authorization based on SPIFFE IDs |
| Phase 5 | Production GA | audit suite, supply-chain signing, offline install bundle, runbooks, DR, SLOs, support model |
| Phase 6 | Crypto agility | post-quantum TLS lab profile, OpenSSL 3.5+ experiments, interoperability matrix |

## 7. Research-backed diagrams

### 7.1 Product architecture

```mermaid
flowchart LR
  Dev[Developers / App Teams] --> CLI[hexshield CLI]
  SRE[Platform/SRE] --> CLI
  Sec[Security Team] --> Policy[Policy Profiles + Audit Rules]
  CLI --> Config[hexshield.yaml]
  CLI --> Render[Config Renderers]
  Render --> Envoy[Envoy]
  Render --> Nginx[NGINX]
  Render --> HAProxy[HAProxy]
  Render --> Stunnel[stunnel]
  Render --> K8s[Kubernetes Helm/cert-manager]
  Config --> Policy
  Policy --> Audit[Audit + CI Gate]
  CLI --> DNS[DNS Adapter: existing on-prem DNS]
  CLI --> CA[Private CA: step-ca / internal ACME]
  CA --> Certs[Certificates + Trust Bundles]
  Certs --> Runtime[Runtime TLS/mTLS]
  Runtime --> Apps[APIs, devices, DB, Valkey, MinIO, NATS/MQTT, legacy services]
```

### 7.2 Certificate lifecycle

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

### 7.3 Runtime communication patterns

```mermaid
flowchart TB
  Browser[Browser / React Client] -->|HTTPS TLS 1.3| Gateway[Gateway: Envoy/NGINX/HAProxy]
  Device[Signage Player] -->|HTTPS + mTLS| Gateway
  Admin[Admin Workstation] -->|HTTPS + optional mTLS| AdminGW[Admin Gateway]
  Gateway -->|mTLS| API[Backend API]
  API -->|PostgreSQL native TLS verify-full| PG[(PostgreSQL)]
  API -->|Valkey native TLS| VK[(Valkey)]
  API -->|S3 HTTPS/TLS| MinIO[(MinIO/Object Storage)]
  API -->|NATS/MQTT mTLS| Msg[(Realtime Messaging)]
  Legacy[Legacy HTTP App] -->|127.0.0.1 only| Sidecar[Local Sidecar]
  Sidecar -->|mTLS over network| API
```

## 8. Open questions for implementation discovery

| Area | Question | Why it matters |
|---|---|---|
| Existing DNS | Does the DNS system support API/RFC2136/database/zonefile updates? | determines DNS adapter mode |
| Existing DNS | Can permissions be limited to `_acme-challenge.*` TXT only? | reduces blast radius |
| Existing DNS | Can it audit TXT create/delete actions? | needed for GA and incident response |
| CA host | What is the internal canonical CA hostname? | bootstrap trust and ACME directory URL |
| Runtime environments | Which workloads are Kubernetes vs VM vs bare metal? | determines first packaging targets |
| Languages | Which backend languages are most common? | determines SDK helper priority |
| Existing proxies | Is NGINX/HAProxy/Envoy already standardized? | determines default renderer |
| Device fleet | How are signage players provisioned and updated? | determines device cert enrollment design |
| Compliance | Are FIPS-validated modules required? | affects TLS library and build strategy |

## 9. Key recommendation

Proceed with HexShield, but make it a **policy-driven integration kit** that composes proven open-source tools. The first release should prioritize simple safe adoption:

```text
hexshield.yaml + hexshield CLI + TLS/mTLS profiles + step-ca + existing DNS adapter + Envoy/NGINX/stunnel templates + audit
```

Do not start by building a custom cryptographic protocol or a large service mesh. Start by making secure communication easy, repeatable, auditable, and hard to misconfigure.
