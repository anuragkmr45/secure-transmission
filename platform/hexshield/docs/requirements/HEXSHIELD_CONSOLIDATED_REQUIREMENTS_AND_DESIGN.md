# HexShield Requirements and Design Documentation Pack

Last updated: 2026-08-03

This pack treats **HexShield** as a reusable product for secure communication across an on-prem, air-gapped environment. It is designed to work with your **existing on-prem DNS** through an adapter instead of replacing DNS.

## Recommended reading order

1. `00_RESEARCH_SURVEY.md` - evidence, source survey, current solution landscape, product direction.
2. `01_BRD.md` - business requirements and success criteria.
3. `02_PRD.md` - product vision, personas, scope, roadmap, features.
4. `03_FRD.md` - functional requirements and acceptance criteria.
5. `04_NFR.md` - non-functional requirements.
6. `05_PRODUCTION_GA_REQUIREMENTS.md` - GA launch gates and production readiness.
7. `06_TRD.md` - technical requirements.
8. `07_ARCHITECTURE_DESIGN.md` - design document with C4-style views, flows, threat model, and deployment modes.
9. `08_REQUIREMENTS_TRACEABILITY_MATRIX.md` - mapping from business goals to product/functional/non-functional requirements and tests.
10. `09_ADR_KEY_DECISIONS.md` - key architecture decisions.
11. `10_CODEX_PROMPTS.md` - prompts to run in Codex against existing repos before implementation.
12. `references/REFERENCES.md` - bibliography.

## Core product position

HexShield is not a crypto library. It is a **policy-driven secure communication kit** that composes proven open-source infrastructure:

- Private CA and certificate automation: step-ca, ACME, cert-manager.
- Workload identity: SPIFFE/SPIRE.
- Proxies and sidecars: Envoy, NGINX, HAProxy, stunnel.
- Trust distribution: trust-manager and OS/runtime trust bundles.
- Secrets and key material management: OpenBao where needed.
- Native protocol TLS: PostgreSQL, Valkey, MinIO/S3, NATS/MQTT.
- Audit and CI gates: TLS scanners, config policy, certificate linting, supply-chain checks.

## High-level architecture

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

## Non-negotiable product principles

- Never implement custom cryptography.
- Never allow SSLv2, SSLv3, TLS 1.0, or TLS 1.1 in production.
- Default to TLS 1.3; allow TLS 1.2 only by explicit exception.
- Use mTLS for service-to-service, device-to-server, admin, and high-trust internal flows.
- Permit plaintext only on loopback/local pod boundaries for legacy wrapping.
- Keep DNS existing and authoritative; integrate through a narrow DNS adapter.
- Make insecure configurations fail fast in CI and deployment.
- Treat future post-quantum TLS as a controlled experimental profile, not a marketing toggle.


---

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


---

# 01 - Business Requirements Document (BRD)

Product: HexShield  
Last updated: 2026-06-18  
Status: Draft for stakeholder review

## 1. Executive summary

HexShield is a reusable internal product for enforcing secure communication across software deployed inside an on-prem, air-gapped network. The business problem is that every project currently risks implementing TLS, mTLS, certificate issuance, certificate renewal, DNS naming, proxy wrapping, and database/cache/object-store encryption differently. This creates security drift, operational toil, and production risk.

HexShield will provide one standardized method to configure, enforce, audit, and operate secure communication for browser apps, backend APIs, signage devices, databases, caches, object storage, realtime messaging, Kubernetes workloads, VMs, bare-metal services, and legacy applications.

## 2. Business problem

| Problem | Impact |
|---|---|
| Teams manually configure TLS/mTLS differently | inconsistent security, outages during certificate expiry, weak verification settings |
| Some internal services still use HTTP/plaintext | credentials and data can be observed or modified by compromised network nodes |
| Certificate issuance/rotation is not standardized | expired certificates, emergency renewals, service downtime |
| DNS naming and certificate SANs are not enforced consistently | broken hostname verification, accidental insecure bypasses |
| Legacy applications do not support TLS | teams may leave plaintext exposed over network |
| Security practices are not reusable across projects | high engineering cost and repeated mistakes |
| Air-gapped environment cannot use public CAs | internal CA and internal DNS automation are mandatory |

## 3. Business objectives

| Objective ID | Business objective | Success measure |
|---|---|---|
| BO-001 | Make secure communication reusable across on-prem software | 80% of new internal services use HexShield profiles by GA+2 quarters |
| BO-002 | Eliminate network plaintext for production services | 0 production services expose HTTP/plaintext over non-loopback interfaces without approved exception |
| BO-003 | Reduce certificate expiry incidents | 0 Sev-1/Sev-2 incidents due to certificate expiry after GA adoption |
| BO-004 | Standardize CA, DNS, and certificate rotation | all managed certificates have owner, DNS name, SAN, issuer, lifetime, renewal policy, and audit record |
| BO-005 | Enable fast adoption by developers | a new service can enable TLS/mTLS from template in under 30 minutes after platform bootstrap |
| BO-006 | Support future cryptographic migration | crypto policies are versioned and can introduce new TLS groups/profiles without rewriting applications |

## 4. Scope

### 4.1 In scope

- Secure communication profiles for TLS, mTLS, device mTLS, native DB/cache/storage TLS, legacy sidecar wrapping, and Kubernetes mesh/sidecar modes.
- Private CA integration using open-source tooling, starting with step-ca.
- Existing on-prem DNS integration through adapter, starting read-only and then TXT-only DNS-01.
- Certificate issuance, installation, renewal, expiry detection, and revocation workflow.
- Generated secure configurations for Envoy, NGINX, HAProxy, stunnel, systemd, Docker Compose, and Kubernetes.
- SDK helpers for application code, starting with Node.js and expanding based on project demand.
- Audit and CI gates that prevent insecure deployment configurations.
- Documentation, examples, runbooks, and production support requirements.

### 4.2 Out of scope for MVP

- Replacing the existing DNS system.
- Building a custom TLS or cryptographic implementation.
- Forcing service mesh adoption across all projects.
- Public internet certificate issuance.
- Full enterprise secrets management replacement.
- PQ TLS as a production default.

## 5. Stakeholders

| Stakeholder | Role | Primary concern |
|---|---|---|
| Product owner | Owns product outcomes and prioritization | adoption, usability, roadmap clarity |
| Platform team | Operates CA, DNS adapter, templates, releases | reliability, deployment simplicity, supportability |
| Security team | Defines profiles, policies, threat model, audit gates | cryptographic correctness, least privilege, compliance |
| SRE/Operations | Runs production systems | observability, incident response, rotation, rollback |
| Application teams | Adopt SDK/templates | low integration effort, clear docs, no outages |
| Signage/device team | Manages device fleet | per-device identity, bootstrap, renewals, revocation |
| Database/storage owners | Own native TLS endpoints | no broken clients, clear migration, cert reload support |
| Leadership | Funds and prioritizes platform investment | risk reduction, reuse, speed, cost control |

## 6. Business requirements

| ID | Requirement | Priority | Acceptance criteria |
|---|---|---|---|
| BR-001 | The product shall provide a reusable standard for HTTPS/TLS and mTLS across on-prem software. | P0 | At least three different application types can adopt the same config/profile model. |
| BR-002 | The product shall work in a fully air-gapped environment. | P0 | No production workflow requires public internet, public CA, or public DNS. |
| BR-003 | The product shall integrate with the existing on-prem DNS instead of replacing it. | P0 | DNS adapter can validate required records and support controlled TXT DNS-01 updates. |
| BR-004 | The product shall use proven open-source components wherever possible. | P0 | Dependency list includes license, maturity, purpose, and replacement strategy. |
| BR-005 | The product shall prohibit network plaintext by default in production. | P0 | Audit fails exposed HTTP/plaintext on non-loopback interfaces unless exception is approved. |
| BR-006 | The product shall automate certificate renewal. | P0 | Managed certs renew before expiry and emit alerts if renewal fails. |
| BR-007 | The product shall provide developer-friendly adoption paths. | P1 | CLI init generates working config, local test, and production template. |
| BR-008 | The product shall support legacy software through sidecar/proxy wrapping. | P1 | A non-TLS app can be wrapped with local-only plaintext and network mTLS. |
| BR-009 | The product shall support production audit and evidence collection. | P1 | Audit report maps services to DNS names, certs, TLS profiles, and policy status. |
| BR-010 | The product shall support future cryptographic policy changes. | P2 | Crypto profiles are versioned and separable from application business logic. |

## 7. Business process change

Before:

```text
Each project manually configures TLS, certs, DNS, proxies, and renewal.
Security review depends on manual inspection.
Expired certificates or weak settings are found late.
```

After:

```text
Project runs hexshield init.
Project selects approved profile.
CI validates hexshield.yaml.
Platform CA/DNS/proxy templates provide certs and secure configs.
Audit proves no plaintext and certs are renewable.
```

## 8. Success metrics

| Metric | Target for GA | Target for GA+2 quarters |
|---|---:|---:|
| New services using profiles | 5 pilot services | 80% of new services |
| Production plaintext findings | <= 3 known exceptions | 0 unapproved findings |
| Certificate expiry incidents | 0 during pilot | 0 ongoing |
| Time to secure a basic API | <= 1 hour | <= 30 minutes |
| Time to secure a legacy service | <= 4 hours | <= 2 hours |
| Automated audit coverage | 50 services | 90% managed services |
| Developer satisfaction | >= 4/5 pilot score | >= 4.3/5 |

## 9. Business risks

| Risk | Likelihood | Impact | Mitigation |
|---|---:|---:|---|
| DNS adapter lacks required write controls | Medium | High | start with read-only discovery and TXT-only RBAC design |
| CA outage blocks certificate issuance | Medium | High | offline root, HA intermediate CA, renewal buffer, local cache |
| Developers bypass package due to complexity | Medium | High | profile-based config, examples, SDK helpers, CI feedback |
| Legacy systems cannot reload certificates | Medium | Medium | sidecar termination and atomic rotation patterns |
| PQ TLS becomes incompatible across libraries | High | Medium | experimental only, compatibility matrix, feature flags |
| Tool becomes too broad and slow to ship | Medium | High | phased roadmap, MVP constrained to CA/DNS/proxy/audit core |

## 10. Business acceptance criteria

The BRD is satisfied when:

- A pilot signage API, signage device, PostgreSQL connection, Valkey connection, MinIO/S3 connection, and one legacy service are secured using the same product model.
- Existing DNS remains authoritative and is integrated through an adapter.
- Audit proves HTTPS/TLS/mTLS coverage and rejects insecure production settings.
- Certificate issuance and renewal work without internet access.
- Platform, security, and two app teams approve the GA readiness checklist.


---

# 02 - Product Requirements Document (PRD)

Product: HexShield  
Last updated: 2026-06-18  
Status: Draft for product/engineering alignment

## 1. Product vision

HexShield makes secure communication the default and easiest path for every on-prem air-gapped software project. A developer should not need to understand every detail of PKI, TLS cipher policy, DNS-01, certificate rotation, proxy syntax, database TLS flags, or Kubernetes certificate controllers to build a secure service.

The product gives teams one configuration model:

```yaml
hex_shield:
  app_id: signage-api
  environment: prod
  profile: mtls-service
  dns_name: api.signage.prod.infra.local
```

The platform then renders the correct runtime behavior:

```text
HTTPS/TLS for clients
mTLS for service/device/admin flows
native TLS for databases/caches/object storage/messaging
sidecar mTLS for legacy apps
certificate issue/renew/revoke
audit and CI gates
```

## 2. Product principles

| Principle | Meaning |
|---|---|
| Secure by default | Default production profile must be safe without expert tuning. |
| Profiles over raw knobs | Developers choose intent; platform owns cryptographic detail. |
| DNS-agnostic | Existing on-prem DNS remains source of truth. |
| No custom crypto | Use standard TLS libraries and proven OSS. |
| Native when available | Use PostgreSQL/Valkey/MinIO/NATS native TLS instead of tunneling everything blindly. |
| Sidecar when necessary | Legacy plaintext is allowed only on loopback or local pod boundaries. |
| Auditable | Every certificate, DNS name, profile, and exception must be inspectable. |
| Crypto-agile | Future algorithms can be introduced through versioned policies. |

## 3. Personas

| Persona | Need | Product promise |
|---|---|---|
| Application developer | add HTTPS/mTLS quickly without PKI expertise | one config, one SDK helper, generated examples |
| Platform engineer | standardize secure transport across many projects | reusable templates, adapters, install bundles, policy gates |
| Security engineer | prevent weak TLS and unauthorized service identity | approved profiles, threat model, audit reports, policy-as-code |
| SRE | operate certificate rotation and production readiness | metrics, alerts, renewal buffer, runbooks, rollback |
| Signage device operator | identify and revoke individual devices | per-device certificate identity and renewal workflow |
| Database/storage owner | enforce encrypted client connections | native TLS config helpers and compatibility tests |

## 4. Jobs to be done

| ID | Job | Example |
|---|---|---|
| JTBD-001 | Secure a new backend API | `hexshield init signage-api --profile mtls-service` |
| JTBD-002 | Secure a browser-facing React/API route | generate gateway HTTPS config and cert |
| JTBD-003 | Enroll a signage device | issue device cert and trust bundle, bind identity to device ID |
| JTBD-004 | Secure DB/cache/object-store dependencies | enforce PostgreSQL verify-full, Valkey TLS-only, MinIO HTTPS |
| JTBD-005 | Wrap a legacy HTTP service | local-only HTTP to sidecar, network mTLS upstream |
| JTBD-006 | Prepare a Kubernetes service | Helm annotations, cert-manager issuer, trust-manager bundle |
| JTBD-007 | Prove production readiness | `hexshield audit` and GA checklist evidence |
| JTBD-008 | Introduce future crypto profile | test PQ TLS in lab profile without breaking production |

## 5. Core profiles

| Profile | Intended use | Network plaintext allowed? | mTLS? | Notes |
|---|---|---:|---:|---|
| `dev-local` | developer laptop/local tests | loopback only | optional | never used in prod |
| `tls-server` | browser/API server TLS | no | no | server cert and hostname verification |
| `mtls-service` | backend service-to-service | no | required | default for internal APIs |
| `mtls-device` | signage/player/kiosk device identity | no | required | per-device certificate, revocation workflow |
| `db-native-tls` | PostgreSQL/Valkey/MinIO/NATS native TLS | no | optional/required by adapter | uses protocol-native settings |
| `legacy-sidecar` | software without TLS support | local only | required over network | Envoy/HAProxy/NGINX/stunnel sidecar |
| `mesh-strict-mtls` | Kubernetes service mesh | no | required | Istio/Linkerd integration option |
| `pq-tls-experimental` | lab testing for post-quantum TLS | no | optional/required | not default for prod until approved |

## 6. MVP scope

The MVP must provide:

1. `hexshield.yaml` schema.
2. CLI init, validate, render, audit.
3. `tls-server`, `mtls-service`, `mtls-device`, `db-native-tls`, and `legacy-sidecar` profiles.
4. step-ca integration for internal certificate issue/renew.
5. Existing DNS read-only validator.
6. DNS adapter interface with TXT-only DNS-01 design.
7. Envoy, NGINX, HAProxy, and stunnel templates.
8. Node.js SDK helper for HTTPS/mTLS clients and servers.
9. PostgreSQL, Valkey, MinIO basic helper examples.
10. Policy gate that fails production `http://`, disabled verification, weak TLS versions, and plaintext exposure.

## 7. Product roadmap

```mermaid
gantt
  title HexShield Product Roadmap
  dateFormat  YYYY-MM-DD
  section Discovery
  Research + DNS discovery          :done, 2026-06-18, 14d
  Requirements + threat model       :active, 2026-06-25, 14d
  section MVP
  CLI + config schema               :2026-07-10, 21d
  step-ca + DNS read-only + TXT adapter :2026-07-20, 28d
  Envoy/NGINX/HAProxy/stunnel renderers :2026-08-01, 28d
  Node SDK + PostgreSQL/Valkey/MinIO helpers :2026-08-15, 21d
  section Beta
  Audit + CI policy gates           :2026-09-01, 28d
  Kubernetes cert-manager/trust-manager integration :2026-09-15, 35d
  SPIFFE/SPIRE + Envoy SDS          :2026-10-01, 42d
  section GA
  Production readiness, DR, docs    :2026-11-01, 35d
  GA pilot in signage system        :2026-12-01, 30d
```

## 8. Feature list

| Feature ID | Feature | Priority | User value |
|---|---|---|---|
| PRD-F-001 | HexShield config schema | P0 | one product contract for all projects |
| PRD-F-002 | Security profiles | P0 | safe choices instead of raw TLS knobs |
| PRD-F-003 | CLI init/validate/render/audit | P0 | fast developer adoption and CI gating |
| PRD-F-004 | step-ca ACME integration | P0 | internal certs without public CA |
| PRD-F-005 | existing DNS adapter | P0 | works with current on-prem DNS |
| PRD-F-006 | TXT-only DNS-01 automation | P0 | automated certificate issuance with limited DNS blast radius |
| PRD-F-007 | proxy template renderers | P0 | secure non-code runtime integration |
| PRD-F-008 | SDK helpers | P1 | easy app-level adoption |
| PRD-F-009 | native DB/cache/object-store adapters | P1 | secure non-HTTP dependencies |
| PRD-F-010 | Kubernetes integration | P1 | cert-manager/trust-manager/SPIRE support |
| PRD-F-011 | audit report | P0 | production evidence and security compliance |
| PRD-F-012 | crypto-agility framework | P2 | future TLS/PQ migration without redesign |

## 9. Example user journeys

### 9.1 New backend service

```bash
hexshield init signage-api --profile mtls-service --dns api.signage.prod.infra.local
hexshield validate
hexshield render envoy --out deploy/envoy.yaml
hexshield audit --profile prod
```

Expected result: service exposes HTTPS/mTLS only, obtains a certificate, validates SAN/DNS, and fails CI if any insecure setting is present.

### 9.2 Legacy application

```bash
hexshield init old-media --profile legacy-sidecar
hexshield render stunnel --local 127.0.0.1:8080 --upstream media-api.signage.prod.infra.local:443
```

Expected result: old app continues speaking HTTP to `127.0.0.1`; all network traffic leaves through mTLS sidecar.

### 9.3 Signage player enrollment

```bash
hexshield device enroll player-0001 --profile mtls-device --dns player-0001.devices.signage.prod.infra.local
```

Expected result: player gets unique private key, certificate, trust bundle, renewal schedule, and revocation identity.

## 10. What should not be built

- A homegrown TLS library.
- A generic `ssl: true` toggle.
- A profile that allows SSL or TLS 1.0/1.1.
- A broad DNS admin permission model for ACME automation.
- A forced service mesh dependency for all services.
- PQ TLS as default before interoperability and production readiness are proven.

## 11. Product success criteria

HexShield is successful when it becomes the default path for secure communication in new on-prem software. Success is not only that TLS works once; success means the platform can issue, rotate, audit, revoke, and upgrade secure communication policy across many projects with low developer friction.


---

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


---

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


---

# 05 - Production GA Requirements

Product: HexShield  
Last updated: 2026-06-18  
Status: Draft GA gate checklist

## 1. Purpose

This document defines the production-readiness and General Availability gates for HexShield. The product should not be declared GA merely because the CLI works. GA requires security validation, operational ownership, auditability, documentation, upgrade/rollback, disaster recovery, and successful pilot deployments.

## 2. GA decision model

| Gate | Required for GA? | Owner | Evidence |
|---|---:|---|---|
| Product scope locked for GA | Yes | Product owner | GA scope document and deferred backlog |
| Threat model completed | Yes | Security + architecture | threat model reviewed and risks tracked |
| Security profile policy approved | Yes | Security | policy version signed off |
| Existing DNS integration validated | Yes | Platform/DNS owner | read-only validation + TXT DNS-01 test |
| Private CA production design approved | Yes | Platform/security | offline root + online intermediate runbook |
| Certificate renewal tested | Yes | SRE | renewal test with failure/alert scenario |
| Runtime protocol tests passed | Yes | QA/engineering | browser, API, mTLS, DB, Valkey, MinIO, messaging, legacy sidecar |
| Audit/CI gate integrated | Yes | Platform | sample repos fail insecure configs |
| Offline installer tested | Yes | Release engineering | install in isolated environment |
| Observability live | Yes | SRE | dashboards and alerts |
| Incident runbooks approved | Yes | SRE/security | expiry, CA outage, compromised cert, DNS failure, proxy misconfig |
| Rollback plan tested | Yes | Release engineering | rollback exercise report |
| Pilot completed | Yes | Product/SRE | signage pilot success report |

## 3. Production readiness checklist

### 3.1 Security

- [ ] TLS policy disables SSLv2, SSLv3, TLS 1.0, TLS 1.1.
- [ ] TLS 1.3 is default; TLS 1.2 fallback requires exception.
- [ ] mTLS required for `mtls-service`, `mtls-device`, `legacy-sidecar` network hop.
- [ ] Hostname verification cannot be disabled in production.
- [ ] No production config allows `http://` except loopback/local pod for legacy wrapping.
- [ ] DNS-01 automation limited to `_acme-challenge.*` TXT.
- [ ] Private keys are never logged.
- [ ] Reused device/service private keys are detected.
- [ ] Threat model completed and mitigations tracked.
- [ ] Third-party component licenses reviewed.

### 3.2 Reliability

- [ ] Certificate renewal happens before alert threshold.
- [ ] Failed renewal emits critical alert before expiry risk.
- [ ] Existing runtime traffic survives CA unavailability while certs remain valid.
- [ ] Proxy/app reload tested for supported deployment modes.
- [ ] DNS adapter failure modes documented.
- [ ] Backoff and retry policies defined for CA/DNS operations.

### 3.3 Operations

- [ ] Dashboards show cert expiry, renewal success/failure, audit status, profile adoption, CA health, DNS adapter health.
- [ ] Runbooks exist for CA outage, DNS outage, expired cert, compromised cert, bad policy release, broken proxy render, device revocation.
- [ ] Support ownership and escalation defined.
- [ ] Logs include request IDs and service identity without leaking secrets.
- [ ] Backup/restore tested for CA and product state.
- [ ] Air-gap install/upgrade/rollback tested.

### 3.4 Engineering quality

- [ ] Unit test coverage target met for policy engine and schema.
- [ ] Integration tests run with step-ca, fake DNS, Envoy, NGINX, HAProxy, stunnel.
- [ ] Golden tests exist for generated configs.
- [ ] Static analysis, dependency scanning, secret scanning, and SBOM generation are part of CI.
- [ ] Release artifacts are signed and verifiable offline.
- [ ] Documentation examples are tested.

## 4. Pilot acceptance scenarios

| Scenario | Acceptance requirement |
|---|---|
| Browser to API | HTTPS/TLS cert issued by internal CA; browser/client trusts CA; SAN matches DNS |
| Signage device to API | device mTLS cert required; revoked test device is denied |
| API to PostgreSQL | `sslmode=verify-full`; plaintext DB connection fails |
| API to Valkey | non-TLS port disabled; TLS client succeeds |
| API to MinIO | HTTPS endpoint required; HTTP endpoint rejected in prod config |
| Realtime messaging | NATS/MQTT mTLS profile validated |
| Legacy app | plaintext listener only on loopback; sidecar mTLS over network |
| Kubernetes service | cert-manager issues cert; trust-manager distributes CA bundle |
| Audit failure | intentionally insecure config fails CI with clear remediation |

## 5. SLOs and operational targets

| Area | Target |
|---|---|
| Certificate renewal success | >= 99.9% before expiry threshold |
| Certificate expiry incident | 0 Sev-1/Sev-2 after GA |
| Audit false positive rate | < 5% after first month GA |
| CLI validation latency | < 2 seconds for standard repo config |
| Render latency | < 10 seconds for standard target set |
| CA/DNS adapter error detection | alert within 5 minutes |
| Offline install success | repeatable from signed bundle with no external calls |

## 6. No-go criteria

Do not launch GA if any of these are true:

- Production profile can enable SSL or TLS 1.0/1.1.
- Developers can disable verification in production without exception tracking.
- DNS adapter requires broad write access to all records for ACME.
- Certificate renewal has not been tested end-to-end.
- No runbook exists for compromised device certificate.
- Audit cannot detect exposed plaintext service ports.
- Offline install has not been tested in an isolated environment.
- Pilot service owners cannot operate or troubleshoot the generated configs.


---

# 06 - Technical Requirements Document (TRD)

Product: HexShield  
Last updated: 2026-06-18  
Status: Draft for architecture/engineering review

## 1. Technical product definition

HexShield is a policy-driven secure communication toolkit composed of:

```text
hexshield CLI
hexshield.yaml schema
policy/profile engine
CA integration layer
DNS adapter layer
renderer layer
SDK helper layer
audit layer
offline packaging layer
```

It does not implement cryptography. It configures and validates cryptographic use through standard libraries and proven tools.

## 2. Component requirements

| Component | Technical responsibility | MVP? |
|---|---|---:|
| CLI | init, validate, render, audit, issue/renew helpers | Yes |
| Schema | versioned config contract and policy validation | Yes |
| Policy engine | map profiles to TLS/mTLS/native settings and fail unsafe configs | Yes |
| CA adapter | integrate with step-ca/internal ACME | Yes |
| DNS adapter | validate records; later limited TXT DNS-01 writes | Yes |
| Renderers | generate Envoy/NGINX/HAProxy/stunnel/systemd/K8s configs | Yes |
| SDK Node | safe HTTPS/mTLS helpers | Yes |
| SDK other languages | Go/Python/Java/.NET helpers | Later |
| Audit engine | static config and runtime endpoint checks | Yes |
| Kubernetes package | Helm, cert-manager, trust-manager, custom DNS01 webhook | Beta |
| SPIFFE/SPIRE integration | workload identities and Envoy SDS | Beta/GA |
| PQ TLS lab | experimental profile and compatibility test | Later |

## 3. DNS adapter interface

```ts
interface SecureDnsProvider {
  listZones(): Promise<DnsZone[]>;
  getRecord(zone: string, name: string, type: DnsRecordType): Promise<DnsRecord[]>;
  upsertRecord(input: {
    zone: string;
    name: string;
    type: 'A' | 'AAAA' | 'CNAME' | 'TXT' | 'SRV' | 'CAA';
    values: string[];
    ttl: number;
  }): Promise<void>;
  deleteRecord(input: {
    zone: string;
    name: string;
    type: DnsRecordType;
    values?: string[];
  }): Promise<void>;
  resolve(input: {
    name: string;
    type: DnsRecordType;
    nameserver?: string;
  }): Promise<DnsRecord[]>;
  waitForPropagation(input: {
    name: string;
    type: DnsRecordType;
    expectedValue: string;
    timeoutSeconds: number;
  }): Promise<boolean>;
}
```

MVP adapter modes:

| Mode | Use when | Write capability |
|---|---|---|
| `readonly` | DNS cannot or should not be modified | none |
| `api` | existing DNS exposes admin API | restricted by service account |
| `rfc2136` | DNS supports dynamic updates | TSIG/scoped dynamic update |
| `zonefile` | zone files are source of truth | generated patch, human/apply workflow |
| `database` | records stored in DB | transaction-scoped writes |
| `gitops` | DNS changes flow through Git | pull request/commit workflow |
| `hybrid` | read through resolver, write through separate API | restricted write path |

## 4. Security profile mapping

| Profile | TLS policy | Identity policy | Deployment pattern |
|---|---|---|---|
| `tls-server` | TLS 1.3 default; TLS 1.2 exception | DNS SAN server cert | gateway or native app |
| `mtls-service` | TLS 1.3 + client cert required | service cert or SPIFFE ID | Envoy/native/service mesh |
| `mtls-device` | TLS 1.3 + device cert required | per-device cert/SPIFFE URI | gateway/API |
| `db-native-tls` | protocol-native TLS | server cert; optional client cert | PostgreSQL/Valkey/MinIO/NATS clients |
| `legacy-sidecar` | network mTLS | sidecar identity | local plaintext to sidecar only |
| `mesh-strict-mtls` | mesh-enforced strict mTLS | mesh workload identity | Istio/Linkerd/SPIRE |
| `pq-tls-experimental` | TLS 1.3 with hybrid PQ key exchange where library supports it | lab identity only | non-prod lab/pilot |

## 5. Example config

```yaml
hex_shield:
  schema_version: 1
  app_id: signage-api
  environment: prod
  profile: mtls-service
  dns_name: api.signage.prod.infra.local

  ca:
    provider: step-ca
    acme_directory_url: https://ca.security.prod.infra.local/acme/internal/directory
    trust_bundle_path: /etc/hexshield/trust/onprem-root.pem

  dns:
    provider: yourdns
    mode: readonly
    authoritative_nameservers:
      - 10.10.0.53
      - 10.10.0.54

  tls:
    min_version: TLS1.3
    allow_tls12_fallback: false
    verify_server_name: true

  mtls:
    enabled: true
    client_auth: required

  plaintext:
    network_allowed: false
    loopback_allowed: false
```

## 6. Audit rules

The audit engine shall fail production configs for:

- `http://` URLs except loopback in `legacy-sidecar` mode.
- `sslmode=disable`, `sslmode=allow`, or `sslmode=prefer` for PostgreSQL.
- `rejectUnauthorized=false`, `insecureSkipVerify=true`, `verify=false`, or equivalent.
- SSLv2, SSLv3, TLS 1.0, TLS 1.1.
- Missing server name verification.
- mTLS profile without client cert requirement.
- Valkey non-TLS port exposed in production.
- MinIO HTTP endpoint in production.
- Shared client certificate across multiple device IDs.
- Certificate SAN not matching configured DNS name.

## 7. Open-source dependency requirements

| Dependency | Use | License/maturity requirement |
|---|---|---|
| step-ca | private CA/internal ACME | open-source, pinned version, offline bundle |
| cert-manager | Kubernetes cert automation | CNCF project, pinned version |
| trust-manager | K8s trust bundles | pinned version, namespace policy |
| SPIFFE/SPIRE | workload identity | CNCF graduated preferred path for mixed workloads |
| Envoy | proxy/sidecar | pinned version, generated config tested |
| NGINX/HAProxy | ingress/TCP proxy | syntax validation in CI |
| stunnel | legacy TLS wrapping | loopback-only generated configs |
| OpenBao | secrets/key management optional | use if fully OSS secrets platform needed |
| testssl.sh/SSLyze/ZLint/OPA | audit | offline install and pinned versions |

## 8. Technical risk controls

| Risk | Technical control |
|---|---|
| CA private key compromise | offline root, online intermediate, HSM/secure storage option, short-lived certs |
| DNS credential compromise | TXT-only `_acme-challenge.*` credential, audit logs, rotation |
| insecure generated config | golden tests, syntax validation, runtime audit |
| proxy reload outage | atomic writes, reload test, staged rollout |
| app bypass | CI policy gate and runtime port scan |
| library incompatibility | support matrix and profile-level feature detection |
| PQ TLS breakage | experimental-only profile and lab compatibility tests |

## 9. Technical acceptance criteria

The TRD is accepted when MVP implementation can:

1. Initialize a service config.
2. Validate profile and DNS naming.
3. Issue a cert from internal CA using mocked or real DNS-01.
4. Render Envoy/NGINX/stunnel configs.
5. Start a demo service with HTTPS/mTLS.
6. Connect securely to PostgreSQL, Valkey, and MinIO using native TLS settings.
7. Fail insecure configs in CI.
8. Produce audit evidence.
9. Install from offline bundle.


---

# 07 - Architecture and Design Document

Product: HexShield  
Last updated: 2026-06-18  
Status: Draft technical design

## 1. Design summary

HexShield is a secure-communication control plane for configuration, policy, certificate lifecycle, adapter integration, and audit. Runtime data traffic is handled by proven components: native application TLS libraries, Envoy/NGINX/HAProxy/stunnel proxies, PostgreSQL/Valkey/MinIO/NATS native TLS, Kubernetes cert-manager/trust-manager, and SPIFFE/SPIRE where appropriate.

The design intentionally avoids custom cryptography and avoids replacing the existing DNS.

## 2. C4 context view

![HexShield context](diagrams/hexshield_context.png)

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

## 3. Runtime communication view

![Runtime paths](diagrams/runtime_paths.png)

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

## 4. Certificate lifecycle view

![Certificate lifecycle](diagrams/certificate_lifecycle.png)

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

## 5. Containers/components

| Component | Type | Responsibility |
|---|---|---|
| `hexshield` CLI | binary | init, validate, render, audit, cert helper commands |
| Policy engine | library/module | converts profile to concrete allowed/denied settings |
| Config schema | JSON Schema/OpenAPI-style artifact | validates `hexshield.yaml` |
| CA adapter | plugin | step-ca/internal ACME integration |
| DNS adapter | plugin | existing DNS read/write/propagation checks |
| Renderer engine | module | converts config/profile to proxy/K8s/systemd outputs |
| Runtime agent | optional daemon | renew certs, reload services, emit metrics |
| SDK helpers | language packages | safe app TLS/mTLS setup; no custom crypto |
| Audit engine | CLI/module | static and runtime TLS/cert/plaintext checks |
| Kubernetes chart | Helm/package | cert-manager/trust-manager/SPIRE integration |

## 6. Trust boundaries

| Boundary | Risk | Control |
|---|---|---|
| Developer repo to CI | insecure config committed | schema validation, policy gate, code review |
| HexShield to DNS | broad DNS write permission | TXT-only scoped identity and audit logs |
| HexShield to CA | unauthorized certificate issuance | CA provisioner policy and identity checks |
| Proxy sidecar to local legacy app | local plaintext exposed accidentally | bind only 127.0.0.1 or Unix socket; port scan audit |
| Device to gateway | stolen device cert | per-device cert, revocation/denylist, short lifetimes |
| Service to DB/cache/storage | weak client verification | native TLS helper forces verification |
| K8s pod to certificate material | key leakage | cert-manager CSI/SPIRE SDS where possible, least privilege |

## 7. Threat model summary

| Threat | STRIDE class | Example | Mitigation |
|---|---|---|---|
| Spoofed backend service | Spoofing | service presents wrong cert | SAN/SPIFFE verification, private CA trust bundle |
| Stolen DNS automation token | Tampering/Elevation | attacker writes DNS records | TXT-only `_acme-challenge.*`, short-lived token, audit, rotation |
| Plaintext credential sniffing | Information disclosure | HTTP or DB plaintext | policy blocks network plaintext, native TLS enforcement |
| Cert expiry outage | Denial of service | service cert expires | early renewal, alerts, dashboards, runbooks |
| Compromised signage device | Spoofing/Elevation | stolen player cert reused | per-device cert, revoke identity, device authorization mapping |
| Generated config bug | Tampering/DoS | wrong proxy config disables mTLS | golden tests, syntax validation, canary, rollback |
| PQ TLS interoperability failure | DoS | unsupported hybrid group breaks clients | experimental profile only, compatibility tests |
| Developer disables verification | Elevation/Info disclosure | `rejectUnauthorized=false` | SDK helper and policy gate reject prod configs |

## 8. Deployment modes

### 8.1 VM/bare metal

```text
hexshield CLI
hexshield-agent.service
proxy service: Envoy/NGINX/HAProxy/stunnel
cert storage: /etc/hexshield/certs/<service>/
trust bundle: /etc/hexshield/trust/onprem-root.pem
metrics: file/HTTP endpoint/Prometheus exporter
```

### 8.2 Kubernetes

```text
cert-manager Issuer/ClusterIssuer
trust-manager Bundle
optional cert-manager CSI driver
optional SPIRE server/agent
optional Envoy sidecar or service mesh
hexshield Helm chart
policy checks in admission/CI
```

### 8.3 Signage device

```text
device bootstrap package
unique private key generated on device if possible
device cert signed by Device Intermediate CA
renewal agent
mTLS gateway access
revocation/denylist support
```

### 8.4 Legacy application

```text
legacy app binds 127.0.0.1:PORT
sidecar binds network interface with TLS/mTLS
sidecar forwards local plaintext only
runtime audit ensures plaintext is not exposed externally
```

## 9. Data model

| Entity | Important fields |
|---|---|
| Service | app_id, owner, environment, profile, DNS name, deployment target |
| Certificate | serial, SANs, issuer, profile, owner, expiry, renewal status, fingerprint |
| Identity | DNS name, SPIFFE ID, device ID, service account, authorization policy |
| DNS record | zone, name, type, values, TTL, owner, source, last validated |
| Audit finding | severity, rule ID, target, evidence, remediation, exception ID |
| Exception | owner, expiry, justification, approved by, compensating controls |
| Release artifact | version, SBOM, signature, checksum, dependencies, build provenance |

## 10. Key design choices

- Use profiles, not raw TLS knobs.
- Use private ACME and DNS-01 for air-gapped internal certificate automation where appropriate.
- Keep DNS adapter narrow and least-privilege.
- Use native TLS for databases/caches/object storage/messaging when supported.
- Use proxy/sidecar for legacy and protocol wrapping.
- Add SPIFFE/SPIRE for mixed workload identity and Envoy SDS when the organization is ready.
- Treat PQ TLS as crypto-agility work, not MVP production requirement.

## 11. Failure mode design

| Failure | Expected behavior |
|---|---|
| CA unavailable | existing certs continue; renewal alerts fire; no new cert issuance |
| DNS write fails | cert issuance fails clearly; stale challenge cleanup retried; no broad record changes |
| DNS propagation slow | bounded wait/retry; clear error; no infinite loop |
| Proxy render invalid | validation fails before deploy |
| Cert renewal succeeds but reload fails | old cert remains until safe reload; alert generated |
| Device cert compromised | revoke/denylist device; other devices unaffected |
| Policy update too strict | audit-only rollout option; staged enforce mode |
| PQ experimental profile incompatible | fail lab tests; production unaffected |

## 12. Design review checklist

- [ ] Does every external network path use TLS or mTLS?
- [ ] Are DNS names and certificate SANs aligned?
- [ ] Can mTLS client identity be authorized, not just authenticated?
- [ ] Can a single compromised device be revoked?
- [ ] Can certificate expiry be observed and prevented?
- [ ] Are generated proxy configs tested?
- [ ] Does the design work without internet?
- [ ] Is the existing DNS system preserved?
- [ ] Are root/intermediate CA responsibilities clear?
- [ ] Is there an upgrade/rollback path?


---

# 08 - Requirements Traceability Matrix

Product: HexShield  
Last updated: 2026-06-18

## 1. Purpose

This matrix maps business requirements to product features, functional requirements, non-functional requirements, technical design areas, and verification evidence. It should become a living artifact in the repository and be updated when requirements, features, or tests change.

| Business req | Product feature | Functional req | NFR | Technical mapping | Verification |
|---|---|---|---|---|---|
| BR-001 | PRD-F-001, PRD-F-002 | FR-CONFIG-001, FR-PROFILE-001 | NFR-USAB-001 | TRD-2/4 | Integration test across API/device/DB |
| BR-002 | PRD-F-004, PRD-F-012 | FR-PACKAGE-001, FR-CA-001 | NFR-OPS-001 | TRD-7/9 | Offline install and private CA test |
| BR-003 | PRD-F-005, PRD-F-006 | FR-DNS-001, FR-DNS-002, FR-DNS-003 | NFR-SEC-005 | TRD-3 | DNS adapter conformance test |
| BR-004 | Open-source composition | FR-PACKAGE-001 | NFR-SUPPLY-001 | TRD-7 | Dependency/license review |
| BR-005 | PRD-F-011 | FR-AUDIT-001, FR-CLI-004 | NFR-SEC-001, NFR-SEC-003 | TRD-6 | Audit fails insecure fixtures |
| BR-006 | PRD-F-004 | FR-CA-002 | NFR-REL-001 | TRD-2/9 | Renewal simulation |
| BR-007 | PRD-F-003, PRD-F-008 | FR-CLI-001, FR-SDK-001 | NFR-USAB-001 | TRD-2/5 | Developer onboarding exercise |
| BR-008 | PRD-F-007 | FR-PROXY-003 | NFR-SEC-003 | TRD-4/6 | Legacy sidecar test |
| BR-009 | PRD-F-011 | FR-AUDIT-001, FR-AUDIT-002 | NFR-AUDIT-001 | TRD-6 | Audit report review |
| BR-010 | PRD-F-012 | FR-PQC-001 | NFR-PQC-001 | TRD-4/8 | PQ lab profile test |

## 2. Traceability rules

- Every P0 business requirement must map to at least one P0 functional requirement and one GA acceptance test.
- Every security NFR must map to an audit rule, test, or runbook.
- Every generated configuration must have a golden test and runtime smoke test.
- Every approved exception must have an owner, expiry date, and compensating control.
- Requirements that cannot be verified must be rewritten or removed.

## 3. Recommended verification evidence repository layout

```text
/tests
  /schema
  /policy
  /renderers
  /runtime
  /dns-adapter
  /ca-integration
  /protocols
  /audit-fixtures
/evidence
  /ga-readiness
  /pilot-signage
  /threat-model
  /perf-benchmarks
  /dr-tests
```


---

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


---

# 10 - Codex Prompts for Repository Discovery Before Implementation

Product: HexShield  
Last updated: 2026-06-18

These prompts are designed to be run in Codex inside existing repositories before implementation. They are intentionally read-only unless you explicitly ask Codex to create reports.

## 1. Product-wide repository discovery prompt

```text
You are auditing this repository to plan integration with HexShield, a reusable on-prem air-gapped secure communication product.

Goals:
- Identify all inbound and outbound communication paths.
- Identify HTTP/plaintext usage.
- Identify TLS/mTLS/native TLS support already present.
- Identify database, cache, object storage, messaging, websocket, gRPC, REST, TCP, and legacy protocols.
- Identify deployment mode: Kubernetes, Docker Compose, systemd, VM, bare metal, Helm, Ansible, Terraform, scripts.
- Identify config files, environment variables, certificates, trust stores, and insecure verification flags.

Rules:
- Work read-only.
- Do not print secrets, private keys, tokens, passwords, or API keys.
- Redact any secrets found.
- Do not change code.
- Produce a report named HEXSHIELD_DISCOVERY.md if file creation is allowed.

Report sections:
1. Executive summary.
2. Runtime/deployment model.
3. Inbound endpoints.
4. Outbound dependencies.
5. Protocol inventory.
6. TLS/mTLS/native TLS current state.
7. Plaintext/HTTP findings.
8. Certificate/trust bundle handling.
9. Database/cache/object storage/messaging details.
10. Kubernetes/VM/systemd/Docker details.
11. Recommended HexShield profile per endpoint.
12. Required code changes.
13. Required proxy/sidecar changes.
14. Required configuration changes.
15. Security risks and quick wins.
16. Machine-readable JSON summary.
```

## 2. DNS repository discovery prompt

Use the DNS-specific discovery prompt from the previous planning conversation. Minimum outputs needed for HexShield are:

- DNS system type and storage backend.
- Zone list and naming pattern.
- Whether TXT records and multiple TXT values are supported.
- Whether updates can happen through API, RFC2136, database, zonefile, GitOps, or another path.
- Whether automation can be restricted to `_acme-challenge.*` TXT.
- Whether audit logs exist for record changes.
- Whether cert-manager DNS01 webhook can call a safe API.

## 3. Node.js backend discovery prompt

```text
Audit this Node.js backend for HexShield integration.
Find all HTTP/HTTPS servers, outbound fetch/axios/http/https clients, websocket clients/servers, PostgreSQL clients, Redis/Valkey clients, MinIO/S3 clients, NATS/MQTT clients, gRPC clients, TLS options, certificate loading, environment variables, and insecure settings such as rejectUnauthorized=false.
Recommend exact HexShield profiles and SDK helper integration points.
```

## 4. Kubernetes manifests discovery prompt

```text
Audit Kubernetes manifests/Helm charts for HexShield integration.
Find Ingress, Gateway, Service, Deployment, StatefulSet, Secret, ConfigMap, cert-manager, SPIRE/Istio/Linkerd, volume mounts, probes, annotations, plaintext ports, TLS secrets, and network policies.
Recommend changes to use cert-manager, trust-manager, SPIRE/sidecar/mesh, and HexShield policy gates.
```

## 5. Legacy service discovery prompt

```text
Audit this service as a possible legacy-sidecar target.
Find listening addresses, ports, protocols, whether it supports TLS natively, whether it can bind to 127.0.0.1 only, whether it supports reload, and whether a sidecar can be placed on the same host/pod.
Recommend Envoy, HAProxy, NGINX stream, or stunnel wrapping strategy.
```


---

# References

Last updated: 2026-08-03

- **[R1] ISO/IEC/IEEE 29148:2018 - Requirements engineering.** Defines good requirement constructs, attributes, characteristics, and lifecycle requirements engineering practices. URL: https://www.iso.org/obp/ui/en/
- **[R2] IEEE/ISO/IEC 29148-2018 standard page.** Public IEEE page summarizing the standard and noting it replaced IEEE 830-1998, IEEE 1233-1998, and IEEE 1362-1998. URL: https://standards.ieee.org/standard/29148-2018.html
- **[R3] Atlassian PRD guide.** PRD should define product purpose, behavior, features, user needs, and success criteria. URL: https://www.atlassian.com/agile/product-management/requirements
- **[R4] ISO/IEC/IEEE 42010 Architecture Description Conceptual Model.** Architecture descriptions should organize stakeholder concerns through viewpoints and views. URL: https://www.iso-architecture.org/42010/cm/
- **[R5] C4 Model.** Architecture diagrams can use context, container, component, and code levels plus deployment/dynamic views. URL: https://c4model.com/
- **[R6] Google SRE - Production Readiness Review.** PRR is used to evaluate service production readiness and move operational responsibility safely. URL: https://sre.google/sre-book/evolving-sre-engagement-model/
- **[R7] USENIX login - Production Readiness Reviews.** PRRs commonly assess observability, reliability, incident handling, scalability, security, and disaster recovery. URL: https://www.usenix.org/publications/loginonline/production-readiness-reviews-surprisingly-versatile-practice
- **[R8] Microsoft Security Development Lifecycle.** SDL phases include requirements, design, implementation, verification, and release, with security checks and approvals. URL: https://learn.microsoft.com/en-us/compliance/assurance/assurance-microsoft-security-development-lifecycle
- **[R9] Microsoft SDL Threat Modeling.** Threat modeling includes security requirements, diagrams, threat identification, mitigation, and validation. URL: https://www.microsoft.com/en-us/securityengineering/sdl/threatmodeling
- **[R10] AWS Well-Architected Framework.** Framework evaluates architectures through pillars including operational excellence, security, reliability, performance efficiency, cost optimization, and sustainability. URL: https://docs.aws.amazon.com/wellarchitected/latest/framework/welcome.html
- **[R11] NIST SP 800-52 Rev. 2.** TLS selection and configuration guidance for secure transport. URL: https://csrc.nist.gov/pubs/sp/800/52/r2/final
- **[R12] IETF RFC 9846 - TLS 1.3.** The current TLS 1.3 specification, published July 2026, obsoleting RFC 8446 and RFC 5246. URL: https://www.rfc-editor.org/rfc/rfc9846.html
- **[R13] OWASP TLS Cheat Sheet.** Web apps should default to TLS 1.3, allow TLS 1.2 for compatibility, and disable SSLv2, SSLv3, TLS 1.0, and TLS 1.1. URL: https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html
- **[R14] NIST finalized post-quantum cryptography standards.** NIST finalized FIPS 203 ML-KEM, FIPS 204 ML-DSA, and FIPS 205 SLH-DSA in August 2024. URL: https://www.nist.gov/news-events/news/2024/08/nist-releases-first-3-finalized-post-quantum-encryption-standards
- **[R15] IETF draft - Post-quantum hybrid ECDHE-MLKEM for TLS 1.3.** Defines hybrid ECDHE plus ML-KEM key agreement mechanisms such as X25519MLKEM768 for TLS 1.3. URL: https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/
- **[R16] OpenSSL 3.5 hybrid ML-KEM feature note.** OpenSSL 3.5 introduced hybrid ML-KEM support relevant to TLS experimentation and migration planning. URL: https://openssl.foundation/news/the-features-of-3-5-hybrid-ml-kem
- **[R17] IETF RFC 8555 - ACME.** ACME automates certificate management and validates challenges through mechanisms such as dns-01. URL: https://datatracker.ietf.org/doc/html/rfc8555
- **[R18] Let's Encrypt DNS-01 Challenge Types.** DNS-01 proves control by placing a TXT record under _acme-challenge.<domain>. URL: https://letsencrypt.org/docs/challenge-types/
- **[R19] Smallstep step-ca overview.** step-ca is an online CA for automated X.509 and SSH certificate management, private ACME, and renewal. URL: https://smallstep.com/docs/step-ca/
- **[R20] Smallstep step-ca production considerations.** Production operation of step-ca requires careful protection of CA keys, deployment design, and availability planning. URL: https://smallstep.com/docs/step-ca/certificate-authority-server-production/
- **[R21] cert-manager.** cert-manager manages X.509 certificates for Kubernetes/OpenShift workloads and renews them before expiry. URL: https://cert-manager.io/
- **[R22] trust-manager.** trust-manager manages/distributes trusted X.509 certificate bundles in Kubernetes and OpenShift. URL: https://cert-manager.io/docs/trust/trust-manager/
- **[R23] cert-manager CSI driver.** CSI driver can provision per-pod certificates with private keys kept local to nodes and destroyed with pods. URL: https://cert-manager.io/docs/usage/csi-driver/
- **[R24] SPIFFE/SPIRE.** SPIFFE/SPIRE provide cryptographic workload identities and enable mTLS across heterogeneous environments. URL: https://spiffe.io/
- **[R25] SPIFFE - Envoy integration.** Envoy can retrieve TLS certificates, private keys, and CA bundles through SDS from SPIRE Agent. URL: https://spiffe.io/docs/latest/microservices/envoy/
- **[R26] Envoy securing/mTLS quickstart.** Envoy can enforce mTLS by requiring client certificates and a trusted CA. URL: https://www.envoyproxy.io/docs/envoy/latest/start/quick-start/securing
- **[R27] Istio PeerAuthentication.** Istio PeerAuthentication defines mTLS requirements for incoming connections. URL: https://istio.io/latest/docs/reference/config/security/peer_authentication/
- **[R28] Linkerd automatic mTLS.** Linkerd automatically enables mTLS for TCP traffic between meshed pods by default. URL: https://linkerd.io/2-edge/features/automatic-mtls/
- **[R29] OpenBao.** OpenBao is an open-source, community-driven Vault fork under Linux Foundation/OpenSSF governance for managing sensitive data. URL: https://openbao.org/
- **[R30] HashiCorp BSL announcement.** HashiCorp moved several products to BSL 1.1, which is source-available with conditions rather than traditional fully open source. URL: https://www.hashicorp.com/en/blog/hashicorp-adopts-business-source-license
- **[R31] PostgreSQL SSL/TLS docs.** PostgreSQL has native support for SSL/TLS to encrypt client/server communications and supports client certificates. URL: https://www.postgresql.org/docs/current/ssl-tcp.html
- **[R32] PostgreSQL libpq SSL support.** libpq secure connections use sslmode=verify-full or verify-ca with root certificate verification. URL: https://www.postgresql.org/docs/current/libpq-ssl.html
- **[R33] Valkey TLS docs.** Valkey can disable the non-TLS port using port 0 and use tls-port for TLS-only operation. URL: https://valkey.io/topics/tls/
- **[R34] MinIO network encryption.** MinIO supports TLS network encryption, trusted CAs, client certificate validation, and certificate reloading. URL: https://docs.min.io/aistor/installation/linux/network-encryption/
- **[R35] NATS TLS mutual authentication.** NATS can verify client certificates with a CA and require verification. URL: https://docs.nats.io/running-a-nats-service/configuration/securing_nats/auth_intro/tls_mutual_auth
- **[R36] stunnel manual.** stunnel wraps non-TLS-aware daemons with TLS without changing application code. URL: https://www.stunnel.org/manual.html
- **[R37] NGINX stream proxy module.** NGINX stream module proxies TCP/UDP/UNIX-domain streams. URL: https://nginx.org/en/docs/stream/ngx_stream_proxy_module.html
- **[R38] NGINX stream SSL module.** NGINX stream SSL module enables stream proxy servers to work with SSL/TLS. URL: https://nginx.org/en/docs/stream/ngx_stream_ssl_module.html
- **[R39] HAProxy client certificate authentication.** HAProxy can authenticate clients with X.509 client certificates signed by an organization CA. URL: https://www.haproxy.com/documentation/haproxy-configuration-tutorials/security/authentication/client-certificate-authentication/
- **[R40] SLSA v1.2.** The approved SLSA specification defines Build and Source tracks for supply-chain integrity. A level is not claimed without all required evidence. URL: https://slsa.dev/spec/v1.2/
- **[R41] NIST SSDF / SP 800-218 v1.1.** The final SSDF describes fundamental secure software development practices. SP 800-218 Rev. 1 / SSDF 1.2 is an initial public draft and is supplementary only. URL: https://csrc.nist.gov/pubs/sp/800/218/final
- **[R42] OWASP SAMM.** SAMM is a measurable, risk-driven maturity model for software assurance across the lifecycle. URL: https://owaspsamm.org/model/


---
