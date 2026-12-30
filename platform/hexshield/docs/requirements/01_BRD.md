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
