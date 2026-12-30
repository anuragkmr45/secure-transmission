# Production GA Requirements Research And Template

Purpose: define what must be true before HexDNS Airgap can be used by real customers in production.

Current state: `v0.22.0-rc3` is internal UAT/demo ready and not production GA.

## 1. UAT vs Pilot vs GA

| State | Meaning |
|---|---|
| UAT | Internal users validate workflows, UI, lab behavior, evidence, and usability with disclosed limitations. |
| Pilot | Selected customer-like environment uses limited production paths under close support and known constraints. |
| GA | Product is supported for real customer production use under documented install, upgrade, restore, security, HA, support, and legal commitments. |

## 2. GA Requirement ID Scheme

| Prefix | Area |
|---|---|
| `GA-INSTALL` | Production install and environment support. |
| `GA-UPGRADE` | Upgrade, rollback, and version compatibility. |
| `GA-RESTORE` | Restore execution and DR. |
| `GA-SEC` | Security controls, audit, secrets, vulnerability management. |
| `GA-IDENTITY` | LDAP/OIDC/MFA and role mapping. |
| `GA-HA` | HA topology, failover, replication, orchestration. |
| `GA-DNS` | DNS correctness, reload, provider operations. |
| `GA-DNSSEC` | DNSSEC production signing/rollover if required. |
| `GA-SDNS` | Secure DNS transports if required. |
| `GA-PERF` | Performance, scale, chaos, soak. |
| `GA-LEGAL` | SBOM, licensing, legal, release attestation. |
| `GA-SUPPORT` | Support process, docs, diagnostics, handover. |
| `GA-UX` | Accessibility, browser support, operator usability. |

## 3. GA Gate Template

| Attribute | Required content |
|---|---|
| ID | `GA-AREA-###` |
| Gate name | Short name |
| Owner | Accountable role |
| Requirement | What must be true |
| Evidence | Required proof artifact |
| Command/test | Automated/manual proof |
| Pass/fail threshold | Objective acceptance criterion |
| Risk if unmet | Production impact |
| Status | DONE, PARTIAL, MISSING, WAIVED, BLOCKED |

## 4. Initial HexDNS GA Requirements

| ID | Gate name | Owner | Requirement | Evidence | Command/test | Pass/fail threshold | Risk if unmet | Status |
|---|---|---|---|---|---|---|---|---|
| GA-INSTALL-001 | Production installer execution | Release/Installer | Installer shall execute in supported production-like environment. | Install report | Production install smoke | PASS | Customers cannot deploy safely | MISSING |
| GA-INSTALL-002 | Supported environment matrix | SRE | Official OS/container/runtime/CPU matrix shall be approved. | Matrix doc | Review/sign-off | Approved | Unsupported deployments | MISSING |
| GA-INSTALL-003 | Offline artifact verification | Release | Offline bundle shall verify checksums/manifests/signature policy. | Bundle report | `make rc-bundle` + production verify | PASS | Tampered/incomplete installs | PARTIAL |
| GA-INSTALL-004 | Install rollback | Release/Installer | Failed install shall produce safe rollback/recovery instructions. | Drill report | Installer failure drill | PASS | Broken hosts | MISSING |
| GA-UPGRADE-001 | Production upgrade plan | Release | Upgrade shall be tested from prior supported version. | Upgrade report | Upgrade smoke | PASS | Upgrade risk | MISSING |
| GA-UPGRADE-002 | Upgrade rollback | Release/SRE | Failed upgrade shall be reversible. | Rollback report | Upgrade rollback drill | PASS | Outage risk | MISSING |
| GA-UPGRADE-003 | Migration compatibility | Backend | DB migrations shall be forward-only and verified. | Migration report | Migration tests | PASS | Data loss/corruption | PARTIAL |
| GA-RESTORE-001 | Restore execution | Backup/DR | Restore shall execute in production-like environment. | Restore report | Restore drill | PASS | DR not operational | MISSING |
| GA-RESTORE-002 | Encrypted restore | Backup/Security | Encrypted backup restore shall work with approved custody model. | Encrypted restore report | Encrypted restore drill | PASS | Backup unusable | MISSING |
| GA-RESTORE-003 | RPO/RTO | Product/Ops | Backup RPO and restore RTO shall be defined and tested. | RPO/RTO report | DR drill | Meets targets | MISSING |
| GA-DNS-001 | Production service reload | Agent/Ops | PowerDNS/Unbound/dnsdist reload shall be validated in supported runtime. | Reload matrix | Reload smoke | PASS | Unsafe config apply | MISSING |
| GA-DNS-002 | DNS correctness | DNS Platform | Supported record types shall resolve correctly after workflow apply. | DNS test report | DNS integration tests | PASS | Wrong answers | PARTIAL |
| GA-DNS-003 | DNS rollback | DNS Platform | DNS rollback shall be proven with cache/TTL behavior documented. | Rollback report | Rollback drill | PASS | Failed recovery | PARTIAL |
| GA-DNS-004 | External recursion safety | DNS Platform/Security | Default resolver policy shall not become open resolver. | Security test | External recursion test | REFUSED/blocked | PARTIAL |
| GA-SEC-001 | Key custody | Security/Ops | TSIG and backup keys shall have approved custody, escrow, rotation, and recovery. | Custody runbook | Custody drill | Approved/PASS | Secret loss/exposure | MISSING |
| GA-SEC-002 | Secret redaction | Security | No raw secrets in UI/logs/support/metrics/reports. | Scan reports | Secret scans + review | 0 high-confidence | PARTIAL |
| GA-SEC-003 | Audit integrity | Security/Audit | Audit hash chain shall verify and export evidence. | Audit report | Integrity smoke | PASS | Weak accountability | PARTIAL |
| GA-SEC-004 | External audit anchoring | Security/Audit | WORM/notary/offline anchor model shall be decided and tested if required. | Anchor report | Anchor test | PASS/approved deferral | Compliance gap | PARTIAL |
| GA-SEC-005 | Vulnerability management | Security | Release shall include vulnerability scan and accepted findings list. | Vuln report | Scanner TBD | No unaccepted critical | MISSING |
| GA-IDENTITY-001 | LDAP/AD | Security/Auth | LDAP/AD runtime auth shall work if GA-blocking. | LDAP test report | LDAP harness | PASS or formal deferral | Enterprise blocker | FOUNDATION |
| GA-IDENTITY-002 | OIDC | Security/Auth | OIDC auth code flow shall work if GA-blocking. | OIDC test report | IdP harness | PASS or formal deferral | Enterprise blocker | FOUNDATION |
| GA-IDENTITY-003 | MFA | Security/Auth | MFA policy shall be enforceable if required. | MFA test report | MFA tests | PASS or formal deferral | Security gap | FOUNDATION |
| GA-HA-001 | Minimum HA topology | Product/SRE | Supported HA topology shall be defined. | HA matrix | Review | Approved | Wrong architecture | MISSING |
| GA-HA-002 | HA orchestration | SRE/DNS | HA rollout/failover shall be executable or approved manual runbook shall exist. | HA drill report | HA drill | PASS | Outage risk | DRY_RUN |
| GA-HA-003 | TSIG rotation | DNS/Security | TSIG rotation shall be executable with overlap and verification. | Rotation report | Rotation drill | PASS | Transfer outage/secret age | PARTIAL |
| GA-HA-004 | Replication SLO | DNS/SRE | Replication lag SLO shall be defined and monitored. | SLO report | Replication load/drill | Meets target | PARTIAL |
| GA-DNSSEC-001 | DNSSEC decision | Product/Security | Decide if production DNSSEC is GA-blocking. | Decision record | Review | Approved | Scope ambiguity | MISSING |
| GA-DNSSEC-002 | DNSSEC signing | DNS/Security | If required, internal zones shall be signed and validated. | Signing report | DNSSEC drill | PASS | Cannot claim DNSSEC | FOUNDATION |
| GA-DNSSEC-003 | DNSSEC rollover | DNS/Security | KSK/ZSK rollover shall be rehearsed if DNSSEC required. | Rollover report | Rollover drill | PASS | Key rollover risk | MISSING |
| GA-SDNS-001 | Secure DNS decision | Product/Security | Decide if DoT/DoH are GA-blocking. | Decision record | Review | Approved | Scope ambiguity | MISSING |
| GA-SDNS-002 | Live DoT/DoH | DNS/Security | If required, live DoT/DoH shall be proven with internal CA. | Listener report | DoT/DoH smoke | PASS | Cannot claim secure DNS | FOUNDATION |
| GA-SDNS-003 | DoQ decision | DNS/Security | DoQ shall be implemented or formally deferred. | Decision record | Review | Approved | Misleading claims | FOUNDATION |
| GA-PERF-001 | DNS query load | QA/SRE | DNS latency/throughput targets shall be met under approved load. | Load report | DNS load test | Meets SLO | MISSING |
| GA-PERF-002 | API load | QA/SRE | Manager API latency/error targets shall be met under approved load. | API perf report | API load test | Meets SLO | MISSING |
| GA-PERF-003 | Frontend performance | Frontend/QA | Admin Console load and route responsiveness shall meet budget. | Browser perf report | Lighthouse/Playwright perf | Meets budget | MISSING |
| GA-PERF-004 | Chaos/failure testing | SRE | Node/service/DB/network failure drills shall be run. | Chaos report | Chaos suite | PASS | Unknown resilience | MISSING |
| GA-UX-001 | Accessibility | Frontend/QA | Accessibility target shall be defined and tested. | A11y report | a11y scan/manual | Meets target | MISSING |
| GA-UX-002 | Browser compatibility | Frontend/QA | Supported browsers shall be defined and tested. | Browser matrix | Playwright browsers | PASS | Browser risk | PARTIAL |
| GA-LEGAL-001 | SBOM | Legal/Release | Complete SBOM shall be generated and reviewed. | SBOM report | SBOM tool | Approved | Legal blocker | PARTIAL |
| GA-LEGAL-002 | License review | Legal | OSS license obligations shall be reviewed. | Legal sign-off | Review | Approved | Compliance risk | PARTIAL |
| GA-LEGAL-003 | Release signing | Release/Security | Release artifacts shall have approved signing policy. | Signing report | Verify signature | PASS | Supply-chain risk | PARTIAL |
| GA-SUPPORT-001 | Support process | Support/Ops | Support workflow, bundle handling, escalation, and retention shall be documented. | Support runbook | Review/drill | Approved | Support gap | PARTIAL |
| GA-SUPPORT-002 | Customer docs | Product/Support | Customer install/admin/operator docs shall be complete. | Docs checklist | Doc review | Approved | Adoption risk | PARTIAL |
| GA-SUPPORT-003 | Operations handover | Ops/SRE | On-call/operations handover shall be complete. | Handover checklist | Review | Approved | Operational risk | MISSING |

## 5. GA Authoring Guidance

- Do not mark a GA gate as PASS using UAT-only evidence.
- Allow formal deferral only with owner, risk, customer impact, and claim restrictions.
- Production GA gates should be reviewed in release readiness meetings, not buried in the PRD.
- HexDNS should not proceed to production GA until all HIGH production gaps are closed or explicitly descoped from customer claims.

