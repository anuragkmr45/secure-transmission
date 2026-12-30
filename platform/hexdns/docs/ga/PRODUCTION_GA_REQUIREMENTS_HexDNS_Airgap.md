---
title: HexDNS Airgap Production GA Requirements
status: draft-current-sha-review
scope: HexDNS Version 1
owner_role: Release and Operations Engineer
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-17
supersedes: []
related_requirements: [GA]
related_adrs: [ADR-0020, ADR-0021, ADR-0022, ADR-0023, ADR-0024, ADR-0025, ADR-0026, ADR-0027, ADR-0028, ADR-0029, ADR-0030, ADR-0031]
---

# HexDNS Airgap Production GA Requirements

Document version: `0.1-draft`  
Product basis: `v0.22.0-rc3`  
Readiness statement: current-SHA UAT/demo readiness is `UNVERIFIED` and current go/no-go is `NO-GO` pending remaining contract repair, browser UAT, strict release, recovery/PITR and production evidence; historical `v0.22.0-rc3` reports claimed internal UAT/demo readiness; not production GA
Owner: Release Owner  
Required reviewers: Product, Engineering, Security, SRE/Operations, Support, Compliance/Legal

## 1. Purpose

This document defines hard production GA gates for HexDNS Airgap. It must be used before any claim that the product is ready for real customer production use. The current `v0.22.0-rc3` release does not satisfy these gates.

### 1.1 Current hard blockers

GA additionally requires one fenced normal DNS writer, complete RRset semantics, optimistic concurrency, durable outbox/inbox delivery, desired-versus-observed reconciliation, continuous Agent packaging, production service activation, secure browser sessions, database TLS/least privilege, trusted time, executable pgBackRest/WAL/PITR restore, Manager/database HA, and signed rollback-resistant air-gap artifacts. None may be waived by relying on lab-only or historical evidence.

## 2. Readiness Definitions

| Label | Meaning |
|---|---|
| UAT | Internal users can exercise workflows safely in lab/demo conditions with documented limitations. |
| Pilot | A controlled customer or production-like deployment may run with explicit risk acceptance and limited scope. |
| Production GA | The product is generally available for intended production use in supported environments with signed gates, support process, and legal/security acceptance. |

## 3. GA Gate Requirements

| ID | Gate | Requirement | Owner | Evidence / command | Pass/fail threshold | Status | Risk if unmet |
|---|---|---|---|---|---|---|---|
| GA-INSTALL-001 | Production installer execution | Installer shall perform a complete production install in a supported target environment. | Release/Installer | Production install smoke/drill | Install completes idempotently without manual undocumented steps. | PRODUCTION_GAP | Customer cannot deploy reliably. |
| GA-INSTALL-002 | Supported environment matrix | Supported OS, container runtime, CPU architecture, filesystem, ports, privileges, and pinned build/test/browser image matrix shall be documented and tested without undeclared host frontend runtimes. | SRE/Release | Environment matrix, Dockerized frontend-quality report, and install test report | Every supported cell has pass/fail evidence; frozen dependencies and matching browser/tool images execute from approved local artifacts with public networking denied. | PRODUCTION_GAP | Unsupported environments or drifting host/build tools create deployment and release failures. |
| GA-INSTALL-003 | Offline artifact verification | Offline bundle shall include signed/checksummed artifacts and verification instructions. | Release | `make rc-bundle`, verify bundle, signing proof | Bundle verifies offline and tamper check fails as expected. | PARTIAL | Supply-chain trust incomplete. |
| GA-INSTALL-004 | Non-destructive preflight | Installer shall run preflight/dry-run before mutation. | Release/Ops | Installer preflight test | Preflight catches missing ports, disks, users, packages, certs, and images. | DRY_RUN | Install may damage hosts or fail late. |
| GA-INSTALL-005 | Install rollback | Installer shall support rollback or documented recovery for failed install. | Release/Ops | Install rollback drill | Failed install can return host to known state. | PRODUCTION_GAP | Partial install leaves customer stranded. |
| GA-UPGRADE-001 | Production upgrade execution | Upgrade shall be executable in supported environments. | Release | Upgrade drill | Upgrade completes without data loss and preserves availability target. | PRODUCTION_GAP | Customers cannot update safely. |
| GA-UPGRADE-002 | Upgrade rollback | Rollback shall be tested for failed upgrade. | Release/Ops | Upgrade rollback drill | Rollback returns to prior compatible version. | PRODUCTION_GAP | Failed upgrade causes outage. |
| GA-UPGRADE-003 | Migration rollback/compatibility | DB migrations shall have compatibility and rollback policy. | Backend | Migration test report | Migrations pass and rollback/forward-fix policy is approved. | PARTIAL | Data loss or blocked upgrade. |
| GA-RESTORE-001 | Restore execution | Restore shall execute successfully in production-like environment. | Backup/DR | Timed restore drill | Restore completes and service is usable. | PRODUCTION_GAP | Disaster recovery unproven. |
| GA-RESTORE-002 | Encrypted restore | Encrypted backup restore shall validate key custody and recover data. | Backup/Security | Encrypted restore drill | Encrypted backup restores without key leakage. | PRODUCTION_GAP | Backup encryption blocks recovery. |
| GA-RESTORE-003 | RTO/RPO proof | RTO and RPO targets shall be approved and tested. | SRE/Product | DR report | Measured RTO/RPO meets approved targets. | PRODUCTION_GAP | Recovery expectations unknown. |
| GA-RESTORE-004 | Restore auditability | Restore operations shall be audited and support-bundle-safe. | Security/Ops | Restore audit test | Restore creates audit events and redacts secrets. | PRODUCTION_GAP | Recovery lacks accountability. |
| GA-DNS-001 | Production service reload | Agent service reload commands shall be validated for supported service managers. | Agent/Ops | systemd/container reload matrix | Reload works or fails safely for PowerDNS, Unbound, dnsdist. | PRODUCTION_GAP | DNS changes cannot apply safely. |
| GA-DNS-002 | Production desired-state apply | Desired-state apply shall be certified on supported hosts. | Agent/DNS | Production apply drill | Config render, validate, apply, reload, probe, rollback pass. | PRODUCTION_GAP | Drift or outage risk. |
| GA-DNS-003 | DNS query correctness | Internal authoritative and resolver paths shall answer expected records. | DNS Platform | DNS conformance test | Zone/record types pass for supported types. | PARTIAL | Incorrect DNS behavior. |
| GA-DNS-004 | External recursion policy | External recursion shall be blocked/refused as configured. | DNS/Security | DNS query test | Unauthorized external recursion refused. | LAB_ONLY | Data exfiltration or policy violation. |
| GA-HA-001 | Minimum production HA topology | Supported minimum topology shall be defined and tested. | SRE/DNS | HA acceptance drill | Hidden primary, secondaries, resolvers, edge pools meet approved design. | PRODUCTION_GAP | Resilience expectations unclear. |
| GA-HA-002 | Production failover | Failover shall be executed or manual runbook shall be approved and tested. | SRE/Ops | Failover drill | Service meets failover SLO and runbook evidence. | PRODUCTION_GAP | Outage during site/node failure. |
| GA-HA-003 | Replication SLO | AXFR/IXFR replication SLO shall be measured in production-like topology. | DNS Platform | Replication SLO report | Serial convergence meets target. | LAB_ONLY | Stale secondary data. |
| GA-HA-004 | Topology apply execution | Topology apply shall execute controlled waves or be explicitly out of GA scope. | HA/Ops | Wave execution drill | Apply is idempotent, audited, and rollback-planned. | DRY_RUN | Plan-only HA cannot operate production. |
| GA-SEC-001 | Security review | Formal security review shall be completed. | Security | Review report | No unresolved critical/high findings or approved exceptions. | PRODUCTION_GAP | Security defects reach GA. |
| GA-SEC-002 | Secrets redaction | Release artifacts, UI, support bundles, metrics, and logs shall pass current-SHA secret scans. | Security | secret scans | Zero high-confidence findings at the release SHA. | PARTIAL | Secret leakage. |
| GA-SEC-003 | Key custody | TSIG, backup encryption, signing, and cert key custody model shall be approved. | Security/Ops | Custody ceremony/runbook | Owner, escrow, rotation, restore, and revocation defined and tested. | PRODUCTION_GAP | Irrecoverable or leaked secrets. |
| GA-SEC-004 | Audit tamper evidence | Audit integrity and anchoring shall meet customer compliance target. | Security/Compliance | Audit verification/anchor test | Hash-chain and anchor policy approved. | PARTIAL | Audit evidence rejected. |
| GA-SEC-005 | Vulnerability management | Dependency/container vulnerability review shall pass. | Security/Release | Vuln scan report | No unresolved critical/high vulnerabilities or approved exceptions. | PRODUCTION_GAP | Release blocked by security. |
| GA-IDENTITY-001 | Enterprise identity decision | LDAP/OIDC/MFA requirement shall be accepted as implemented or out of GA scope. | Security/Product | Decision record | Explicit GA scope decision signed. | PRODUCTION_GAP | Customer auth requirements unmet. |
| GA-IDENTITY-002 | LDAP/AD runtime | If in GA scope, LDAP/AD bind/search/group mapping shall be tested. | Security/Auth | LDAP integration test | Login and role mapping pass against supported directory. | FOUNDATION | Enterprise login unavailable. |
| GA-IDENTITY-003 | OIDC runtime | If in GA scope, OIDC auth-code flow shall be tested. | Security/Auth | Live OIDC integration and identity-lifecycle test | Login, refresh, logout, immutable subject binding, groups/claims mapping, outage and key rotation pass. | PARTIAL, PRODUCTION_GAP | Durable binding code/schema and bounded deterministic tests pass, but live provider lifecycle, accepted linking/recovery ceremony, group mapping and independent acceptance are unavailable. |
| GA-IDENTITY-004 | MFA enforcement | If in GA scope, MFA policy shall be enforced. | Security/Auth | Provider-ceremony, signed-assurance, bypass, and step-up tests | Policy blocks non-MFA and stale access as expected across the BFF and direct Manager paths. | PARTIAL, PRODUCTION_GAP | Exact provider-signed ACR/AMR/authentication-age enforcement passes independently for BFF session establishment and Manager access-token authentication. Bounded stale OIDC browser writes require same-identity provider reauthentication, but the provider MFA ceremony, local-auth/direct-Manager action assurance, and independent production acceptance are not proven. |
| GA-DNSSEC-001 | DNSSEC GA decision | DNSSEC shall be approved as foundation/out-of-scope or production feature. | Product/Security | Scope decision | Decision signed before GA. | PRODUCTION_GAP | Over-claiming DNSSEC. |
| GA-DNSSEC-002 | DNSSEC production signing | If in GA scope, production signing shall be implemented and tested. | DNS Platform | Signing/validation drill | DNSKEY/DS/trust anchor/validation pass. | FOUNDATION | DNSSEC unusable. |
| GA-DNSSEC-003 | DNSSEC rollover | If in GA scope, key rollover shall be tested. | DNS/Security | Rollover drill | Rollover completes without validation outage. | FOUNDATION | Key lifecycle unsafe. |
| GA-SDNS-001 | Secure DNS GA decision | DoT/DoH/DoQ scope shall be signed. | Product/Security/DNS | Scope decision | Each protocol is required, deferred, or unsupported. | PRODUCTION_GAP | Misleading secure DNS claims. |
| GA-SDNS-002 | Live DoT/DoH proof | If in GA scope, DoT/DoH listeners shall be live-tested with internal CA. | DNS/Security | Secure DNS smoke | Queries succeed, cert validates, private key not exposed. | FOUNDATION | Encrypted DNS unavailable. |
| GA-SDNS-003 | DoQ decision | DoQ shall be implemented or explicitly unsupported. | Product/DNS | Decision record | Customer-facing limitation is documented. | FOUNDATION | Protocol confusion. |
| GA-PERF-001 | Performance targets | DNS, API, frontend, backup, and HA targets shall be approved. | SRE/Product | NFR approval | Targets are measurable and signed. | PRODUCTION_GAP | No objective GA pass/fail. |
| GA-PERF-002 | Load/soak testing | System shall pass approved load and soak tests. | SRE/QA | Load/soak report | Meets SLOs without data loss or unacceptable errors. | PRODUCTION_GAP | Unknown capacity. |
| GA-PERF-003 | Chaos/failure testing | Supported failure scenarios shall be tested. | SRE/Ops | Chaos/failover report | Node/site/service failures meet recovery targets. | PRODUCTION_GAP | Unknown resilience. |
| GA-UX-001 | Browser compatibility | Supported browsers shall be tested. | Frontend/QA | Multi-browser Playwright | Supported browsers pass critical suites. | PARTIAL | Browser-specific UAT failures. |
| GA-UX-002 | Accessibility | Accessibility target shall be selected and tested. | UX/Product | Accessibility audit | Agreed WCAG/internal target passes or exceptions approved. | PRODUCTION_GAP | Accessibility barrier. |
| GA-UX-003 | Advanced admin editors | Required advanced editors shall be complete or explicitly out of GA scope. | Product/Frontend | Product review | Topology, identity, DNSSEC, secure DNS, settings, deployment editors have scope decisions. | PARTIAL | Missing admin workflows. |
| GA-LEGAL-001 | SBOM | Legal-complete SBOM shall be generated and reviewed. | Legal/Release | SBOM artifact | Approved format and content. | PRODUCTION_GAP | Legal/customer blocker. |
| GA-LEGAL-002 | License review | OSS licenses shall be reviewed and approved. | Legal | License review | No unresolved license blockers. | PARTIAL | Release/legal risk. |
| GA-LEGAL-003 | Release signing/attestation | Release artifacts shall be signed/attested. | Release/Security | Signing evidence | Signature verification passes offline. | PARTIAL | Supply-chain trust gap. |
| GA-SUPPORT-001 | Support process | Support intake, bundle handling, redaction, retention, and escalation shall be approved. | Support/Ops | Support runbook review | Support team can reproduce triage workflow. | PARTIAL | Customer support unready. |
| GA-SUPPORT-002 | Customer documentation | Operator, installer, admin, recovery, and security docs shall be customer-ready. | Product/Support | Doc review | Docs cover supported GA scope and limitations. | PARTIAL | Customer onboarding risk. |
| GA-SUPPORT-003 | Operations handover | Operations handover shall be completed. | Ops/SRE | Handover checklist | On-call/support owners accept runbooks and alerts. | PRODUCTION_GAP | Unsupported production operation. |
| GA-CONTRACT-001 | Contract and version parity | OpenAPI, fixed Manager routes, frontend fields/body optionality/action semantics, root/Manager/Agent/console versions and release image metadata shall be exact. | Backend/Frontend/Release | Machine route/schema/version parity plus browser workflow tests | Zero missing routes or field/optionality/action/version mismatch. | CONTRADICTED | Fixed routes and prior parity layers retain their recorded scope. B0015 aligns OpenAPI/frontend/Manager on durable scheduling and adds bounded PostgreSQL/backfill/lease evidence, but independent T0370 QA, T0371 regression, T0372/T0378 UAT, T0446 retained replay, loading/error presentation, broader UAT, signed provenance and real DNS/production proof still block GA. |

### 3.1 HexDNS V1 architecture-maturity GA gates

| ID | GA gate and pass/fail threshold | Decision | Tracker | Status |
|---|---|---|---|---|
| GA-MAT-001 | Writer boundary: after cutover central Manager/operator provider access is absent; exactly one valid fenced Agent/gateway mode can mutate each zone; signed expiring break glass uses that same gateway and overlap/bypass tests fail closed. | ADR-0020 | HDNS-E007 / HDNS-S010 | PRODUCTION_GAP |
| GA-MAT-002 | Authoritative topology: hidden primary/read-only secondaries, zone ownership, scoped transfer/NOTIFY and separated recursive/authoritative ingress pass production-like outage and unauthorized-write tests. | ADR-0021 | HDNS-E007 / HDNS-S010 | PRODUCTION_GAP |
| GA-MAT-003 | RRset/concurrency: one zone generation plus zone/RRset hashes preserve siblings; stale expected pairs fail, no-ops allocate nothing, and consistency-required multi-RRset changes remain disabled unless failure-injected PowerDNS/PostgreSQL tests prove required serving atomicity. | ADR-0022 | HDNS-E003 / HDNS-S006 | PRODUCTION_GAP; commit `29178d9` satisfies the bounded Manager persistence, stale-conflict, no-op/replay, immutable-ledger and PostgreSQL concurrency/drift portion. Cross-component Agent/observer vectors, approval-to-deployment linkage, first-opt-in remote-call fencing, PowerDNS serving atomicity, serial/observation and recovery gates remain open. |
| GA-MAT-004 | Durable delivery: transaction/outbox/inbox, retry/backoff, ordering, duplicate/out-of-order delivery, claim expiry, restart and dead-letter tests pass without repeated effective mutation. | ADR-0023 | HDNS-E005 / HDNS-S008 | PARTIAL foundation: bounded outbox/attempt/result/issuance/inbox ledgers, per-node generation/high-water, leased claim/order/renewal/retry/dead-letter/late-worker behavior, authorized audited retry/supersede, acknowledged-terminal inbox capacity compaction, same-primary Manager restart, per-zone compatibility reservations, exact same-provider reconciliation and fenced DNSSEC enable/disable replay pass focused tests plus current 36-migration PostgreSQL/regression/security evidence. The operator action cannot prove prior non-activation; DNSSEC lifecycle/rollover, multi-Manager/database failover, corrupt/unresolved/unacknowledged/ambiguous Agent-inbox repair, common Agent-only mutation paths, per-zone delivery and independent observation remain PRODUCTION_GAP. |
| GA-MAT-005 | Fencing/anti-replay: stale writer, old epoch, replay, downgrade, wrong node/zone, invalid signature and expired bundle tests fail closed across Agent restart and failover. | ADR-0024 | HDNS-E006 / HDNS-S009 | PARTIAL foundation: stale/reused per-node generations and invalidated or expired delivery-claim tokens fail before local mutation, and an exact live node claim can renew. Commit `42353d0` adds a latched process-local Manager wall-versus-monotonic jump guard: divergence above five seconds denies claim/renewal before queue mutation, makes readiness fail, emits a redacted audit event, clears the safety metric and activates a critical alert. It is sampled only on claim/renewal and resets on Manager restart; it is not external trusted time, multi-Manager consensus or a PowerDNS writer fence. Per-zone epoch/lease/fence, restart-persistent trusted-time qualification, rollback-resistant state, mandatory secure profile and failover evidence remain PRODUCTION_GAP |
| GA-MAT-006 | Verification/reconciliation: no provider response alone yields Active; independent primary/secondary-quorum/resolver evidence converges, injected drift is detected, and repair policy passes safety tests. | ADR-0025 | HDNS-E008 / HDNS-S011 | PRODUCTION_GAP |
| GA-MAT-007 | Forward recovery/availability: Manager or signer outage stops new governed mutations but last independently verified DNS remains served; crash/partition/partial-success recovery creates a newer verified generation. | ADR-0026 | HDNS-E009 / HDNS-S012 | PRODUCTION_GAP |
| GA-MAT-008 | Agent runtime: hardened non-root Docker Agent continuously reconciles; fixed per-service activation gateways validate/reload/read back and survive failure without Docker socket, arbitrary shell or raw provider key. | ADR-0027 | HDNS-E006 / HDNS-S009 | PRODUCTION_GAP |
| GA-MAT-009 | Governance lanes: every ordinary human publication uses approval policy; ACME principal negative tests prove it cannot mutate non-TXT, non-`_acme-challenge`, prohibited or unauthorized-zone RRsets. | ADR-0028 | HDNS-E004 / HDNS-S007 | PARTIAL |
| GA-MAT-010 | Management security: BFF cookie session and server-side OAuth custody, fixation/rotation, CSRF, CSP/XSS, exact CORS, logout/revocation, rate limit, provider assurance, step-up, and server authorization tests pass; no script-readable bearer token remains. | ADR-0029 | HDNS-E010 / HDNS-S013 | PARTIAL bounded implementation: durable binding, encrypted custody, shared limits, trusted-proxy parsing, exact signed ACR/AMR/authentication-age enforcement at BFF and Manager, non-CA explicit-`clientAuth` validation, and OIDC browser action step-up pass aggregate `t0395-ed86e215-25252` and live Keycloak run `b0008-live-oidc-ed86e215-25941`; provider MFA ceremony, local-auth/direct-Manager action assurance, complete local chain/revocation policy, production credential lifecycle, protected proxy/HA, database failover/load/key rotation, and broader independent acceptance remain PRODUCTION_GAP. |
| GA-MAT-011 | Database DR/HA: pgBackRest/WAL/PITR, encrypted isolated restore, new recovery epoch, post-restore reconciliation, approved RTO/RPO, TLS/least privilege and stale-primary fencing pass. | ADR-0030 | HDNS-E011 / HDNS-S014 | PRODUCTION_GAP |
| GA-MAT-012 | Time/DNSSEC/PKI: exact PowerDNS/HSM profile support/security/load/failure/rollover/recovery qualification (experimental PKCS#11 is not presumed safe) and Agent CSR-binding/atomic-stage/overlap/reconnect-retirement tests pass without private keys in evidence. | ADR-0031 | HDNS-E011 / HDNS-S014 | PRODUCTION_GAP |

## 4. Current Go/No-Go Summary

| Area | GA readiness |
|---|---|
| Internal UAT/demo at reviewed SHA | NO-GO / UNVERIFIED until remaining contract defects, browser UAT and strict current-SHA release gates pass |
| Controlled pilot | NO-GO until pilot scope and risk acceptance are defined |
| Production GA | NO-GO |

Primary GA blockers:

1. Executable completion of the documented version propagation contract, remaining schema/frontend repair, browser UAT and strict release evidence.
2. One fenced Agent-only normal writer, complete RRsets, durable delivery and independent reconciliation.
3. Continuous hardened Agent runtime and hidden-primary/read-only-secondary cutover.
4. Forward recovery while last independently verified DNS remains available during control-plane outage.
5. Secure BFF browser sessions, database TLS/least privilege and trusted-time enforcement.
6. pgBackRest/WAL/PITR, executable encrypted restore, reconciliation and database HA/fencing.
7. Production installer, service activation/reload and HA failover/orchestration proof.
8. Enterprise identity/MFA and DNSSEC/secure-DNS scope decisions and proof if required.
9. Performance, scale, soak, chaos, legal/SBOM/signing, support and operations handover evidence.

## 5. Suggested Next Slices

| Slice | Focus | GA gates addressed |
|---|---|---|
| Slice GA-A | Production installer execution and supported environment matrix | GA-INSTALL |
| Slice GA-B | Production reload, apply, and service lifecycle certification | GA-DNS |
| Slice GA-C | Restore execution, encrypted restore, and key custody ceremony | GA-RESTORE, GA-SEC |
| Slice GA-D | Enterprise identity runtime and MFA decision/enforcement | GA-IDENTITY |
| Slice GA-E | DNSSEC production signing/rollover if in scope | GA-DNSSEC |
| Slice GA-F | Live DoT/DoH secure DNS proof if in scope | GA-SDNS |
| Slice GA-G | Production HA failover/orchestration and SLO proof | GA-HA |
| Slice GA-H | Performance/scale/chaos program | GA-PERF |
| Slice GA-I | Legal/SBOM/vulnerability/release signing and support handover | GA-LEGAL, GA-SUPPORT |

## 6. Approval

| Role | Name | Status | Date |
|---|---|---|---|
| Release Owner | TBD | Draft | TBD |
| Product Owner | TBD | Draft | TBD |
| Engineering Lead | TBD | Draft | TBD |
| Security Lead | TBD | Draft | TBD |
| SRE/Ops Lead | TBD | Draft | TBD |
| Support Lead | TBD | Draft | TBD |
| Compliance/Legal | TBD | Draft | TBD |
