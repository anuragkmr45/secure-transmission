# NFR Research And Template

Purpose: define how to write HexDNS Airgap Non-Functional Requirements using ISO/IEC 25010 quality categories and SRE-style measurable SLIs/SLOs.

## 1. NFR Purpose

NFRs define how well the product must operate. For HexDNS, they are production-critical because DNS reliability, auditability, recoverability, security, and air-gap operations are as important as feature behavior.

## 2. NFR Requirement Template

| Attribute | Required content |
|---|---|
| ID | `NFR-CATEGORY-###` |
| Category | Availability, reliability, performance, security, etc. |
| Requirement | Measurable quality statement. |
| SLI/metric | What is measured. |
| Target/SLO | Threshold or range. |
| Test method | Command, benchmark, drill, inspection, or review. |
| Tool/command | Make target, Playwright, load test, scan, chaos test, monitoring query. |
| Environment | Lab, production-like, pilot, production. |
| Monitoring/alerting | Metric and alert if applicable. |
| UAT evidence | Minimum acceptable UAT proof. |
| Production GA evidence | Required GA proof. |
| Current status | DONE, PARTIAL, FOUNDATION, MISSING, PRODUCTION_GAP. |
| Gap | What remains. |

## 3. NFR Sections For HexDNS

- Availability
- Reliability
- Recoverability
- Performance
- Scalability
- Security
- Privacy/secrecy/redaction
- Auditability
- Maintainability
- Supportability
- Observability
- Operability
- Portability
- Compatibility
- Usability/accessibility
- Compliance
- Air-gap/offline operation
- Installer/upgrade/rollback resilience
- Backup/restore RTO/RPO
- HA/failover SLOs
- DNS latency/query SLOs
- API latency SLOs
- Frontend load/performance budgets
- Data retention
- Disaster recovery
- Legal/SBOM/vulnerability management

## 4. Example NFRs For HexDNS

| ID | Category | Requirement | SLI/metric | Target/SLO | Test method | UAT evidence | Production GA evidence | Current status | Gap |
|---|---|---|---|---|---|---|---|---|---|
| NFR-AVAIL-001 | Availability | Manager API shall be available during supported lab UAT. | `/readyz` success rate | 100% during smoke window | `make rc-validate` | PASS | HA/pilot uptime evidence | PARTIAL | Production HA not complete |
| NFR-AVAIL-002 | Availability | DNS lab path shall answer internal names. | Successful query rate | 100% for smoke names | `make lab-dns-smoke` | PASS | Production DNS availability SLO | LAB_ONLY | Production topology proof |
| NFR-REL-001 | Reliability | Workflow execution shall not bypass approval gates. | Guard violations | 0 | Workflow smokes/E2E | PASS | Production policy tests | PARTIAL | Production execution disabled |
| NFR-REL-002 | Reliability | Health-gated apply shall not mark failed config as last-known-good. | Health gate result | 0 invalid promotions | Service health smoke | PASS | Production reload drill | PARTIAL | Real reload proof |
| NFR-REC-001 | Recoverability | Backup creation and verification shall complete in lab. | Backup verify result | PASS | `make backup-smoke` | PASS | Scheduled backup proof | PARTIAL | Production policy |
| NFR-REC-002 | Recoverability | Restore plan shall be generated without executing restore by default. | Restore execution blocked | PASS | `make restore-plan-smoke` | PASS | Restore execution drill | DRY_RUN | Execution not certified |
| NFR-REC-003 | Recoverability | Encrypted backup restore shall be proven before GA. | Restore success | 100% in drill | Future restore test | Not ready | Required | PRODUCTION_GAP | Missing |
| NFR-PERF-001 | Performance | DNS query latency target shall be defined before GA. | p95 DNS query latency | TBD by stakeholder | Future load test | Not measured | Required | MISSING | No target |
| NFR-PERF-002 | Performance | Manager read API latency target shall be defined before GA. | p95 API latency | TBD by stakeholder | Future API load test | Not measured | Required | MISSING | No target |
| NFR-PERF-003 | Performance | Admin Console initial load budget shall be defined before GA. | Bundle/load time | TBD | Frontend perf test | Build warnings only | Required | PARTIAL | Chunk warnings |
| NFR-SCALE-001 | Scalability | Zone/record volume target shall be defined and tested before GA. | Zones/records count | TBD | Future scale test | Not measured | Required | MISSING | No scale suite |
| NFR-SEC-001 | Security | Raw secrets shall not appear in UI, logs, support bundles, or metrics. | Secret scan findings | 0 high-confidence | `make secret-scan`, E2E no-secret | PASS | Production support scan | PARTIAL | Continuous policy |
| NFR-SEC-002 | Security | Backend RBAC shall enforce authorization independent of UI gating. | Unauthorized mutation success | 0 | API/RBAC tests | PASS basis | Required for all roles | PARTIAL | Multi-role API users |
| NFR-SEC-003 | Security | Enterprise identity runtime shall be decided before GA. | LDAP/OIDC/MFA status | Implemented or deferred | Identity tests | Foundation only | Required if GA-blocking | FOUNDATION | Runtime missing |
| NFR-PRIV-001 | Privacy/secrecy | Support bundles shall redact TSIG, tokens, private keys, and DB passwords. | Redaction scan | 0 raw secrets | Support smoke/scans | PASS | Customer support process | PARTIAL | Retention/process |
| NFR-AUD-001 | Auditability | Audit integrity status shall be verifiable. | Hash-chain verify | PASS | `make audit-integrity-smoke` | PASS | External/WORM decision | PARTIAL | External anchor |
| NFR-MAINT-001 | Maintainability | OpenAPI and frontend contract fixtures shall parse and match expected endpoints. | Contract smoke | PASS | `make api-contract-smoke` | PASS | Release gate | DONE | Keep updated |
| NFR-SUP-001 | Supportability | Support bundle generation shall include diagnostics and exclude secrets. | Bundle creation + scan | PASS | `make support-bundle-smoke` | PASS | Support policy | PARTIAL | Process maturity |
| NFR-OBS-001 | Observability | Metrics, alerts, diagnostics, and acceptance APIs shall be available in lab. | Observability smoke | PASS | `make observability-smoke` | PASS | Retention/routing | PARTIAL | Alertmanager/retention |
| NFR-OPS-001 | Operability | Dangerous operations shall be disabled by default outside lab/dev. | Config guard | PASS | Smokes + docs | PASS | Production policy audit | PARTIAL | Production gating proof |
| NFR-PORT-001 | Portability | Supported OS/container runtime matrix shall be defined before GA. | Matrix approval | Approved | Review | Not ready | Required | PRODUCTION_GAP | Missing |
| NFR-COMPAT-001 | Compatibility | Browser support matrix shall be defined before GA. | Browser E2E | Chromium now | Playwright | PASS Chromium | Multi-browser if required | PARTIAL | Firefox/WebKit optional |
| NFR-UX-001 | Usability | Role-based navigation shall prevent obvious restricted access. | Role E2E | PASS | `make e2e-role-matrix` | PASS | Multi-role API users | PARTIAL | Real role users |
| NFR-COMP-001 | Compliance | SBOM/license/legal review shall be complete before GA. | Legal sign-off | Approved | Future review | Partial artifacts | Required | PRODUCTION_GAP | Legal incomplete |
| NFR-AIR-001 | Air-gap | Runtime shall not require public SaaS/cloud services. | External dependency review | 0 runtime SaaS dependencies | Bundle/lab review | UAT ready | Production install proof | PARTIAL | Installer execution |
| NFR-INST-001 | Installer resilience | Installer shall support dry-run and explicit execution gates. | Install plan result | PASS dry-run | Installer smokes | PASS dry-run | Production execution | DRY_RUN | Execution missing |
| NFR-BK-001 | Backup RPO/RTO | Backup RPO/RTO shall be defined before GA. | RPO/RTO values | TBD | Stakeholder review | Not defined | Required | MISSING | Needs decision |
| NFR-HA-001 | HA/failover | HA failover SLO shall be defined and tested before GA. | Failover recovery time | TBD | Future HA drill | Lab smoke only | Required | PARTIAL | Production HA missing |
| NFR-DNS-001 | DNS latency | DNS p95 latency target shall be measured in production-like topology. | p95 query latency | TBD | DNS load test | Not measured | Required | MISSING | No load test |
| NFR-API-001 | API latency | Manager API p95 latency under target load shall meet approved threshold. | p95 API latency | TBD | API load test | Not measured | Required | MISSING | No target |
| NFR-RET-001 | Data retention | Audit, backup, support, and metrics retention shall be defined. | Retention policy | Approved | Review | Partial docs | Required | PRODUCTION_GAP | Policy incomplete |
| NFR-DR-001 | Disaster recovery | DR drill shall prove restore and service recovery in production-like environment. | DR drill result | PASS | Future drill | Planning only | Required | PRODUCTION_GAP | Restore execution missing |
| NFR-VULN-001 | Vulnerability management | Release shall include vulnerability scan and remediation policy. | Scan result | No critical unaccepted findings | Future scan | Bundle secret scan only | Required | PRODUCTION_GAP | Vuln scan missing |

## 5. NFR Authoring Guidance

- Do not write NFRs as aspirations. Use measurable targets or explicitly mark `TBD`.
- If a target is unknown, assign an owner and deadline for decision.
- Separate UAT evidence from GA evidence.
- Do not mark lab-only smokes as production proof.
- Use SLO language only when there is an SLI, measurement method, and action on breach.

