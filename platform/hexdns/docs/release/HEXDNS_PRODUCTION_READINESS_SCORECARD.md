# HexDNS Production Readiness Scorecard

Date: 2026-07-08 IST

Scoring scale:

- 0: absent or not assessed
- 1: design/foundation only
- 2: local/mock implementation
- 3: Docker lab/UAT evidence
- 4: production pilot evidence
- 5: production GA evidence

## Scorecard

| Area | Score | Current evidence | GA gap |
|---|---:|---|---|
| Manager API core | 3 | Tests, builds, lab API, contract fixtures, RC validation. | Production deployment and scale evidence. |
| DNS zone/record operations | 3 | PowerDNS lab, workflow smokes, E2E create/search. | Production apply/reload certification and rollback drills. |
| Change workflow | 3 | Create/execute/rollback lab smokes and UI coverage. | Production execution policy, scheduler, rollback proof outside lab. |
| Agent | 3 | Enrollment, signed desired state, render/apply foundation, agent smokes. | Production service controller validation on real hosts. |
| Frontend API mode | 3 | 75-test E2E and 31-test strict contract suite. | Multi-browser, real per-role API users, advanced editors. |
| Mock/demo mode | 3 | Mock mode tests and role walkthrough support. | Not intended for production. |
| RBAC | 2 | Backend RBAC plus mock-mode role UI coverage. | Real role-user provisioning and browser login coverage for all roles. |
| Audit/compliance | 3 | Audit integrity, compliance, local anchor smokes. | WORM/external anchoring and compliance attestation. |
| Backup | 3 | Backup and encrypted backup smokes. | Production retention, custody, restore execution. |
| Restore | 2 | Restore planning smoke. | Guarded production restore execution and recovery drill. |
| Support bundles | 3 | Sanitized support bundle smoke and secret scan. | Production support process and redaction policy sign-off. |
| Observability | 3 | Metrics, diagnostics, alerts, dashboards/assets. | Retention, alert routing, SLOs, production runbooks. |
| HA/topology | 3 | Docker HA lab, TSIG transfer, failover, IXFR smokes. | Production orchestration, multi-site failure drills, operator acceptance. |
| DNSSEC | 1 | Control-plane/status foundation and smoke. | Live signing, rollover, trust anchor management. |
| Secure DNS | 1 | Planned/foundation status and smoke. | Live DoT/DoH proof, cert lifecycle, DoQ decision. |
| Enterprise identity/MFA | 1 | Disabled/foundation identity smoke. | LDAP/OIDC/MFA runtime and policy enforcement. |
| Installer/offline bundle | 3 | Bundle creation/verification and installer acceptance planning. | Production installer execution, rollback, upgrade path. |
| Security secret hygiene | 3 | Repo/bundle/support scans pass. | Custody, SBOM, vulnerability attestation, production secret governance. |
| Performance/scale/chaos | 0 | No evidence found. | Load, soak, chaos, partition, capacity targets. |
| Product rename to HexDNS | 1 | Target docs created. | Compatibility-preserving rename across UI/docs/env/images/bundles. |

## Overall Rating

UAT maturity: 3/5.

Production GA maturity: 1.5/5.

The project has enough Docker-lab evidence for internal UAT. It does not have enough real production execution or security/custody evidence for production GA.
