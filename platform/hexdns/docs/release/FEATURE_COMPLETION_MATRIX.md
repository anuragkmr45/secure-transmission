# Feature Completion Matrix

Date: 2026-07-16

Version: `0.22.0-rc3`

Legend:

- `DONE`: implemented with tests/docs.
- `PARTIAL`: meaningful implementation exists, but important scope is missing.
- `FOUNDATION_ONLY`: planning/model/API/docs exist, but runtime execution is incomplete.
- `LAB_ONLY`: proven in lab, not production environment.
- `DRY_RUN_ONLY`: validates/plans/simulates but does not execute production change.
- `MISSING`: no meaningful implementation found.
- `UAT_READY`: safe to show in internal UAT with limitations.
- `PRODUCTION_READY`: suitable for production GA. This audit uses this sparingly.

| Feature | Status | Backend | Frontend | Tests | Docs | Runtime Proof | UAT Ready | Production Ready | Notes |
|---|---|---|---|---|---|---|---|---|---|
| Manager API | DONE | API/store/models/OpenAPI/migrations present | API client integrates core routes | unit and smoke evidence | release and operations docs | `make rc-validate` PASS | yes | partial | Production hardening remains for scale and ops execution. |
| DNS record management | DONE, LAB_ONLY | zones/records APIs and PowerDNS lab provider | zones, zone detail, records search | lab DNS, frontend contract, workflow tests | API contract and runbooks | lab DNS and browser API proof | yes | partial | Production multi-node rollout and reload validation remain. |
| Change workflow approval/rollback | DONE, LAB_ONLY | workflow/diff/risk/approval/rollback | workflow and request pages | workflow/rollback smokes | workflow docs | lab smokes PASS | yes | partial | Execution/rollback disabled by default outside lab/dev. |
| PowerDNS integration | DONE, LAB_ONLY | provider integration and lab configs | visible via DNS/HA pages | lab DNS, HA, TSIG transfer | lab and zone transfer docs | PowerDNS lab proof | yes | partial | Production service lifecycle and install path remain. |
| Unbound/dnsdist integration | PARTIAL, LAB_ONLY | lab configs and renderer foundations | topology/secure DNS/fleet visibility | lab DNS/HA/security DNS smokes | HA and secure DNS docs | classic DNS lab proof | yes | no | Production listener/reload validation incomplete. |
| Agent desired-state apply | PARTIAL, LAB_ONLY | leased desired-state, durable inbox/high-water and guarded local apply | node/fleet health views | Agent suite plus agent/secure/service-health smokes | Agent ADR, lifecycle and runbook docs | Manager-persisted, Ed25519-signed required UDP/TCP/refusal probe lab proof | partial | no | Real apply now requires valid signed desired-state probes and successful required results before LKG/terminal success, including restart/no-op paths. Expectations are API-supplied, subset-matched and observed by the mutating Agent, not desired-content-derived independent read-back or target Agent-only writer proof. |
| Agent service reload | PARTIAL, FOUNDATION_ONLY | noop/command/systemd/container foundations | health summaries | service-health smoke | ADR and operations docs | no-op and local health-gate proof | partial | no | Real production reload commands, typed non-root gateway and daemon activation are not validated. A passing static probe can observe old serving state. |
| Agent health-gated rollback | PARTIAL, LAB_ONLY | health-gate, required local observation and optional rollback foundations | service health summaries | Agent negative tests plus lab-service-health-smoke | diagnostics/runbook docs | local required-probe proof | partial | no | Failed observation prevents success/LKG, but auto rollback is disabled by default and failed/disabled rollback can leave promoted local files uncertain. Newer-generation forward recovery is not implemented. |
| HA topology | DONE, DRY_RUN_ONLY | topology APIs, validation, apply gates | topology page | HA, deployment, runbook smokes | HA topology docs | lab and planning proof | yes | no | Production HA execution/orchestration is not implemented. |
| TSIG AXFR/IXFR replication | DONE, LAB_ONLY | replication checker/status, TSIG APIs | topology replication/TSIG panels | zone replication, TSIG transfer, IXFR smokes | zone transfer docs | real lab AXFR/IXFR proof | yes | partial | Production custody and operational rotation remain. |
| TSIG secret custody/encryption | PARTIAL | secrets package and custody status | TSIG status redacted | security and TSIG tests/smokes | secret custody docs | file-key/dev foundations | yes | no | No KMS/HSM, ceremony, escrow, or full production recovery. |
| Backup create/verify | DONE | backup APIs and encrypted backup mode | backup/DR pages | backup and encrypted backup smokes | backup encryption docs | smoke proof | yes | partial | Production key custody and restore execution remain. |
| Restore execution | DRY_RUN_ONLY | restore plan exists; enabled mode verifies archive/artifact rehearsal only | restore plan UI | restore-plan-smoke | runbook docs | execution blocked by default | yes for planning/rehearsal | no | Database restore execution is not production-certified. |
| Support bundle | DONE | support bundle generation/redaction | backup/DR/support views | support-bundle-smoke and scans | diagnostics docs | support smoke PASS | yes | partial | Production retention and customer support process remain. |
| Offline installer/bundles | PARTIAL, DRY_RUN_ONLY | bundle scripts and manifests | release/UAT visibility | offline bundle and installer smokes | airgap docs | dry-run proof | yes | no | Production install execution remains future work. |
| Production upgrade/rollback | DRY_RUN_ONLY | plan/simulation models | release/topology surfaces | HA upgrade/rollback plan smokes | upgrade runbook docs | simulation only | yes for review | no | No remote execution. |
| Observability/alerts | PARTIAL | metrics/alerts/diagnostics | ops pages | metrics/observability smokes | observability docs | local metrics proof | yes | partial | No long-term retention/Alertmanager production integration. |
| Security hardening | PARTIAL | password/session/token/break-glass/compliance | security/compliance/audit pages | security/compliance/secret scans | security docs | smokes PASS | yes | partial | Enterprise controls and formal review remain. |
| Local auth | DONE | login/me/tokens/session foundations | login/auth provider | fullstack and E2E | API docs | API login proof | yes | partial | Production MFA/SSO missing. |
| LDAP/OIDC/MFA | PARTIAL | bounded disabled-by-default OIDC BFF/Manager path with durable subject binding; LDAP/MFA foundations | login plus integrations/security surfaces | 18/18 focused OIDC/BFF, Manager/binding suite, fresh migration, 142/142 exact browser aggregate | ADR-0029 and identity operations doc | OIDC disabled by default; no live provider | yes at bounded source/schema/test scope | no | Live Keycloak/lifecycle, accepted linking ceremony, shared custody/revocation, enterprise role mapping, LDAP and MFA remain incomplete. |
| Audit integrity | DONE | hash-chain and verification/export | audit/security pages | audit-integrity and anchor smokes | audit docs | local proof | yes | partial | External/WORM anchoring not complete. |
| Backup encryption | DONE, PARTIAL | AES-GCM mode and metadata | backup status | encrypted-backup-smoke | backup encryption docs | smoke proof | yes | partial | Restore with encrypted custody remains incomplete. |
| DNSSEC | FOUNDATION_ONLY | policies/keys/status/trust anchor APIs | DNSSEC page | lab-dnssec-smoke | DNSSEC docs | lab reports not signed | yes as foundation | no | No production signing/rollover proof. |
| Secure DNS DoT/DoH/DoQ | FOUNDATION_ONLY | policies/listeners/certs/status APIs | secure DNS page | lab-secure-dns-smoke | secure DNS docs | classic DNS proof; DoT/DoH planned; DoQ unsupported | yes as foundation | no | No live secure listener production proof. |
| Frontend API mode | DONE | CORS/API supports browser | API client and routes | strict browser E2E | frontend reports | hard contract E2E PASS | yes | partial | One older DNS journey fails in `e2e-all`. |
| Frontend role UI | PARTIAL | server RBAC authoritative | route/sidebar/action gates | role matrix E2E | role docs | role UI proof | yes | partial | Real multi-role API users are limited; backend remains authority. |
| Playwright E2E coverage | DONE | n/a | e2e suite | strict suites PASS; `e2e-all` and `lab-e2e-smoke` PASS | E2E docs | strong API and journey proof | yes | no | Browser automation is UAT-ready; production GA still requires non-frontend operational work. |
| Release docs | DONE | n/a | n/a | rc-validate | release docs | docs present | yes | no | GA docs need production closure. |
| UAT docs | DONE | n/a | n/a | UAT reports | UAT guide/demo docs | docs present | yes | no | Must disclose limitations. |
| SBOM/license/legal | PARTIAL | placeholder SBOM script | n/a | bundle scans | license summaries present | partial evidence | yes for internal | no | Legal-complete SBOM/review missing. |
| Performance/scale/chaos | MISSING | no meaningful proof found | n/a | no scale/chaos suite | not complete | missing | no | no | Required before production GA. |
