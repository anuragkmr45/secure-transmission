# 04 - Phase-wise End-to-End Development Plan

## 1. Delivery strategy

The fastest safe path is to ship a branded DNS management product around proven DNS engines. The project should be divided into small validation gates so that the team proves DNS correctness, air-gap installation, HA behavior, and operational safety early.

Recommended overall timeline for v1.0 GA: **24 to 32 weeks**, depending on team size and production-hardening expectations.

## 2. Team model

### Core team

| Role | Count | Responsibilities |
|---|---:|---|
| Product Manager | 1 | Scope, users, roadmap, acceptance criteria, customer discovery |
| Solution Architect | 1 | Overall architecture, deployment models, security boundaries |
| DNS/Network SME | 1 | DNS correctness, resolver/auth config, protocol behavior |
| Backend Engineers | 2-3 | Manager API, data model, workflows, RBAC, audit |
| Systems/Agent Engineer | 1-2 | Node agent, installer, service management, upgrades |
| Frontend Engineer/UI Engineer | 1-2 | Console, design system, dashboard, UX flows |
| DevOps/Release Engineer | 1 | Offline bundles, CI/CD, SBOM, signing, packages |
| QA/SDET | 1-2 | Test automation, system tests, failure tests |
| Security Engineer | 0.5-1 | Threat model, mTLS, hardening, dependency scans |
| Technical Writer | 0.5 | Runbooks, install docs, admin docs |

### Minimum founding team

If resources are constrained:

```text
1 product/architect hybrid
1 DNS/systems engineer
1 backend engineer
1 frontend engineer
1 QA/release hybrid
```

But production readiness will take longer.

## 3. Phase 0 - Discovery and product framing

**Duration:** 1-2 weeks

### Objectives

- Finalize target buyer and first deployment scenario.
- Choose working product name and brand direction.
- Choose MVP stack.
- Define first demo scenario.
- Validate license strategy with legal.

### Activities

- Interview 5-10 target operators if possible.
- Collect current DNS pain points.
- Confirm air-gap constraints.
- Choose primary internal namespace recommendation.
- Decide if MVP uses PowerDNS or BIND as authoritative engine.
- Define support matrix: OS, deployment modes, node counts.
- Produce first product architecture diagram.

### Deliverables

- PRD/BRD v0.2.
- TRD v0.2.
- UI direction and theme tokens.
- OSS license review checklist.
- MVP demo script.

### Exit criteria

- Team agrees on MVP scope.
- Stack decision documented.
- License risks known.
- Customer demo scenario defined.

## 4. Phase 1 - Architecture spike and DNS engine proof of concept

**Duration:** 2-3 weeks

### Objectives

Prove the selected open-source DNS components can serve the desired architecture.

### Technical scope

- PowerDNS Authoritative + PostgreSQL setup.
- Create `corp.internal.` zone.
- Create A/AAAA/CNAME/TXT/SRV/PTR records.
- Configure hidden primary and two secondaries.
- Configure TSIG-authenticated transfer.
- Configure Unbound to resolve internal zones only.
- Configure dnsdist in front of Unbound.
- Run basic health checks and metrics scrape.

### Deliverables

- Docker Compose or VM lab environment.
- Working DNS query demo using `dig`.
- Config templates.
- Proof-of-concept scripts.
- Known issues list.
- Component version matrix.

### Exit criteria

- Clients resolve internal records through dnsdist VIP.
- Unknown/external names are refused in strict air-gap mode.
- Zone transfer works with TSIG.
- Failure of one backend resolver does not break service.
- All configs are reproducible from scripts.

## 5. Phase 2 - Control-plane foundation

**Duration:** 3-4 weeks

### Objectives

Build the core product backend and data model.

### Backend scope

- PostgreSQL schema.
- User/auth foundation.
- RBAC permissions.
- Zone CRUD.
- Record CRUD.
- Record validation.
- Change request model.
- Audit event model.
- OpenAPI generation.
- Mock agent interface.

### Frontend scope

- App shell.
- Login screen.
- Overview stub.
- Zones list.
- Zone detail.
- Record table.
- Record create/edit drawer.
- Design system components.

### Deliverables

- Manager API service.
- Initial web console.
- API documentation.
- Seed data and demo mode.
- Unit test suite.

### Exit criteria

- User can create zone/record in Manager data model.
- Validation catches basic DNS errors.
- Audit event created for mutation.
- UI can search/filter zones and records.
- RBAC blocks unauthorized mutation.

## 6. Phase 3 - Node agent and config application

**Duration:** 3-4 weeks

### Objectives

Connect the control plane to real DNS nodes safely.

### Scope

- Node enrollment token.
- Agent bootstrap command.
- Agent mTLS identity.
- Heartbeat and health reporting.
- Desired-state polling.
- Config render templates for PowerDNS, Unbound, dnsdist.
- Local validation before apply.
- Safe reload/restart.
- Last-known-good rollback.
- Node inventory UI.

### Deliverables

- `hexdns-agent` binary.
- Node enrollment UI/API.
- Agent config format.
- Config application logs.
- Node health dashboard.

### Exit criteria

- New node can enroll offline.
- Manager can assign node role.
- Agent applies config and reports success/failure.
- Bad config does not break service.
- Node health is visible in UI.

## 7. Phase 4 - DNS lifecycle and workflow hardening

**Duration:** 3-4 weeks

### Objectives

Make DNS changes production-safe.

### Scope

- Diff engine.
- Approval workflow.
- Risk scoring.
- Scheduled changes.
- Rollback to previous config/record version.
- Bulk import/export.
- Reverse DNS wizard.
- Zone replication health.
- Record history.
- Audit explorer.

### Deliverables

- Change request UI.
- Diff viewer.
- Approval timeline.
- Reverse DNS UI.
- Zone import/export.
- Audit explorer.

### Exit criteria

- High-risk changes require approval.
- Diff is accurate and human-readable.
- Successful change is applied to DNS engine.
- Replication status updates after change.
- Rollback works in test case.

## 8. Phase 5 - Offline installer and packaging

**Duration:** 3-5 weeks

### Objectives

Make the product installable and upgradable in air-gapped environments.

### Scope

- Offline bundle structure.
- Package or image build pipeline.
- SBOM generation.
- License notices.
- Signing and checksum verification.
- Preflight script.
- Single-node installer.
- Three-node HA installer.
- Upgrade script.
- Rollback script.
- Support bundle export.

### Deliverables

- `hexdns-airgap-bundle-x.y.z.tar.gz`.
- `install.sh`.
- `preflight.sh`.
- `upgrade.sh`.
- `rollback.sh`.
- Offline docs.
- Support bundle command.

### Exit criteria

- Fresh air-gapped VM can install without Internet.
- Bundle verification blocks tampered package.
- Preflight catches common environment issues.
- Three-node install produces working DNS VIP.
- Support bundle contains logs/config/version info without secrets.

## 9. Phase 6 - Observability, backup, and operations

**Duration:** 2-3 weeks

### Objectives

Make the product operable by real infrastructure teams.

### Scope

- Metrics exporters.
- Dashboards.
- Alert rules.
- Backup schedule.
- Manual backup.
- Restore wizard/CLI.
- Certificate expiry monitoring.
- Node version drift.
- Health reports.
- DR drill guide.

### Deliverables

- Overview dashboard production version.
- Backup/restore UI and CLI.
- Prometheus/Grafana bundle or built-in dashboard.
- Alert rule examples.
- DR runbook.

### Exit criteria

- Backup and restore tested on clean environment.
- Node failure alert fires.
- Query metrics visible.
- Zone serial mismatch visible.
- Certificate expiry alert visible.

## 10. Phase 7 - Security hardening and release candidate

**Duration:** 3-4 weeks

### Objectives

Prepare for production/customer pilot.

### Scope

- Threat model review.
- RBAC matrix testing.
- Auth/session hardening.
- mTLS invalid-cert tests.
- Secret handling review.
- Open resolver testing.
- Unauthorized AXFR testing.
- Dependency/SBOM scan.
- UI security headers.
- Audit immutability review.
- Package hardening.
- Documentation review.

### Deliverables

- Security test report.
- Threat model document.
- Hardening guide.
- Release candidate bundle.
- Known limitations.
- Upgrade/rollback tested from previous build.

### Exit criteria

- No critical/high security issues open.
- No critical DNS data-plane instability open.
- Installer passes on supported OSs.
- Docs sufficient for pilot install.
- Product has clear OSS notices and SBOM.

## 11. Phase 8 - Pilot/Beta

**Duration:** 4-8 weeks

### Objectives

Test in realistic customer or internal production-like environment.

### Scope

- Install in air-gapped lab.
- Import realistic zone data.
- Simulate node failures.
- Simulate upgrade.
- Validate operator workflows.
- Collect feedback.
- Performance baseline.
- Support process test.

### Deliverables

- Beta report.
- Bug backlog.
- Performance report.
- UI usability report.
- Updated runbooks.

### Exit criteria

- Pilot admins can operate core workflows without engineering help.
- DNS service remains stable through planned tests.
- High-severity issues resolved or accepted with workaround.
- Support bundle is useful for troubleshooting.

## 12. Phase 9 - GA release

**Duration:** 2-3 weeks

### Objectives

Ship v1.0.

### Scope

- Final release notes.
- Final signed bundle.
- Support docs.
- Security notes.
- Upgrade notes.
- Backup/restore docs.
- Open-source notices.
- Product screenshots and demo environment.

### Exit criteria

- Final bundle signed and archived.
- Release notes complete.
- Internal support handoff complete.
- Reproducible build artifacts stored.
- Known limitations documented.

## 13. Version roadmap

### v1.0 - Core Airgap DNS

- Authoritative DNS management.
- Recursive resolver management.
- dnsdist edge.
- Offline installer.
- HA topology.
- RBAC/audit/workflow.
- Backup/restore.
- Monitoring.

### v1.1 - Secure DNS Pack foundation

- DoT via dnsdist.
- DoH via dnsdist.
- Certificate management UI.
- Secure DNS endpoint dashboard.
- Client onboarding guide.

### v1.2 - DNSSEC and advanced security

- DNSSEC zone signing workflow.
- Trust anchor export.
- DNSSEC dashboard.
- XFR-over-TLS research/implementation where supported.
- Advanced query policy.

### v1.3 - Integration Pack

- Kea DHCP integration.
- IPAM integration API.
- LDAP/AD/OIDC improvements.
- Kubernetes/CoreDNS forwarding profiles.

### v2.0 - Enterprise DDI and policy DNS

- Full DNS/DHCP/IPAM workflows.
- Policy/RPZ feeds.
- DNS tunneling analytics.
- Multi-enclave tenancy.
- Advanced DR and multi-site active-active manager.

## 14. Production readiness checklist

### DNS readiness

- [ ] Authoritative and recursive roles separated.
- [ ] Recursion limited to trusted networks.
- [ ] Zone transfers authenticated.
- [ ] Reverse DNS supported.
- [ ] TCP/53 tested.
- [ ] Large responses tested.
- [ ] NXDOMAIN/NODATA behavior tested.
- [ ] CNAME conflict validation tested.
- [ ] Resolver failover tested.

### Air-gap readiness

- [ ] Offline bundle includes all dependencies.
- [ ] No installer Internet calls.
- [ ] No UI external fonts/scripts/CDNs.
- [ ] Bundle signature verified.
- [ ] SBOM included.
- [ ] License notices included.
- [ ] Offline docs included.
- [ ] Upgrade works offline.

### Security readiness

- [ ] mTLS manager-agent.
- [ ] RBAC tested.
- [ ] Audit tested.
- [ ] Secrets not logged.
- [ ] Open resolver tests passed.
- [ ] Unauthorized AXFR blocked.
- [ ] CSRF/XSS/API tests complete.
- [ ] Default passwords removed.
- [ ] Certificate expiry alerts.

### Operations readiness

- [ ] Backup works.
- [ ] Restore works.
- [ ] Node failure alert works.
- [ ] Manager failure mode documented.
- [ ] DB failure mode documented.
- [ ] Support bundle created.
- [ ] DR runbook tested.
- [ ] Upgrade rollback tested.

### UI readiness

- [ ] All MVP screens implemented.
- [ ] Empty/loading/error states.
- [ ] Responsive desktop/tablet.
- [ ] Accessible status indicators.
- [ ] Dangerous action confirmations.
- [ ] Diff view readable.
- [ ] Audit links present.
- [ ] Open-source notices page.

## 15. Major risks by phase

| Phase | Risk | Mitigation |
|---|---|---|
| 1 | DNS components do not fit desired topology | Spike early; keep BIND fallback |
| 2 | Data model incompatible with DNS engine | Build adapters and sync tests early |
| 3 | Agent can break DNS service | Last-known-good, dry-run, validation, rollback |
| 4 | Workflow slows expert admins | Allow low-risk direct apply with RBAC policy |
| 5 | Offline bundle misses dependencies | Reproducible install test in clean isolated VM |
| 6 | Metrics are inconsistent across engines | Normalize manager-level metrics and expose raw details |
| 7 | Security findings delay release | Threat model in phase 2, not at end |
| 8 | Customer zone import messy | Build robust importer and validation reports |
| 9 | Support unprepared | Support bundle, known issues, runbooks, internal training |

## 16. Suggested sprint structure

Two-week sprints.

### Sprint ceremonies

- Sprint planning with epics and acceptance criteria.
- Architecture review for infrastructure-impacting changes.
- DNS correctness review for resolver/auth changes.
- Security review for auth, agent, installer, secrets.
- Demo every sprint with working artifact.
- Release candidate every 2-3 sprints.

### Definition of done

A story is done only when:

- Code merged.
- Tests added.
- Audit behavior considered.
- RBAC behavior considered.
- UI empty/error states included if applicable.
- Docs/runbook updated if operational.
- Air-gap implications considered.
- No external dependency introduced without approval.

## 17. Phase-wise milestone demos

| Milestone | Demo |
|---|---|
| M1 | Resolve `repo.corp.internal` through dnsdist/Unbound/PowerDNS |
| M2 | Create zone and record in UI mock/API |
| M3 | Enroll node and apply generated config |
| M4 | Create approved change request and see audit trail |
| M5 | Install from offline bundle on clean VM |
| M6 | Break a resolver node and show failover/alert |
| M7 | Restore from backup into new environment |
| M8 | Pilot import of real customer-style zone |
| M9 | Signed GA bundle install + upgrade demo |
