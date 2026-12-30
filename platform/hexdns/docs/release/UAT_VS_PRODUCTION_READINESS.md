# UAT vs Production Readiness

Date: 2026-06-16

Version: `0.22.0-rc2`

## What Can Be Shown In UAT

HexDNS Airgap can be shown for internal UAT in these areas:

- Login and authenticated Manager API mode in the Admin Console.
- Mock mode for role walkthroughs and demo-safe exploration.
- Overview, DNS operations, zones, records, workflows, requests, fleet/nodes, topology, audit, backup/DR, ops, DNSSEC, secure DNS, and release/UAT pages.
- Lab DNS path with PowerDNS authoritative, Unbound, and dnsdist.
- Zone/record CRUD and change workflow behavior in lab.
- Agent enrollment, secure desired-state polling, health-gated apply, service-health reporting, and support bundle behavior in lab.
- HA topology model and two-site lab profile.
- TSIG-secured AXFR/IXFR replication proof in lab.
- Backup create/verify, encrypted backup smoke, restore planning, and support bundle redaction.
- Observability, diagnostics, local metrics, alert assets, and acceptance automation.
- Security/compliance foundations including password/session/token policy, audit integrity, secret scanning, identity foundation, and compliance summary.
- Offline and RC bundle creation/verification.
- Strict browser API contract tests proving real `/api/v1` calls for API-backed pages.

## What Must Be Disclosed During UAT

UAT participants should be told:

- This is an internal RC/UAT build, not production GA.
- Browser journey and strict frontend API contract tests pass after E2E stabilization.
- Some UI sections are foundation/static panels for future production editors.
- Production service reload is intentionally disabled by default and not production-certified.
- Production topology apply and workflow execution/rollback are guarded and disabled by default outside lab/dev.
- Restore execution is disabled by default; restore plan is available.
- LDAP/OIDC/MFA are foundations only.
- DNSSEC is disabled by default and not production signing/rollover ready.
- Secure DNS transports are disabled by default; live DoT/DoH production proof is not complete and DoQ is unsupported/documented.
- Production installer and HA runbooks are planning/dry-run oriented.
- Key custody for TSIG and backup encryption is not production-complete.
- Performance/scale/chaos testing is not complete.

## What Not To Claim

Do not claim:

- Production GA readiness.
- Fully automated production install/upgrade/rollback.
- Fully validated production service reload.
- Production restore execution.
- Production LDAP/OIDC/MFA support.
- Production DNSSEC signing and rollover.
- Production live DoT/DoH/DoQ support.
- Fully automated production HA orchestration.
- Production-grade key custody with KMS/HSM.
- Performance or scale capacity.
- Legal-complete SBOM/security attestation.

## Recommended UAT Script

1. Start from clean lab state.
2. Run `make rc-validate` to prove baseline.
3. Run `make lab-e2e-full-contract` to prove strict browser API contract.
4. Log into the Admin Console in API mode.
5. Walk through overview and ops status.
6. Review DNS zones and records.
7. Create or inspect a lab-safe change request.
8. Review agent/node health.
9. Review topology, replication, TSIG custody, and HA lab status.
10. Review backup, support bundle, restore plan, and encrypted backup status.
11. Review security/compliance, audit integrity, identity foundation, DNSSEC foundation, and secure DNS foundation.
12. Switch to mock mode and walk through role-based UI restrictions.
13. Review release/UAT known limitations.

## Pre-UAT Checklist

- `make rc-validate` passes.
- `make lab-e2e-full-contract` passes.
- `make e2e-all` passes.
- `make lab-e2e-smoke` passes.
- Confirm no HexDNS lab containers are running before starting the demo.
- Confirm no raw secrets are present in support bundles or rendered frontend.
- Confirm the UAT presenter has the limitation list open.

## Production GA Blockers

Production GA is blocked by:

- Production installer execution.
- Production service reload validation.
- Restore execution and encrypted restore custody.
- Enterprise identity runtime and MFA.
- DNSSEC signing and rollover.
- Live secure DNS transport proof.
- Production HA orchestration.
- Key custody/KMS/HSM decisions.
- Scale/performance/chaos evidence.
- GA SBOM/license/security review.

## Recommendation

Internal UAT/demo: proceed with limitations.

Production pilot: do not proceed until installer, reload, restore, custody, and HA operation blockers are closed.

Production GA: not ready.
