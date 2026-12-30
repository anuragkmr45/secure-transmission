# UAT Readiness Assessment

Date: 2026-06-10
Version: 0.22.0-rc1

## Recommendation

Internal UAT/demo: GO, with limitations disclosed.

Production GA: NO-GO.

The system has enough verified backend, DNS lab, HA lab, observability, backup, security, release, and frontend API integration behavior to support internal UAT/demo. It should not be represented as production-complete.

## Ready For UAT

- Manager API starts, migrates, builds, lints, and tests.
- Agent builds, tests, enrolls, verifies signed desired state, renders config, health-gates apply, and reports health.
- Frontend builds and can run in API mode.
- Fullstack smoke performs authenticated Manager API endpoint checks and builds frontend in API mode.
- Classic DNS path works through PowerDNS, Unbound, and dnsdist.
- External recursion remains REFUSED/blocked in lab smokes.
- Workflow execution and rollback smokes pass in lab/dev.
- Backup, restore-plan, encrypted-backup, and support-bundle smokes pass.
- Observability, metrics, diagnostics, and acceptance smokes pass.
- Security hardening, audit integrity, compliance, identity foundation, and audit anchor smokes pass.
- HA lab proves TSIG-protected transfer, secondary failover, SOA serial match, and IXFR proof.
- RC bundle generation, offline bundle verification, secret scans, and RC demo smoke pass.

## Demo-Safe Feature Claims

Use these claims in UAT/demo:

- Air-gapped DNS control plane with desired-state CRUD and workflow-based mutation.
- Guarded workflow execution, approval/rollback path, and audit events.
- Node agent enrollment, signed desired-state fetch, config rendering, and health-gated apply foundation.
- PowerDNS lab provider integration and HA lab transfer/failover proof.
- Backup artifact creation, restore planning, encrypted backup smoke, and sanitized support bundle.
- Observability endpoint, diagnostics, dashboards/assets, acceptance smokes, and alerts foundation.
- Frontend API mode for major administrative pages while retaining mock mode.
- RC/offline bundle generation and verification.

## Do Not Present As Production-Complete

- LDAP/AD/OIDC authentication: foundation only, disabled by default.
- MFA: policy/report placeholder, disabled by default.
- DNSSEC: control-plane foundation only; current lab status is `not_signed`.
- Secure DNS transport: DoT/DoH planned/rendered; DoQ unsupported; no live secure listener proof.
- Production installer: dry-run and planning foundation only.
- Production HA remote orchestration: not implemented.
- Production-grade artifact signing: checksum-only default, signing disabled.
- Legal-complete SBOM/license review: not complete.
- Frontend complete live coverage: some panels still have mock/static fallback behavior.

## Pre-UAT Checklist

1. Commit all Slice 12-25 files.
2. Tag the RC, for example `v0.22.0-rc1`.
3. Preserve the `make rc-validate` output in UAT evidence.
4. Decide whether to show DNSSEC and secure DNS as roadmap/foundation only.
5. Decide whether frontend mock fallback labels are acceptable for demo.
6. Prepare demo credentials and avoid exposing lab-only secrets in screenshots.
7. Run `make lab-down` before starting a live demo.
8. Run `make rc-demo-smoke` immediately before the demo if possible.

## Recommended UAT Script

1. Show release version `0.22.0-rc1`.
2. Run or display `make rc-demo-smoke` PASS.
3. Login to the frontend in API mode.
4. Show overview/ops status and metrics state.
5. Show zones and records from the Manager API.
6. Run DNS smoke proof for `repo.corp.internal.` and blocked `example.com`.
7. Show workflow request, approval/execution result, and rollback proof.
8. Show node/agent health and service-health results.
9. Show HA transfer/failover proof excerpts.
10. Show backup/support/compliance reports.
11. Show known limitations clearly.

## Go/No-Go

UAT/demo go: yes.

Production GA go: no.

The immediate next action should be release hygiene: review dirty files, commit the full tree, tag the RC, and attach these verification reports to the UAT handoff.
