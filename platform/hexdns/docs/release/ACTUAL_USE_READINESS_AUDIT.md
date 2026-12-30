# Actual Use Readiness Audit

Date: 2026-06-16

Version audited: `0.22.0-rc2`

Branch: `main`

Latest release tags:

- `v0.22.0-rc1`
- `v0.22.0-rc2`

## Executive Summary

HexDNS Airgap is ready for internal UAT and demo use with clear limitations. The Manager API, agent, lab DNS stack, HA lab, observability, backup/support flows, security/compliance foundations, frontend API mode, and strict browser API contract tests are present and substantially validated.

It is not ready for production GA. Several production-critical areas remain foundation-only, lab-only, dry-run-only, or disabled by default: production installer execution, production service reload validation, restore execution, full enterprise identity, DNSSEC signing/rollover, live secure DNS listeners, production HA orchestration, key custody ceremonies, performance/scale/chaos testing, and legal/SBOM completion.

The strongest readiness evidence is `make rc-validate` passing end-to-end, plus strict frontend browser API proof from `make lab-e2e-full-contract` and `make e2e-full-contract`. A later stabilization pass fixed the remaining browser automation gap: `make e2e-all` now starts the lab through a controlled runner and passes all 75 Playwright tests, and `make lab-e2e-smoke` passes.

Recommendation:

- Internal UAT/demo: GO, with disclosure of foundation-only product areas.
- Production GA: NO-GO.
- Immediate next action: continue with production installer/service reload/restore/key custody hardening.

## Baseline State

| Item | Result |
|---|---|
| Repository path | `/Users/anuragkumar/Desktop/airgap_dns` |
| Branch | `main` |
| Version file | `0.22.0-rc2` |
| Tags | `v0.22.0-rc1`, `v0.22.0-rc2` |
| Root remote | none configured |
| Nested frontend Git | none found under `hexdns-console` |
| Initial tracked status | clean |
| Docker availability | available with sandbox escalation |
| Final tracked status | docs plus E2E stabilization changes added after this audit |
| Final HexDNS lab containers | none observed after cleanup |

Final Docker listing still showed unrelated local containers:

- `observability-grafana-1`
- `hexmon-postgres`
- `hexmon-minio`
- `darshan-valkey`
- `observability-prometheus-1`
- `observability-node-exporter-1`

## What Is Done

The following areas have implemented code, tests, docs, and runtime evidence suitable for internal UAT:

- Manager API foundation with OpenAPI, migrations, typed models, store layers, RBAC, audit, health/readiness, versioning, and diagnostics.
- DNS CRUD and PowerDNS lab path for internal zones and records.
- Change workflow with diff/risk/approval/schedule/execute/rollback guardrails.
- Agent enrollment, PKI/signature verification, desired-state polling, rendering, guarded apply, service health reporting, DNS probes, and health gates.
- Backup creation, restore planning, support bundles, redaction, and encrypted backup smoke.
- Observability assets, local metrics, alert rules, dashboards, diagnostics, and acceptance automation.
- HA topology model, lab profile, real TSIG-secured AXFR/IXFR replication proof, replication checks, failover smoke, and topology planning.
- Security hardening foundations: password policy, lockout/session/token lifecycle, break-glass, audit integrity, secret scan, compliance summary.
- Enterprise identity foundation: LDAP/OIDC/MFA-ready models and disabled-by-default policy/config surfaces.
- DNSSEC and secure DNS transport foundations, disabled by default with honest supported/unsupported states.
- Offline/RC bundles, release docs, UAT docs, API fixtures, and validation scripts.
- React/Vite Admin Console with mock mode and API mode.
- Playwright strict browser E2E infrastructure proving real `/api/v1` browser network calls for API-backed pages and idempotency headers for exposed mutations.

## What Is Partial Or Foundation-Only

The following areas should not be represented as production-complete:

- LDAP/AD/OIDC/MFA runtime authentication is not implemented beyond disabled-by-default foundations and compliance warnings.
- DNSSEC is a control-plane foundation; production signing, key ceremony, resolver validation proof, and rollover execution are not complete.
- Secure DNS transports are modeled/rendered; live DoT/DoH listener proof is not production-complete, and DoQ remains unsupported/documented.
- Production installer and production HA runbooks are dry-run/planning workflows, not safe remote execution.
- Restore execution remains disabled by default; encrypted restore and production key custody are not complete.
- Agent service reload defaults to no-op; production systemd/container command validation needs real environment proof.
- TSIG encryption and backup encryption have file-key/dev foundations, but production custody ceremonies, KMS/HSM, escrow, rotation execution, and recovery are incomplete.
- Deployment/topology apply remains disabled by default and should stay gated until production rollout controls are expanded.
- Some frontend panels remain static/foundation surfaces for advanced admin editors.
- Performance, scale, soak, chaos, and upgrade-in-place evidence are missing.
- SBOM/legal artifacts exist as foundations, but legal-complete GA evidence is not complete.

## Validation Highlights

| Area | Evidence | Result |
|---|---|---|
| Core backend | `make fmt`, `make test`, `make lint`, `make build-manager build-agent` | PASS |
| Frontend build/lint | `make frontend-build`, `make frontend-lint` | PASS with lint warnings only |
| Fullstack API smoke | `make fullstack-smoke`, `make frontend-api-smoke` | PASS after lab was running |
| Strict browser API contract | `make lab-e2e-full-contract`, `make e2e-full-contract` | PASS |
| Strict browser sub-suites | API contract, mutation contract, role matrix, mock contract, route crawler, no-secrets | PASS |
| Broad RC validation | `make rc-validate` | PASS |
| Security scan | `make secret-scan`, `make bundle-secret-scan` | PASS |
| Full browser journey suite | `make e2e-all`, `make lab-e2e-smoke` | PASS after E2E target/setup stabilization |

## Frontend-Server Connection Verdict

Frontend and server are connected enough for API-mode UAT. Evidence:

- API client/config/auth/query layer exists under `hexdns-console/src/lib/api`.
- `endpointMatrix.ts` defines page/endpoint/mutation contracts.
- `networkTracker.ts` captures browser `/api/v1` calls, statuses, failures, and idempotency headers.
- `make lab-e2e-full-contract` passed with 31 tests.
- `make e2e-full-contract` passed with 31 tests.
- Strict tests cover API mode, mutation idempotency, role UI, mock mode, route crawler, and no-secret rendering.

Remaining frontend risk:

- Some advanced pages remain static/foundation even though the source badge and docs disclose that state.
- Role matrix coverage still relies on mock-mode role switching for several roles; backend RBAC remains authoritative.

## UAT Readiness

Internal UAT can start if the UAT team is told exactly what is UAT scope:

- Core DNS CRUD and workflows in lab.
- Agent health and desired-state flows in lab.
- Backup/support/observability/security/compliance foundations.
- HA/TSIG/AXFR/IXFR lab proof.
- Frontend API mode and mock mode.
- Role-gated navigation and high-risk action visibility checks.

The previous DNS operations browser journey gap has been resolved. `make e2e-all` and `make lab-e2e-smoke` now pass.

## Production Readiness

Production GA is not recommended. The system has strong lab/UAT evidence and a broad foundation, but production use requires additional work in installer execution, reload validation, restore execution, key custody, enterprise identity, DNSSEC, secure DNS, HA orchestration, security/legal hardening, and scale/resilience testing.

## Go/No-Go

| Target | Recommendation | Reason |
|---|---|---|
| Mock-mode demo | GO | Build/lint pass and mock E2E passes. |
| API-mode internal UAT | GO WITH CONDITIONS | Browser journey and strict API contract suites pass; production foundation limitations must be disclosed. |
| Customer production pilot | NO-GO | Critical production operations remain dry-run/foundation-only. |
| Production GA | NO-GO | Production installer, reload, restore, identity, DNSSEC, secure DNS, HA orchestration, scale, and legal gaps remain. |
