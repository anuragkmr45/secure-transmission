# Goal Mode Baseline Test Results

Date: 2026-07-08 IST
Product target: HexDNS
Codebase state validated: current `main` worktree at `0.22.0-rc3`

## Executive Result

Baseline validation is green for the local Docker-backed RC/UAT gate after three scoped fixes:

- Manager API lab startup now waits for the migration job before accepting traffic.
- DNS operations E2E now verifies the zone created by the test instead of assuming PowerDNS seed data exists in the Manager database.
- Secret scanning no longer fails on ignored local on-prem artifacts and no longer treats tracked placeholder examples as high-confidence secrets.

This evidence supports internal UAT/demo. It does not support a production-ready claim.

## Environment

| Item | Result |
|---|---|
| Workspace | `/Users/anuragkumar/Desktop/hexdns` |
| Branch | `main` |
| Version file | `0.22.0-rc3` |
| Docker | Available after sandbox escalation |
| Docker Compose | Available |
| Final lab state | `make lab-down` passed; `docker ps --format '{{.Names}}'` returned no running containers |

## Command Results

| Command | Result | Notes |
|---|---:|---|
| `make help` | FAIL | No `help` target exists. Non-blocking repo ergonomics gap. |
| `make fmt` | PASS | No tracked formatting drift after command. |
| `make test` | PASS | Manager API and agent tests passed. |
| `make lint` | PASS | Go vet passed. |
| `make build-manager build-agent` | PASS | Manager and agent binaries built in Docker. |
| `make frontend-build` | PASS | Vite client and SSR builds passed; existing chunk-size warnings remain. |
| `make frontend-lint` | PASS | 0 errors, 21 warnings. |
| `docker compose -f deploy/lab/docker-compose.yml config` | PASS | Base lab compose rendered. |
| `docker compose -f deploy/lab/docker-compose.yml --profile manager config` | PASS | Manager profile rendered. |
| `docker compose -f deploy/lab/docker-compose.yml --profile ha config` | PASS | HA profile rendered. |
| `make e2e-all` | FAIL then PASS | Initial failure exposed lab bootstrap/test-data mismatch; final result was 75 passed. |
| `make lab-e2e-smoke` | PASS | Critical API 10/10, role 7/7, mock 16/16. |
| `make lab-e2e-full-contract` | PASS | Strict contract suite passed, 31 tests. |
| `make fullstack-smoke` | PASS | Manager/API-mode frontend smoke passed. |
| `make rc-demo-smoke` | PASS | DNS, workflow, rollback, observability, support bundle, fullstack demo path passed. |
| `make secret-scan` | FAIL then PASS | Failed on local ignored artifacts and placeholder examples before hygiene fixes. |
| `make rc-validate` | FAIL then PASS | Final result: `PASS full RC validation complete`. |

## `make rc-validate` Final Coverage

The final `rc-validate` run completed the full release gate, including:

- API fixtures and contract smoke.
- Go fmt/test/lint/build.
- Frontend build and lint.
- Airgap/offline/RC bundle creation and verification.
- DNS, workflow, rollback, agent, service health, secure DNS, backup, restore-plan, support bundle, observability, acceptance, installer, security, audit, compliance, identity, encrypted backup, HA, zone replication, TSIG transfer, failover, IXFR, DNSSEC, production HA validation, deployment/runbook, and installer HA plan smokes.
- Fullstack and demo smoke.
- Repository, bundle, and support secret scans.

Final secret scan results:

- `make secret-scan`: PASS, no high-confidence secrets.
- `make bundle-secret-scan`: PASS, no high-confidence secrets in the generated offline bundle.
- `make support-secret-scan`: PASS by skip, no local `.hexdns-support` directory existed.

## Non-Blocking Warnings

- Vite reports existing chunks over 500 kB.
- Frontend lint reports 21 warnings, mainly Fast Refresh and hook dependency warnings.
- npm reports the existing `always-auth` config warning.
- TanStack reports route-file code-splitting warnings.
- Unbound image reports an expected amd64-on-arm64 platform warning on Apple Silicon.

## Generated Artifacts

Validation produced ignored local artifacts such as `.hexdns-airgap-bundles/`, `.hexdns-airgap-work/`, `.hexdns-rc-bundles/`, frontend `dist/`, and Playwright outputs. These are local evidence/build artifacts and should not be committed unless a release process explicitly requires a reviewed artifact handoff outside git.

## Verdict

Internal UAT/demo: GO with documented limitations.

Production GA: NO-GO. Production installer execution, production reload/apply certification, restore execution, enterprise identity/MFA, DNSSEC signing/rollover, live secure DNS proof, production HA orchestration, key custody, scale/chaos/performance, and GA legal/security attestation remain blockers.
