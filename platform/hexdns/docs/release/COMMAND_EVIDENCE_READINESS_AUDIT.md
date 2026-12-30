# Command Evidence Readiness Audit

Date: 2026-06-16

Version: `0.22.0-rc2`

Statuses:

- `PASS`: command completed successfully.
- `FAIL`: command completed with non-zero exit after meaningful execution.
- `BLOCKED`: environment or sandbox prevented verification.
- `NOT_FOUND`: target or command was not present.
- `NOT_RUN`: not run during this audit.

## Baseline Commands

| Command | Status | Notes |
|---|---|---|
| `pwd` | PASS | `/Users/anuragkumar/Desktop/airgap_dns` |
| `git status --short` | PASS | Clean at audit start. |
| `git branch --show-current` | PASS | `main` |
| `git log --oneline -n 30` | PASS | Latest commits include RC2 and E2E certification work. |
| `git tag --list 'v0.22.0*' -n` | PASS | `v0.22.0-rc1`, `v0.22.0-rc2` present. |
| `cat VERSION` | PASS | `0.22.0-rc2` |
| `git remote -v` | PASS | No root remote configured. |
| `find hexdns-console -maxdepth 3 -name .git -type d -print` | PASS | No nested frontend Git found. |
| `docker info` | PASS with escalation | Docker daemon available; sandbox required escalated socket access. |
| `docker ps --format '{{.Names}}'` | PASS with escalation | Only unrelated local containers remained after cleanup. |

## Core Validation

| Command | Status | Notes |
|---|---|---|
| `make fmt` | PASS | No tracked changes produced. |
| `make test` | PASS | Manager and agent tests passed. |
| `make lint` | PASS | Backend lint passed. |
| `make build-manager build-agent` | PASS | Manager and agent builds passed. |

## Frontend Validation

| Command | Status | Notes |
|---|---|---|
| `make frontend-build` | PASS | Vite build passed; non-fatal chunk-size and SSR unused import warnings. |
| `make frontend-lint` | PASS | 0 errors, 22 warnings. Warnings are Fast Refresh/hook dependency style issues. |
| `make frontend-api-smoke` | FAIL then PASS | First run failed because Manager was not yet running. Rerun after lab/fullstack startup passed; authenticated checks skipped because `HEXDNS_SMOKE_TOKEN` was not set. |
| `make fullstack-smoke` | PASS | Lab started, Manager endpoints checked, frontend API-mode build passed. |
| `git diff --check` | PASS | No whitespace errors before report creation. |

## Strict Browser API Contract E2E

| Command | Status | Notes |
|---|---|---|
| `make lab-e2e-full-contract` | PASS | Started lab, ran strict browser contract, 31 passed in about 1.4 minutes, cleaned lab. |
| `make e2e-api-contract` | BLOCKED then PASS | First sandbox run failed with `listen EPERM 127.0.0.1:6173`; escalated rerun passed, 19 tests. |
| `make e2e-mutation-contract` | PASS | 3 tests passed; idempotency headers asserted for exposed mutations. |
| `make e2e-role-matrix` | PASS | 6 tests passed; role UI and high-risk action visibility checked. |
| `make e2e-mock-contract` | FAIL then PASS | First run conflicted with an already-running Playwright web server on port 6173; rerun passed. |
| `make e2e-route-crawler` | PASS | 1 route crawler test passed. |
| `make e2e-no-secrets` | PASS | 1 no-secret rendering test passed. |
| `make e2e-full-contract` | PASS | 31 strict contract tests passed. |

## Broader Browser E2E

| Command | Status | Notes |
|---|---|---|
| `make e2e-all` | PASS after stabilization | `e2e-all` now uses a lab-controlled runner and passed 75 tests. |
| `make lab-e2e-smoke` | PASS | API critical, role, and mock suites passed. |

Historical failure excerpt, now resolved:

```text
Error: Timed out 15000ms waiting for expect(locator).toBeVisible()
Locator: getByText('corp.internal').first()
Test: DNS zone create flow submits through the UI and seeded zones remain searchable
```

Resolution: the DNS journey passed when lab setup was controlled. `make e2e-all` now starts/bootstraps/cleans the lab through `scripts/dev/lab-e2e-all.sh`; a separate duplicate React key warning in the route crawler was fixed by making repeated alert row keys unique.

## RC Validation

| Command | Status | Notes |
|---|---|---|
| `make rc-validate` | PASS | Full RC validation completed successfully. |

`make rc-validate` included these passing checks:

- API fixtures and API contract smoke.
- Backend fmt/test/lint/build.
- Frontend build/lint.
- Airgap/offline/RC bundle creation and verification.
- Lab DNS, workflow, rollback, agent, secure-agent, service health.
- Backup, restore plan, support bundle, metrics, observability, acceptance, installer acceptance.
- Security hardening, audit integrity, compliance, identity, audit anchor, encrypted backup.
- HA DNS, zone replication, TSIG transfer, failover, IXFR, DNSSEC, secure DNS.
- Production HA validation, deployment plan, runbooks, installer HA plan/upgrade/rollback/acceptance.
- Fullstack smoke, RC demo smoke, secret scan, bundle secret scan.

## Lab/DNS/HA/Security Evidence

These were observed as passing inside `make rc-validate`:

| Area | Status | Notes |
|---|---|---|
| Lab DNS | PASS | Internal record resolution and external refusal/block behavior passed. |
| Workflow/rollback | PASS | Lab workflow and rollback smokes passed. |
| Agent and secure agent | PASS | Agent enrollment/security smokes passed. |
| Service health | PASS | Health-gated/service-health smoke passed. |
| Backup/restore/support | PASS | Backup, restore plan, and support bundle smokes passed. |
| Observability/acceptance | PASS | Metrics, observability, acceptance, lab acceptance passed. |
| Security/compliance | PASS | Security hardening, audit integrity, compliance, identity, audit anchor, encrypted backup passed. |
| HA/TSIG/IXFR | PASS | HA, zone replication, TSIG transfer, failover, and IXFR smokes passed. |
| DNSSEC | PASS | DNSSEC smoke passed with honest `not_signed` status. |
| Secure DNS | PASS | Secure DNS smoke passed with classic DNS proof and documented planned/unsupported states. |

## Cleanup Evidence

| Command | Status | Notes |
|---|---|---|
| `make lab-down` | PASS | Lab compose profiles stopped. |
| `docker compose -f deploy/lab/docker-compose.yml --profile manager --profile ha down` | PASS | No output; compose down completed. |
| `docker ps --format '{{.Names}}'` | PASS with escalation | No HexDNS lab containers observed; unrelated local containers remained. |

Final unrelated containers observed:

- `observability-grafana-1`
- `hexmon-postgres`
- `hexmon-minio`
- `darshan-valkey`
- `observability-prometheus-1`
- `observability-node-exporter-1`

## Notable Generated Artifacts

Ignored/generated artifacts were produced by validation:

- `.hexdns-airgap-bundles/`
- `.hexdns-airgap-work/`
- `.hexdns-rc-bundles/`
- frontend Playwright artifacts under ignored output directories when failures occurred.

No generated artifact was intentionally added by this audit.
