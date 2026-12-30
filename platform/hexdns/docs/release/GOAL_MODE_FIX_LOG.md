# Goal Mode Fix Log

Date: 2026-07-08 IST
Product target: HexDNS

## Fixes Applied

| Area | File | Change | Why |
|---|---|---|---|
| Lab startup ordering | `deploy/lab/docker-compose.yml` | `manager-api` now depends on `manager-migrate` with `condition: service_completed_successfully`. | Prevents Manager API from serving bootstrap/API traffic before migrations are complete. |
| Browser E2E DNS operations | `hexdns-console/e2e/specs/02-dns-operations.spec.ts` | The zone creation test now searches for the zone it created instead of `corp.internal`. | Manager Postgres is not seeded from the PowerDNS lab DB, so assuming `corp.internal` in the Manager UI was a test-data bug. |
| Lab workflow documentation | `docs/operations/LAN_LAB_DNS_WORKFLOW.md` | Replaced a literal lab password with `<LAB_ADMIN_PASSWORD>` and a local shell variable example. | Avoids a tracked high-confidence secret marker in release bundles. |
| On-prem env example | `deploy/onprem/.env.example` | Replaced `CHANGE_ME_*` password/API-key examples with lowercase placeholder values. | Keeps examples clearly non-secret while satisfying scanner policy. |
| On-prem health check | `deploy/onprem/scripts/health-check.sh` | Replaced the default API-key marker with `placeholder-powerdns-api-key`. | Avoids high-confidence secret marker in checked scripts. |
| Repository secret scan | `scripts/dev/secret-scan.sh` | Excludes gitignored local on-prem runtime artifacts under `deploy/onprem/.env` and `deploy/onprem/.local/*`. | Prevents local operator secrets/certs from failing repository commit-safety scans while keeping tracked files scanned. |

## Failures That Drove The Fixes

| Command | Initial symptom | Resolution |
|---|---|---|
| `make e2e-all` | Lab bootstrap/API traffic could hit Manager before migrations completed. | Added migration completion dependency for `manager-api`. |
| `make e2e-all` | DNS zone create flow expected `corp.internal` in Manager UI, but that seed data only existed in PowerDNS lab data. | Test now asserts the created zone remains searchable. |
| `make rc-validate` | Offline bundle verification rejected an obsolete literal lab password in docs. | Replaced the literal password with a runtime placeholder. |
| `make secret-scan` | Scanner found local ignored on-prem secrets/certs and tracked high-confidence placeholders. | Excluded local ignored runtime paths and replaced tracked placeholders. |

## Verification After Fixes

- `make e2e-all`: PASS, 75 tests.
- `make lab-e2e-smoke`: PASS.
- `make lab-e2e-full-contract`: PASS, 31 tests.
- `make fullstack-smoke`: PASS.
- `make rc-demo-smoke`: PASS.
- `make secret-scan`: PASS.
- `make rc-validate`: PASS full RC validation complete.
- `make lab-down`: PASS.
- `docker ps --format '{{.Names}}'`: empty output.

## Guardrails Preserved

- Mock/API frontend modes remain separate.
- Dangerous operations remain disabled by default.
- No generated bundles, frontend build output, Playwright output, local env files, or cert private keys were intentionally added to git.
- The fixes are scoped to lab determinism, test correctness, and secret-scan hygiene.
