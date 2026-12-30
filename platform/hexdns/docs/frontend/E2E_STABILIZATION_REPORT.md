# E2E Stabilization Report

Date: 2026-06-16

Version: `0.22.0-rc2`

## Executive Summary

The remaining browser E2E failures from the Actual Use Readiness Audit are resolved.

Final result:

- `make e2e-all`: PASS, 75 tests.
- `make lab-e2e-smoke`: PASS.
- `make lab-e2e-full-contract`: PASS, 31 tests.
- `make fullstack-smoke`: PASS.
- `make rc-demo-smoke`: PASS.
- `make rc-validate`: PASS.

No strict API contract coverage was weakened. No backend behavior was changed. No UI redesign was performed.

## Root Cause Classification

Classification: C. Test/setup and UI list-key stability.

Two issues were found:

1. `make e2e-all` was not self-contained. It directly invoked Playwright, but the API project requires the Manager API at `127.0.0.1:18080`. Without a running lab, API-mode tests failed broadly with `ECONNREFUSED`.
2. Once `e2e-all` was made self-contained and Manager was running, the full suite exposed a real React warning in the route crawler: repeated active alert rows shared the same React key `NodeHeartbeatStale`.

The older DNS operations journey itself was not a product bug. With the lab correctly started, the `corp.internal` expectation passes.

## Fixes Applied

### Lab-controlled full E2E target

Added:

- `scripts/dev/lab-e2e-all.sh`

Updated:

- `Makefile`

`make e2e-all` now:

1. cleans lab state,
2. starts the Manager lab profile,
3. bootstraps the lab admin,
4. runs the full Playwright suite,
5. cleans the lab,
6. fails if HexDNS lab containers remain.

This fixes the target precondition without weakening tests.

### Duplicate alert row keys

Updated:

- `hexdns-console/src/components/app/DataTable.tsx`
- `hexdns-console/src/routes/_app.overview.tsx`
- `hexdns-console/src/routes/_app.ops.tsx`

The API can legitimately return multiple active alerts with the same rule ID. Alert table/list keys now include row context and index where repeated alert IDs can occur. This removes the React duplicate-key console error without changing visual design or backend behavior.

## Evidence

| Command | Result | Notes |
|---|---|---|
| `make e2e-all` | PASS | 75 tests passed; lab-controlled runner cleaned lab. |
| `make lab-e2e-smoke` | PASS | API critical, role, and mock tests passed. |
| `make lab-e2e-full-contract` | PASS | 31 strict browser contract tests passed; route crawler passed. |
| `make frontend-build` | PASS | Build passed with existing non-fatal chunk warnings. |
| `make frontend-lint` | PASS | 0 errors, 22 existing warnings. |
| `make fullstack-smoke` | PASS | Manager/API-mode frontend smoke passed. |
| `make rc-demo-smoke` | PASS | Demo/UAT smoke path completed. |
| `make secret-scan` | PASS | No high-confidence secrets. |
| `make bundle-secret-scan` | PASS | No high-confidence secrets in offline bundle. |
| `git diff --check` | PASS | No whitespace errors. |

## Waiver Status

No waiver is needed. The failing DNS operations journey passes under the corrected lab-controlled setup.

## Remaining Warnings

- Frontend lint still has 22 warnings, primarily Fast Refresh exports and hook dependency warnings.
- Vite still reports large chunk warnings.
- Docker logs still report the expected `linux/amd64` image platform warning for Unbound on Apple Silicon.

These warnings do not fail build, lint, E2E, fullstack smoke, or demo smoke.

## UAT Verdict

Internal UAT can start for API-mode and mock-mode frontend validation.

Production GA remains no-go for the production gaps documented in `docs/release/PRODUCTION_GAP_REGISTER.md`.
