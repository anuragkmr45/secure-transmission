---
title: Current frontend and Manager role-parity smoke
status: current-source evidence
source_sha: d66982bf8ffd692c489a30c5cfe5cf2d9ecdc3a0
scope: Real Manager API critical E2E plus mock role/source contracts
---

# Current frontend and Manager role-parity smoke

## Result

`make lab-e2e-smoke` passed on the current source. The real Manager API
critical suite passed `11/11`; the mock role-visibility suite passed `7/7`;
and the mock suite passed `21/22` with one intentional version-parity skip.
The harness reset and cleaned the lab containers and network before exit; its
documented cleanup retains pre-existing named lab database volumes.

## Evidence

Evidence:

- `scripts/dev/lab-e2e-smoke.sh` starts the Manager lab, bootstraps a
  disposable admin through the API, runs the critical, role, and mock
  Playwright projects, and cleans the lab through `make lab-down`.
- `hexdns-console/e2e/specs/00-login-api.spec.ts`,
  `02-dns-operations.spec.ts`, `03-workflow-lifecycle.spec.ts`,
  `05-node-fleet.spec.ts`, `08-backup-dr.spec.ts`,
  `12-no-secret-exposure.spec.ts`, and
  `record-persistence-uat.spec.ts` — real Manager API critical coverage
  passed `11/11`, including login/session, DNS persistence, workflow,
  fleet, backup/DR, secret exposure, and record-persistence boundaries.
- `hexdns-console/e2e/specs/04-role-visibility.spec.ts` — mock role
  visibility and restricted-action coverage passed `7/7`.
- `hexdns-console/e2e/specs/mock-isolation.spec.ts`,
  `mock-mode-contract.spec.ts`, `source-freshness.spec.ts`,
  `role-api-ui-matrix.spec.ts`, and `version-parity.spec.ts` — mock mode,
  source/freshness labels, restricted role controls, and version parity passed;
  the final API-browser/Manager/Agent version-parity case was intentionally
  skipped by the mock-only project.

## Scope limits

The role suite is mock-mode UI evidence, not independent live custom-role or
object-level Manager authorization. T0388 custom-role/live-object review,
T0473 SSR/unknown-role review, independent role UAT, production acceptance,
clean-target `HDNS-T0398`, and release/GA remain open. This run makes no DNS
serving, certificate, or PowerDNS publication claim.
