# HexDNS Airgap 0.22.0-rc3 Changelog

Date: 2026-06-16

Version: `0.22.0-rc3`

`0.22.0-rc3` is the UAT E2E-stabilized release candidate. It supersedes `0.22.0-rc2` for human UAT and demo use.

## What Changed

- Full browser E2E is now lab-controlled: `make e2e-all` starts Manager/lab, bootstraps the lab admin, runs the full Playwright suite, and cleans lab containers.
- `make e2e-all` passes with 75 Playwright tests.
- `make lab-e2e-smoke` passes.
- `make lab-e2e-full-contract` passes with 31 strict browser contract tests.
- The duplicate-key route crawler issue for repeated alert rows is fixed.
- `make rc-validate` passes with the stabilized browser E2E evidence.

## UAT Guidance

Internal UAT can start for lab-backed API mode, mock mode, role navigation, DNS workflows, HA/replication foundations, backup/support, observability, and security/compliance foundation review.

Production GA remains no-go. The production blockers remain installer execution, production service reload validation, restore execution, enterprise identity runtime, DNSSEC production signing, live secure DNS proof, production HA orchestration, key custody, performance/scale/chaos evidence, and final legal/security review.
