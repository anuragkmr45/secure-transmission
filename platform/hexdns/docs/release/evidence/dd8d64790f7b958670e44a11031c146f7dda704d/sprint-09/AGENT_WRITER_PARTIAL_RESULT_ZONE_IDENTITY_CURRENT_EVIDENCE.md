---
title: Agent Writer Partial Result Zone Identity Current Evidence
status: current
scope: HDNS-B0011, HDNS-S005
source_commit: 13dddc0ef464f8d35b3881219f57a1a5273a4d2c
evidence_date: 2026-07-29
---

# Agent Writer Partial Result Zone Identity Current Evidence

Source commit `13dddc0ef464f8d35b3881219f57a1a5273a4d2c` makes Manager
Agent writer result validation match partial failed writer evidence by exact
delivered `zoneId` instead of by sorted delivery position. Truthful terminal
partial evidence for any delivered zone can now be retained, while duplicate
or unknown zone writer results still fail closed before node state mutation.

This keeps Agent apply-result truth bound to the delivered zone identity
rather than to incidental result ordering.

## Verification

- Expected-red focused Dockerized Manager store regression failed before
  implementation because valid partial failed writer evidence for the second
  delivered zone returned `ErrDeliveryResultInvalid`.
- Focused Dockerized Manager store regression passed after implementation:
  `TestSeedNodeConfigApplyResultMustMatchZoneRecordSetDelivery/partial_failed_writer_delivery_matches_retained_zone_identity`.
- Adjacent Dockerized Manager store delivery-result regressions passed:
  `TestSeedNodeConfigApplyResultMustMatchZoneRecordSetDelivery`,
  `TestSeedNodeConfigApplyResultRejectsMalformedJSONNumbers`, and
  `TestSeedNodeConfigApplyResultRejectsUnboundZoneWriterEvidence`.
- `make test-manager` passed.
- Standard source gates passed: `make fmt-check`, `make secret-scan`,
  `git diff --check`, active-index validation, `make tracker-check`, and
  `make contract-check-strict`.
- `make contract-check-strict` included the HexShield candidate checker and
  passed without an integration-candidate repin.

## Hashes

- `services/manager-api/internal/store/node_config_apply.go` SHA-256:
  `530bc027a727c08a2634a774b9ed5cb96971b9de45171e137fd8706b4649f5ed`
- `services/manager-api/internal/store/node_delivery_test.go` SHA-256:
  `4437de1089877f6696d80ed1008772e032e6656cd0da8d076307f01effc86009`

## Cleanup

Pre-source-commit cleanup audit found no generated cache files and no
project-scoped HexDNS/HexShield/lab/Manager/PowerDNS/dnsdist/ACME/Postgres
Docker containers, volumes, or networks.

## Remaining Gates

This is bounded HDNS-B0011/S005 Manager store source-test hardening only.
PowerDNS-native renewable CAS lease, split-brain-proof authority-token proof
across hosts, production PowerDNS/PostgreSQL compatibility, production
VIP/independent observer evidence, clean-target HDNS-T0398, external
acceptance, independent UAT, release, and GA remain open. `HDNS-B0011` and
`HDNS-S005` remain In Progress.
