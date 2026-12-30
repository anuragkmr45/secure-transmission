---
title: ACME DNS-01 Cleanup Intent Identity Guard Current Evidence
status: current
scope: HDNS-B0018, HDNS-S005
source_commit: 10d3e73533cef9d54fd46adf493bcc0c28d88413
evidence_date: 2026-07-29
---

# ACME DNS-01 Cleanup Intent Identity Guard Current Evidence

Source commit `10d3e73533cef9d54fd46adf493bcc0c28d88413` makes Manager
ACME DNS-01 direct and stale cleanup-request selection require retained
publication identity proof before a durable intent can be replayed, advanced,
audited, or returned in cleanup-stale `intentIds`.

## Verification

- Expected-red focused Dockerized API regression failed before implementation:
  `TestACMEDNS01CleanupStaleIgnoresMalformedRetainedIntentID` returned `202`
  with `intentIds:["adci-stale,malformed"]`.
- Focused Dockerized API regression passed after malformed retained IDs are
  ignored and no malformed intent ID or raw challenge value is exposed.
- Focused Dockerized store regressions passed for direct and stale cleanup
  request selection with malformed retained IDs.
- Adjacent Dockerized ACME DNS-01 API cleanup/status subset passed.
- Adjacent Dockerized ACME DNS-01 store cleanup/proof subset passed.
- `make test-manager` passed.
- Source gates passed before evidence sync except the expected stale HexShield
  candidate diagnostic: `make fmt-check`, `make secret-scan`, `git diff
  --check`, active-index validation, tracker validation, and traceability
  validation passed; `make contract-check-strict` failed because
  `services/manager-api/internal/store/acme_dns01_intent.go` and
  `services/manager-api/internal/store/acme_dns01_intent_postgres.go` changed
  before the candidate manifest was repinned.
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` was
  repinned to `10d3e73533cef9d54fd46adf493bcc0c28d88413`; standalone
  candidate validation passed.

## Hashes

- HexShield candidate SHA-256:
  `aa960a7875d1216d588fc03f775dffcc2c9d271c42d70a07ecdc48709a0ac769`
- `services/manager-api/internal/api/acme_dns01_test.go` SHA-256:
  `186c6e65160634647103e7c481d88c10303e56767cea51539114353bd24c6807`
- `services/manager-api/internal/store/acme_dns01_intent.go` SHA-256:
  `ba56468c47d64ae192d6da078a6d0232efc5585f165ae6c35cfac853ee2cfa2e`
- `services/manager-api/internal/store/acme_dns01_intent_postgres.go` SHA-256:
  `b18e943e0c3b4cdd8dd5dfd8431e5bc08ef4d6de8937b75a2958904c0afbbf50`
- `services/manager-api/internal/store/acme_dns01_intent_test.go` SHA-256:
  `07f4ad671117fae6fb900bad5fb2b7646ffab40336dcb3d9c79b19eb66f85141`

## Cleanup

Post-source-commit cleanup audit found no generated cache files and no
project-scoped HexDNS/HexShield/lab/Manager/PowerDNS/dnsdist/ACME/Postgres
Docker containers, volumes, or networks.

## Remaining Gates

This is bounded Manager API/store source-test and HexShield candidate-pin
hardening only. Production DNS/VIP behavior, production independent observer
evidence, production PostgreSQL/PowerDNS proof, clean-target HDNS-T0398,
external acceptance, UAT, release, and GA remain open. `HDNS-B0018` and
`HDNS-S005` remain In Progress.
