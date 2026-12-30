---
title: ACME DNS-01 Cleaned Intent Identity Guard Current Evidence
status: current
scope: HDNS-B0018, HDNS-S005
source_commit: fe72c74168f0fa46702afbcbe8892dc813bd376a
evidence_date: 2026-07-29
---

# ACME DNS-01 Cleaned Intent Identity Guard Current Evidence

Source commit `fe72c74168f0fa46702afbcbe8892dc813bd376a` makes Manager
ACME DNS-01 cleanup absence-proof transitions require retained publication
identity proof before a durable cleanup-delivered or cleaned intent can be
replayed, advanced, audited, or returned by the cleanup endpoint.

## Verification

- Expected-red focused Dockerized API regression failed before implementation:
  `TestACMEDNS01CleanupProofIgnoresMalformedRetainedIntentID` returned `200`
  with `intentId:"adci-cleaned,malformed"` and
  `auditEvidenceReference:"acme_dns01_intent:adci-cleaned,malformed"`.
- Focused Dockerized API regression passed after malformed retained IDs are
  ignored and no malformed intent ID or raw challenge value is exposed.
- Focused Dockerized store regression passed for initial cleaned transition
  and cleaned replay with malformed retained IDs.
- Adjacent Dockerized ACME DNS-01 API cleanup/status subset passed.
- Adjacent Dockerized ACME DNS-01 store cleanup/proof subset passed.
- `make test-manager` passed.
- Source gates passed before evidence sync except the expected stale HexShield
  candidate diagnostic: `make fmt-check`, `make secret-scan`, `git diff
  --check`, `make tracker-check`, and active-index validation passed;
  `make contract-check-strict` failed because
  `services/manager-api/internal/store/acme_dns01_intent.go` and
  `services/manager-api/internal/store/acme_dns01_intent_postgres.go` changed
  before the candidate manifest was repinned.
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` was
  repinned to `fe72c74168f0fa46702afbcbe8892dc813bd376a`; standalone
  candidate validation passed.

## Hashes

- HexShield candidate SHA-256:
  `a30603e3a6ed9826c1234edc61880dd4909aac2890b3b040ef32dcf132b2c65a`
- `services/manager-api/internal/api/acme_dns01_test.go` SHA-256:
  `8e4261a87ed63bc3719ca3985aebf40a64ef547cb919b357ab0295ba691b9b2a`
- `services/manager-api/internal/store/acme_dns01_intent.go` SHA-256:
  `c4abb100b5c212d48ed62f722bb0d583b3ba88d85f8e3f2ba6c2146017a67e48`
- `services/manager-api/internal/store/acme_dns01_intent_postgres.go` SHA-256:
  `405b67fb02ab501429f5b09480413bf447500fec02d19b53845d73ab5a7487f0`
- `services/manager-api/internal/store/acme_dns01_intent_test.go` SHA-256:
  `b602f258f823c5e67a6bf7fef0c8d6fd5c6c4c713e2982077df16e830d2cac8d`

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
