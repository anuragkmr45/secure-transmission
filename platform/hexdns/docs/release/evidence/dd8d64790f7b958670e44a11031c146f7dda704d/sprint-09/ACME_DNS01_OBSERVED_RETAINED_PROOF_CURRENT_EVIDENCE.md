---
title: ACME DNS-01 Observed Retained Proof Current Evidence
status: current
scope: HDNS-B0018, HDNS-S005
source_commit: 8c47a016fe7a0edfc37e725c6fb72741d0a89722
evidence_date: 2026-07-29
---

# ACME DNS-01 Observed Retained Proof Current Evidence

Source commit `8c47a016fe7a0edfc37e725c6fb72741d0a89722` makes Manager
ACME DNS-01 observed transition and observed replay require retained
publication identity proof before a retained row can be advanced, replayed,
audited, or returned as observed.

## Verification

- Expected-red focused Dockerized store regression failed with the observed
  proof guard temporarily removed:
  `TestACMEDNS01ChallengeIntentMarkObservedRequiresRetainedPublicationIdentityProof`
  advanced a retained observation-pending intent with corrupted
  protected-value-key proof to `observed`.
- Focused Dockerized store regression passed after SeedStore observed
  transition and observed replay require retained publication identity proof
  against the owning zone.
- Postgres observed transition and replay now skip retained rows that lack
  retained publication identity proof for the owning zone before mutation,
  replay, audit, or return.
- Adjacent Dockerized ACME DNS-01 store observed/proof-chain subset passed.
- Adjacent Dockerized ACME DNS-01 API present/status/cleanup/check/replay
  subset passed.
- `make test-manager` passed.
- Source gates passed before evidence sync except the expected stale HexShield
  candidate diagnostic: `make fmt-check`, `make secret-scan`, `git diff
  --check`, `make tracker-check`, and active-index validation passed;
  `make contract-check-strict` failed because
  `services/manager-api/internal/store/acme_dns01_intent.go` and
  `services/manager-api/internal/store/acme_dns01_intent_postgres.go` changed
  before the candidate manifest was repinned.
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` was
  repinned to `8c47a016fe7a0edfc37e725c6fb72741d0a89722`; standalone
  candidate validation passed.

## Hashes

- HexShield candidate SHA-256:
  `541c9f65a80fc8fd7768cfde46d8ef17c37170cdadb96ee178347a9a4e643043`
- `services/manager-api/internal/store/acme_dns01_intent.go` SHA-256:
  `19beddadc8bc151c48f8e03f6cd1cb464dbee5c60cb6c2dd6d3294b02ad6fec7`
- `services/manager-api/internal/store/acme_dns01_intent_postgres.go`
  SHA-256:
  `023ab7fa614831ecc4c837f661b696e198c6ddf3e7275ec3228671aae4c64b07`
- `services/manager-api/internal/store/acme_dns01_intent_test.go` SHA-256:
  `5c7fdc634bd3df6e8e912c2dd3b2faa8307b23bedbd7e928bf3a0a6aca93e5c9`

## Cleanup

Pre-source-commit cleanup audit found no generated cache files and no
project-scoped HexDNS/HexShield/lab/Manager/PowerDNS/dnsdist/ACME/Postgres
Docker containers, volumes, or networks.

## Remaining Gates

This is bounded Manager store source-test and HexShield candidate-pin
hardening only. Production DNS/VIP behavior, production independent observer
evidence, production PostgreSQL/PowerDNS proof, clean-target HDNS-T0398,
external acceptance, UAT, release, and GA remain open. `HDNS-B0018` and
`HDNS-S005` remain In Progress.
