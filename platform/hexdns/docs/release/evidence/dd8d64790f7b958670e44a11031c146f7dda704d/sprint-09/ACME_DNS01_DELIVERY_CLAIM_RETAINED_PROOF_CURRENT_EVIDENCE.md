---
title: ACME DNS-01 Delivery Claim Retained Proof Current Evidence
status: current
scope: HDNS-B0018, HDNS-S005
source_commit: 9d6dea356322c8ab23f80840e912717337d4600f
evidence_date: 2026-07-29
---

# ACME DNS-01 Delivery Claim Retained Proof Current Evidence

Source commit `9d6dea356322c8ab23f80840e912717337d4600f` makes Manager
ACME DNS-01 delivery-ID/generation claim transitions require retained
publication identity proof before a durable intent can be replayed, advanced,
audited, or returned.

## Verification

- Expected-red focused Dockerized store regression failed before
  implementation:
  `TestACMEDNS01ChallengeIntentDeliveryClaimTransitionsRequireRetainedPublicationIdentityProof`
  accepted corrupted retained ID, owner, requester and protected-value-key
  metadata across queued delivery claim, Agent-acknowledged claim,
  observation-pending claim and cleanup-delivered claim transitions.
- Focused Dockerized store regression passed after SeedStore and PostgresStore
  delivery-claim paths validate retained publication identity proof against
  the owning zone before replay or mutation.
- Adjacent Dockerized ACME DNS-01 store direct/delivery/proof-chain subset
  passed.
- Adjacent Dockerized ACME DNS-01 API present/status/cleanup/check subset
  passed.
- `make test-manager` passed.
- Source gates passed before evidence sync except the expected stale HexShield
  candidate diagnostic: `make fmt-check`, `make secret-scan`, `git diff
  --check`, `make tracker-check`, and active-index validation passed;
  `make contract-check-strict` failed because
  `services/manager-api/internal/store/acme_dns01_intent.go` and
  `services/manager-api/internal/store/acme_dns01_intent_postgres.go` changed
  before the candidate manifest was repinned.
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` was
  repinned to `9d6dea356322c8ab23f80840e912717337d4600f`; standalone
  candidate validation passed.

## Hashes

- HexShield candidate SHA-256:
  `5443d3321657af4ce0ee460f3a36fbce19d0265a5e93914616ee5fdb94992e68`
- `services/manager-api/internal/store/acme_dns01_intent.go` SHA-256:
  `f718df6199f4c47d5e29cb64ee889da0d7c6a9bec9b18cc61b2e3dbbf8d78e0f`
- `services/manager-api/internal/store/acme_dns01_intent_postgres.go`
  SHA-256:
  `bbd24fdca3546462574655128be2cd17aa8e11d2c798e31f8c82e6fb4320af7a`
- `services/manager-api/internal/store/acme_dns01_intent_test.go` SHA-256:
  `3307218e965a3b27265fc225807ba99cd3ddeef212bf2607f50c8071ceca9c13`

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
