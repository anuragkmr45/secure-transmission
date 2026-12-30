---
title: ACME DNS-01 Cleaned Timestamp Order Current Evidence
status: current
scope: HDNS-B0018, HDNS-S005
source_commit: 91c0e10b3353a187dd1c1301ecc583fc3e6152f8
evidence_date: 2026-07-29
---

# ACME DNS-01 Cleaned Timestamp Order Current Evidence

Source marker `91c0e10b3353a187dd1c1301ecc583fc3e6152f8` makes ACME
DNS-01 cleaned proof require `cleanedAt` to be later than the retained
cleanup-delivered timestamp before Manager store cleaned replay or public
status projection trusts retained cleanup-observed evidence.

Previously, a retained cleaned row could carry `cleanedAt` equal to
`cleanupDeliveredAt` while a later `updatedAt` made the row look covered by
durable mutation. That stale terminal timestamp order did not prove cleanup
absence observation after Agent cleanup delivery.

## Verification

- Focused Dockerized Manager store regression passed after a retained cleaned
  row with `cleanedAt == cleanupDeliveredAt` no longer replays as cleaned or
  writes audit evidence.
- Focused Dockerized Manager API status truth regression passed after stale
  cleaned timestamp proof projects as ambiguous and masks cleanup-observed
  markers.
- Adjacent Dockerized ACME DNS-01 store cleanup/cleaned/observed/
  active-conflict/proof/compile-cleanup and node-delivery subset passed.
- Adjacent Dockerized ACME DNS-01 API status/cleanup/present/check/replay
  subset passed.
- `make test-manager` passed.
- Source gates passed before candidate repin: `make fmt-check`,
  `make docs-check`, `make tracker-check`, `make secret-scan`,
  `git diff --check`, and active-index validation passed;
  `make contract-check-strict` failed with the expected stale HexShield
  candidate diagnostic for `services/manager-api/internal/api/acme_dns01.go`
  and `services/manager-api/internal/store/acme_dns01_intent.go`.
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` was
  repinned to `91c0e10b3353a187dd1c1301ecc583fc3e6152f8`; `make contract-check-strict` passed after
  repin.

## Hashes

- `services/manager-api/internal/store/acme_dns01_intent.go` SHA-256:
  `23c3a61c8f64582536f299a1b3e8181942171c3d7ff6b62fc4aeb69ff49298c9`
- `services/manager-api/internal/store/acme_dns01_intent_test.go` SHA-256:
  `1e66f9d618389206b704201f92be246654184dc1015a3251279e61086c652253`
- `services/manager-api/internal/api/acme_dns01.go` SHA-256:
  `629307c91881682d347e933dbc7039f16cade35d38b5dcd1de55656ba3b7db71`
- `services/manager-api/internal/api/acme_dns01_test.go` SHA-256:
  `82488283b39cca5d1168202052330017cd241cf44a6d3d21bec36f9893f641f7`
- HexShield candidate SHA-256:
  `8e5587ff3cc1d31e164baa4e64339ebdbf8ce6dec935e48166397114aea37de5`

## Remaining Gates

This is bounded HDNS-B0018/S005 Manager store/API source-test hardening only.
It does not prove production DNS/VIP behavior, production independent observer
evidence, production PostgreSQL/PowerDNS proof, clean-target `HDNS-T0398`,
external SecureCommKit or HexShield acceptance, UAT, release, production, or GA
readiness.
