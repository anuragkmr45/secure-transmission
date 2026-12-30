---
title: ACME DNS-01 Cleanup Delivery Timestamp Order Current Evidence
status: current
scope: HDNS-B0018, HDNS-S005
source_commit: e4adb6671c146af3303b6cf6333cad5de36c90b4
evidence_date: 2026-07-29
---

# ACME DNS-01 Cleanup Delivery Timestamp Order Current Evidence

Source marker
`e4adb6671c146af3303b6cf6333cad5de36c90b4` makes ACME
DNS-01 cleanup-delivered proof require `cleanupDeliveredAt` to be later than
the retained cleanup-request timestamp before Manager store cleaned replay or
public status projection trusts retained Agent cleanup delivery.

Previously, a retained cleanup-delivered row could carry `cleanupDeliveredAt`
equal to `cleanupRequestedAt` while a later `updatedAt` made the row look
covered by durable mutation. That stale timestamp order did not prove an
independent Agent cleanup application after the cleanup request.

## Verification

- Focused Dockerized Manager store regression passed after a retained
  cleanup-delivered row with `cleanupDeliveredAt == cleanupRequestedAt` no
  longer advances to cleaned or writes audit evidence.
- Focused Dockerized Manager API status truth regression passed after stale
  cleanup-delivery timestamp proof projects as ambiguous and masks cleanup
  delivery markers.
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
  repinned to `e4adb6671c146af3303b6cf6333cad5de36c90b4`; `make contract-check-strict` passed after
  repin.

## Hashes

- `services/manager-api/internal/store/acme_dns01_intent.go` SHA-256:
  `f756c2e7533b222a74da406350ab11b99dfa774c96a9b2715e330977f5ecd111`
- `services/manager-api/internal/store/acme_dns01_intent_test.go` SHA-256:
  `431f2d00be7eb1f3feb766c921096e95ac45b40835850a74d59827fe867a1835`
- `services/manager-api/internal/api/acme_dns01.go` SHA-256:
  `3a6e3726b6978856c0d5a5e9482ff15b62b316cc53f5b6d33f38b083022719d2`
- `services/manager-api/internal/api/acme_dns01_test.go` SHA-256:
  `9530f10333ebbc6b8366eb2b0f46deaa7ce26a0fb40d3fc7a60c5419068ec84b`
- HexShield candidate SHA-256:
  `5b8a1d33e8a3054a2493769fc724271b6d4a6a225a9e0c9ba6d1666b57e83366`

## Remaining Gates

This is bounded HDNS-B0018/S005 Manager store/API source-test hardening only.
It does not prove production DNS/VIP behavior, production independent observer
evidence, production PostgreSQL/PowerDNS proof, clean-target `HDNS-T0398`,
external SecureCommKit or HexShield acceptance, UAT, release, production, or GA
readiness.
