---
title: ACME DNS-01 Cleanup Request Replay Timestamp Order Current Evidence
status: current
scope: HDNS-B0018, HDNS-S005
source_commit: 9507c5dbe6284551f63e4e5a73d2f40461274a70
evidence_date: 2026-07-29
---

# ACME DNS-01 Cleanup Request Replay Timestamp Order Current Evidence

Source marker `9507c5dbe6284551f63e4e5a73d2f40461274a70` makes ACME DNS-01 cleanup-request replay and cleanup publication proof require `CleanupRequestedAt` to be strictly later than `ObservedAt` before Manager store replay, cleanup protected-value listing, active-conflict proof, or cleanup desired-state compilation trusts retained cleanup-request evidence.

Previously, the store cleanup-request replay helpers still accepted same-instant `ObservedAt == CleanupRequestedAt` proof even though public status projection and the primary cleanup request proof-chain rejected it. That could make retained cleanup-request rows look causally valid for store replay or Agent cleanup publication without proving the cleanup request was recorded after authoritative present observation.

## Verification

- Focused Dockerized Manager store regressions passed after same-instant cleanup-request replay and cleanup protected-value listing are ignored.
- Adjacent Dockerized ACME DNS-01 store cleanup/observed/publication/replay/proof/active-conflict subset passed.
- Adjacent Dockerized ACME DNS-01 API status/check/present/cleanup/replay subset passed.
- `make test-manager` passed.
- Source gates before evidence sync passed: `make fmt-check`, `make secret-scan`, `git diff --check`, `make tracker-check`, and active-index validation.
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` was repinned to `9507c5dbe6284551f63e4e5a73d2f40461274a70` with manifest SHA-256 `46672f22bab5eb07eae5c769446955f656ca44b82bdbfaf01b483f7aa1cda882`.

## Hashes

- `services/manager-api/internal/store/acme_dns01_intent.go` SHA-256: `ff8326058da8810189be05fb21d49f95ce708654a42f6bb82a0d8d9e67ee791f`
- `services/manager-api/internal/store/acme_dns01_intent_test.go` SHA-256: `1a8ad42893867c354c38ec3074fcfb65aa879dec35b111eaede112ef2648037e`
- HexShield candidate SHA-256: `46672f22bab5eb07eae5c769446955f656ca44b82bdbfaf01b483f7aa1cda882`

## Remaining Gates

This is bounded HDNS-B0018/S005 Manager store source-test hardening only. It does not prove production DNS/VIP behavior, production independent observer evidence, production PostgreSQL/PowerDNS proof, clean-target `HDNS-T0398`, external SecureCommKit or HexShield acceptance, UAT, release, production, or GA readiness.
