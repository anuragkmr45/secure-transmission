---
title: ACME DNS-01 Live Proof Chain Timestamp Order Current Evidence
status: current
scope: HDNS-B0018, HDNS-S005
source_commit: 1807848fb9958337f0599ae9220c0376a283edb4
evidence_date: 2026-07-29
---

# ACME DNS-01 Live Proof Chain Timestamp Order Current Evidence

Source marker `1807848fb9958337f0599ae9220c0376a283edb4` makes the remaining normal ACME DNS-01 live proof-chain links require strict predecessor ordering before Manager store transitions or public status projection trusts retained live evidence.

The guarded links are:

- `ObservationPendingAt` must be later than `AgentAcknowledgedAt` before Agent publication proof is trusted.
- `ObservedAt` must be later than `ObservationPendingAt` before authoritative present-observation proof is trusted.
- `CleanupRequestedAt` must be later than `ObservedAt` before cleanup-request proof is trusted.

Previously, same-instant retained timestamps could satisfy those live links. That did not prove causal progress between Agent acknowledgement, Manager observation-pending state, independent authoritative observation, and cleanup request recording.

## Verification

- Focused Dockerized Manager store regressions passed after same-instant Agent publication, authoritative observation, and cleanup-request proof chains are ignored.
- Focused Dockerized Manager API status truth regression passed after same-instant retained live proof links project as ambiguous instead of normal publication, observed, or cleanup-requested progress.
- `make test-manager` passed.
- Source gates before evidence sync passed: `make fmt-check`, `make secret-scan`, `git diff --check`, `make tracker-check`, and active-index validation.
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` was repinned to `1807848fb9958337f0599ae9220c0376a283edb4`.

## Hashes

- `services/manager-api/internal/store/acme_dns01_intent.go` SHA-256: `a7a81991651d29b71e2303bc4c76424cc34f51aa3a2063bd9bb2e25e10adad80`
- `services/manager-api/internal/store/acme_dns01_intent_test.go` SHA-256: `ae680946f8bbe418479e25930c98ddd41e3a9fd3ade396cde068b22dfa591751`
- `services/manager-api/internal/api/acme_dns01.go` SHA-256: `a600a0c416a86b9950a2898bc5bed50b28466affd467822cab21ae4ef38f1549`
- `services/manager-api/internal/api/acme_dns01_test.go` SHA-256: `ebca381a9a6b165d463e1c0116dcc212d52638076ed9574d20b1c8e975cd9e03`
- HexShield candidate SHA-256: `9960567ae6b27e79bb2606050ca1cc93c30128c31797732a6ae93cd6d9904f7f`

## Remaining Gates

This is bounded HDNS-B0018/S005 Manager store/API source-test hardening only. It does not prove production DNS/VIP behavior, production independent observer evidence, production PostgreSQL/PowerDNS proof, clean-target `HDNS-T0398`, external SecureCommKit or HexShield acceptance, UAT, release, production, or GA readiness.
