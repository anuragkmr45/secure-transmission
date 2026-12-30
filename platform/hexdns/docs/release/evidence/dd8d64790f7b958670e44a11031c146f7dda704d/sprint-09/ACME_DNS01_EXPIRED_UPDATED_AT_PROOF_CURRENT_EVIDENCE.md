---
title: ACME DNS-01 Expired UpdatedAt Proof Current Evidence
status: current
scope: HDNS-B0018, HDNS-S005
source_commit: 2ed7b73a3da256242f91901f308df2bf9081fa9c
evidence_date: 2026-07-29
---

# ACME DNS-01 Expired UpdatedAt Proof Current Evidence

Source commit `2ed7b73a3da256242f91901f308df2bf9081fa9c` makes
ACME DNS-01 terminal expiry proof require retained `updatedAt` coverage.
An expired intent whose retained `updatedAt` predates `expiresAt` no longer
replays as valid terminal expiry proof, and public status projects that row as
`ambiguous` instead of normal `expired`.

The same terminal-progress helper now also requires retained Agent
acknowledgement and observation-pending markers on expired rows to be covered
by `updatedAt`, matching the existing public status proof model for active
Agent publication states.

## Verification

- Expected-red focused Dockerized store regression failed with the guard
  temporarily removed:
  `TestACMEDNS01ChallengeIntentExpiredReplayRequiresUpdatedAtCoveringExpiry`
  replayed a stale expired row instead of no-oping.
- Expected-red focused Dockerized API status regression failed with the guard
  temporarily removed:
  `expired_with_stale_updatedAt_expiry_proof` projected normal `expired`
  status and exposed terminal failure proof instead of `ambiguous`.
- Focused Dockerized store expiry regressions passed after implementation:
  `TestACMEDNS01ChallengeIntentExpiredReplayRequires(UpdatedAtCoveringExpiry|PastExpiryProof|ValidProgressProof|FailureProof|CleanFailureReason)` and
  `TestACMEDNS01ChallengeIntentMarkExpired...`.
- Focused Dockerized API expiry/status regressions passed after implementation:
  `TestACMEDNS01StatusSeparatesPresentObservationFromCleanupAbsenceProof`,
  `TestACMEDNS01StatusRequiresRetainedPublicationIdentityProof`,
  `TestACMEDNS01StatusRecordsExpiredPendingIntentBeforeProjection`, and
  `TestACMEDNS01CheckRecordsExpiredIntentAfterPropagationFailure`.
- `make test-manager` passed.
- Source gates passed before evidence sync except the expected stale HexShield
  candidate diagnostic: `make fmt-check`, `make secret-scan`,
  `git diff --check`, `make tracker-check`, and active-index validation
  passed; `make contract-check-strict` failed because
  `services/manager-api/internal/api/acme_dns01.go` and
  `services/manager-api/internal/store/acme_dns01_intent.go` changed before
  the candidate manifest was repinned.
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` was
  repinned to `2ed7b73a3da256242f91901f308df2bf9081fa9c`; standalone
  candidate validation passed.

## Hashes

- HexShield candidate SHA-256:
  `ec752eec1886343ff775c5f6475c28f6eec20b787cd5962c71294ba4396411c2`
- `services/manager-api/internal/api/acme_dns01.go` SHA-256:
  `527d972f20b92faf21548c54bf27c61c39e0c85a9d57cffce727fed0440f0b60`
- `services/manager-api/internal/api/acme_dns01_test.go` SHA-256:
  `39b2471588eb445e5ef59216332abcf77ec87a1b966853ea61a6b1934b984d4e`
- `services/manager-api/internal/store/acme_dns01_intent.go` SHA-256:
  `051e01c7904b842d44b0ba564272f4d5b61c5ce5f1a89399b755525866096803`
- `services/manager-api/internal/store/acme_dns01_intent_test.go` SHA-256:
  `da38dd99e1fcdb030e38613a6472a30a430c294f7cb7f576697eb4569ce19d29`

## Cleanup

Pre-source-commit cleanup audit found no generated cache files and no
project-scoped HexDNS/HexShield/lab/Manager/PowerDNS/dnsdist/ACME/Postgres
Docker containers, volumes, or networks.

## Remaining Gates

This is bounded Manager API/store source-test and HexShield candidate-pin
hardening only. Production DNS/VIP behavior, production independent observer
evidence, production PostgreSQL/PowerDNS proof, clean-target HDNS-T0398,
external acceptance, UAT, release, and GA remain open. `HDNS-B0018` and
`HDNS-S005` remain In Progress.
