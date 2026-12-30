---
title: ACME DNS-01 Failure UpdatedAt Proof Current Evidence
status: current
scope: HDNS-B0018, HDNS-S005
source_commit: da6fd3d6f619cc8c9ce0b9d4166b39daddaeecdf
evidence_date: 2026-07-29
---

# ACME DNS-01 Failure UpdatedAt Proof Current Evidence

Source commit `da6fd3d6f619cc8c9ce0b9d4166b39daddaeecdf` makes
ACME DNS-01 public status projection require fresh retained `updatedAt`
coverage for terminal `failed` proof. A retained row with terminal
`failureCode` and `failureReason` but an `updatedAt` that is not later than
the present request now projects as `ambiguous` instead of normal `failed`,
and stale failure markers are suppressed from the public response.

This keeps terminal failure status aligned with the existing retained proof
model: public terminal claims must be backed by canonical lifecycle timestamps
that prove the row update is current for the claimed state.

## Verification

- Expected-red focused Dockerized API status regression failed before
  implementation:
  `failed_with_stale_updatedAt_terminal_proof` projected normal `failed`
  status and exposed stale `failureCode`/`failureReason`.
- Focused Dockerized API status regression passed after implementation:
  `failed_with_stale_updatedAt_terminal_proof` now projects `ambiguous`.
- Adjacent Dockerized API status/check regressions passed:
  `TestACMEDNS01StatusSeparatesPresentObservationFromCleanupAbsenceProof`,
  `TestACMEDNS01StatusRequiresRetainedPublicationIdentityProof`,
  `TestACMEDNS01StatusRecordsExpiredPendingIntentBeforeProjection`, and
  `TestACMEDNS01CheckRecordsExpiredIntentAfterPropagationFailure`.
- `make test-manager` passed.
- Source gates passed before evidence sync except the expected stale HexShield
  candidate diagnostic: `make fmt-check`, `make secret-scan`,
  `git diff --check`, `make tracker-check`, and active-index validation
  passed; `make contract-check-strict` and the standalone candidate checker
  failed stale for `services/manager-api/internal/api/acme_dns01.go`.
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` was
  repinned to `da6fd3d6f619cc8c9ce0b9d4166b39daddaeecdf`; standalone
  candidate validation passed.

## Hashes

- HexShield candidate SHA-256:
  `38cd10a6d44a217c4a0c0c93edca4f514bf106b6fee7063f5d0a3464fa4a8f69`
- `services/manager-api/internal/api/acme_dns01.go` SHA-256:
  `8323dd20b2d8623d61570eea0b0abc1d4876a0e937181197147ba4fd9773bdce`
- `services/manager-api/internal/api/acme_dns01_test.go` SHA-256:
  `766b04ffa94db2a9b1b6d395c1d6467d8535b274ca1f21050e5456208d52f12e`

## Cleanup

Pre-source-commit cleanup audit found no generated cache files and no
project-scoped HexDNS/HexShield/lab/Manager/PowerDNS/dnsdist/ACME/Postgres
Docker containers, volumes, or networks.

## Remaining Gates

This is bounded Manager API source-test and HexShield candidate-pin hardening
only. Production DNS/VIP behavior, production independent observer evidence,
production PostgreSQL/PowerDNS proof, clean-target HDNS-T0398, external
acceptance, UAT, release, and GA remain open. `HDNS-B0018` and `HDNS-S005`
remain In Progress.
