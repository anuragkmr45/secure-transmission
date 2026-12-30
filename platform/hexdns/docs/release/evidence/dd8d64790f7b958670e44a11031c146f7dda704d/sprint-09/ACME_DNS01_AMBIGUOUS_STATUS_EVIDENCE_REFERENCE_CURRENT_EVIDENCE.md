---
title: ACME DNS-01 Ambiguous Status Evidence Reference Current Evidence
status: current
scope: HDNS-B0018, HDNS-S005
source_commit: 00d800173315e845b698c636a81699dbddd801e4
evidence_date: 2026-07-29
---

# ACME DNS-01 Ambiguous Status Evidence Reference Current Evidence

Source commit
`00d800173315e845b698c636a81699dbddd801e4` makes
ACME DNS-01 public status projection suppress `auditEvidenceReference`
whenever retained proof is ambiguous.

Previously, malformed retained publication proof such as a corrupt value
fingerprint projected `intentStatus`, provider, Agent, and propagation fields
as `ambiguous`, but could still expose a normal-looking
`acme_dns01_intent:*` audit reference when the retained intent ID itself was
well formed. Ambiguous retained proof now keeps a valid public `intentId` only
when the ID proof is valid, but withholds the audit reference until the
retained proof chain is trusted.

## Verification

- Expected-red focused Dockerized API status regression failed before
  implementation:
  `TestACMEDNS01StatusDoesNotExpireMalformedRetainedValueFingerprint` returned
  `AuditEvidenceReference:"acme_dns01_intent:adci-1"` for an ambiguous retained
  fingerprint proof.
- Focused Dockerized API status regression passed after implementation:
  `TestACMEDNS01StatusDoesNotExpireMalformedRetainedValueFingerprint`.
- Adjacent Dockerized malformed retained-proof status regressions passed:
  `TestACMEDNS01StatusDoesNotExpireMalformedRetainedValueFingerprint`,
  `TestACMEDNS01StatusDoesNotExpireMalformedRetainedOwner`,
  `TestACMEDNS01StatusDoesNotExpireMalformedRetainedRequesterIdentity`,
  `TestACMEDNS01StatusDoesNotExpireMalformedRetainedIdempotencyKey`,
  `TestACMEDNS01StatusDoesNotExpireMalformedRetainedPresentRequestedAt`, and
  `TestACMEDNS01StatusDoesNotExpireMalformedRetainedLifecycleTimestamp`.
- Adjacent Dockerized ACME DNS-01 API status/present/cleanup/check/replay
  subset passed.
- `make test-manager` passed.
- Source gates passed before candidate repin except the expected stale HexShield
  candidate diagnostic: `make fmt-check`, `make docs-check`,
  `make tracker-check`, `make secret-scan`, `git diff --check`, and
  active-index validation passed; `make contract-check-strict` failed stale
  for `services/manager-api/internal/api/acme_dns01.go`.
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` was
  repinned to `00d800173315e845b698c636a81699dbddd801e4`;
  `make contract-check-strict` passed after repin.

## Hashes

- `services/manager-api/internal/api/acme_dns01.go` SHA-256:
  `c63afa9ce5ea0d23fd6986808fcccdef25082d03107df89a772e1c2fc299b53e`
- `services/manager-api/internal/api/acme_dns01_test.go` SHA-256:
  `32a5041676a33b3f90d19b7c5ebcc54a102da176db75c2e851915bc4be81baa8`
- HexShield candidate SHA-256:
  `4488eb57d3dc41d874aeedbf6dda95b80679edc798ad52e3e1536c4dcbafd0bc`

## Remaining Gates

This is bounded HDNS-B0018/S005 Manager API source-test hardening only.
Production DNS/VIP behavior, production independent observer evidence,
production PostgreSQL/PowerDNS proof, clean-target HDNS-T0398, external
acceptance, UAT, release, and GA remain open. `HDNS-B0018` and `HDNS-S005`
remain In Progress.
