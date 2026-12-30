---
title: ACME DNS-01 Active Conflict Request-Time Proof Current Evidence
status: current
scope: HDNS-B0018, HDNS-S005
source_commit: b8eb2b9909c76615ffc94091615b65b3101ba1ca
evidence_date: 2026-07-29
---

# ACME DNS-01 Active Conflict Request-Time Proof Current Evidence

Source commit
`b8eb2b9909c76615ffc94091615b65b3101ba1ca` makes
ACME DNS-01 duplicate active-value conflict detection require coherent
live-value proof for the retained intent phase before a retained same-value row
can block a new create request.

Previously, active-value conflict detection required retained publication
identity proof, but not phase-specific request-time proof. A retained row with
malformed `presentRequestedAt` could still return `ErrConflict` for a fresh
same-value create with a different idempotency key. The store now uses a shared
live-value conflict proof helper: pre-observation phases must be unexpired and
phase-clean, observed/cleanup phases must have the corresponding clean proof
chain, and malformed, expired, terminal, or ambiguous retained rows do not
create false active conflicts.

## Verification

- Expected-red focused Dockerized store regression failed before
  implementation:
  `TestACMEDNS01ChallengeIntentActiveConflictRequiresRetainedRequestTimeProof`
  returned `conflict` for a retained same-value row with malformed
  `PresentRequestedAt`.
- Focused Dockerized store regression passed after implementation:
  `TestACMEDNS01ChallengeIntentActiveConflictRequiresRetainedRequestTimeProof`.
- Adjacent Dockerized ACME DNS-01 store create/active-conflict/publication/
  proof/expired/observed/cleanup subset passed.
- Full Dockerized ACME DNS-01 store intent subset passed:
  `TestACMEDNS01ChallengeIntent`.
- Adjacent Dockerized ACME DNS-01 API present/status/cleanup/check/replay
  subset passed.
- `make test-manager` passed.
- Source gates passed before candidate repin except the expected stale HexShield
  candidate diagnostic: `make fmt-check`, `make docs-check`,
  `make tracker-check`, `make secret-scan`, `git diff --check`, and
  active-index validation passed; `make contract-check-strict` failed stale
  for `services/manager-api/internal/store/acme_dns01_intent.go`.
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` was
  repinned to `b8eb2b9909c76615ffc94091615b65b3101ba1ca`;
  `make contract-check-strict` passed after repin.

## Hashes

- `services/manager-api/internal/store/acme_dns01_intent.go` SHA-256:
  `590bfa6dd119bd8313ee22fb65209f10efd0d3d7956c48dfccf6596509e704df`
- `services/manager-api/internal/store/acme_dns01_intent_test.go` SHA-256:
  `fc371395b73848d57932fbd2338a2fe64ac9f13d9e0f3f5a854293a944c9d299`
- HexShield candidate SHA-256:
  `2771727fc96d9fb1afa4126772210a5aceaec877a761c084f494920337c812b9`

## Remaining Gates

This is bounded HDNS-B0018/S005 Manager store source-test hardening only.
Production DNS/VIP behavior, production independent observer evidence,
production PostgreSQL/PowerDNS proof, clean-target HDNS-T0398, external
acceptance, UAT, release, and GA remain open. `HDNS-B0018` and `HDNS-S005`
remain In Progress.
