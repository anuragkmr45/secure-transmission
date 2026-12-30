---
title: ACME DNS-01 Cleanup Generation UpdatedAt Proof Current Evidence
status: current
scope: HDNS-B0018, HDNS-S005
source_commit: ce6f561f755ab4a4a18e87403c21f74651013027
evidence_date: 2026-07-29
---

# ACME DNS-01 Cleanup Generation UpdatedAt Proof Current Evidence

Source marker
`ce6f561f755ab4a4a18e87403c21f74651013027` makes ACME
DNS-01 cleanup generation proof require `updatedAt` to be later than the
retained cleanup-request timestamp before Manager store replay, Agent cleanup
delivery claims, fresh same-value create eligibility, or public status
projection trusts retained cleanup generation and delivery ID markers.

Previously, a retained cleanup-desired row could carry a cleanup generation
newer than the present generation while `updatedAt` only proved the cleanup
request itself. That stale cleanup proof could replay as a valid cleanup intent,
advance to cleanup-delivered, block a fresh same challenge-value create, or
project normal cleanup progress in the public status surface.

## Verification

- Expected-red focused Dockerized Manager store regression failed before
  implementation because a cleanup-desired retained row with `updatedAt ==
  cleanupRequestedAt` replayed successfully instead of returning no cleanup
  work.
- Expected-red focused Dockerized Manager API status regression failed before
  implementation because stale cleanup-generation proof projected normal
  cleanup progress instead of ambiguous status.
- Focused Dockerized Manager store regression passed after cleanup generation
  proof requires a post-cleanup-request `updatedAt`.
- Focused Dockerized Manager API status truth regression passed after stale
  cleanup generation proof projects as ambiguous and masks cleanup delivery
  markers.
- Adjacent Dockerized ACME DNS-01 store cleanup/cleaned/observed/
  active-conflict/proof/compile-cleanup subset passed.
- Adjacent Dockerized ACME DNS-01 API status/cleanup/present/check/replay
  subset passed.
- Focused Dockerized Manager store node-delivery regression passed after the
  cleanup-delivered fixture retained an ordered post-request cleanup-generation
  proof.
- `make test-manager` passed.
- Source gates passed before candidate repin: `make fmt-check`,
  `make docs-check`, `make tracker-check`, `make secret-scan`,
  `git diff --check`, and active-index validation passed;
  `make contract-check-strict` failed with the expected stale HexShield
  candidate diagnostic for `services/manager-api/internal/api/acme_dns01.go`
  and `services/manager-api/internal/store/acme_dns01_intent.go`.
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` was
  repinned to `ce6f561f755ab4a4a18e87403c21f74651013027`; `make contract-check-strict` passed after
  repin.

## Hashes

- `services/manager-api/internal/store/acme_dns01_intent.go` SHA-256:
  `2123c4b83127b3af481aea319761dbebfbd6d0991a20182c6e183a5e007339a7`
- `services/manager-api/internal/store/acme_dns01_intent_test.go` SHA-256:
  `ec1dd938b807e8feabc6ca44eb59b76dbe9e074c4c3f0ccb587371346f4a27d7`
- `services/manager-api/internal/store/node_delivery_test.go` SHA-256:
  `fc20a440145120b5960eb7020d6468c7be68ff832e2c7cc831b7c907418634f3`
- `services/manager-api/internal/api/acme_dns01.go` SHA-256:
  `81aa6df3df83f32932138aa45d3d0813a0161060967ddb7c197615d32eda9fba`
- `services/manager-api/internal/api/acme_dns01_test.go` SHA-256:
  `8a45e200a55869446bac94df738557d18f796cad3c83cc2478f6945ca85160d1`
- HexShield candidate SHA-256:
  `6e3cba8736523b782bcbcbfba50f2ba240feb4f3abf6b58829f3afd09837ed87`

## Remaining Gates

This is bounded HDNS-B0018/S005 Manager store/API source-test hardening only.
It does not prove production DNS/VIP behavior, production independent observer
evidence, production PostgreSQL/PowerDNS proof, clean-target `HDNS-T0398`,
external SecureCommKit or HexShield acceptance, UAT, release, production, or GA
readiness.
