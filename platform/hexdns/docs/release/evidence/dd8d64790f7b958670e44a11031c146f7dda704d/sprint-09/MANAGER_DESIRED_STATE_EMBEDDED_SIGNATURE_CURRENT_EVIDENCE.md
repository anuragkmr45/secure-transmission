# Manager Desired-State Embedded Signature Verification

- Source commit: `7777e8cc13eb49c6ef405297270b8b17d9708584`
- Related tasks: `HDNS-B0013`, `HDNS-S005`
- Classification: `IMPLEMENTED_NOT_RUNTIME_VERIFIED`

## Change

Manager desired-state storage now verifies supplied embedded-public-key signed
desired-state payloads against the exact normalized delivery model before
persistence. SeedStore and PostgresStore reject signed envelopes whose payload
hash or Ed25519 signature bytes do not verify with the embedded public key
before immutable delivery recording or audit writes.

This closes a direct store-write gap where signed metadata could be structurally
valid but cryptographically false, leaving the Agent verifier to reject it only
after delivery.

## Verification

- Expected-red focused Dockerized Manager store regression failed before
  implementation: direct `SetNodeDesiredState` accepted structurally valid
  embedded-key signed envelopes with mismatched payload hash or tampered
  Ed25519 signature bytes.
- Focused Dockerized Manager store regressions passed after implementation:
  `go test ./internal/store -run '^(TestSeedNodeDesiredStateRejectsInvalidSignaturePayload|TestSeedNodeDesiredStateAcceptsValidEmbeddedSignaturePayload|TestSeedNodeDesiredStateRejectsMalformedSignatureEnvelope|TestSeedNodeDesiredStateRejectsIncompleteSignatureEnvelope|TestSeedNodeDesiredStateRejectsUnsupportedEnvelopeWindow)$' -count=1 -v`.
- Full Dockerized Manager store package passed:
  `go test ./internal/store -count=1`.
- Full Dockerized Manager suite passed:
  `make test-manager`.
- Source gates passed before evidence sync:
  `make fmt-check`, `make tracker-check`, `make secret-scan`,
  `git diff --check`, active-index validation, and
  `make contract-check-strict`.
- `make docs-check` failed before evidence sync only because reviewed material
  hashes for `services/manager-api/internal/store/node_delivery_test.go`,
  `services/manager-api/internal/store/node_postgres.go`,
  `services/manager-api/internal/store/node_seed.go`, and
  `services/manager-api/internal/store/node_zone_delivery_fence.go` changed.
- Post-source-commit cleanup found no generated cache files and no
  project-scoped HexDNS Docker containers, volumes or networks.

## Limits

This is bounded Manager store source-test evidence only. It does not prove
production Agent mTLS reconnect, external signing-key custody or rotation, CA
rollover, rollback-resistant multi-replica Agent state, production PowerDNS/VIP
or independent observer behavior, clean-target `HDNS-T0398`, external
acceptance, UAT, release, production acceptance, or GA readiness.
