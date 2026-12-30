# Manager Desired-State Signed Envelope Guard

- Source commit: `766410ae02ba9a84817dbd18a7a49cd387fe5393`
- Related tasks: `HDNS-B0013`, `HDNS-S005`
- Classification: `IMPLEMENTED_NOT_RUNTIME_VERIFIED`

## Change

Manager desired-state storage now treats supplied signing metadata as a signed
envelope. SeedStore and PostgresStore reject incomplete or contradictory
`issuedAt`, `notBefore`, `expiresAt`, `signingKeyId`, `payloadHash`, and
`signature` bindings before normalization, persistence, immutable delivery
recording or audit writes.

This prevents direct store writes from persisting metadata that claims a signed
desired state while omitting the envelope expiry or signature, or while binding
the top-level signing key, payload hash, or signature time to different values
than the nested signature metadata.

## Verification

- Expected-red focused Dockerized Manager store regression failed before
  implementation: direct `SetNodeDesiredState` accepted missing expiry, missing
  signature, mismatched signing key, mismatched payload hash, and mismatched
  signature time metadata.
- Focused Dockerized Manager store regressions passed after implementation:
  `go test ./internal/store -run '^(TestSeedNodeDesiredStateRejectsIncompleteSignatureEnvelope|TestSeedNodeDesiredStateRejectsUnsupportedEnvelopeWindow|TestSeedNodeDesiredStateRejectsMismatchedFenceEnvelopeNotBefore)$' -count=1 -v`.
- Full Dockerized Manager store package passed:
  `go test ./internal/store -count=1`.
- Full Dockerized Manager suite passed:
  `make test-manager`.
- Source gates passed before evidence sync:
  `make fmt-check`, `make tracker-check`, `make secret-scan`,
  `git diff --check`, active-index validation, and
  `make contract-check-strict`.
- `make docs-check` failed before evidence sync only because reviewed material
  hashes for `services/manager-api/internal/store/node_delivery_test.go` and
  `services/manager-api/internal/store/node_zone_delivery_fence.go` changed.
- Post-source-commit cleanup found no generated cache files and no
  project-scoped HexDNS Docker containers, volumes or networks.

## Limits

This is bounded Manager store source-test evidence only. It does not prove
production Agent mTLS reconnect, external signing-key custody or rotation, CA
rollover, rollback-resistant multi-replica Agent state, production PowerDNS/VIP
or independent observer behavior, clean-target `HDNS-T0398`, external
acceptance, UAT, release, production acceptance, or GA readiness.
