# Manager Desired-State Signature Metadata Guard

- Source commit: `b652ebfca62d044fea46fb6d86dd889618d9c076`
- Related tasks: `HDNS-B0013`, `HDNS-S005`
- Classification: `IMPLEMENTED_NOT_RUNTIME_VERIFIED`

## Change

Manager desired-state storage now structurally validates supplied signed
desired-state metadata before persistence. SeedStore and PostgresStore reject
unsupported signature algorithms, malformed signing key IDs, non-canonical
payload hashes, invalid signature encodings or lengths, invalid embedded public
keys, and embedded public keys whose hash-derived key ID does not match the
signed envelope key ID.

This keeps direct store writes from persisting signed desired-state metadata
that the Agent signature verifier would later reject before applying.

## Verification

- Expected-red focused Dockerized Manager store regression failed before
  implementation: direct `SetNodeDesiredState` accepted unsupported algorithm,
  padded signing key, uppercase payload hash, non-canonical signature encoding,
  truncated signature, invalid embedded public key, and mismatched embedded
  public-key ID metadata.
- Focused Dockerized Manager store regressions passed after implementation:
  `go test ./internal/store -run '^(TestSeedNodeDesiredStateRejectsMalformedSignatureEnvelope|TestSeedNodeDesiredStateRejectsIncompleteSignatureEnvelope|TestSeedNodeDesiredStateRejectsUnsupportedEnvelopeWindow)$' -count=1 -v`.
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
