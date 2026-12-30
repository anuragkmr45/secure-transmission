# Manager Desired-State Not-Before Binding Guard

- Source commit: `21a4e425ac822ddfd48615c736bf2e0e51e7b9de`
- Related tasks: `HDNS-B0013`, `HDNS-S005`
- Classification: `IMPLEMENTED_NOT_RUNTIME_VERIFIED`

## Change

Manager desired-state storage now rejects a supplied top-level `notBefore`
timestamp that differs from `issuedAt`. Empty `notBefore` continues to default
to `issuedAt`.

This keeps Manager-persisted desired-state validity metadata aligned with the
Agent verifier, which already rejects signed desired states whose top-level
`notBefore` differs from `issuedAt`.

## Verification

- Expected-red focused Dockerized Manager store regression failed before
  implementation: a fenced desired state with mismatched top-level `notBefore`
  was accepted and persisted.
- Focused Dockerized Manager store regression passed after implementation:
  `go test ./internal/store -run '^(TestSeedNodeDesiredStateRejectsMismatchedFenceEnvelopeNotBefore|TestSeedNodeDesiredStateZoneDeliveryFencesAreAtomicMonotonicAndNodeBound|TestNormalizeNodeDesiredStateZoneDeliveryFenceRequestsRejectsUnsupportedWindow|TestValidateNodeDesiredStateZoneDeliveryFencesRejectsNonCanonicalTimes)$' -count=1 -v`.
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
  `services/manager-api/internal/store/node_seed.go`, and
  `services/manager-api/internal/store/node_postgres.go` changed.

## Limits

This is bounded Manager store/source-test evidence only. It does not prove
production Agent mTLS reconnect, external signing-key custody or rotation, CA
rollover, rollback-resistant multi-replica Agent state, production PowerDNS/VIP
or independent observer behavior, clean-target `HDNS-T0398`, external
acceptance, UAT, release, production acceptance, or GA readiness.
