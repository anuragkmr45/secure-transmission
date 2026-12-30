# Manager Desired-State Storage Envelope Guard

- Source commit: `ba7549e1c52ee4e066414d6ad11236a99366f7f0`
- Related tasks: `HDNS-B0013`, `HDNS-S005`
- Classification: `IMPLEMENTED_NOT_RUNTIME_VERIFIED`

## Change

Manager desired-state storage now rejects supplied `issuedAt`/`expiresAt`
envelopes whose expiry does not follow issue time, or whose validity window is
longer than the Manager/Agent 24-hour envelope ceiling.

This closes the direct store-write bypass left after API preparation hardening:
SeedStore and PostgresStore now reject unsupported validity windows before
normalization, persistence, immutable delivery recording or audit writes.

## Verification

- Expected-red focused Dockerized Manager store regression failed before
  implementation: direct `SetNodeDesiredState` accepted same-instant, backward
  and over-24-hour desired-state validity windows.
- Focused Dockerized Manager store regressions passed after implementation:
  `go test ./internal/store -run '^(TestSeedNodeDesiredStateRejectsUnsupportedEnvelopeWindow|TestSeedNodeDesiredStateRejectsMismatchedFenceEnvelopeNotBefore|TestNormalizeNodeDesiredStateZoneDeliveryFenceRequestsRejectsUnsupportedWindow|TestValidateNodeDesiredStateZoneDeliveryFencesRejectsNonCanonicalTimes)$' -count=1 -v`.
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
