# Manager Zone-Delivery Fence Window Bound Guard

- Source commit: `6eb673701d5521b3852d49798ca27e29aed3f08f`
- Related tasks: `HDNS-B0013`, `HDNS-S005`
- Classification: `IMPLEMENTED_NOT_RUNTIME_VERIFIED`

## Change

Manager zone-delivery fence allocation and desired-state storage validation now
reject fence validity windows longer than 24 hours. This matches the
Agent-supported zone-fence window bound and prevents Manager from issuing a
desired state that the Agent delivery inbox must reject as an invalid fence.

## Verification

- Expected-red focused Dockerized Manager store regression failed before
  implementation: `normalizeNodeDesiredStateZoneDeliveryFenceRequests` accepted
  a 24-hour-plus-1-nanosecond fence window.
- Focused Dockerized Manager store regression passed after implementation:
  `go test ./internal/store -run '^(TestNormalizeNodeDesiredStateZoneDeliveryFenceRequestsRejectsUnsupportedWindow|TestNormalizeNodeDesiredStateZoneDeliveryFenceRequestsRejectsDuplicateZoneNames|TestValidateNodeDesiredStateZoneDeliveryFencesRejectsNonCanonicalTimes|TestSeedNodeDesiredStateZoneDeliveryFencesAreAtomicMonotonicAndNodeBound)$' -count=1 -v`.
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

## Limits

This is bounded Manager store/source-test evidence only. It does not prove
production Agent mTLS reconnect, external signing-key custody or rotation, CA
rollover, rollback-resistant multi-replica Agent state, production PowerDNS/VIP
or independent observer behavior, clean-target `HDNS-T0398`, external
acceptance, UAT, release, production acceptance, or GA readiness.
