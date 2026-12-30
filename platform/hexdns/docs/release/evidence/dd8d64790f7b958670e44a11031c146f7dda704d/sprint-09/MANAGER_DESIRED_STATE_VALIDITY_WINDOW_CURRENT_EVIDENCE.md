# Manager Desired-State Validity Window Guard

- Source commit: `fd38832a8181a6a960e18ed10913edef021d6b12`
- Related tasks: `HDNS-B0013`, `HDNS-S005`
- Classification: `IMPLEMENTED_NOT_RUNTIME_VERIFIED`

## Change

Manager desired-state preparation now rejects validity envelopes whose
`expiresAt` does not follow `issuedAt`, or whose validity window exceeds the
configured Manager `DesiredStateMaxAge`.

This prevents the Manager from preparing, fencing, signing or storing desired
states that the Agent verifier would later reject as invalid because the
top-level validity window is equal, backward or longer than the configured
maximum age.

## Verification

- Expected-red focused Dockerized Manager API regression failed before
  implementation: `prepareDesiredStateForStorage` accepted same-instant,
  backward and over-max desired-state validity windows.
- Focused Dockerized Manager API envelope regressions passed after
  implementation:
  `go test ./internal/api -run '^(TestPrepareDesiredStateRejectsUnsupportedEnvelopeWindow|TestPrepareDesiredStateRejectsNonCanonicalEnvelopeTimes)$' -count=1 -v`.
- Full Dockerized Manager API package passed:
  `go test ./internal/api -count=1`.
- Full Dockerized Manager suite passed:
  `make test-manager`.
- Source gates passed before evidence sync:
  `make fmt-check`, `make tracker-check`, `make secret-scan`,
  `git diff --check`, active-index validation, and
  `make contract-check-strict`.
- `make docs-check` failed before evidence sync only because reviewed material
  hashes for `services/manager-api/internal/api/node.go` and
  `services/manager-api/internal/api/server_test.go` changed.
- Post-source-commit cleanup found no generated cache files and no
  project-scoped HexDNS Docker containers, volumes or networks.

## Limits

This is bounded Manager API source-test evidence only. It does not prove
production Agent mTLS reconnect, external signing-key custody or rotation, CA
rollover, rollback-resistant multi-replica Agent state, production PowerDNS/VIP
or independent observer behavior, clean-target `HDNS-T0398`, external
acceptance, UAT, release, production acceptance, or GA readiness.
