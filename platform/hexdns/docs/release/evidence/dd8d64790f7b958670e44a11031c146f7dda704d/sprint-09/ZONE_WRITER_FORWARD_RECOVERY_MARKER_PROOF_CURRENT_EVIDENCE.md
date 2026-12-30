# Zone Writer Forward Recovery Marker Proof

Scope: M4 B0011 Agent writer-fence hardening for read-only forward recovery
after an expired unresolved local writer fence.

This change makes marker-aware backends fail closed unless read-only forward
recovery observes the expected candidate authority marker before committing the
newer generation by observation. Backends without authority-marker support keep
the existing compatibility path.

## Behavior

- `DurableFenceStore.recoverForwardByObservation` now calls the required
  backend authority-marker verifier for the candidate forward-recovery fence.
- If a backend exposes authority-marker readback and reports no marker or a
  mismatched marker, recovery is rejected before backend `Read` and before any
  mutation.
- If the backend reports the expected candidate marker and the complete RRset
  readback matches with SOA serial advance, recovery remains a read-only
  idempotent result and persists the candidate fence as committed.

## Verification

- Expected-red before implementation:
  - `docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/writer -run TestDurableFenceStoreRejectsForwardRecoveryWithoutBackendAuthorityMarker -count=1`
  - Failed because marker-aware forward recovery returned `<nil>` instead of
    `ErrGatewayRejected`.
- After implementation:
  - `docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/writer -run 'TestDurableFenceStore(RejectsForwardRecoveryWithoutBackendAuthorityMarker|CommitsForwardRecoveryWithBackendAuthorityMarker)' -count=1`
  - `docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/writer -count=1`
  - `docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/workspace -w /workspace/services/agent golang:1.22-alpine go test ./cmd/hexdns-zone-writer -run TestZoneWriterRuntimeRecoversForwardByObservation -count=1`
  - `make test-agent`

## Remaining Gates

- This is bounded local Agent writer-fence source-test evidence only.
- PowerDNS-native renewable compare-and-swap lease semantics, split-brain-proof
  authority-token evidence across hosts, production PowerDNS/PostgreSQL
  compatibility, production VIP/independent observer evidence, clean-target
  `HDNS-T0398`, independent UAT, release, and GA remain open.
