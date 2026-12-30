---
title: Zone writer backend marker requirement evidence
status: current-worktree evidence
updated: 2026-07-25
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
---

# Zone Writer Backend Marker Requirement

Current source `3b2d0dcc41798c380994d7b6402c2a168a874ce8` tightens the
node-local writer fence so persisted local fence state is not trusted when the
backend authority marker has disappeared or drifted before mutation.

## Change

- `services/agent/internal/writer/fence_store.go` now derives the expected
  backend authority marker for committed and unresolved fence state before
  reading the backend marker.
- If the backend exposes marker reads and no marker is present for existing
  committed or unresolved fence state that can derive an expected marker, the
  writer rejects replay, unresolved recovery, or advance before backend
  mutation.
- Matching markers still allow idempotent committed replay, while mismatched
  markers continue to fail closed, including the read-only forward recovery
  candidate path.
- `DurableFenceStore` now passes the expected predecessor marker to backends
  that support an immediate compare hook after the candidate is persisted as
  pending and before replacement.
- `PowerDNSBackend` implements that hook by re-reading the current
  PowerDNS-backed authority marker and rejecting before PATCH when the marker
  is absent, newly present, or different from the expected predecessor marker.
- PowerDNS SOA comment fallback now accepts marker-prefixed comments only when
  PowerDNS reports the writer-owned `hexdns-zone-writer` comment account. A
  spoofed marker comment from any other account is treated as a gateway
  protocol violation and blocks the pre-PATCH compare before serving-state
  mutation.
- PowerDNS native metadata reads now require the response `kind` to be exactly
  `HEXDNS-WRITER-FENCE`; an otherwise valid marker in an untyped metadata body
  fails closed instead of being accepted as writer authority.

## Verification

Executed in this worktree:

```bash
docker run --rm -v "$PWD":/work -w /work/services/agent golang:1.22-alpine go test ./internal/writer -run 'TestDurableFenceStore(RejectsCommittedReplayWith(Mismatched|Missing)AuthorityMarker|AllowsCommittedReplayWithMatchingAuthorityMarker|RejectsUnresolvedRecoveryWith(Mismatched|Missing)AuthorityMarker|RejectsForwardRecoveryWithMismatchedAuthorityMarker|CommitsObservedForwardRecoveryWithoutMutation|Rejects(Mismatched|Missing)BackendAuthorityMarkerBeforeAdvance|RejectsEmptyFenceWhenBackendAuthorityMarkerExists)' -count=1 -v
docker run --rm -v "$PWD/services/agent:/app" -w /app golang:1.24.6 go test ./internal/writer -run 'TestDurableFenceStoreRejects(BackendAuthorityMarkerDriftBeforeReplace|MismatchedBackendAuthorityMarkerBeforeAdvance|MissingBackendAuthorityMarkerBeforeAdvance)|TestPowerDNSBackendComparesAuthorityMarkerBeforePatch|TestPowerDNSBackendWritesAuthorityMarkerCommentAndMetadataWhenEnabled' -count=1 -v
docker run --rm -v "$PWD/services/agent:/app" -w /app golang:1.24.6 go test ./internal/writer -run 'TestPowerDNSBackend(RejectsUntypedAuthorityMarkerMetadata|RejectsMismatchedAuthorityMarkerMetadata|TreatsMissingAuthorityMarkerMetadataAsAbsent|WritesAuthorityMarkerCommentAndMetadataWhenEnabled|FallsBackWhenAuthorityMarkerMetadataIsUnsupported|RequiresAuthorityMarkerMetadataWhenConfigured|RequiresAuthorityMarkerMetadataOnRead|RejectsSpoofedAuthorityMarkerCommentBeforePatch)' -count=1 -v
docker run --rm -v "$PWD/services/agent:/app" -w /app golang:1.24.6 go test ./internal/writer -count=1
make test-agent
```

## Remaining Gates

This is bounded same-daemon writer/fence behavior. It adds a pre-PATCH
PowerDNS-backed marker compare and rejects spoofed SOA comment markers that do
not carry the writer account. It also rejects untyped native metadata marker
responses, but it is not proof of a production
split-brain-proof authority token across hosts, a provider-side atomic CAS
primitive, production PowerDNS compatibility evidence, independent production
observation, production forward recovery, UAT, release, production, or GA
readiness.
