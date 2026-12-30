---
title: Zone writer authority marker default evidence
status: current-worktree evidence
updated: 2026-07-25
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
---

# Zone Writer Authority Marker Default

Current worktree hardens the node-local PowerDNS writer configuration so
`HEXDNS_ZONE_WRITER_POWERDNS_AUTHORITY_MARKER` defaults to enabled when unset.
Operators must now explicitly set the variable to `false` to disable backend
authority-marker enforcement.

## Change

- `services/agent/cmd/hexdns-zone-writer/main.go` treats unset
  `HEXDNS_ZONE_WRITER_POWERDNS_AUTHORITY_MARKER` as enabled while preserving
  exact lowercase `true`/`false` parsing.
- `services/agent/cmd/hexdns-zone-writer/main_test.go` verifies the enabled
  default, explicit disable behavior, malformed marker override rejection, and
  the existing same-serial empty-fence runtime rejection with authority-marker
  enforcement.

## Verification

Executed in this worktree:

```bash
docker run --rm -v "$PWD":/work -w /work/services/agent golang:1.22-alpine go test ./cmd/hexdns-zone-writer -run 'TestLoadConfig(EnablesAuthorityMarkerByDefault|RejectsMalformedLabOverrideBooleans|RequiresSecurePowerDNSByDefault)|TestZoneWriterRuntimeRejectsEmptyFenceSameSerialWithAuthorityMarkerBeforeMutation' -count=1 -v
docker run --rm -v "$PWD":/work -w /work/services/agent golang:1.22-alpine go test ./internal/writer -run 'TestDurableFenceStore.*AuthorityMarker|TestPowerDNSBackend.*AuthorityMarker' -count=1 -v
make test-agent
```

## Remaining Gates

This is bounded Agent writer configuration and unit/runtime test evidence only.
It does not prove PowerDNS-native renewable compare-and-swap writer enforcement,
split-brain-proof authority-token behavior, production PowerDNS metadata
compatibility, independent multi-host observation, production forward recovery,
UAT, release, production, or GA readiness.
