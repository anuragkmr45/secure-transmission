---
title: Zone writer PowerDNS metadata requirement evidence
status: current-worktree evidence
updated: 2026-07-26
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
---

# Zone Writer PowerDNS Metadata Requirement

Current source `bf3e8751e67c557149d9f9e0edc0f87b96f5d7f3` adds and tightens
an explicit production gate for the node-local PowerDNS writer authority
marker. The writer can require the PowerDNS `HEXDNS-WRITER-FENCE` zone metadata
marker instead of silently accepting the portable apex SOA comment fallback,
and required metadata can no longer be configured while the authority marker is
disabled.

## Change

- `services/agent/internal/writer/powerdns_backend.go` adds
  `RequireAuthorityMetadata`. When set, unsupported or missing PowerDNS
  metadata support fails `ReadAuthorityMarker`, and a post-apply metadata write
  failure is returned instead of being treated as a supported fallback.
  `NewPowerDNSBackend` now rejects `RequireAuthorityMetadata=true` unless
  `AuthorityMarker=true`, so callers cannot construct a backend that claims to
  require metadata while bypassing marker reads and writes.
- `services/agent/cmd/hexdns-zone-writer/main.go` wires
  `HEXDNS_ZONE_WRITER_REQUIRE_POWERDNS_AUTHORITY_METADATA` with exact lowercase
  `true`/`false` parsing and rejects it unless
  `HEXDNS_ZONE_WRITER_POWERDNS_AUTHORITY_MARKER=true`.
- `deploy/onprem/docker-compose.vm3-dns-data-plane.yml` enables the requirement
  by default for the production VM3 zone-writer profile.
- `deploy/onprem/README.md` and `deploy/onprem/.env.example` document the
  production requirement and the fail-closed behavior.

## Reviewed Hashes

- `services/agent/cmd/hexdns-zone-writer/main.go`:
  `205e85958a755f5f47f854160ce19d7df2ad026c7dbf2b7fb37b4dd436c776f6`
- `services/agent/cmd/hexdns-zone-writer/main_test.go`:
  `46203bf201205da5bfc27c4b180bb9f78de7df77b3a07efd38c390fe7d6a4840`
- `services/agent/internal/writer/powerdns_backend.go`:
  `057d4a30c3a0f60c6e106d5cb4e4992cdc0b112390cf90a5c8d90c643db28325`
- `services/agent/internal/writer/contract_test.go`:
  `a607ab3c407dd83218f894377e5b4e5b18e6f67a5e0eb24040d164f228a17dab`

## Verification

Executed in this worktree:

```bash
docker run --rm -v /Users/anuragkumar/Desktop/hexdns/services/agent:/workspace -w /workspace golang:1.22-alpine go test ./internal/writer ./cmd/hexdns-zone-writer -run 'TestPowerDNSBackend(RejectsRequiredAuthorityMetadataWithoutMarker|RequiresAuthorityMarkerMetadataWhenConfigured|RequiresAuthorityMarkerMetadataOnRead|FallsBackWhenAuthorityMarkerMetadataIsUnsupported)|TestLoadConfigEnablesAuthorityMarkerByDefault' -count=1 -v
make fmt-check
make test-agent
make contract-check-strict
make docs-check
make tracker-check
make secret-scan
python3 scripts/quality/update_active_execution_index.py
git diff --check
```

## Remaining Gates

This is bounded writer configuration, backend behavior, and on-prem Compose
evidence. It is not a PowerDNS-native renewable compare-and-swap lease,
split-brain-proof authority-token proof across hosts, production PowerDNS
metadata compatibility evidence, independent production observation, production
forward recovery, UAT, release, production, or GA readiness.
