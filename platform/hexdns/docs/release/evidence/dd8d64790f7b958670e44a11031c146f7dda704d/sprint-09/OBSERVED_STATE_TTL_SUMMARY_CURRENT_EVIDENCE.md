---
title: Current observed-state TTL summary evidence
status: current-source implementation evidence
source_sha: ed9a42a0354017d3d403e8c4f682407275bbaadd
scope: Manager observed-state artifact TTL summary validation
owner_role: DNS Engineer
last_reviewed_sha: ed9a42a0354017d3d403e8c4f682407275bbaadd
last_reviewed_date: 2026-07-31
related_requirements: GA-DNS-004;NFR-MAT-005
related_adrs: ADR-0028
---

# Current Observed-State TTL Summary Evidence

## Result

Current source makes the Manager observed-state recording endpoint fail closed
before persistence when an artifact's top-level `observedTTL` summary does not
match the retained successful observations exactly.

The validator now derives the allowed TTL summary from successful observation
sources, rejects duplicate successful observation sources, rejects missing or
extra top-level TTL map entries, and rejects any per-source TTL mismatch. Failed
observations remain separate and do not create successful TTL summary entries.

## Material Paths

- `services/manager-api/internal/api/topology.go`
  SHA-256 `be2584065b6a9583e8cda98b9380e3f8cf441976ceb013c3d645fb2bfdeb921d`
- `services/manager-api/internal/api/topology_test.go`
  SHA-256 `6c0ec3cc8d502f88d1b169673c6d96bd3f0ae8818541d1984725a4f9a7558878`

Re-reviewed at source `ed9a42a0354017d3d403e8c4f682407275bbaadd`
after observed-state RRset digest backing validation changed the same topology
handler and test files without weakening TTL summary validation.

## Verification

Expected-red focused Dockerized regression failed before implementation because
the endpoint accepted and persisted an artifact with `observedTTL.hidden-primary`
set to `120` while the retained `hidden-primary` observation reported TTL `300`:

```text
docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run TestTopologyObservedStateRejectsContradictoryObservedTTLSummary -count=1
```

Focused and adjacent Dockerized checks passed after the fix:

```text
docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestTopologyObservedStateRejectsContradictoryObservedTTLSummary|TestTopologyObservedStateRejectsContradictoryObservationIdentity|TestTopologyObservedStateRejectsNonObservedPayloads|TestTopologyObservedStatePersistsIndependentArtifact|TestObservedStateWorkerRecordsArtifactFromDNSProbe|TestObservedStateWorkerMarksFailedTargetIncomplete|TestObservedStateWorkerRecordsEmptyRRSetAbsence' -count=1
```

Subsystem and source gates passed:

```text
make test-manager
make fmt-check
git diff --check
make secret-scan
make contract-check-strict
```

## Scope Limits

This is bounded HDNS-CODEX-M2 Manager observed-state API source-test evidence
only. It does not prove production observer infrastructure, production DNS/VIP
convergence, production PostgreSQL/PowerDNS behavior, clean-target
`HDNS-T0398`, independent UAT, release, or GA readiness.
