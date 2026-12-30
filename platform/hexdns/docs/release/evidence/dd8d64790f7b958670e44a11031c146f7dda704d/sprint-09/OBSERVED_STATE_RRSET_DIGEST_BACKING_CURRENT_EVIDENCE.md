---
title: Current observed-state RRset digest backing evidence
status: current-source implementation evidence
source_sha: ed9a42a0354017d3d403e8c4f682407275bbaadd
scope: Manager observed-state artifact RRset digest validation
owner_role: DNS Engineer
last_reviewed_sha: ed9a42a0354017d3d403e8c4f682407275bbaadd
last_reviewed_date: 2026-07-31
related_requirements: GA-DNS-004;NFR-MAT-005
related_adrs: ADR-0028
---

# Current Observed-State RRset Digest Backing Evidence

## Result

Current source makes the Manager observed-state recording endpoint fail closed
before persistence when the artifact's top-level `rrsetDigest` is not present
in any retained successful observation.

The validator already requires syntactically valid lowercase SHA-256 digests;
this guard adds a summary-to-evidence binding so downstream summaries cannot
publish an observed RRset digest that no embedded source observation supports.

## Material Paths

- `services/manager-api/internal/api/topology.go`
  SHA-256 `be2584065b6a9583e8cda98b9380e3f8cf441976ceb013c3d645fb2bfdeb921d`
- `services/manager-api/internal/api/topology_test.go`
  SHA-256 `6c0ec3cc8d502f88d1b169673c6d96bd3f0ae8818541d1984725a4f9a7558878`

## Verification

Expected-red focused Dockerized regression failed before implementation because
the endpoint accepted and persisted an artifact whose top-level `rrsetDigest`
was `cccc...` while every retained successful observation carried `aaaa...`:

```text
docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run TestTopologyObservedStateRejectsUnbackedRRSetDigestSummary -count=1
```

Focused and adjacent Dockerized checks passed after the fix:

```text
docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestTopologyObservedStateRejectsUnbackedRRSetDigestSummary|TestTopologyObservedStateRejectsContradictoryObservedTTLSummary|TestTopologyObservedStateRejectsContradictoryObservationIdentity|TestTopologyObservedStateRejectsNonObservedPayloads|TestTopologyObservedStatePersistsIndependentArtifact|TestObservedStateWorkerRecordsArtifactFromDNSProbe|TestObservedStateWorkerMarksFailedTargetIncomplete|TestObservedStateWorkerRecordsEmptyRRSetAbsence' -count=1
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
