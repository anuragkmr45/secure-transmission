---
title: Current observed-state artifact identity evidence
status: current-source implementation evidence
source_sha: ed9a42a0354017d3d403e8c4f682407275bbaadd
scope: Manager observed-state artifact recording validation
owner_role: DNS Engineer
last_reviewed_sha: ed9a42a0354017d3d403e8c4f682407275bbaadd
last_reviewed_date: 2026-07-31
related_requirements: GA-DNS-004;NFR-MAT-005
related_adrs: ADR-0028
---

# Current Observed-State Artifact Identity Evidence

## Result

Current source makes the Manager observed-state recording endpoint fail closed
before persistence when an artifact uses non-canonical top-level DNS identity or
when any successful or failed observation describes a different zone, FQDN, or
record type from the artifact summary.

The worker path now emits the same canonical artifact identity as the public
recording endpoint expects: zone names and FQDNs are lower-case absolute DNS
names, record types are uppercase, and fallback store zone names are normalized
before probe artifacts are recorded.

## Material Paths

- `services/manager-api/internal/api/topology.go`
  SHA-256 `be2584065b6a9583e8cda98b9380e3f8cf441976ceb013c3d645fb2bfdeb921d`
- `services/manager-api/internal/api/topology_test.go`
  SHA-256 `6c0ec3cc8d502f88d1b169673c6d96bd3f0ae8818541d1984725a4f9a7558878`
- `services/manager-api/internal/api/observed_state_worker.go`
  SHA-256 `580e5df19eef7f30f952f6a9483eacf3973b50a8dcfcf51d401033950e2a1190`

Re-reviewed at source `ed9a42a0354017d3d403e8c4f682407275bbaadd`
after observed-state TTL summary and RRset digest backing validation changed
the same topology handler and test files without weakening artifact identity
validation.

## Verification

Expected-red focused Dockerized regression failed before implementation because
the endpoint accepted and persisted an artifact whose top-level summary named
`repo.corp.internal.` while one embedded observation named
`other.corp.internal.`:

```text
docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run TestTopologyObservedStateRejectsContradictoryObservationIdentity -count=1
```

Focused and adjacent Dockerized checks passed after the endpoint and worker
normalization fix:

```text
docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestTopologyObservedStateRejectsContradictoryObservationIdentity|TestTopologyObservedStateRejectsNonObservedPayloads|TestTopologyObservedStatePersistsIndependentArtifact|TestTopologyObserverPermissionAllowsScopedAPIToken|TestObservedStateWorkerRecordsArtifactFromDNSProbe|TestObservedStateWorkerMarksFailedTargetIncomplete|TestObservedStateWorkerRecordsEmptyRRSetAbsence|TestObservedStateWorkerRejectsUnsafeConfig' -count=1
```

Post-cleanup focused compile/regression check passed:

```text
docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestTopologyObservedStateRejectsContradictoryObservationIdentity|TestObservedStateWorkerRecordsArtifactFromDNSProbe|TestObservedStateWorkerMarksFailedTargetIncomplete|TestObservedStateWorkerRecordsEmptyRRSetAbsence' -count=1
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

This is bounded HDNS-CODEX-M2 Manager observed-state API and worker
source-test evidence only. It does not prove production observer
infrastructure, production DNS/VIP convergence, production PostgreSQL/PowerDNS
behavior, clean-target `HDNS-T0398`, independent UAT, release, or GA readiness.
