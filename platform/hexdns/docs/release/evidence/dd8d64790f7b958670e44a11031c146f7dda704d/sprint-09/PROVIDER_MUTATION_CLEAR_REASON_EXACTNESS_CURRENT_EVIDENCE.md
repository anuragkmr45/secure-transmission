# Provider Mutation Clear Reason Exactness Current Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0011, HDNS-S005

Source commit: `e21c9d0f17895e540ec8390e109d2956116c3ffb`

Reviewed source hashes:

- `services/manager-api/internal/store/zone_provider_mutation.go`
  SHA-256 `412b053024b47b0f2e00a32f28ff3597b784918c3079186e79da245677713f46`
- `services/manager-api/internal/store/zone_provider_mutation_test.go`
  SHA-256 `c7619081ce6aa3d43e21274b3c08166e66a1310ba3332d4d51812fd98e5ae930`
- `services/manager-api/internal/store/zone_provider_mutation_postgres_integration_test.go`
  SHA-256 `97336aad1a99f5f8c88aee8f8e7417d3284a383bb216dc288cb0398fa1a8871f`

## Summary

Provider mutation operator-clear reasons are now exact evidence at the shared
store boundary. The store no longer silently trims
`ZoneProviderMutationClear.Reason` before validation. Seed and Postgres store
paths reject padded clear reasons before changing an ambiguous provider mutation
attempt to failed/operator-cleared or releasing the mutation fence.

This prevents semantic aliasing of operator reconciliation evidence and
idempotency decisions. The API path already validated request payloads before
store calls; this slice hardens the direct store boundary used by seed and
Postgres implementations.

## Expected-Red Proof

Before implementation, the Dockerized seed-store focused regression failed
because a padded operator-clear reason was accepted and returned success:

```text
zone_provider_mutation_test.go:1321: padded clear reason error=<nil>, want conflict
```

## Verification

The following commands passed after the source change:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run TestSeedZoneProviderMutationClearMarksAmbiguousFailedAndReleasesFence -count=1 -v
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run 'Test(SeedZoneProviderMutationClearMarksAmbiguousFailedAndReleasesFence|SeedZoneProviderMutationReconciliationIsVerifiedIdempotentAndAudited|ZoneProviderMutationReconciliationValidationFailsClosed)' -count=1 -v
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestProviderMutation(ReconciliationRequiresAuthorizationExactInputAndFreshReadback|ClearMarksAmbiguousFailedWithoutProviderReadback|ReconciliationRejectsUnsupportedQueryBeforeBodyDecode|ReconciliationRejectsMachinePrincipalBeforeAttemptMutation)' -count=1 -v
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run TestPostgresZoneProviderMutationFenceContract -count=1 -v
make test-manager
make fmt-check
make secret-scan
git diff --check
python3 scripts/quality/validate_tracker.py
python3 scripts/quality/update_active_execution_index.py --validate-only
make contract-check-strict
python3 scripts/quality/check_hexshield_contract_candidate.py
```

The Postgres integration command compiled the integration regression and skipped
runtime execution because `HEXDNS_POSTGRES_INTEGRATION_URL` was unset.

## Cleanup

Generated `__pycache__` directories were removed. The Docker cleanup audit found
no project-scoped HexDNS, HexShield or lab containers or volumes. Only shared or
default Docker networks were present.

## Remaining Gates

HDNS-B0011 remains In Progress. Still open: PowerDNS-native renewable CAS lease
semantics, split-brain-proof authority-token proof across hosts, production
PowerDNS/PostgreSQL compatibility, production VIP and independent observer
evidence, clean-target HDNS-T0398, independent UAT, release and GA.

HDNS-S005 remains In Progress for external HexShield acceptance, clean-target
evidence, UAT, release and GA.
