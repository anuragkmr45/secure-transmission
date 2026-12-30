# ACME DNS-01 Lifecycle Proof Chain Store Evidence

Generated: 2026-07-27T16:40:30+05:30

Source commit: 2151d159ce678acfb4c72635acddedcd11dfe70c

Classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

## Scope

This evidence covers bounded Manager store hardening for ACME DNS-01 durable intent lifecycle transitions. Seed and PostgreSQL stores now require retained proof-chain fields before lifecycle advancement:

- `observed`: positive desired generation, valid delivery identity, Agent acknowledgement, and observation-pending timestamp.
- `cleanup_requested` and stale cleanup replay: retained present-observation proof.
- `cleaned` and cleaned replay: retained present-observation proof plus cleanup request, positive cleanup generation, and cleanup-delivered timestamp.

This prevents corrupted retained rows from converting labels or lone timestamps into Agent publication, authoritative observation, or cleanup absence proof.

## Verification

Expected-red before the fix:

```text
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run TestACMEDNS01ChallengeIntentLifecycleRequiresRetainedAgentPublicationProof -count=1 -v
```

Result: failed before the production-code change because corrupt retained rows advanced to `observed`, `cleanup_requested`, and `cleaned`.

Passing after the fix:

```text
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run TestACMEDNS01ChallengeIntentLifecycleRequiresRetainedAgentPublicationProof -count=1 -v
make test-manager
make fmt-check
make tracker-check
make secret-scan
git diff --check
```

Results: passed. `make docs-check` and `make contract-check-strict` were expected to fail before this evidence sync because reviewed material hashes and the HexShield candidate source pin still referenced the prior source. The candidate is now repinned to 2151d159ce678acfb4c72635acddedcd11dfe70c with `generated_at` retained as 2026-07-27T09:16:14Z.

HexShield integration-candidate artifact after repin:

```text
evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json
sha256: 738a98609a562bd980234153ef10310c31d1b848185df047f279c107f1cdf8e9
```

## Limits

This is bounded Manager source/test/contract evidence. It does not prove production DNS/VIP serving, independent authoritative observation, clean-target T0398, external HexShield acceptance, UAT, release, or GA.

HDNS-B0018 remains In Progress.
