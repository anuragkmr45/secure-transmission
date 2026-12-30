---
title: ACME DNS-01 cleanup-stale retryable evidence
status: current-worktree evidence
updated: 2026-07-25
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
---

# ACME DNS-01 Cleanup-Stale Retryable

Current worktree adds explicit `retryable` truth to ACME DNS-01 cleanup-stale
responses and the HexShield v1 cleanup-stale contract.

## Change

- `POST /api/v1/integrations/acme-dns01/cleanup-stale` now returns
  `retryable=true` only for `202 providerStatus=cleanup_intent_recorded`, where
  durable Agent cleanup intents can still advance through Agent cleanup delivery
  and cleanup observation.
- Direct Manager cleanup-stale success and `no_stale_intents` no-op responses
  return `retryable=false`.
- Manager OpenAPI now requires and documents `retryable` on
  `ACMEDNS01CleanupStaleResult`.
- HexShield v1 `cleanupStaleResult` JSON schema, packaged OpenAPI, and
  cleanup-stale response fixture now require/carry `retryable`.
- `check_hexshield_contract_candidate.py` now fails closed if cleanup-stale
  result required fields omit `retryable` or if the cleanup-stale fixture stops
  representing `cleanup_intent_recorded` as retryable pending Agent cleanup.

## Verification

Executed in this worktree:

```bash
docker run --rm -v "$PWD":/work -w /work/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01CleanupStale(RecordsDurableIntentsWhenAgentPublicationPrerequisitesAreConfigured|RemovesOnlyStaleAutomationOwnedChallenges|NoopReportsStoreOnlyEvidence)' -count=1 -v
docker run --rm -v "$PWD":/work -w /work/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01CleanupStale' -count=1
python3 scripts/quality/check_hexshield_contract_candidate.py
make test-manager
make docs-check
make tracker-check
make contract-check-strict
make fmt-check
make secret-scan
git diff --check
```

## Remaining Gates

This is bounded Manager API and HexShield package contract evidence only. It is
not production PowerDNS/PostgreSQL/dnsdist/VIP proof, independent production
authoritative observation, SecureCommKit/HexShield certificate lifecycle
automation, UAT, release, production, or GA readiness.
