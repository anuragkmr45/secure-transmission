---
title: ACME DNS-01 status retryability evidence
status: current-worktree evidence
updated: 2026-07-25
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
---

# ACME DNS-01 Status Retryability

Current worktree tightens the bounded polling contract for
`GET /api/v1/integrations/acme-dns01/status/{intentId}`.

## Change

- `services/manager-api/internal/api/acme_dns01.go` now returns
  `retryable=true` only for non-terminal ACME DNS-01 intent states that can
  still advance by polling, Agent delivery, authoritative observation, or
  cleanup proof.
- Terminal success states `observed` and `cleaned` now return
  `retryable=false`, matching failure/expired/ambiguous terminal behavior.
- `services/manager-api/internal/api/acme_dns01_test.go` asserts retryability
  across the public managed-zone Agent publication lifecycle: requested,
  desired, queued, observation_pending, observed, cleanup_requested,
  cleanup_desired, cleanup_delivered, and cleaned.

## Verification

Executed in this worktree:

```bash
docker run --rm -v "$PWD":/work -w /work/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01ManagedZoneAgentPublicationJourneyThroughPublicAPIs' -count=1 -v
docker run --rm -v "$PWD":/work -w /work/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01' -count=1
make test-manager
```

## Remaining Gates

This is bounded Manager API truth-contract evidence only. It is not production
PowerDNS/PostgreSQL/dnsdist/VIP proof, independent production authoritative
observation, SecureCommKit/HexShield certificate lifecycle automation, UAT,
release, production, or GA readiness.
