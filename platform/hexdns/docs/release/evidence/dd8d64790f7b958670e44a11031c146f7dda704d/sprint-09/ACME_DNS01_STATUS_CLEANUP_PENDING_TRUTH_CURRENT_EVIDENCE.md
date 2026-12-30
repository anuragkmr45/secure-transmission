---
title: ACME DNS-01 status cleanup pending truth evidence
status: current-source evidence
updated: 2026-07-26
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
---

# ACME DNS-01 Status Cleanup Pending Truth

Current source `ecc2ba37a74fb76ecd4bf3d1dd16f92672ece14d` separates
present-TXT authoritative observation polling from cleanup absence polling in
the Manager ACME DNS-01 status response.

The status response now keeps these fields distinct:

- `authoritativeObservationPending`: true only while a delivered present intent
  is waiting for challenge TXT authoritative observation.
- `cleanupObservationPending`: true only while Agent-delivered cleanup is
  waiting for authoritative absence proof.
- `authoritativeObserved`: retained challenge TXT present-observation proof.
- `cleanupObserved`: retained cleanup absence proof.

This prevents a `cleanup_delivered` lifecycle state from looking like pending
present-TXT DNS-01 propagation. SecureCommKit/cert-manager documentation now
directs clients to poll `cleanupObservationPending` during cleanup absence
verification and to keep `authoritativeObservationPending` out of cleanup proof.

The Manager OpenAPI contract requires `cleanupObservationPending` on
`ACMEDNS01StatusResult`, and the validator suite fails closed if the Manager
status schema drops the documented separation.

## Verification

Executed against the current source and evidence-sync worktree:

```bash
make test-manager
PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py DocumentAndContractNegativeTests.test_manager_acme_dns01_openapi_contracts_pin_status_vocabularies -v
make fmt-check
make docs-check
make contract-check-strict
make tracker-check
make secret-scan
PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/update_active_execution_index.py --validate-only
git diff --check
```

`make docs-check` initially failed before reviewed material hashes were synced.
`make contract-check-strict` initially failed before the HexShield integration
candidate manifest was repinned to source commit
`ecc2ba37a74fb76ecd4bf3d1dd16f92672ece14d`. Both gates pass after the sync.

## Remaining Gates

This is bounded Manager API, Manager OpenAPI, documentation, and static
validator evidence. It does not prove production PowerDNS/PostgreSQL/dnsdist/VIP
behavior, production independent authoritative observation, clean-target
`HDNS-T0398`, external SecureCommKit/cert-manager or HexShield acceptance, UAT,
release, production, or GA readiness.
