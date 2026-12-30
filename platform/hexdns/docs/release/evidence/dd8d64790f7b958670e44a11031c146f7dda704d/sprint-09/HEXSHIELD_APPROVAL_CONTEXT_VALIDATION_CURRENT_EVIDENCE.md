# HexShield approval-context validation evidence

Date: 2026-07-25

Scope: bounded current-worktree evidence for HexShield application-record approval-context runtime validation.

Classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED for production; IMPLEMENTED_AND_RUNTIME_VERIFIED for the focused Manager API tests listed below.

## Change

- Optional `approvalContext.approvedAt` is now validated as RFC3339 before the request is bound into the idempotency hash and retained integration metadata.
- Optional `approvalContext.reason` now rejects surrounding whitespace and control characters before binding.
- Invalid optional approval-context metadata fails with `HEXSHIELD_APP_RECORD_METADATA_INVALID`, preserving the existing public error-code set.

## Verification

Commands executed:

```text
make fmt
docker run --rm -v "$PWD/services/manager-api:/app" -w /app golang:1.24.6 go test ./internal/api -run 'TestHexShieldApplicationRecordValidatesOptionalApprovalContextMetadata|TestHexShieldApplicationRecordRequestUsesCompleteRRSetChangeSet' -count=1
```

Observed result:

- `make fmt`: pass
- focused HexShield Manager API validation tests: pass

## Boundaries

This evidence does not claim production VIP observation, production Postgres/PowerDNS proof, independent UAT, clean-target frontend qualification, release readiness, or GA readiness.
