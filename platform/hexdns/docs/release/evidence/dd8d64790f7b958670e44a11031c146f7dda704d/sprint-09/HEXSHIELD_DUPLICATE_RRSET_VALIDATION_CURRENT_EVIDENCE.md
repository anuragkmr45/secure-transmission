# HexShield duplicate RRset validation evidence

Date: 2026-07-25

Scope: bounded current-worktree evidence for HexShield application-record duplicate-value validation.

Classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED for production; IMPLEMENTED_AND_RUNTIME_VERIFIED for the focused Manager API tests listed below.

## Change

- HexShield application-record `values` now reject duplicate logical RDATA before the request is bound into the zone change-set path.
- `approvedGatewayVIPs` now rejects duplicate logical RDATA before comparing the approved gateway/VIP complete RRset to the requested values.
- This aligns runtime behavior with the HexShield request schema and OpenAPI `uniqueItems: true` contract for both arrays.

## Verification

Commands executed:

```text
make fmt
docker run --rm -v "$PWD/services/manager-api:/app" -w /app golang:1.24.6 go test ./internal/api -run 'TestHexShieldApplicationRecordRejectsForbiddenAndUnapprovedValues|TestHexShieldApplicationRecordRequestUsesCompleteRRSetChangeSet' -count=1
```

Observed result:

- `make fmt`: pass
- focused HexShield Manager API duplicate-value tests: pass

## Boundaries

This evidence does not claim production VIP observation, production Postgres/PowerDNS proof, independent UAT, clean-target frontend qualification, release readiness, or GA readiness.
