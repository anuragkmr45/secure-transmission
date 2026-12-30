# HexShield application-record timestamps evidence

Date: 2026-07-25

Scope: bounded current-worktree evidence for HexShield application-record result timestamps.

Classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED for production; IMPLEMENTED_AND_RUNTIME_VERIFIED for the focused Manager API tests and static contract package checks listed below.

## Change

- HexShield application-record result responses now include `updatedAt`.
- Because zone change sets are append-only, `updatedAt` is set to the same immutable timestamp as `createdAt` for the change-set result rather than implying later Agent or observer mutation.
- The HexShield v1 JSON schema and packaged OpenAPI now require `updatedAt` on `HexShieldApplicationRecordResult`.
- Application-record fixtures and integration-candidate hashes were refreshed.
- The contract checker now fails closed if schema/OpenAPI omit `updatedAt` from application-record result required fields.

## Verification

Commands executed:

```text
make fmt
docker run --rm -v "$PWD/services/manager-api:/app" -w /app golang:1.24.6 go test ./internal/api -run 'TestHexShield' -count=1
python3 scripts/quality/check_hexshield_contract_candidate.py
```

Observed result:

- `make fmt`: pass
- focused HexShield Manager API tests: pass
- HexShield integration candidate checker: pass

## Boundaries

This evidence does not claim production VIP observation, production Postgres/PowerDNS proof, independent UAT, clean-target frontend qualification, release readiness, or GA readiness.
