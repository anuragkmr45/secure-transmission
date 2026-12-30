# HexShield authoritative verification audit reference evidence

Date: 2026-07-25

Scope: bounded current-worktree evidence for HexShield `GetAuthoritativeVerification` response audit references.

Classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED for production; IMPLEMENTED_AND_RUNTIME_VERIFIED for the focused Manager API tests and static contract package checks listed below.

## Change

- `GetAuthoritativeVerification` responses now include `auditEvidenceReference`.
- The packaged OpenAPI requires `auditEvidenceReference` on `HexShieldAuthoritativeVerification`.
- The authoritative-verification fixture carries the same `zone_change_set:<changeId>` audit handle as the related application-record result.
- The HexShield contract candidate checker fails closed if OpenAPI omits the field.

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
