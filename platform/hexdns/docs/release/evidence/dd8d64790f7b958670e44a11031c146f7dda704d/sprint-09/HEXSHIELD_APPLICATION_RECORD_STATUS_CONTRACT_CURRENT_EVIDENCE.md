# HexShield application-record status contract evidence

Date: 2026-07-25

Scope: bounded current-worktree evidence for HexShield application-record response status truthfulness and package fixture alignment.

Classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED for production; IMPLEMENTED_AND_RUNTIME_VERIFIED for the focused Manager API tests and static contract package checks listed below.

## Change

- Accepted application-record responses now return `appliedStatus=not_applied` while keeping `agentStatus=pending_agent_delivery` and `authoritativeVerification=not_observed`.
- Observed application-record fixtures no longer claim Agent delivery from independent observer evidence alone; they use `agentStatus=agent_state_not_proven_by_observer` and `appliedStatus=independently_observed`.
- Application-record fixtures use the runtime `zone_change_set:<changeId>` audit evidence reference namespace.
- The HexShield contract candidate checker now enforces application-record required return fields in schema/OpenAPI and validates application-record fixture status/audit semantics.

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
