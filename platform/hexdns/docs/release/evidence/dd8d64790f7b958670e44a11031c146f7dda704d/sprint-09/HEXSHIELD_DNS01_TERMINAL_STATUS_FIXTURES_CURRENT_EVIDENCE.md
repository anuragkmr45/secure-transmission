---
title: HexShield DNS-01 terminal status fixtures evidence
status: current-worktree evidence
updated: 2026-07-25
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
---

# HexShield DNS-01 Terminal Status Fixtures

Current worktree extends the HexShield integration-candidate package so
`GetDNS01Status` fixture coverage includes terminal success states with
`retryable=false`.

## Change

- Added `dns01-status-response-observed.json` with
  `providerStatus=authoritative_observed`, `agentStatus=observed`, and
  `retryable=false`.
- Added `dns01-status-response-cleaned.json` with
  `providerStatus=cleanup_observed`, `agentStatus=cleaned`, and
  `retryable=false`.
- Updated `check_hexshield_contract_candidate.py` so both terminal status
  fixtures are required schema-covered DNS-01 `intentStatus` examples.
- The checker now also asserts the status fixture semantics directly:
  pending Agent publication must be `retryable=true`; terminal `observed` and
  terminal `cleaned` must be `retryable=false`; all DNS-01 status fixtures must
  prove `rawTXTValueReturned=false`.
- Refreshed `HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` fixture and package
  hashes.

## Verification

Executed in this worktree:

```bash
make contract-check-strict
make docs-check
make tracker-check
git diff --check
```

## Remaining Gates

This is bounded HexShield contract package evidence only. It is not production
PowerDNS/PostgreSQL/dnsdist/VIP proof, independent production authoritative
observation, SecureCommKit/HexShield certificate lifecycle automation, UAT,
release, production, or GA readiness.
