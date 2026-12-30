---
title: HexShield DNS-01 retryable required contract evidence
status: current-worktree evidence
updated: 2026-07-25
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
---

# HexShield DNS-01 Retryable Required Contract

Current worktree tightens the HexShield v1 DNS-01 result contract so the
`retryable` flag is required, not optional, on DNS-01 record and status
results.

## Change

- `contracts/hexdns-hexshield/v1/schemas/dns01-results.schema.json` now
  requires `retryable` on `recordResult` and `intentStatus`; `checkResult`
  already required it.
- `contracts/hexdns-hexshield/v1/openapi.yaml` now requires `retryable` on
  `DNS01RecordResult` and `DNS01IntentStatus`; `DNS01CheckResult` already
  required it.
- `check_hexshield_contract_candidate.py` now fails closed if the DNS-01
  result schema or packaged OpenAPI stops requiring `retryable` on record,
  status, or propagation-check results.
- `HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` package and schema hashes were
  refreshed.

## Verification

Executed in this worktree:

```bash
python3 scripts/quality/check_hexshield_contract_candidate.py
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
