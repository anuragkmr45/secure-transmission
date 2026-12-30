---
title: HexShield failure-code enum contract evidence
status: current-worktree evidence
updated: 2026-07-25
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
---

# HexShield Failure-Code Enum Contract

Current worktree after commit `850b9b67` constrains the HexShield v1 packaged
result schemas and OpenAPI failure-code fields to the published error-code
partitions, and extends the candidate checker to fail closed on schema/OpenAPI
enum or `failureCode` reference drift.

## Change

- `contracts/hexdns-hexshield/v1/schemas/dns01-results.schema.json` now defines
  a DNS-01 `failureCode` enum matching the package `ACME_DNS01_*` codes.
- `contracts/hexdns-hexshield/v1/schemas/hexshield-application-record-result.schema.json`
  now defines a HexShield application-record `failureCode` enum matching the
  package `HEXSHIELD_APP_RECORD_*` codes.
- `contracts/hexdns-hexshield/v1/openapi.yaml` now exposes named
  `DNS01FailureCode` and `HexShieldApplicationRecordFailureCode` schemas and
  references them from result `failureCode` fields.
- `scripts/quality/check_hexshield_contract_candidate.py` now fails closed when
  the result-schema enums or OpenAPI `DNS01FailureCode` /
  `HexShieldApplicationRecordFailureCode` component enums drift from
  `error-codes.json`, or when result `failureCode` fields stop referencing
  those enums.
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` has the
  refreshed OpenAPI and schema hashes.

## Verification

Executed in this worktree:

```bash
python3 scripts/quality/check_hexshield_contract_candidate.py
python3 -m py_compile scripts/quality/check_hexshield_contract_candidate.py
python3 -m json.tool contracts/hexdns-hexshield/v1/schemas/dns01-results.schema.json
python3 -m json.tool contracts/hexdns-hexshield/v1/schemas/hexshield-application-record-result.schema.json
python3 -m json.tool evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json
make contract-check-strict
make fmt-check
make docs-check
make tracker-check
make secret-scan
git diff --check
```

## Remaining Gates

This is contract-package and static validation evidence only. It does not prove
new production PowerDNS publication, authoritative VIP convergence,
independent production observation, clean-target frontend qualification,
SecureCommKit/HexShield acceptance, UAT, release, production, or GA readiness.
`HDNS-B0018` remains In Progress.
