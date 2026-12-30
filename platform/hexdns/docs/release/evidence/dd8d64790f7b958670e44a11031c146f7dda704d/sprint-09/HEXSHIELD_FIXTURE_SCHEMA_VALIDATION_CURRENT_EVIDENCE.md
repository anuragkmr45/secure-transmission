---
title: HexShield fixture schema validation evidence
status: current-worktree evidence
updated: 2026-07-25
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
---

# HexShield Fixture Schema Validation

Current worktree after commit `2214eaea` extends the HexShield
integration-candidate checker so schema-covered fixtures must validate against
the candidate-pinned JSON schemas.

## Change

- `scripts/quality/check_hexshield_contract_candidate.py` now includes a
  dependency-free validator for the JSON Schema subset used by the package.
- The checker validates the HexShield application-record request and result
  fixtures against `hexshield-application-record-request.schema.json` and
  `hexshield-application-record-result.schema.json`.
- The checker validates DNS-01 present, cleanup, cleanup-stale, check, status
  and result fixtures against `dns01-requests.schema.json` and
  `dns01-results.schema.json`.
- The validator fails closed for missing required fields, wrong primitive
  types, enum/const violations, min/max bounds, duplicate unique-array values,
  rejected additional properties, and unsupported local `$ref` forms.

## Verification

Executed in this worktree:

```bash
python3 scripts/quality/check_hexshield_contract_candidate.py
python3 -m py_compile scripts/quality/check_hexshield_contract_candidate.py
make fmt-check
make docs-check
make contract-check-strict
make tracker-check
make secret-scan
git diff --check
```

## Remaining Gates

This is static contract-package validation evidence only. It does not prove new
runtime publication, production PowerDNS/PostgreSQL, authoritative VIP
convergence, independent production observation, clean-target frontend
qualification, SecureCommKit/HexShield acceptance, UAT, release, production, or
GA readiness.
