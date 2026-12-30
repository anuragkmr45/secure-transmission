# HexShield Candidate Source Pin Evidence

Date: 2026-07-25

Scope: bounded HexShield integration-candidate source-pin truth.

Source commit: `9248c474cfefbb4f933c2b6de7dc4a5e5ed35497`

Candidate material commit: `4944d8ec3251f680948e3ebd437794dd425b79f3`

## Change

- The HexShield integration-candidate manifest now pins `hexdns_commit_sha` to the reviewed source commit whose candidate material files match the current package and Manager contract surfaces.
- `check_hexshield_contract_candidate.py` now requires `hexdns_commit_sha` to be a full lowercase Git commit SHA.
- The checker now fails closed if candidate-relevant material paths differ from the pinned commit:
  - `contracts/hexdns-hexshield/v1`
  - `services/manager-api/openapi/openapi.yaml`
  - ACME DNS-01 and HexShield public Manager API/store source paths used for integration error-code and runtime contract validation.
- A focused validator regression covers the clean source-pin path, stale material drift rejection, and malformed-short SHA rejection.

## Verification

- `python3 -m unittest scripts.quality.tests.test_validators.DocumentAndContractNegativeTests.test_hexshield_candidate_source_pin_rejects_material_drift -v` passed.
- `python3 scripts/quality/check_hexshield_contract_candidate.py` passed.
- `make contract-check-strict` passed.
- `make fmt-check` passed.
- `make secret-scan` passed.
- `git diff --check` passed.

## Truth Classification

`IMPLEMENTED_NOT_RUNTIME_VERIFIED`

This evidence proves bounded integration-candidate metadata and validator drift protection. It does not add new DNS publication behavior or prove production PowerDNS/PostgreSQL/dnsdist/VIP behavior, independent production authoritative observation, clean-target HDNS-T0398 frontend qualification, external HexShield acceptance, UAT, release, or GA.
