# Manager DNS-01 Cleanup Absence Required Field Validator Evidence

Date: 2026-07-27

Status: bounded static-validator evidence. `HDNS-B0018` remains In Progress.

## Source

- Source commit: `88d68bf7e5540ad7d7f094868cbf2279b505f788`
- Candidate checker SHA-256: `47289eaf820a9b9234a15ebbff7a2ae7ff6ad024fce92cf3e4c35af411066591`
- Validator self-test SHA-256: `e7ca14fcab7807df8831e8dfeefe554ce60f0b070666ae2128d17c7bf597c19a`

## Guard

`check_hexshield_contract_candidate.py` now requires `ACMEDNS01MutationEvidence.cleanupAbsenceObserved` to remain in the Manager OpenAPI required field set.

The focused validator self-test builds a synthetic Manager OpenAPI evidence object, accepts the complete required field set, and rejects removal of `cleanupAbsenceObserved`.

## Verification

```text
PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py DocumentAndContractNegativeTests.test_manager_dns01_evidence_contracts_pin_status_vocabularies -v
python3 scripts/quality/check_hexshield_contract_candidate.py
make fmt-check
make secret-scan
git diff --check
Result: pass.
```

## Scope

This is static validator hardening only. It does not add production DNS/VIP evidence, production independent observer evidence, clean-target `HDNS-T0398`, external HexShield/SecureCommKit acceptance, UAT, release, or GA proof.
