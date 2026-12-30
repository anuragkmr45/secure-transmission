# ACME DNS-01 Manager Result Field Contract Evidence

Date: 2026-07-25

Scope: bounded Manager OpenAPI contract truth for ACME DNS-01 result required fields.

Material commit: `051a2ef081583276d9d9a9a956cf7ef020631026`

## Change

- `check_hexshield_contract_candidate.py` now parses both inline and multiline OpenAPI `required` lists before validating candidate contract fields.
- The checker now fails closed if Manager OpenAPI ACME DNS-01 record, status, cleanup-stale, or check result schemas stop requiring the runtime-critical retryability, authoritative-observation, audit-reference, evidence, status, and attempt fields.
- The guard complements the existing HexShield package result-field checks and keeps Manager OpenAPI result truth aligned with runtime response structs.

## Verification

- `python3 scripts/quality/check_hexshield_contract_candidate.py` passed.
- `make contract-check-strict` passed.
- `make fmt-check` passed.
- `make secret-scan` passed.
- `git diff --check` passed.

## Truth Classification

`IMPLEMENTED_NOT_RUNTIME_VERIFIED`

This evidence proves bounded Manager OpenAPI and candidate-checker contract alignment for ACME DNS-01 result required-field truth. It does not add new DNS publication behavior or prove production PowerDNS/PostgreSQL/dnsdist/VIP behavior, independent production authoritative observation, clean-target HDNS-T0398 frontend qualification, external HexShield acceptance, UAT, release, or GA.
