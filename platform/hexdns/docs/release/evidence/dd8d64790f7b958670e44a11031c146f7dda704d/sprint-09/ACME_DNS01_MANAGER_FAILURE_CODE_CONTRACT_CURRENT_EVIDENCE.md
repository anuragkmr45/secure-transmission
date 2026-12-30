# ACME DNS-01 Manager Failure Code Contract Evidence

Date: 2026-07-25

Scope: bounded Manager OpenAPI contract truth for ACME DNS-01 failure-code publication.

Material commit: `471e5a8189033cf2d502a8faf9ea381620cf809b`

Candidate manifest commit: `6fafdf3a781c10e6756e27c82cda3ea7bcf7a61f`

## Change

- Manager OpenAPI now publishes `ACMEDNS01FailureCode`, matching the packaged ACME DNS-01 error-code partition.
- Manager ACME DNS-01 status and check `failureCode` fields now reference `ACMEDNS01FailureCode` instead of unconstrained strings.
- `check_hexshield_contract_candidate.py` now fails closed if Manager OpenAPI loses the enum, if it drifts from `contracts/hexdns-hexshield/v1/error-codes.json`, or if status/check `failureCode` fields stop referencing it.
- The HexShield integration-candidate manifest was repinned to the reviewed material commit after the Manager OpenAPI failure-code contract change.

## Verification

- `python3 scripts/quality/check_hexshield_contract_candidate.py` passed.
- `make contract-check-strict` passed.
- `python3 scripts/quality/check_openapi_routes.py` passed.
- `make fmt-check` passed.
- `make secret-scan` passed.
- `git diff --check` passed.

## Truth Classification

`IMPLEMENTED_NOT_RUNTIME_VERIFIED`

This evidence proves bounded Manager OpenAPI and candidate-checker contract alignment for ACME DNS-01 failure-code publication. It does not add new DNS publication behavior or prove production PowerDNS/PostgreSQL/dnsdist/VIP behavior, independent production authoritative observation, clean-target HDNS-T0398 frontend qualification, external HexShield acceptance, UAT, release, or GA.
