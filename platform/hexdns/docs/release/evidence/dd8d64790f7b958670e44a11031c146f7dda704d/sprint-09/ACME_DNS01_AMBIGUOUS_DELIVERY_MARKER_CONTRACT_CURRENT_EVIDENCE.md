---
title: ACME DNS-01 ambiguous delivery marker contract evidence
status: current-source evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0018, HDNS-S005]
---

# ACME DNS-01 Ambiguous Delivery Marker Contract Evidence

Source commit: `7d8a415d4dfb4c5c5ad1e7435504035412a0a656`

## Summary

Manager OpenAPI now documents that ambiguous ACME DNS-01 status responses blank
delivery proof markers as well as proof/progress timestamps. The
`ACMEDNS01StatusResult` schema states that `desiredGeneration`,
`cleanupGeneration`, and `deliveryId` are present only when the retained Agent
delivery proof chain is non-ambiguous.

This keeps the public contract aligned with the Manager serializer guard that
suppresses those fields when retained proof is classified as ambiguous.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/openapi/openapi.yaml` | `5a3dc2aaf20efa9cc78b424271a6b5adc4ad4b3aeba4bf8e689c8041c882a614` |
| `scripts/quality/tests/test_validators.py` | `550f556d1b7ca0beef477c275b1a1a38cf51cd22e3c275554bf6728f377a37a0` |
| `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` | `cb386321c3579256c0eaad6e682b77d446269a2ec31efbee6d36cd93080ec43f` |

## Verification

Expected-red before the OpenAPI wording update:

- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py DocumentAndContractNegativeTests.test_manager_dns01_status_contract_documents_non_ambiguous_proof_booleans -v` failed because `ACMEDNS01StatusResult` did not document ambiguous delivery marker blanking.

Passed after the update:

- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py DocumentAndContractNegativeTests.test_manager_dns01_status_contract_documents_non_ambiguous_proof_booleans -v`
- `python3 scripts/quality/check_openapi_routes.py`
- `make fmt-check`
- `make secret-scan`
- `git diff --check`
- `python3 scripts/quality/check_hexshield_contract_candidate.py`

The HexShield integration-candidate checker failed stale for
`services/manager-api/openapi/openapi.yaml` before the manifest repin, then
passed after `hexdns_commit_sha` was updated to
`7d8a415d4dfb4c5c5ad1e7435504035412a0a656`.

## Cleanup

Post-test cleanup audit found no audited transient workspace artifacts and no
project-scoped `lab_` or `hexdns` containers, volumes, or images.

## Remaining Gates

This is bounded Manager OpenAPI/static-validator/candidate-pin evidence only.
It does not prove production DNS/VIP/independent observation, clean-target
`HDNS-T0398`, external acceptance, UAT, release, production, or GA readiness.
`HDNS-B0018` and `HDNS-S005` remain In Progress.
