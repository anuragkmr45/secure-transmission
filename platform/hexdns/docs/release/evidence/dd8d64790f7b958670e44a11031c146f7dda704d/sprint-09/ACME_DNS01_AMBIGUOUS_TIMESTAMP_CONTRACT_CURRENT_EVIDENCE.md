---
title: ACME DNS-01 ambiguous timestamp contract evidence
status: current-source evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0018, HDNS-S005]
---

# ACME DNS-01 Ambiguous Timestamp Contract Evidence

Source commit: `d47bc2aa47a76721a467b4fbbba393cc6a616b9f`

## Summary

Manager OpenAPI now documents that ACME DNS-01 ambiguous status responses blank
proof and progress timestamps. The contract covers `agentAcknowledgedAt`,
`observedAt`, `cleanupRequestedAt`, `cleanupDeliveredAt`, and `cleanedAt`, so
clients cannot infer successful Agent publication, authoritative observation, or
cleanup proof from timestamp fragments when `providerStatus`, `agentStatus`, and
`propagationState` are `ambiguous`.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/openapi/openapi.yaml` | `c9cf1a382579c50de8a3a744a1950ebaeb5291ad6b23e31ca6979b8d68ba8a64` |
| `scripts/quality/tests/test_validators.py` | `f91434f920f92206ffd6af7c37d5fa715268369b931b2757531548cb0ab81192` |
| `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` | `cb386321c3579256c0eaad6e682b77d446269a2ec31efbee6d36cd93080ec43f` |

## Verification

Expected-red before the OpenAPI update:

- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py DocumentAndContractNegativeTests.test_manager_dns01_status_contract_documents_non_ambiguous_proof_booleans` failed because the ACME DNS-01 status schema did not document that ambiguous status responses blank proof and progress timestamps.

Passed after the OpenAPI update:

- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py DocumentAndContractNegativeTests.test_manager_dns01_status_contract_documents_non_ambiguous_proof_booleans`
- `python3 scripts/quality/check_openapi_routes.py`
- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py DocumentAndContractNegativeTests.test_manager_dns01_status_contract_documents_non_ambiguous_proof_booleans DocumentAndContractNegativeTests.test_acme_dns01_schema_advertises_agent_cleanup_truth_states DocumentAndContractNegativeTests.test_manager_dns01_evidence_contracts_pin_status_vocabularies`
- `make fmt-check`
- `make secret-scan`
- `git diff --check`
- `python3 scripts/quality/check_hexshield_contract_candidate.py`

The HexShield integration-candidate checker failed stale for
`services/manager-api/openapi/openapi.yaml` before the manifest repin, then
passed after `hexdns_commit_sha` was updated to
`d47bc2aa47a76721a467b4fbbba393cc6a616b9f`.

## Cleanup

Post-test cleanup audit found no audited transient workspace artifacts and no
project-scoped `lab_` or `hexdns` containers, volumes, or images.

## Remaining Gates

This is bounded Manager OpenAPI, static-validator, and candidate-pin evidence
only. It does not prove production DNS/VIP/independent observation,
clean-target `HDNS-T0398`, external acceptance, UAT, release, production, or GA
readiness. `HDNS-B0018` and `HDNS-S005` remain In Progress.
