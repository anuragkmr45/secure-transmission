---
title: ACME DNS-01 non-ambiguous status contract evidence
status: current-source evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0018, HDNS-S005]
---

# ACME DNS-01 Non-Ambiguous Status Contract Evidence

Source commits:

- `e14a995ba25d0c175760f92657e8a1a79cdc0365`
- `b15588bc366febbb8fb6a4c14753a5abd357d36c`
- `2be4375b74ac23ee4655103006adce32270bf68a`

Final source pin: `2be4375b74ac23ee4655103006adce32270bf68a`

## Summary

Manager OpenAPI now pins ACME DNS-01 status response semantics to
non-ambiguous retained proof chains. `authoritativeObserved` requires retained
Agent publication proof plus `observedAt` independent authoritative observation.
`cleanupObserved` requires the full cleanup absence proof chain and is distinct
from present TXT observation proof. Contradictory terminal `failed`, `expired`,
or `ambiguous` labels with retained success proof must suppress DNS-success
booleans and direct callers to `providerStatus`, `agentStatus`, and
`propagationState`.

This documents the runtime behavior added by the adjacent proof-chain guards
without claiming live production authoritative observation.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/openapi/openapi.yaml` | `c69ce37251985a992b7405bf161238902a6bb2579a3ef941a6f2b06ee1884dab` |
| `scripts/quality/tests/test_validators.py` | `84d34806964d06dedfd5887a78d0120e1af6968fe931948d49614cc4ba30df4b` |
| `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` | `cb386321c3579256c0eaad6e682b77d446269a2ec31efbee6d36cd93080ec43f` |

## Verification

Expected-red before the OpenAPI wording update:

- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py DocumentAndContractNegativeTests.test_manager_dns01_status_contract_documents_non_ambiguous_proof_booleans` failed because the ACME DNS-01 status schema did not document the `non-ambiguous retained proof chain` boundary.

Passed after the source and wording guards:

- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py DocumentAndContractNegativeTests.test_manager_dns01_status_contract_documents_non_ambiguous_proof_booleans`
- `python3 scripts/quality/check_openapi_routes.py`
- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py DocumentAndContractNegativeTests.test_manager_dns01_status_contract_documents_non_ambiguous_proof_booleans DocumentAndContractNegativeTests.test_acme_dns01_schema_advertises_agent_cleanup_truth_states DocumentAndContractNegativeTests.test_manager_dns01_evidence_contracts_pin_status_vocabularies`
- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py DocumentAndContractNegativeTests.test_manager_dns01_status_contract_documents_non_ambiguous_proof_booleans DocumentAndContractNegativeTests.test_acme_dns01_schema_advertises_agent_cleanup_truth_states`
- `make fmt-check`
- `make secret-scan`
- `git diff --check`
- `python3 scripts/quality/check_hexshield_contract_candidate.py`

The HexShield integration-candidate checker failed stale before manifest repin,
then passed after `hexdns_commit_sha` was updated to
`2be4375b74ac23ee4655103006adce32270bf68a`.

## Cleanup

Post-slice cleanup audit found no audited transient workspace artifacts and no
project-scoped `lab_` or `hexdns` containers, volumes, or images.

## Remaining Gates

This is bounded Manager OpenAPI, static-validator, and candidate-pin evidence
only. It does not prove production DNS/VIP/independent observation,
clean-target `HDNS-T0398`, external acceptance, UAT, release, production, or GA
readiness. `HDNS-B0018` and `HDNS-S005` remain In Progress.
