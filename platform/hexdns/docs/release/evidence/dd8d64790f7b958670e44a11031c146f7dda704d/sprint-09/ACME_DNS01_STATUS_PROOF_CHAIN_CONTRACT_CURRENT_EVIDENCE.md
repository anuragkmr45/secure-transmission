# ACME DNS-01 Status Proof Chain Contract Evidence

Updated: 2026-07-27

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

## Scope

Source commit `b6b729cd23aec21a14ecab5011ab616cf4bde255` pins the Manager
OpenAPI contract to the ACME DNS-01 status proof-chain semantics enforced by
runtime source commit `d72eb7d8d4350234952e25b31345a4f68512fc08`.

`ACMEDNS01StatusResult` descriptions now state that:

- `agentAcknowledged` requires retained Agent acknowledgement proof, positive
  desired generation, and valid delivery identity.
- `authoritativeObservationPending` requires retained Agent publication proof.
- `authoritativeObserved` requires retained Agent publication proof plus
  `observedAt` independent authoritative observation.
- cleanup requested/delivered/observed fields require retained present proof,
  cleanup delivery proof, cleanup generation, delivery identity, and the full
  cleanup absence proof chain as applicable.
- `retryable=true` only applies to non-terminal states with non-ambiguous proof
  chains.

`scripts/quality/check_hexshield_contract_candidate.py` now fails closed if the
Manager OpenAPI drops those proof-chain descriptions, and
`scripts/quality/tests/test_validators.py` includes a negative regression that
rejects weakened wording.

The HexShield integration-candidate manifest was repinned to source commit
`b6b729cd23aec21a14ecab5011ab616cf4bde255`; `generated_at` remains
`2026-07-27T09:16:14Z`.

Candidate manifest SHA-256 after repin:
`3b0073a08cb50efb9aa8cb8d09728d735ac8b4123b85a0e89a5ca128c0f0959c`.

## Expected-Red Evidence

Before the candidate repin, `make contract-check-strict` failed after the
OpenAPI/validator commit because `hexdns_commit_sha` was stale for candidate
material path `services/manager-api/openapi/openapi.yaml`.

The focused validator negative test rejects replacing
`retained Agent publication proof plus observedAt` with generic lifecycle-state
wording.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/openapi/openapi.yaml` | `b0dab6779c6af28d7e0e95c29c20ed27a5ff36eeb9ae22ddaca522ff8d557013` |
| `scripts/quality/check_hexshield_contract_candidate.py` | `d075e5c9de6b2b534417a11d2ac43f04c55f16a890e5a59886b8b961325fc8a4` |
| `scripts/quality/tests/test_validators.py` | `55581f6d88c28092478b8d5ed9a0779d2624000b87d31d800f63f7c4bb684271` |
| `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` | `cb386321c3579256c0eaad6e682b77d446269a2ec31efbee6d36cd93080ec43f` |

## Verification

Passed before this evidence sync:

- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py DocumentAndContractNegativeTests.test_manager_acme_dns01_openapi_contracts_pin_status_vocabularies -v`
- `PYTHONDONTWRITEBYTECODE=1 python3 -m py_compile scripts/quality/check_hexshield_contract_candidate.py scripts/quality/tests/test_validators.py`
- `python3 scripts/quality/check_openapi_routes.py`
- `make contract-check-strict`
- `make docs-check`
- `make tracker-check`
- `make fmt-check`
- `make secret-scan`
- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/update_active_execution_index.py --validate-only`
- `git diff --check`

## Remaining Gates

This is bounded Manager OpenAPI/static-validator evidence only. It does not
prove production DNS/VIP/independent observation, clean-target `HDNS-T0398`,
external HexShield or SecureCommKit acceptance, UAT, release, production, or GA
readiness. `HDNS-B0018` remains In Progress.
