---
title: Manager ACME DNS-01 Agent Status Evidence
status: current-worktree evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
---

# Manager ACME DNS-01 Agent Status Evidence

Current source `7e2b7218ddd2746b2990a11de5ceb159f90ee55d` adds an explicit
`agentStatus` field to the Manager ACME DNS-01 status response.

The field uses the reviewed DNS-01 Agent lifecycle vocabulary:

- `pending_agent_delivery`
- `agent_applied`
- `observed`
- `pending_agent_cleanup`
- `cleanup_agent_applied`
- `cleaned`
- `failed`
- `expired`
- `ambiguous`
- `unknown`

This prevents clients from inferring Agent state from `providerStatus`,
`propagationState`, or boolean fields. Agent ACK remains separate from DNS
convergence, and cleanup absence proof remains separate from challenge TXT
present observation.

## Verification

- PASS: Dockerized focused Manager API tests:
  `go test ./internal/api -run 'TestACMEDNS01(ManagedZoneAgentPublicationJourneyThroughPublicAPIs|StatusSeparatesPresentObservationFromCleanupAbsenceProof)' -count=1 -v`
- PASS: focused Manager OpenAPI status vocabulary validator:
  `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py DocumentAndContractNegativeTests.test_manager_acme_dns01_openapi_contracts_pin_status_vocabularies -v`
- PASS: HexShield integration candidate checker after repinning the candidate
  source to `7e2b7218ddd2746b2990a11de5ceb159f90ee55d`.

## Remaining Gates

This is bounded Manager API and contract evidence. It does not prove production
DNS/VIP behavior, production independent observation, clean-target `HDNS-T0398`,
external HexShield acceptance, UAT, release, or GA readiness.
