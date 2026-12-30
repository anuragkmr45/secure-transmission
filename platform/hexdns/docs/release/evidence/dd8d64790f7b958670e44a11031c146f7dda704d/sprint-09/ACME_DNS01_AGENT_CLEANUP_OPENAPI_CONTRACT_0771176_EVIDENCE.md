# ACME DNS-01 Agent Cleanup OpenAPI Contract Evidence

Date: 2026-07-25

Source baseline: `0771176d`

## Scope

This slice corrects the public OpenAPI schema for the ACME DNS-01 result envelope so it truthfully advertises the fenced Agent cleanup lifecycle states already returned by the runtime:

- `cleanup_requested`
- `cleanup_desired`
- `cleaned`
- `cleanup_intent_recorded`
- `cleanup_observed`
- `awaiting_agent_cleanup`
- `fenced-agent-cleanup-observation`

The correction prevents integrations from treating the ACME DNS-01 schema as a present-only contract or missing the separate cleanup-intent and cleanup-proof states.

## Validation

Commands run:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py DocumentAndContractNegativeTests.test_acme_dns01_schema_advertises_agent_cleanup_truth_states
make contract-check-strict
docker run --rm -v "$PWD":/work -w /work/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01ManagedZoneAgentPublicationJourneyThroughPublicAPIs|TestFrontendContractArtifacts' -count=1 -v
```

Results:

- Focused validator regression passed.
- OpenAPI route parity remained `code=196 spec=196 known=0 errors=0`.
- Version consistency and compose rendering passed through `make contract-check-strict`.
- Dockerized Manager API focused tests passed, including the public ACME Agent publication/cleanup journey and OpenAPI contract marker test.

## Classification

`IMPLEMENTED_AND_RUNTIME_VERIFIED` for the bounded schema correction and focused runtime/schema tests listed above.

## Limits

This is a contract-truth correction only. It does not add new DNS publication behavior, production PowerDNS/PostgreSQL/dnsdist evidence, production observer evidence, HexShield integration-candidate packaging, UAT, or GA proof.
