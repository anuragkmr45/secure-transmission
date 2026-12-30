---
title: Agent heartbeat posture OpenAPI contract evidence
status: current-worktree evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0013]
---

# Agent Heartbeat Posture OpenAPI Contract Evidence

Current source `0d92190253de25bac1aaadcc7cdb3cab8d52ae1c` adds a dedicated
OpenAPI request schema for `POST /api/v1/agent/heartbeat`.

The schema now pins:

- the route request body to `AgentHeartbeatRequest`
- heartbeat summary status vocabularies
- service-health status vocabulary
- closed `AgentHeartbeatRequest`, `AgentHeartbeatServiceHealth`, and
  `AgentHeartbeatSecurityPostureMetadata` objects
- the non-secret posture metadata keys and JSON boolean posture flags

The metadata schema rejects arbitrary keys and does not include node
credentials, certificate/key material, signing-key material, or configured file
paths.

## Verification

- PASS: focused OpenAPI posture contract validator:
  `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py DocumentAndContractNegativeTests.test_manager_agent_heartbeat_openapi_pins_security_posture_metadata_contract -v`
- PASS: `python3 scripts/quality/check_openapi_routes.py`
- PASS: `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/check_hexshield_contract_candidate.py`
- PASS: `make contract-check-strict`
- PASS: `make fmt-check`
- PASS: `make docs-check`
- PASS: `make tracker-check` with 190 validator tests
- PASS: `make secret-scan`
- PASS: `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/update_active_execution_index.py`
- PASS: `git diff --check`

## Remaining Gates

This is bounded OpenAPI and validator evidence only. It does not prove live
production mTLS reconnect, revocation distribution, signing-key custody or
rotation ceremony, CA rollover, workload-certificate lifecycle, multi-replica
continuity, independent QA/UAT, release, or GA readiness. `HDNS-B0013` remains
In Progress.
