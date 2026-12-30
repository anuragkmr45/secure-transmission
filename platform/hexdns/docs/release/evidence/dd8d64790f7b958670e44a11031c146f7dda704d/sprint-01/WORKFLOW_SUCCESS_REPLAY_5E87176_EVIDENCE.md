---
reviewed_sha: "5e87176a09a731d04c2a791e287e79db2d960155"
status: "bounded-implementation"
scope: "manual workflow execution idempotency replay"
---

# Workflow successful-execution replay evidence

Commit `5e87176` adds a fail-closed replay lookup for the durable workflow
execution outbox. A retry of the same manual execute request, with the same
`Idempotency-Key` and change-request path, returns the retained successful
`ChangeRequest` response without entering provider dispatch again. A key used
for another request, or a key whose execution is pending, failed, or ambiguous,
continues to return `409 CHANGE_REQUEST_EXECUTION_IDEMPOTENCY_CONFLICT`.

Evidence:

- `services/manager-api/internal/api/server.go`: replay is checked before
  execution-state validation; scheduler compatibility runs remain
  conflict-only.
- `services/manager-api/internal/store/store.go`: the store contract and
  SeedStore implementation expose the durable outbox identity and status.
- `services/manager-api/internal/store/workflow_postgres.go`: PostgreSQL reads
  the outbox by its unique idempotency key.
- `services/manager-api/internal/api/workflow_schedule_security_test.go`:
  `TestWorkflowExecutionSuccessfulIdempotencyReplayReturnsRetainedResponse`
  proves the response data is retained and no audit event is appended on replay;
  `TestWorkflowScheduleExecutionIdempotencyConflictIsTruthfulAndNonMutating`
  preserves cross-request conflict behavior.

Verification:

- Expected-red focused test failed before implementation with
  `INVALID_CHANGE_REQUEST_STATE` on the second same-key request.
- Focused Docker test passed after implementation.
- `make test-manager` passed all Manager packages.
- `make lint` passed Manager and Agent `go vet`.
- OpenAPI and architecture/product contracts were updated to describe the
  bounded manual-success replay semantics.
- After rebuilding and approving the exact current frontend/Manager fixture
  images, `make frontend-quality-all` passed `144/144` browser/API/mock tests
  with zero skipped, flaky, or unexpected results. Retained evidence is
  `.hexdns-airgap-work/frontend-quality-evidence/t0395-7cab1e56-51341.json`
  (SHA-256
  `ac48c26e7d56144e9bf410e114971c3cc5fd76b2c2b834c8398e6811f9b75013`).
- The full `make lab-up && make test-regression && make lab-down` sequence then
  passed DNS/provider, workflow, secure-Agent, service-health, HA DNS, and
  scheduler QA `61/61` across `41` migrations with exact teardown. Retained
  scheduler evidence is
  `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-7cab1e56-1784434906-53135.json`
  (SHA-256
  `4d965bc746760530f6d34cbe55a1d4c3348ec0ead5a26e77295692533f03e520`).

Boundaries:

- Approval/rejection response replay and scheduler batch response replay remain
  open; this slice does not claim complete T0446 response retention.
- Ambiguous provider outcomes remain quarantined and are never replayed.
- Provider publication, Agent-only writer fencing, independent DNS observation,
  and production acceptance remain separate open tasks.
