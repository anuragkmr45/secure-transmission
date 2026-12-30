# Manager Workflow Integration Query Guard Current Evidence

updated_at: 2026-07-30T19:20:00+05:30

## Scope

- Tracker row: `HDNS-S005`
- Source commit: `1e2b3e7c0d57fe851f852b20cf08168b061b9e45`
- Classification: `IMPLEMENTED_NOT_RUNTIME_VERIFIED`

## Reviewed Material

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/api/server.go` | `6a46f715c319523535ee7997db137159c6f9336dc96477b1ef6ae367da2fb2e2` |
| `services/manager-api/internal/api/server_test.go` | `96533fd22106848521208aefada6a80ab5f35160f018bc4d144d9667ab50b033` |
| `services/manager-api/internal/api/workflow_schedule_security_test.go` | `1a5d112cf30cf07e4392470b55b0e06ec3e5206dce04afdcf157ca8226de68ec` |
| `services/manager-api/internal/api/hexshield.go` | `92d0b433ca06d231f722773146e223f0913b4a8863e53ef1120ded8e3fa6430a` |
| `services/manager-api/internal/api/hexshield_test.go` | `c321bffe54fef7b8dd33dfee52a087fc8ee9b6e7f8bcd3c6ac6d7e82b8ec8e0b` |
| `services/manager-api/internal/api/ops.go` | `5f1fa0a6261fe8607485f4b21dd5e7a473f9377cbdc6fa6163d017fe5885a257` |
| `services/manager-api/internal/api/ops_test.go` | `d8c0ac9c0cbba7c48aac13cf84a4cf0383b3b86ccf66082a52ef8e51815415b1` |

## Behavior

Manager workflow, HexShield application-record and ops acceptance mutation
routes now reject unsupported query parameters before requiring an
`Idempotency-Key` or decoding request bodies. This covers workflow create,
update, submit, approve, reject, cancel, schedule, unschedule, run-due, execute
and rollback; HexShield application-record requests; and ops acceptance run
creation.

Query-supplied workflow, HexShield application-record or ops acceptance material
now receives `INVALID_QUERY_PARAMETER`, is not reflected in the response and
does not create workflow state, desired state, acceptance run or success audit
mutations. Valid mutation requests still require idempotency keys and the
existing human-principal or scoped HexShield authorization.

## Verification

- Expected-red focused Dockerized Manager API regression failed before the
  handler changes because query-bearing workflow, HexShield application-record
  and ops acceptance mutations either returned `IDEMPOTENCY_KEY_REQUIRED` before
  query validation or accepted and mutated state when an `Idempotency-Key` was
  present.
- Focused Dockerized Manager API regression passes:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run '^(TestWorkflowCoreMutationsRejectUnsupportedQueryBeforeMutation|TestWorkflowMutationRoutesRejectUnsupportedQueryBeforeMutation|TestHexShieldApplicationRecordRejectsUnsupportedQueryBeforeChangeSet|TestAcceptanceRunRejectsUnsupportedQueryBeforePersistence)$' -count=1 -v`
- Adjacent Dockerized workflow, HexShield and ops subset passes:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run '^(TestWorkflow|TestChangeRequest|TestHexShield|TestAcceptance|TestOps)' -count=1 -v`
- Manager subsystem regression passes:
  - `make test-manager`
- Source gates before evidence sync passed:
  - `make fmt-check`
  - `git diff --check`
  - `python3 scripts/quality/update_active_execution_index.py --validate-only`
  - `make secret-scan`
  - `make tracker-check`
- `make docs-check` failed before this evidence sync only because reviewed
  material hashes changed for the seven reviewed Manager API files listed
  above.
- `make contract-check-strict` failed before this evidence sync only because
  the HexShield integration-candidate source pin still referenced the previous
  reviewed material commit after `hexshield.go` changed.
- Post-evidence-sync gates pass after refreshing reviewed material hashes,
  tracker evidence and the HexShield integration-candidate pin to source commit
  `1e2b3e7c0d57fe851f852b20cf08168b061b9e45` with candidate manifest SHA-256
  `121ec8f78cefadb56c0b733f81b23cd7a9e867c95ae063f6f7e41b80abd338d8`:
  - `make docs-check`
  - `make fmt-check`
  - `git diff --check`
  - `python3 scripts/quality/update_active_execution_index.py --validate-only`
  - `make secret-scan`
  - `make contract-check-strict`
  - `make tracker-check`
- Cleanup audit found no transient repo cache/test artifacts and no
  project-scoped HexDNS Docker containers, volumes or networks.

## Limits

This is bounded `HDNS-S005` Manager API source-test hardening only. It does not
prove production workflow execution, production HexShield acceptance, production
DNS publication/convergence, production PowerDNS/PostgreSQL/VIP or independent
observer evidence, clean-target `HDNS-T0398`, external acceptance, UAT, release,
production or GA readiness.
