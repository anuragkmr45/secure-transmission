# Workflow Manager-provider fence evidence

## Scope

Commit `69e12d2` closes a fail-open configuration combination: when
`HEXDNS_REQUIRE_AGENT_ZONE_DELIVERY_FENCES=true`, Manager-side workflow
execution and workflow rollback no longer reach the PowerDNS provider. The
guard is an eligibility fence only. It does not implement the missing
workflow-to-Agent publication path, a renewable PowerDNS writer lease, or
independent serving observation.

## Evidence

Evidence:

- `services/manager-api/internal/api/server.go:1469-1475` — approved or due
  scheduled workflow execution returns `409 WORKFLOW_DNS_EXECUTION_AGENT_REQUIRED`
  and appends a denied audit event before `RecordExecutionStart` or provider
  dispatch.
- `services/manager-api/internal/api/server.go:1677-1683` — enabled workflow
  rollback returns `409 WORKFLOW_ROLLBACK_AGENT_REQUIRED` and appends a denied
  audit event before rollback planning or provider mutation.
- `services/manager-api/internal/api/server_test.go:1022-1090` — tests prove
  execution denial preserves the Approved request, leaves the mock provider
  without the record, and records the expected audit code; rollback denial is
  also exercised after a previously successful execution.
- `services/manager-api/internal/api/ops.go` and
  `services/manager-api/internal/api/backup.go` — the active fence policy is
  exposed as `agentZoneDeliveryFencesRequired` in operational summaries.
- `services/manager-api/openapi/openapi.yaml:1565-1566,1582-1583` — public
  execution and rollback descriptions document the fail-closed response codes.
- `deploy/onprem/.env.example:194-200` — on-prem example keeps workflow
  execution and rollback disabled until the fenced Agent publication path is
  available.

## Verification

Evidence:

- `make test-manager` — pass; all Manager packages passed.
- Dockerized focused test — pass:
  `go test ./internal/api -run 'TestWorkflow(Execution|Rollback)FailsClosedWhenAgentDeliveryFencesAreRequired' -count=1`.
- `make fmt-check` — pass.
- `make contract-check-strict` — pass: OpenAPI `191/191`, version `13/13`,
  Compose `11/11`; known non-strict hardening findings remain unchanged.
- `git diff --check` — pass.

## Remaining boundary

This correction prevents accidental Manager/PowerDNS writes when the
production Agent-fence policy is enabled. It does not mark B0011 complete:
Agent-only writer ownership, renewable writer fencing and promotion, common
publication routing, independent observation, forward recovery, failover/PITR,
production UAT, clean-target `HDNS-T0398`, release, and GA remain open.
