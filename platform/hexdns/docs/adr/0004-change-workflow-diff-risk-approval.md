# ADR 0004: Change Workflow, Diff, Risk, Approval, And Execution Gate

## Status

Accepted for Slice 6.

## Context

HexDNS can mutate PowerDNS through the provider boundary proven in Slice 4, and Slice 5 guards direct provider apply. The product requirements call for an enterprise DNS workflow:

```text
request -> validate -> diff -> risk score -> approval -> execute -> audit -> rollback plan
```

Normal Zone/Record CRUD is still Manager desired-state only and must not automatically push into DNS engines.

## Decision

- Add change-request models and persistence for draft, submitted, pending approval, approved, rejected, cancelled, scheduled, executing, succeeded, failed, rollback ready, and rolled back states.
- Add workflow APIs for create/list/get/update/submit/approve/reject/cancel/execute/diff/rollback-plan.
- Compute DNS diffs from current Manager desired state and requested item payloads.
- Compute deterministic risk with simple low/medium/high/critical rules.
- Generate rollback plans during submit, but defer rollback execution.
- Require approval by default. `HEXDNS_AUTO_APPROVE_LOW_RISK=false` remains the default.
- Prevent requester self-approval.
- Require `dns:apply`, approved or scheduled status, and an idempotency key for workflow execution.
- Gate workflow DNS execution with `HEXDNS_ENABLE_WORKFLOW_DNS_EXECUTION=false` by default.
- Execute DNS changes through the configured DNS provider interface.
- Update Manager desired state only after provider success.
- Keep direct `/api/v1/dns/apply` guarded separately by `HEXDNS_ALLOW_DIRECT_DNS_APPLY=false`.

## Consequences

- The safe workflow path is now distinct from direct provider apply.
- Lab workflow execution must opt in explicitly through Compose config.
- A failed provider apply does not update Manager desired state.
- Workflow operations create audit events and append workflow events.
- Slice 6 supports single-item workflow execution only. Multi-item requests are blocked for execution until partial-success handling and rollback semantics are finalized.
- Zone delete can be diffed, risk-scored, and rollback-planned, but actual zone-delete execution is deferred because it is destructive across an entire zone.

## Known Limitations

- Approval quorum is simple: one approver can approve even when critical risk recommends two approvals.
- API-token self-approval semantics need a final identity policy because Slice 5 models API tokens as distinct actors.
- Scheduled execution, rollback execution, multi-item execution, and approval delegation are future work.
