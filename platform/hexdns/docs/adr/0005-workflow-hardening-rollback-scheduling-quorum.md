# ADR 0005: Workflow Hardening, Rollback, Scheduling, And Quorum

## Status

Accepted for Slice 7 implementation.

## Context

Slice 6 proved workflow-based DNS mutation, but execution remained single-item and rollback execution was deferred. The product needs stronger safeguards before expanding operational use:

- Critical DNS changes need real approval quorum enforcement.
- API tokens must not bypass self-approval controls.
- Multi-item requests need deterministic partial-success semantics.
- Approved diffs must be revalidated before execution.
- Scheduling must not imply an unimplemented distributed scheduler.
- Rollback must be explicit, permissioned, audited, and limited to supported operations.

## Decision

Approval quorum is enforced by distinct principal ID:

- Low, medium, and high risk require one approval by default.
- Critical risk requires two distinct approver principals by default.
- `HEXDNS_REQUIRED_APPROVALS_LOW`, `HEXDNS_REQUIRED_APPROVALS_MEDIUM`, `HEXDNS_REQUIRED_APPROVALS_HIGH`, and `HEXDNS_REQUIRED_APPROVALS_CRITICAL` can adjust defaults.
- API-token actors use the owner user ID as the approval principal when available, so a token owned by the requester cannot approve the request.

Multi-item execution is sequential and non-transactional across DNS provider operations:

- Submission validates and plans every item.
- Aggregate risk is the highest item risk.
- Multi-item requests become at least high risk unless all items are low-risk development record creates.
- `HEXDNS_MAX_CHANGE_ITEMS` defaults to `10`.
- Execution stops on the first provider failure and records per-item results.
- Manager desired state is updated only for provider operations that completed successfully.

Stale approved diffs are blocked:

- Before execution, Manager reloads current desired state and recomputes the plan.
- If stored approved `before` state differs from current `before` state, execution returns conflict and no provider call is attempted.
- `HEXDNS_BLOCK_STALE_DIFF_EXECUTION=true` by default.

Scheduling is API-driven:

- Approved requests can be scheduled and unscheduled.
- No background scheduler is implemented in this slice.
- Manual due-run endpoint requires `dns:apply` and `HEXDNS_ENABLE_WORKFLOW_SCHEDULER=true`.

Rollback execution is guarded:

- `HEXDNS_ENABLE_WORKFLOW_ROLLBACK=false` by default.
- Rollback requires `dns:apply` and an idempotency key.
- Supported rollback operations are record create/update/delete rollback plans.
- Zone create/delete rollback execution remains unsupported until product policy approves destructive namespace rollback behavior.

Direct DNS provider apply remains disabled by default and normal Zone/Record CRUD remains desired-state only.

## Consequences

- The workflow can now handle realistic multi-item changes without claiming atomic DNS provider transactions.
- Partial success is visible and rollback eligibility is explicit.
- Critical changes cannot execute with only one approval.
- Lab smokes require a distinct approver principal; the lab scripts seed a local-only approver token directly in the Manager database because user-management APIs are not implemented yet.
- Production scheduler ownership, HA behavior, zone rollback policy, and full idempotency replay response retention remain future decisions.
