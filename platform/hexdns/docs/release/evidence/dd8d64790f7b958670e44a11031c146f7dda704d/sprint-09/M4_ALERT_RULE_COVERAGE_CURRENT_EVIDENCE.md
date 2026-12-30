# M4 Alert Rule Coverage Current Evidence

Commit under test: `67ba18dc915ec613b30753b9f1446902b27bb01b`.

Scope: M4 observability alert asset increment for Prometheus-compatible local alert rules. This adds shipped rule coverage for restore replay-safety, restore verification, Agent delivery lag/dead-letter, stale writer attempts, and observed-state freshness/drift/failed-target signals. It does not configure Alertmanager notification receivers, production retention, paging policy, or production SLO burn-rate routing.

## Implemented Behavior

`deploy/observability/prometheus/alerts.yml` now includes rules for:

- `RestoreReplaySafetyBlocked`
- `RestoreVerificationFailed`
- `AgentDeliveryDeadLetter`
- `AgentDeliveryOutboxStale`
- `StaleWriterAttempts`
- `ObserverEvidenceStale`
- `ObservedStateTargetFailures`
- `ObservedStateDrift`

`docs/operations/OBSERVABILITY.md` now lists the M4 backup/restore, Agent delivery, stale-writer, and observed-state metrics. `docs/operations/ALERTS.md` now lists the added alert names while preserving the existing statement that full production traffic-steering alert policy remains future work.

## Verification

Passed:

- Stdlib alert-rule sanity check confirming the eight alert names and their expected metric expressions are present in `deploy/observability/prometheus/alerts.yml`.
- `make docs-check`
- `make secret-scan`
- `git diff --check`

Cleanup inspections found no project `__pycache__`, `.pytest_cache`, lab Compose containers, or dangling Docker images after the task.

## Remaining Gaps

- No Alertmanager receiver/routing configuration.
- No production notification channel acceptance.
- No production retention or label-cardinality acceptance.
- No production observer freshness SLO or burn-rate policy.
- No production VIP/all-secondary/observer convergence proof.
- No clean-target `HDNS-T0398`, broad UAT, release, or GA acceptance.
