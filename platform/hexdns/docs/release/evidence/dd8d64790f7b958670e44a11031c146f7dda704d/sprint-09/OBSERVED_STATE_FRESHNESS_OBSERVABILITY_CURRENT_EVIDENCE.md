# Observed State Freshness Observability Current Evidence

Commit under test: `19b423584e43fe560cd6d71315206c210f8dff57`.

Scope: M4 observability increment for persisted independent observed-state evidence. This exposes aggregate observed-state counts, observer freshness age, failed observed-state probe targets, and drift/staleness alerts through Manager ops status and Prometheus metrics. It is not production retention/routing acceptance and is not proof that every production authoritative server has converged.

## Implemented Behavior

- `/api/v1/ops/status` now exposes `observedState` with:
  - `artifacts` counts by convergence and drift state;
  - `latestObservationAgeSeconds`;
  - `oldestObservationAgeSeconds`;
  - `failedTargets`.
- Prometheus metrics now include:
  - `hexdns_observed_state_artifacts_total{convergence_state="...",drift_state="..."}`
  - `hexdns_observer_latest_observation_age_seconds`
  - `hexdns_observer_oldest_observation_age_seconds`
  - `hexdns_observed_state_failed_targets_total`
- Active alerts now include:
  - `ObserverEvidenceStale` when the latest retained observed-state evidence is older than five minutes;
  - `ObservedStateTargetFailures` when retained observed-state artifacts include failed probe targets;
  - `ObservedStateDrift` when retained observed-state evidence reports a drift state other than `NO_DRIFT`.

## Verification

Passed:

- Dockerized focused Manager API ops tests:
  - `go test ./internal/api -run 'Test(ObservedStateFreshnessAndDriftAreObservable|AgentDeliveryOutboxAndStaleWriterAttemptsAreObservable|MetricsEndpointRendersPrometheus|RestoreReplaySafetyBlockIsObservable|RestoreRehearsalMetricsExposeLastSuccess|RestoreJobFailureAlertFollowsRestoreStatus)' -count=1 -v`
- Dockerized observability package tests:
  - `go test ./internal/observability -count=1 -v`
- `make test-manager`
- `make fmt-check`
- `make secret-scan`
- `git diff --check`

The focused API regression records an observed-state artifact with independent evidence metadata, drift, a stale observation timestamp, and a failed authoritative target. It proves `/metrics` exposes the observed-state count, observer ages, and failed-target count, and proves `/api/v1/ops/status` exposes the same state plus stale-observer, failed-target, and drift alerts. The Prometheus renderer regression proves the new metric names render and do not leak secret markers.

## Remaining Gaps

- No production metrics retention or alert-routing acceptance.
- No production observer freshness SLO or burn-rate policy.
- No proof that all production authoritative servers, secondaries, VIPs, and resolver paths have converged.
- No production stale-observer or drift drill.
- No clean-target `HDNS-T0398`, broad UAT, release, or GA acceptance.
