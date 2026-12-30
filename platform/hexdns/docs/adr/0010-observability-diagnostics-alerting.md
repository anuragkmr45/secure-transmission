# ADR 0010: Observability, Diagnostics, Alerting, and Acceptance Automation

## Status

Accepted for Slice 12.

## Context

HexDNS Airgap is operated in environments where public telemetry, SaaS monitoring, and cloud collectors cannot be assumed. Operators still need local evidence for DNS health, node health, workflow safety, backup freshness, certificate expiry, auth/RBAC failures, and install acceptance.

## Decision

HexDNS exposes observability through local, open formats:

- Prometheus-compatible text metrics from Manager and Agent.
- Sanitized JSON diagnostics from protected Manager APIs and Agent commands.
- Importable Prometheus alert rules and Grafana dashboard JSON assets.
- Support bundles that include sanitized metrics, ops status, active alerts, diagnostics, and acceptance summaries.
- Acceptance automation that records checks in Manager storage and writes local JSON artifacts for installer/lab use.

No vendor agent, SaaS collector, public telemetry endpoint, or online runtime dependency is introduced. Metrics are process-local and reset on restart until a future retention backend is added. Alertmanager integration is now provided through local templates in `deploy/observability/`, with production notification policy and retention remaining externalized.

## Consequences

- Operators can validate system health and install readiness in an air-gapped lab.
- Support data remains redacted by default.
- Prometheus and Grafana can be used when available, but are not required product runtime dependencies.
- Long-term metrics storage, distributed alert routing, and HA observability topology remain future work.
