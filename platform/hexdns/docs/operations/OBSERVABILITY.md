# Observability

HexDNS Airgap uses local observability primitives suitable for disconnected environments.

- Manager metrics: `GET /metrics`
- Agent metrics: `hexdns-agent metrics` or local `GET /metrics`
- Protected Manager status: `GET /api/v1/ops/status`
- Protected metrics summary: `GET /api/v1/ops/metrics-summary`

Metrics use Prometheus text format and avoid raw secret values in labels. High-cardinality labels such as node IDs are disabled unless `HEXDNS_METRICS_INCLUDE_HIGH_CARDINALITY=true`.

Prometheus scrape config is provided at `deploy/observability/prometheus/prometheus.yml`.

DNS query-volume telemetry is implemented as the optional Option A counter lane described in
`docs/operations/DNS_QUERY_VOLUME.md` and ADR-0033. The lab `observability` profile runs pinned
Prometheus, Alertmanager, Grafana, and the first-party Unbound exporter. The canonical metric is
**DNS Queries Received** at the recursive client-facing dnsdist listener. Manager query APIs remain
disabled by default with `HEXDNS_DNS_TELEMETRY_ENABLED=false`.

Alertmanager policy is wired from Prometheus to `deploy/observability/alertmanager/alertmanager.yml` via the local
`alertmanagers` section, with severity-based routing and local webhook sinks as deployment templates. See
`deploy/observability/alertmanager/README.md` for production notification and retention wiring guidance.

Slice 13 adds service-health and live probe signals:

- `hexdns_agent_service_reload_total{service,result}`
- `hexdns_agent_service_validation_total{service,result}`
- `hexdns_agent_dns_probe_total{probe,result}`
- `hexdns_agent_health_gate_total{result}`
- `hexdns_agent_auto_rollback_total{result}`
- `hexdns_node_last_known_good_age_seconds`
- `hexdns_node_live_probe_failures_total`

The lab proves these through `make lab-service-health-smoke`. Real service reload remains disabled by default; reload metrics may show `skipped` until production service control is explicitly enabled.

Slice 14 adds HA topology signals:

- `hexdns_sites_total{status}`
- `hexdns_topology_validation_total{result}`
- `hexdns_topology_apply_total{result}`
- `hexdns_zone_replication_status{zone,source,target,status}`
- `hexdns_tsig_keys_total{status}`
- `hexdns_failover_events_total{site,result}`
- `hexdns_resolver_pool_health{pool,site}`
- `hexdns_edge_pool_health{pool,site}`
- `hexdns_authoritative_cluster_health{cluster}`

Slice 15 adds transfer-specific replication and TSIG signals:

- `hexdns_zone_replication_serial_match{zone,source,target}`
- `hexdns_zone_replication_lag_seconds{zone,source,target}`
- `hexdns_zone_replication_checks_total{result}`
- `hexdns_zone_transfer_total{mode,result}`
- `hexdns_tsig_rotation_due_total`
- `hexdns_open_axfr_detected_total`

Slice 16 adds HA security and operations hardening signals:

- `hexdns_zone_replication_slo_status`
- `hexdns_ixfr_capability_status`
- `hexdns_tsig_secrets_encrypted_total`
- `hexdns_tsig_secrets_unencrypted_total`
- `hexdns_ha_upgrade_plans_total`
- `hexdns_ha_upgrade_plan_risk`

Slice 17 adds production deployment planning signals:

- `hexdns_deployment_plans_total{status,risk,environment}`
- `hexdns_deployment_plan_steps_total{status,wave}`
- `hexdns_deployment_validation_total{result,environment}`
- `hexdns_deployment_acceptance_total{result}`
- `hexdns_ha_runbook_checks_total{result,check}`
- `hexdns_topology_apply_blocked_total{reason}`

Slice 20 adds internal-zone DNSSEC signals:

- `hexdns_dnssec_zones_total{status,provider}`
- `hexdns_dnssec_validation_total{result}`
- `hexdns_dnssec_key_rollover_due_total`

Slice 21 adds secure DNS transport signals:

- `hexdns_secure_dns_listeners_total{protocol,status}`
- `hexdns_secure_dns_probe_total{protocol,result}`
- `hexdns_secure_dns_cert_expiry_seconds`

M4 restore rehearsal observability adds a non-destructive restore freshness signal:

- `hexdns_restore_rehearsal_last_success_timestamp`
- `hexdns_restore_replay_safety_blocked_total`
- `hexdns_restore_verification_status{status}`
- `hexdns_restore_verification_timestamp`
- `hexdns_backup_age_seconds`

The restore rehearsal timestamp advances only after an explicitly enabled restore dry-run succeeds with `rehearsal=true`. When restore creation is enabled and no successful rehearsal exists in the last 7 days, active alerts include `RestoreRehearsalStale`; failed restore jobs raise `RestoreJobFailures`. The default restore-disabled posture does not raise the stale-rehearsal alert. This is not proof of PostgreSQL PITR, database replacement, recovery epoch assignment, or post-restore DNS reconciliation.

M4 Agent delivery and observed-state observability adds:

- `hexdns_agent_delivery_tasks_total{status}`
- `hexdns_agent_delivery_outbox_age_seconds{status}`
- `hexdns_stale_writer_attempts_total`
- `hexdns_observed_state_artifacts_total{convergence_state,drift_state}`
- `hexdns_observer_latest_observation_age_seconds`
- `hexdns_observer_oldest_observation_age_seconds`
- `hexdns_observed_state_failed_targets_total`

These metrics are derived from Manager delivery ledgers, retained Agent zone-writer evidence, and persisted observed-state artifacts. They expose stale work, failed targets, and reported drift. They do not by themselves prove production alert routing, production retention, all-secondary convergence, authoritative VIP convergence, or independent production observer acceptance.

High-cardinality topology labels are useful for lab/operator diagnostics. Production retention and label-cardinality policy remain open decisions.
