# Ops Support Summary Redaction Guard Evidence

Date: 2026-07-30T20:24:30+05:30

Source commit: `efc98eba819d9bbf888ffd38de56553614a8cd33`

## Scope

Manager support-bundle generation now writes bounded ops projections for:

- `observability/ops-status.json`
- `observability/diagnostics.json`
- `observability/active-alerts.json`

The support archive preserves fixed operational counts, feature flags, metric totals, alert names, alert severities and timestamps. It drops raw ops status maps, raw alert labels, alert annotations, alert messages, warnings, and high-cardinality metric/status label strings before archive creation.

## Regression

Expected-red focused Dockerized regression:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run TestSupportBundleOpsSummaryDropsRawAlertAndMetricLabels -count=1 -v
```

Result before implementation: failed because generated `observability/ops-status.json` exposed raw `activeAlerts`, `labels`, `message`, `warnings`, `nodes`, `dnsProvider`, `workflows`, and a retained free-form site label marker.

Focused pass after implementation:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run TestSupportBundleOpsSummaryDropsRawAlertAndMetricLabels -count=1 -v
```

Adjacent pass after implementation:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'Test(SupportBundleOpsSummaryDropsRawAlertAndMetricLabels|SupportBundle.*Summary|OpsStatus|OpsAndCompliance|Ops.*Alerts)' -count=1 -v
```

Manager subsystem gate:

```sh
make test-manager
```

Source gates before evidence sync:

```sh
make fmt-check
git diff --check
python3 scripts/quality/update_active_execution_index.py --validate-only
make secret-scan
make contract-check-strict
python3 scripts/quality/check_hexshield_contract_candidate.py
```

HexShield candidate SHA-256 remained unchanged:

```text
297b2ea45c8d18fc7648c52de668c70efc54271e096f634deddc7a44867470e1  evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json
```

## Source Hashes

```text
5cff0bbbac70e7cfd135997eb4b2c06a1afb675ea3078a54c6d239d0826fbcee  services/manager-api/internal/api/backup.go
a85e3b703118d9e69ea7620321c3567fcef4e8e196fdc43d041cd67706738142  services/manager-api/internal/api/backup_test.go
```

## Non-Claims

This is bounded HDNS-CODEX-M4 Manager support-bundle ops-summary redaction hardening only. It does not prove PostgreSQL/WAL PITR restore, destructive isolated restore, recovery reconciliation, production backup custody, clean-target HDNS-T0398, external acceptance, UAT, release, production, or GA readiness.
