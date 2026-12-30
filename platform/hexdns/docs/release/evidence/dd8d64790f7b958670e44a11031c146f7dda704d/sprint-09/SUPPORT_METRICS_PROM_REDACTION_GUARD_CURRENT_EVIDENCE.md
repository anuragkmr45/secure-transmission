# Support Metrics Prometheus Redaction Guard Evidence

Date: 2026-07-30T20:54:56+05:30

Source commit: `e1e9458de21cca3cdada438b036901a52c447ca4`

## Scope

Manager support-bundle generation now writes a bounded aggregate Prometheus projection to `observability/metrics.prom` instead of rendering the live raw metrics snapshot into the support archive.

The support archive preserves aggregate support metrics for HTTP request count, authentication failures, RBAC denials, DNS operations, workflow executions, node apply failures, backup failures and retained label-series count. It drops raw Prometheus labels including HTTP method/path/status labels, RBAC permission labels, DNS operation/result labels, node/site labels and topology pool labels before support archive creation.

The live metrics endpoint and `observability/metrics-summary.json` behavior are unchanged by this slice.

## Regression

Expected-red focused Dockerized regression:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run TestSupportBundleOpsSummaryDropsRawAlertAndMetricLabels -count=1 -v
```

Result before implementation: failed because generated `observability/metrics.prom` exposed raw Prometheus labels containing the retained marker in HTTP path/status labels, RBAC permission labels, DNS operation labels, node site labels and resolver pool labels.

Focused pass after implementation:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run TestSupportBundleOpsSummaryDropsRawAlertAndMetricLabels -count=1 -v
```

Adjacent pass after implementation:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'Test(SupportBundleOpsSummaryDropsRawAlertAndMetricLabels|SupportBundle.*Summary|OpsStatus|OpsAndCompliance|OpsReadEndpointsRejectRequestBodies)' -count=1 -v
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
95dbd8df1e8cd7f0360f5b2fc9df0c1e87c33e28cbb04307d2bdb4ce1ce1c834  services/manager-api/internal/api/backup.go
40059c31dd02517e5b606d45cbfb04f17f69627410fd546d68f4a1ead020a249  services/manager-api/internal/api/backup_test.go
```

## Non-Claims

This is bounded HDNS-CODEX-M4 Manager support-bundle Prometheus metrics export redaction hardening only. It does not prove production monitoring retention, alert routing, support-bundle external redaction signoff, clean-target HDNS-T0398, external acceptance, UAT, release, production, or GA readiness.
