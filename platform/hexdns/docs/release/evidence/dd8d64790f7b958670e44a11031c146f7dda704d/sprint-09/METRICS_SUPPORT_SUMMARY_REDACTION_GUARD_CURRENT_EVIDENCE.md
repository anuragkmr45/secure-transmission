# Metrics Support Summary Redaction Guard Evidence

Date: 2026-07-30T20:44:32+05:30

Source commit: `72dc1675bdbbfb7dc84a1129bd280e1f2f202198`

## Scope

Manager support-bundle generation now writes a bounded metrics projection to `observability/metrics-summary.json` instead of the raw `OpsMetricsSummary` object.

The support archive preserves metric totals and the number of retained label series. It drops raw metric label keys including HTTP method/path/status labels, RBAC permission labels and DNS operation/result labels before support archive creation.

The live `GET /api/v1/ops/metrics-summary` endpoint is unchanged.

## Regression

Expected-red focused Dockerized regression:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run TestSupportBundleOpsSummaryDropsRawAlertAndMetricLabels -count=1 -v
```

Result before implementation: failed because generated `observability/metrics-summary.json` exposed raw `labels` entries containing retained HTTP path, RBAC permission and DNS operation label strings.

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
107c9a59d0c93e8c99c9aa65dbd373f4e3ee90cd3320ca6d021a92d37b976a50  services/manager-api/internal/api/backup.go
87c3522bb6946d7be5793e22dd22611a6dc1f76c9e9c579d7e0c391310913da1  services/manager-api/internal/api/backup_test.go
```

## Non-Claims

This is bounded HDNS-CODEX-M4 Manager support-bundle metrics-summary redaction hardening only. It does not prove production monitoring retention, alert routing, support-bundle external redaction signoff, clean-target HDNS-T0398, external acceptance, UAT, release, production, or GA readiness.
