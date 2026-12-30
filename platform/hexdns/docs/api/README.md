# HexDNS API Overview

This page maps the current API contract sources used by QA, frontend integration, and operator validation.

## Contract Sources

| Surface | Source |
|---|---|
| Manager API OpenAPI | [../../services/manager-api/openapi/openapi.yaml](../../services/manager-api/openapi/openapi.yaml) |
| HexShield contract OpenAPI | [../../contracts/hexdns-hexshield/v1/openapi.yaml](../../contracts/hexdns-hexshield/v1/openapi.yaml) |
| Bruno API clients | [../../api-clients/bruno/README.md](../../api-clients/bruno/README.md) |
| Frontend contract summary | [../release/API_CONTRACT_FOR_FRONTEND.md](../release/API_CONTRACT_FOR_FRONTEND.md) |
| HexShield application record contract | [../integrations/HEXSHIELD_APPLICATION_RECORD_CONTRACT.md](../integrations/HEXSHIELD_APPLICATION_RECORD_CONTRACT.md) |

## Response Envelope

Manager API JSON responses use a stable envelope:

```json
{
  "data": {},
  "meta": {
    "requestId": "string",
    "timestamp": "RFC3339 timestamp"
  },
  "errors": []
}
```

Error responses set `data` to `null` and return one or more error objects containing `code`, `message`, and optional field-level context.

## Authentication And Tokens

- Login uses `POST /api/v1/auth/login`.
- Current actor inspection uses `GET /api/v1/auth/me`.
- API tokens are returned only at creation or rotation time.
- Raw API tokens must not be written to logs, diagnostics, support bundles, fixtures, or Bruno reports.

## Idempotency And Replay Safety

Manager mutation flows include idempotency and replay-safety behavior in code, migrations, tests, and OpenAPI coverage. Validate the current contract from `services/manager-api/openapi/openapi.yaml` and the Manager Bruno collection before using any release note as the source of truth.

## Bruno Smoke Commands

```sh
make bruno-manager-public-smoke

BRUNO_MANAGER_USERNAME=... \
BRUNO_MANAGER_PASSWORD=... \
make bruno-manager-auth-smoke

BRUNO_HEXSHIELD_TOKEN=... \
make bruno-hexshield-smoke
```

Set `BRUNO_REPORT_DIR=.bruno-reports` only when local JSON/JUnit reports are needed. That directory is ignored by Git.
