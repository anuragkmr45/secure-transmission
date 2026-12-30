# API Contract For Frontend Integration

Backend contract version: `0.22.0-rc3`

This document is the frontend integration contract for the Manager API. The Admin Console now supports both mock mode and API mode against this contract.

## Envelope

All JSON API responses use the same envelope:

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

Errors set `data` to `null` and return one or more objects with `code`, `message`, optional `field`, and `severity`.

## Authentication

- Login: `POST /api/v1/auth/login`
- Current actor: `GET /api/v1/auth/me`
- API tokens are returned only once on create or rotate.
- The frontend must never persist raw API tokens in logs, diagnostics, or support artifacts.

## Fixture Coverage

Golden response fixtures live in `docs/release/api-fixtures/` and cover:

- login and current actor
- ops status
- zones and records
- workflows
- nodes
- topology
- replication
- TSIG custody
- backup
- support bundle
- audit integrity
- security/compliance
- observability metrics summary
- DNSSEC status
- secure DNS status

Regenerate with:

```bash
make frontend-contract-fixtures
```

Validate with:

```bash
make api-contract-smoke
```

## Compatibility Policy

After `0.22.0-rc3`, additive fields and new optional endpoints are allowed only when the frontend continues to build and fullstack smoke still passes. Breaking changes require:

- OpenAPI version update.
- Fixture update.
- Release note entry.
- Frontend coordination.
- Updated API fixtures and API-mode smoke coverage.

Breaking changes include removed fields, renamed fields, changed enum values, changed response envelope, changed auth requirements, or changed default safety behavior.

## Safety Flags Visible To Frontend

The ops status response exposes dangerous feature flags so the frontend can show clear operator state:

- `directDnsApplyEnabled`
- `workflowDnsExecutionEnabled`
- `workflowRollbackEnabled`
- `restoreEnabled`
- `topologyApplyEnabled`
- `dnssecEnabled`
- `secureDnsEnabled`

Disabled states are expected production-safe defaults, not errors.
