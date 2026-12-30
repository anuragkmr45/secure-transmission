# Audit Integrity

New audit events include a SHA-256 hash chain:

- `previous_hash`
- `event_hash`
- `hash_algorithm`

Legacy events remain readable. If the audit table contains only legacy events, integrity status is reported as `unverifiable` rather than failed.

## APIs

- `GET /api/v1/audit/integrity/status`
- `POST /api/v1/audit/integrity/verify`
- `GET /api/v1/audit/export`

All endpoints require `audit:read`; verification also writes an audit event.

## Validation

```bash
make audit-integrity-smoke
```

Known limitation: this is tamper evidence in the Manager database, not external WORM storage or notarization.
