# Compliance Reporting

Slice 18 added Manager APIs for a local compliance summary/report. Slice 19 extends the report with enterprise identity, MFA readiness, local audit anchoring, and executable backup encryption status. Reports are generated in-process and do not send telemetry outside the air-gapped deployment.

## APIs

- `GET /api/v1/security/compliance/summary`
- `POST /api/v1/security/compliance/report`

The report includes:

- password policy status
- lockout policy status
- session policy status
- API token policy status
- identity provider status
- MFA policy readiness
- audit integrity status
- backup encryption policy status
- TSIG custody summary
- desired-state signing status
- node certificate expiry summary
- support bundle redaction status
- offline bundle verification note
- known gaps

## Validation

```bash
make compliance-smoke
make identity-smoke
make audit-anchor-smoke
make encrypted-backup-smoke
```

Known limitation: the report is an operational summary, not a formal compliance attestation.
