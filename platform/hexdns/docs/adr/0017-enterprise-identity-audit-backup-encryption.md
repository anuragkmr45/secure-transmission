# ADR 0017: Enterprise Identity, Audit Anchoring, and Backup Encryption

## Status

Accepted for Slice 19.

## Context

HexDNS Airgap now has local authentication, RBAC, audit hash-chain metadata, support bundles, backup planning, HA topology validation, and compliance summaries. Production deployments still need stronger foundations for enterprise identity integration, MFA readiness, exportable audit evidence, and encrypted backups.

The product must remain air-gapped. No SaaS identity provider, public notarization service, or online telemetry can be required at runtime.

## Decision

- Local authentication remains enabled and is the default provider.
- LDAP/AD and OIDC provider records are modeled and validated, but runtime enterprise login remains disabled by default.
- Group-to-role mapping validation exists before enabling a future external login path.
- MFA is represented as a policy object with TOTP/WebAuthn placeholders, disabled by default.
- Audit export supports redacted JSONL plus SHA-256 export hash.
- Audit anchoring writes local anchor files containing export hashes and hash-chain summary metadata.
- Backup archives are encrypted with AES-256-GCM when `HEXDNS_BACKUP_ENCRYPTION_MODE=file-key` or explicit dev-auto mode is configured.
- Backup encryption keys are never written into backup archives, support bundles, diagnostics, metrics, or logs.

## Consequences

- Operators can validate identity-provider and group-mapping configuration without depending on external LDAP/OIDC servers in tests.
- Compliance reports can show enterprise identity and MFA gaps honestly.
- Audit evidence can be exported and anchored locally for offline custody workflows.
- Encrypted backup archives are executable in lab/dev and production file-key mode, but restore key custody remains an operational responsibility.

## Limitations

- LDAP bind, OIDC login, TOTP enrollment, and WebAuthn flows are not implemented in this slice.
- Local-file audit anchors are tamper-evident evidence records, not WORM storage or third-party notarization.
- Backup encryption uses local file-key custody only; KMS/HSM integration is future work.
- Losing the backup encryption key makes encrypted backups unrecoverable.
