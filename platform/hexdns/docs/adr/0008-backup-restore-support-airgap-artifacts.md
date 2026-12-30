# ADR 0008: Backup, Restore, Support Bundles, and Offline Artifacts

## Status

Accepted for Slice 10.

## Context

HexDNS Airgap is an on-premises infrastructure product. Operators need a recoverable control plane, DR evidence, sanitized diagnostics, and offline artifact foundations before installer and production packaging work.

## Decision

Slice 10 adds Manager-owned backup, restore-plan, support-bundle, and dev offline artifact foundations.

- Backups are tar.gz archives with JSON manifests and SHA-256 checksums.
- Backup contents use a portable JSON fallback for Manager desired state, DNS records, node inventory, workflow state, OpenAPI, migrations, and version metadata.
- Backup verification checks the archive checksum against the manifest/job metadata.
- Restore planning validates manifest structure and produces explicit dry-run steps.
- Restore execution is disabled by default with `HEXDNS_ENABLE_RESTORE=false`.
- Support bundles are sanitized by default and redact known secret-like fields and values before archive creation.
- Offline artifact work is limited to a dev bundle with Manager/Agent binaries, migrations, OpenAPI, docs, lab configs, scripts, image list, placeholders, and a checksum manifest.

## Safety Model

Restore APIs require authentication, RBAC, idempotency keys, and audit events. Planning remains available while execution is blocked. If restore execution is enabled in the future, production-safe restore must create a pre-restore backup and enforce compatibility checks before destructive operations.

Support bundles must not contain raw passwords, API tokens, node credentials, enrollment tokens, private keys, signing keys, API keys, token hashes, or obvious secret markers. Redaction is implemented in the archive builder and covered by tests, but final support policy still needs approval.

## Consequences

Operators can create and verify lab backup artifacts and produce sanitized support bundles. The system now has an offline bundle checksum foundation, but it does not yet provide a production installer, full database replacement, backup encryption, complete SBOM generation, mirrored container images, or signed release artifacts.

## Known Limitations

- Backup archives are marked `not_encrypted`.
- `pg_dump` is not required; Slice 10 uses portable JSON fallback exports.
- Restore execution is plan-only by default and full production restore is deferred.
- Archive streaming is not implemented; download endpoints return local Manager paths.
- Dev offline bundles do not include frontend build artifacts, mirrored image tarballs, final license notices, production SBOMs, or signatures.
- Production backup storage targets, encryption key custody, retention, and restore DR acceptance criteria remain decisions needed.
