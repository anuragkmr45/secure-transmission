# Backup Encryption

Slice 19 adds executable backup archive encryption.

## Configuration

```text
HEXDNS_BACKUP_ENCRYPTION_MODE=disabled|file-key|dev-auto
HEXDNS_BACKUP_REQUIRE_ENCRYPTION=false
HEXDNS_BACKUP_ENCRYPTION_KEY_FILE=
HEXDNS_BACKUP_ENCRYPTION_DEV_AUTO_CREATE=false
```

Default mode is `disabled`. In `file-key` mode the key file must contain 32 raw bytes or a base64-encoded 32-byte key. In `dev-auto` mode a key may be created only when `HEXDNS_BACKUP_ENCRYPTION_DEV_AUTO_CREATE=true`.

## Behavior

- Enabled modes encrypt the generated backup tarball with AES-256-GCM.
- Encrypted archives are stored with a `.enc` suffix.
- The archive checksum covers the encrypted bytes.
- The manifest records encryption status and key ID, not the key.
- Restore planning warns that encrypted backups require the configured backup encryption key.

## Custody

Backup encryption keys are not included in backups, support bundles, diagnostics, logs, or metrics. Operators must maintain offline key escrow and recovery procedures.

## Smoke

```sh
make encrypted-backup-smoke
```

## Limitations

KMS/HSM integration, key rotation, encrypted restore execution, and lost-key recovery policy are future work.
