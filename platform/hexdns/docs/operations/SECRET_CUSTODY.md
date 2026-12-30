# Secret Custody

Slice 16 adds a local encryption-at-rest foundation for Manager-held TSIG secrets.

## Modes

- `HEXDNS_SECRETS_ENCRYPTION_MODE=disabled`: default compatibility mode. TSIG keys are stored as before, with warnings in custody status.
- `HEXDNS_SECRETS_ENCRYPTION_MODE=file-key`: loads a 32-byte base64 key from `HEXDNS_SECRETS_KEY_FILE`.
- `HEXDNS_SECRETS_ENCRYPTION_MODE=dev-auto`: creates a local development key only when `HEXDNS_SECRETS_DEV_AUTO_CREATE=true`.

`HEXDNS_SECRETS_REQUIRE_ENCRYPTION_FOR_TSIG=true` blocks TSIG create/rotate when no encryption manager is enabled.

## API Behavior

Normal TSIG APIs return redacted metadata only:

- key id/name/algorithm/status
- encryption status
- key ID
- custody warnings
- rotation/revocation timestamps

Raw TSIG secrets are not returned by list/status APIs, diagnostics, support bundles, or metrics.

TSIG create, rotate, deprecate and revoke are human-principal operations. API tokens with `topology:tsig_write` are denied before secret generation or key-status mutation.

## Production Gaps

Final production custody still needs decisions for KMS/HSM support, key rotation ceremony, backup/restore of encrypted payloads, and break-glass recovery.

Slice 17 production HA validation treats unencrypted TSIG custody as a production failure in inventory validation unless an approved custody mode is modeled. Deployment plans report custody status but never include raw TSIG secrets.
