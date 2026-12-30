# TSIG Key Management

Slice 15 adds TSIG key generation, redacted metadata APIs, rotation planning, and HA lab transfer proof. Slice 16 adds encryption-at-rest foundations and custody status.

## Defaults

- Default algorithm: `hmac-sha256`
- Rotation interval: `HEXDNS_TSIG_ROTATION_DAYS=90`
- Rotation overlap: `HEXDNS_TSIG_ROTATION_OVERLAP_HOURS=24`
- Automatic rotation: `HEXDNS_ENABLE_TSIG_AUTO_ROTATION=false`
- Secrets mode: `HEXDNS_SECRETS_ENCRYPTION_MODE=disabled|file-key|dev-auto`
- Require TSIG encryption: `HEXDNS_SECRETS_REQUIRE_ENCRYPTION_FOR_TSIG=false`

## API Behavior

TSIG list/create/rotate/revoke APIs return redacted metadata only. Raw TSIG secrets must not appear in normal API responses, logs, diagnostics, support bundles, metrics, or smoke output.

Rotation is staged:

1. Generate a new key version.
2. Store the new key using the configured secrets custody mode.
3. Render both old and new keys on primary and secondary during overlap.
4. Switch transfer policy to the new key.
5. Verify AXFR/IXFR succeeds and unauthorized transfer remains blocked.
6. Revoke the deprecated key after the overlap window.

Additional Slice 16 APIs:

- `GET /api/v1/topology/tsig-keys/custody-status`
- `POST /api/v1/topology/tsig-keys/{id}/deprecate`
- `POST /api/v1/topology/tsig-keys/{id}/revoke`

## Limitations

TSIG secret encryption-at-rest now has a local file-key foundation. Final KMS/HSM custody, production key backup/restore, and ceremony policy are still required before production use.
