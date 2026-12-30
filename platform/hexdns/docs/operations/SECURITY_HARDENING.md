# Security Hardening

Slice 18 adds local production-hardening foundations for the Manager control plane.

## Defaults

- Direct DNS apply, workflow execution/rollback, restore execution, and topology apply remain disabled by default.
- Direct DNS apply is also a human-principal operation when explicitly enabled; API tokens with `dns:apply` are denied before provider planning or mutation.
- Password policy defaults to strong checks in `warn` mode for lab compatibility.
- Failed login lockout defaults to 5 attempts.
- Session TTL defaults to 480 minutes.
- API token default TTL is 90 days with a 365-day max.
- Break-glass access is disabled by default.

## Key Environment Variables

- `HEXDNS_PASSWORD_POLICY_MODE=warn|enforce`
- `HEXDNS_LOGIN_MAX_FAILED_ATTEMPTS=5`
- `HEXDNS_SESSION_TTL_MINUTES=480`
- `HEXDNS_API_TOKEN_DEFAULT_TTL_DAYS=90`
- `HEXDNS_BREAK_GLASS_ENABLED=false`
- `HEXDNS_BACKUP_ENCRYPTION_MODE=disabled|file-key|dev-auto`

## Validation

Run:

```bash
make security-hardening-smoke
make secret-scan
```

Known limitation: password history metadata is recorded, but full historical reuse enforcement is deferred.
