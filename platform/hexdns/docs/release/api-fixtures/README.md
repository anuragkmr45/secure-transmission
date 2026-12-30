# Frontend API Contract Fixtures

These JSON files are deterministic frontend integration fixtures for backend contract `0.22.0-rc3`.

Regenerate:

```bash
make frontend-contract-fixtures
```

Validate:

```bash
make api-contract-smoke
```

Fixtures intentionally use redacted placeholders instead of raw tokens, credentials, TSIG secrets, private keys, or passwords.
