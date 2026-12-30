# Logging Package

This package owns S2 redaction and safe logging behavior.

Use these helpers for all later CLI output, adapter errors, logs, and audit evidence:

- `redactSensitive(value, options)` for strings and primitive diagnostics.
- `redactObject(value, options)` for structured output.
- `redactError(error, options)` for safe error details.
- `createSafeLogger(options)` for JSON-line logs that redact message and fields before writing.

Important behavior:

- Authorization headers, bearer tokens, passwords, private key blocks, URL credentials, sensitive query parameters, ACME DNS-01 TXT values, and known runtime secret values are redacted.
- `challenge_fqdn` is not redacted because operators need it for troubleshooting and it is not the raw TXT value.
- `value`, `expected_value`, `challenge_value`, and `acme_txt_value` fields are redacted fail-closed because future DNS-01 adapter responses must not expose raw TXT values.
- Error stacks are omitted by default. Only include stacks in local debugging after they have been redacted.

Never print raw secrets, tokens, private keys, or ACME DNS-01 challenge values in examples, tests, logs, tracker evidence, or docs.
