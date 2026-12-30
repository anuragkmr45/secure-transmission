# Secret Redaction and Safe Logging

S2 defines HexShield's central redaction and safe logging core.

All future code that writes operator output, adapter errors, structured logs, or evidence must pass through `internal/logging/redaction.js` or `internal/logging/logger.js`.

## Redacted By Default

The redaction helpers remove or mask:

- Authorization headers
- bearer tokens and token assignments
- passwords and password-like aliases
- API keys and client secrets
- private key PEM blocks and key fields
- URL credentials
- sensitive URL query parameters
- ACME DNS-01 TXT value fields such as `value`, `expected_value`, `challenge_value`, and `acme_txt_value`
- QRNG and entropy seed fields such as `seed`, `randomSeed`, `seedFile`, `rawEntropy`, `entropyBytes`, `qrngBytes`, `randomBytes`, `hwrng_dump`, and `rng_dump`
- QRNG vendor health tokens and API-key style fields such as `qrngToken`, `qrng_api_key`, and `vendorHealthToken`
- caller-provided known sensitive runtime values

`challenge_fqdn` is intentionally preserved because it is operational metadata, not the raw TXT value.

## QRNG Evidence

QRNG OS-HWRNG support is evidence-only. HexShield must not read, log, store, or print raw QRNG bytes or seed material. Vendor health dumps may include serial numbers, support identifiers, or tokens; operators must redact those dumps before placing them in evidence directories.

REST QRNG support is out of scope for this slice. QRNG API tokens and QRNG REST configuration must not be accepted in `hexshield.yaml`.

## Safe Logging

Use `createSafeLogger()` for JSON-line logs:

```js
import { createSafeLogger } from "../internal/logging/logger.js";

const logger = createSafeLogger();
logger.info("dns challenge prepared", {
  challenge_fqdn: "_acme-challenge.api.example.test.",
  expected_value: "<redacted>",
});
```

The logger redacts both message text and structured fields before writing to the stream.

## Evidence Rules

Tracker rows, docs, and test evidence may reference field names and redacted placeholders only. They must not include raw tokens, passwords, private keys, Authorization header values, or raw ACME DNS-01 TXT challenge values.
