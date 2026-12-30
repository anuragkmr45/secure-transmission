# Audit Package

The S15 audit package produces redacted HexShield security evidence for
local CI and operator checks.

Current checks:

- HexShield config schema and production policy validation
- transport-policy validation derived from the config
- generated file scanning for unsafe TLS, plaintext, direct DNS backend access,
  raw secrets, private keys, and raw DNS-01 challenge material
- runtime target URL policy checks with optional loopback-only live TLS probing
- package supply-chain script checks
- optional offline bundle verification
- optional audit event export checkpoint generation and verification

Live runtime probes are disabled by default and restricted to loopback unless an
operator explicitly allows non-local probing. Audit output must not expose raw
secrets, tokens, private keys, Authorization headers, passwords, or raw ACME
DNS-01 values. Audit event checkpoints hash normalized `audit_events` and
`bff_session_events` rows into a bounded, order-sensitive chain digest and emit
only redacted counts, timestamps, and digests.
