---
title: Agent desired-state trust-anchor startup validation
status: current-source evidence
source_sha: e84a4ae250d0796f2bcc3509018c284db2e665fa
scope: Agent configuration fail-closed validation
---

# Agent desired-state trust-anchor startup validation

## Result

Commit `e84a4ae250d0796f2bcc3509018c284db2e665fa` makes an enabled
desired-state signature policy a startup invariant. The Agent now refuses to
load configuration when the configured signing public-key file is missing,
unreadable, empty, oversized, a symlink, malformed PEM/PKIX, or not an
Ed25519 public key. Errors are generic and do not echo the configured path.

This is a node-side trust-anchor guard. It does not issue or rotate workload
certificates, perform CA rollover, or prove production Manager mTLS/reconnect.

## Evidence

Evidence:

- `services/agent/internal/config/config.go:347-385` requires a non-empty
  `desiredStateSigningPublicKeyFile` and validates it whenever
  `VerifyDesiredStateSignature` is enabled.
- `services/agent/internal/config/config.go:388-413` uses `os.Lstat`, rejects
  non-regular files and symlinks, bounds the file to 16 KiB, parses PEM/PKIX,
  and requires `ed25519.PublicKey` without exposing path details in errors.
- `services/agent/internal/config/config_test.go:279-305` covers missing and
  invalid trust-anchor files as expected-red configuration cases.
- `services/agent/internal/config/config_test.go:14-28,128-146,263-277`
  builds real Ed25519 PKIX test keys for valid required-mTLS and renewal
  configurations.
- `services/agent/internal/signing/signing.go:72-83,129-154` remains the
  delivery-time verifier for the signed desired-state payload; startup
  validation complements, but does not replace, payload verification.

The focused expected-red test failed against the pre-change implementation
and passed after the guard was added. Dockerized `make test-agent` and
`make fmt-check` passed after the commit. `make lint` passed for the same
source contents. The corrected lab sequence (`make lab-up`, then
`make lab-agent-secure-smoke`, then `make lab-down`) also passed Agent enrollment,
pinned signed desired-state
verification, node-authenticated lease renewal, health-gated reporting, and
exact lab teardown. The known pinned
linux/amd64 Unbound emulation warning on the ARM64 host remains a separate
clean-target limitation.
