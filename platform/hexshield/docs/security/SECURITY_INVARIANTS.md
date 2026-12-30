# HexShield Security Invariants

Status: canonical SEC-M1 control baseline
Authority: `AGENTS.md`; this document makes the runtime implications auditable.

## Transport and identity

- Production traffic uses TLS 1.3 or mTLS. TLS 1.2 requires an approved,
  evidenced exception. TLS 1.0, TLS 1.1, SSLv2, and SSLv3 are prohibited.
- Plain HTTP is limited to an explicit dev/lab profile and loopback or local pod
  boundary. A lab Compose file is not a production deployment template.
- Service-to-service, device-to-server, admin, and other high-trust traffic uses
  mTLS with exact DNS SAN or approved SPIFFE URI SAN verification.
- `insecureSkipVerify`, `rejectUnauthorized=false`, `sslmode=disable`, trust-all,
  hostname-verification bypass, default gateway routes, and default TLS filter
  chains are prohibited.
- OIDC validates state, nonce, PKCE S256, issuer, audience, authorized party,
  signature, algorithm, time claims, and exact redirect binding. Credentials are
  never forwarded across redirects.

## Authorization and state

- Protected operations fail closed when authentication, OPA, policy input, or
  policy verification is unavailable or undefined.
- Authorization binds actor, role, resource, environment/site, operation,
  generation, content digest, correlation ID, approval, and approval expiry where
  the operation is security-sensitive.
- xDS/SDS identity and resource authorization are node-scoped. A candidate is not
  current or last-known-good until the intended Envoy has ACKed the exact issued
  nonce, version, resource set, and content digest.
- Mutations, outbox effects, DNS writes, issuance, activation, rotation, restore,
  and import are idempotent and replay/rollback resistant.
- Restore never reactivates stale outbox work, xDS/SDS state, revoked keys,
  expired certificates, retired trust, or stale policy. Processing stays blocked
  until forward recovery reaches a new auditable generation.

## DNS and PKI

- HexDNS integration uses HexDNS Manager API only. HexShield never calls
  PowerDNS directly, writes HexDNS PostgreSQL, or writes zone files.
- DNS-01 credentials have only `dns01` scopes and zone allow-lists. Writes are
  TXT-only under `_acme-challenge.*`, carry idempotency keys, and never request
  broad DNS administration.
- `propagated=false` is a failed DNS-01 check even when HTTP status is 200.
- Cleanup removes only the exact automation-owned TXT value and preserves manual
  and sibling values.
- Private keys are isolated to the minimum service identity, stored through an
  approved custody provider or restrictive atomic filesystem path, never exposed
  through APIs/UI/logs/metrics/traces/evidence/backups, and never silently fall
  back from a required HSM/TPM/PKCS#11 provider.
- HexShield uses standard cryptographic libraries; it does not implement custom
  cryptography, TLS, KEMs, randomness, or certificate parsing.

## Secrets, evidence, and release

- Raw secrets, credentials, tokens, passwords, private keys, Authorization
  headers, ACME account material, and DNS-01 TXT values never appear in logs,
  errors, responses, docs examples, metrics, traces, tests, commits, or evidence.
- Evidence distinguishes runtime, fixture, mock, manual, external, and human
  signoff. Scanner silence, a target document, or an unexecuted command is not a
  pass.
- Release/import verification authenticates provenance and verifies every actual
  artifact byte, rejects added/omitted files and unsafe links/paths, and enforces
  rollback policy before installation.
- No `LOCAL_SECURITY_MATURE`, `QA_FULL`, `PRODUCTION_READY`, or equivalent claim
  is made while its required evidence or external approval is absent.

When a requirement affecting TLS, mTLS, DNS scope, CA trust, key custody, or
secret handling is ambiguous, the affected path is `BLOCKED` rather than guessed.
