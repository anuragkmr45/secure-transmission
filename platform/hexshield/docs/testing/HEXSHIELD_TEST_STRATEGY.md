# HexShield Testing Strategy

Status: AS_BUILT_TEST_REFERENCE
Owner: HexShield engineering
Last verified date: 2026-07-28
Verification method: Current tracker/status review, API contract reconciliation, evidence-readiness validation, and maintained-doc drift scan.

HexShield testing must prove both behavior and security posture. Test depth scales with the selected slice, but secret redaction and production safety checks are mandatory whenever a slice touches logs, transport, DNS, CA, certificate material, generated config, CLI output, audit output, or evidence.

## Current QA Entry Points

For public API QA, start with `docs/api/README.md`, then use `docs/api/CONTROL_PLANE_API_CONTRACTS.md` and `schemas/hexshield-control-plane.openapi.json`.

For runtime QA, use `docs/api/INTERNAL_RUNTIME_CONTRACTS.md` and the relevant runbooks. Public REST/API contract tests do not prove Envoy runtime, xDS/SDS ACK/NACK behavior, backend mTLS, independent probe execution, Keycloak production runtime, OPA production rollout, Docker hardening, HA, backup/restore, or live HexDNS.

Current API contract gates:

```bash
npm run api:contract:check
npm run api:qa:sequence
npm run api:negative
npm run api:frontend-handoff
npm run qa:human:readiness
```

Current evidence/tracker gates:

```bash
npm run tracker:validate
npm run cp7:evidence-readiness-smoke
npm run secret-scan
git diff --check
```

## Verification Levels

- `NONE`: not implemented or not verified.
- `DEV_PARTIAL`: code implemented and basic tests passed, but no full user/operator smoke.
- `DEV_FULL`: unit/contract/build/lint/security/user-perspective smoke passed.
- `QA_PENDING`: ready for QA/e2e/manual acceptance later.
- `QA_FULL`: QA/e2e/manual acceptance passed.
- `BLOCKED`: cannot proceed safely.

Do not claim `QA_FULL` without actual QA/e2e/manual acceptance evidence.

## Unit Tests

Unit tests validate pure logic and edge cases.

Required for:

- config parsing and schema rules
- profile and policy mapping
- environment overlays
- DNS/SAN validation
- TTL and timeout validation
- redaction helpers
- error mapping
- transport policy decisions
- renderer helpers
- certificate expiry calculations

Minimum evidence: command, pass/fail result, affected tracker row IDs, and changed files.

## Contract Tests

Contract tests prove compatibility with external contracts without depending on live systems.

Required for:

- HexDNS Manager API DNS-01 payloads
- typed error mapping from provider responses
- step-ca/private ACME adapter boundaries
- cert-manager DNS01 webhook behavior later
- generated JSON evidence schemas

HexDNS contract tests must use `docs/integrations/hexdns/HEXDNS_ADAPTER_CONTRACT_FOR_HEXSHIELD.md` as the source of truth. They must never call PowerDNS, HexDNS PostgreSQL, zone files, or any internal HexDNS store.

## Integration Tests

Integration tests validate multiple HexShield components with local or lab dependencies.

Required for:

- secure transport plus adapter calls
- step-ca ACME DNS-01 orchestration
- generated proxy config syntax where tools exist
- native protocol helper behavior against test services where practical
- offline package smoke flows

If required services are unavailable, mark the integration test blocked or skipped with evidence. Do not replace unavailable lab dependencies with unsafe production calls.

## CLI Tests

CLI tests verify operator-facing behavior.

Required for:

- help/version commands
- `validate`, `render`, `dns`, `cert`, `audit`, and `entropy` commands as implemented
- `device enroll`, `device revoke`, and `device check` commands as implemented
- GA readiness evidence validation scripts as implemented
- JSON output for CI
- predictable exit codes
- redacted stdout/stderr
- actionable failure messages

CLI tests must assert that raw ACME TXT values, tokens, Authorization headers, private keys, passwords, and secrets do not appear in stdout, stderr, logs, errors, or JSON output.

## User/Operator Smoke Tests

User/operator smoke tests verify the feature from the perspective of a developer, platform engineer, SRE, security engineer, or operator.

Examples:

- S0: developer can run `hexshield --help` or the documented Node equivalent.
- S1: operator can validate a good production mTLS config and see clear failures for unsafe configs.
- S7: operator can run DNS-01 CLI commands with value files and see redacted output.
- S9: platform engineer can dry-run DNS-01 certificate flow and inspect redacted evidence.
- S18A: operator can inspect fixture-backed QRNG OS-HWRNG evidence and see `rawRandomBytesRead=false`.
- S18B: security engineer can audit PQC policy and see strict mode fail without negotiated-group evidence.
- S16: device operator can plan one device enrollment and block one compromised device with a targeted denylist.
- S17A: platform/security/SRE can validate the GA readiness evidence template and see all gates remain QA pending.
- S17B: security owner can review the threat model packet, residual-risk register, and redacted GA-001 evidence while seeing that signoff remains pending.
- S17C: product and SRE owners can review the PRR packet, ownership/support path, rollback plan, open no-go items, and redacted GA-002 evidence while seeing that launch approval remains pending.
- S17: platform/security/SRE can follow GA docs and verify E2E evidence.

Smoke tests should use documented commands and examples, not private internals.

## Security Regression Tests

Security regression tests prove forbidden behavior stays forbidden.

Required coverage over time:

- SSLv2, SSLv3, TLS 1.0, and TLS 1.1 rejected in production.
- TLS 1.2 allowed only with explicit approved exception.
- `http://` rejected in production except explicit dev/lab or legacy loopback paths.
- `insecureSkipVerify`, `rejectUnauthorized=false`, `verify=false`, and equivalent bypasses rejected.
- `sslmode=disable`, `sslmode=allow`, and `sslmode=prefer` rejected for production PostgreSQL helpers.
- mTLS profiles require client cert validation.
- DNS-01 uses TXT-only `_acme-challenge.*` writes.
- HexDNS integration uses Manager API only.
- Broad DNS admin permissions are not required.
- Private keys and tokens are not logged.

## Secret Redaction Tests

Secret redaction tests prevent evidence and logs from becoming secret exfiltration paths.

Required test samples:

- bearer tokens
- Authorization headers
- passwords
- token file contents
- ACME DNS-01 TXT values
- ACME challenge tokens
- private key PEM markers
- known sensitive environment variable names

Tests must cover stdout, stderr, structured logs, error strings, audit JSON, CLI JSON output, docs examples, and tracker evidence where applicable.

QRNG and entropy tests must use fixtures for `/dev/hwrng`, `hw_random` sysfs, rngd/rng-tools evidence, vendor health evidence, and external key-generation evidence. Tests must prove HexShield never reads device bytes, never logs QRNG output, rejects raw seeds/entropy fields in config, and redacts token-like vendor evidence.

PQC tests must use mocked OpenSSL output for OpenSSL 3.5-style capability detection. Strict PQC mode must fail or remain not verified without runtime capability and negotiated-group evidence. Tests must not depend on the local host having OpenSSL 3.5 or PQC-capable TLS negotiation.

## Audit Command Tests

Audit command tests prove `hexshield audit` can act as a CI gate without leaking sensitive evidence.

S15 dev verification covers:

- safe production config audit success
- unsafe production HTTP config failure with redacted JSON evidence
- generated file scanning for unsafe TLS/native settings
- runtime target policy rejection for plaintext production HTTP
- loopback TLS 1.3 live probe test when the local sandbox allows binding
- offline bundle supply-chain verification
- non-zero CLI exit for critical findings

Required later:

- approved non-loopback runtime TLS probes in an isolated QA network
- certificate chain revocation/OCSP/CRL checks when supported
- broader generated-config corpus and CI evidence schema publication

## Offline Packaging Tests

Offline packaging tests prove HexShield can be installed and verified without internet access.

S14 dev verification covers:

- local bundle creation with docs, templates, tests, tracker evidence, checksums, and minimal SBOM
- local checksum verification without external network access
- tamper detection with actionable, redacted errors
- Prometheus text metrics for bundle size, artifact count, network requirement, and verification status
- CLI smoke for create, verify, and metrics commands

Required later:

- release binaries and mirrored images are present in the bundle
- install and verification commands do not require public internet, public CA, or public DNS
- signatures can be verified offline
- dependency versions are pinned and documented
- upgrade and rollback runbooks are tested in an isolated environment

## HexDNS Adapter Tests

Required for HexDNS work:

- capabilities success and auth failures
- present success and idempotent replay
- present unauthorized zone
- check propagated true
- check propagated false mapped to failed propagation
- cleanup success
- cleanup already absent
- cleanup manual conflict safe error
- cleanup-stale threshold validation
- invalid challenge FQDN rejection
- unsafe TTL rejection
- Manager API HTTPS/mTLS production policy
- token and raw TXT redaction
- no direct PowerDNS/PostgreSQL/zone-file access
- dns01-only scope assumptions

## step-ca DNS-01 Tests

Required for step-ca/private ACME work:

- ACME config validation
- trust bundle validation
- dry-run order/challenge/present/check/validate/cleanup workflow
- cleanup on failure
- certificate output permission checks when material storage is implemented
- redacted evidence with `challenge_fqdn`
- no raw ACME TXT value, token, or private key leakage

Live step-ca plus HexDNS E2E is QA/e2e evidence and must not be claimed until actually run.

## Device Onboarding Tests

S16 dev verification covers:

- per-device identity mapping to x509 subject, DNS SAN, URI SAN, and authorization claims
- enrollment planning without private key generation, certificate issuance, step-ca calls, or HexDNS calls
- targeted device revocation records
- denylist checks that block one compromised device without broad rotation
- CLI rejection of raw key, token, and challenge material flags
- operator smoke for `device enroll`, `device revoke`, and `device check`

Required later:

- live device key generation in an approved device/HSM workflow
- live CSR submission and certificate issuance evidence
- device agent or operator install flow QA
- incident-response drill proving one revoked device is blocked in a real service path

## Future QA/E2E Test Sheet Generation

The Markdown tracker is the human-readable source. `trackers/HEXSHIELD_DEV_VERIFICATION_TRACKER.csv` is the machine-readable source for QA sheets when XLSX-safe tooling is not available.

Future QA/e2e sheets should be generated from tracker rows and include:

- row ID
- slice ID
- feature
- persona
- user story
- acceptance flow
- technical tests
- security tests
- expected evidence
- QA owner
- QA result
- defects/MUST_FIX items
- final QA signoff

Do not mark a row `QA_FULL` unless the QA/e2e/manual acceptance result exists in evidence.

## GA Readiness Gate Tests

S17A dev verification covers:

- machine-readable GA readiness gate template
- local validator for required gates
- rejection of `QA_FULL` without evidence files and signoff
- rejection of secret-like evidence strings
- user smoke for validating `evidence/ga-readiness/ga-readiness.template.json`

S17B dev verification covers:

- threat model scope, assets, trust boundaries, and STRIDE review
- residual-risk register with all P0/P1 risks tracked and no accepted risks
- GA-001 evidence preserving `QA_PENDING` and no `QA_FULL` claim
- security-owner review checklist
- user smoke for reviewing `docs/ga/THREAT_MODEL.md`, `docs/ga/RESIDUAL_RISK_REGISTER.md`, and `evidence/ga-readiness/ga-001-threat-model-review.json`

S17C dev verification covers:

- production readiness checklist
- operational ownership model and support path
- rollback plan and go/no-go record
- open no-go items that remain unclosed without evidence or accepted risk
- GA-002 evidence preserving `QA_PENDING` and no `QA_FULL` claim
- user smoke for reviewing `docs/ga/PRODUCTION_READINESS_REVIEW.md`, `docs/ga/GO_NO_GO_RECORD.md`, and `evidence/ga-readiness/ga-002-production-readiness-review.json`

Required later:

- security owner threat model signoff
- production readiness review signoff
- live HexDNS plus step-ca DNS-01 issue/check/cleanup evidence
- docs QA and adopter walkthrough
- client/UI evidence display review

## Minimum Per-Slice Evidence

Every completed slice must update:

- `WORK_QUEUE.md`
- `IMPLEMENTATION_STATUS.md`
- `trackers/HEXSHIELD_DEV_VERIFICATION_TRACKER.md`
- `trackers/HEXSHIELD_DEV_VERIFICATION_TRACKER.csv` when safely editable
- relevant docs

Every final slice result must list files changed, commands run, results, evidence files, security checks, user-perspective smoke result, tracker rows updated, commit hash if committed, and next recommended action.
