---
title: Agent HTTPS certificate-renewal policy guard
status: bounded-implementation
scope: Prevent bearer-only HTTPS Agent certificate renewal from bypassing mTLS reconnect verification
owner_role: Security Engineer
last_reviewed_sha: 6964904
last_reviewed_date: 2026-07-19
supersedes: []
related_requirements: [NFR-SEC-002, NFR-MAT-008, GA-MAT-008]
related_adrs: [ADR-0027, ADR-0031]
---

# Agent HTTPS certificate-renewal policy guard

## Outcome

When Agent certificate renewal is enabled for an HTTPS Manager endpoint, the
configuration must use `authMode=mtls` and `requireMTLS=true`. This prevents a
bearer-only renewal path from accepting a new identity without the bounded
post-renewal mTLS reconnect probe. Explicit HTTP renewal remains available
only when `allowInsecureHTTP=true`, preserving the documented lab compatibility
boundary.

## Evidence

Evidence:

- `services/agent/internal/config/config.go:375-391` — validates the renewal
  transport/auth boundary before accepting the configuration.
- `services/agent/internal/config/config_test.go:221-246` — rejects HTTPS
  bearer renewal and accepts the required mTLS/signed-expiring profile.
- `services/agent/cmd/hexdns-agent/certificate_renewal.go:12-75` — the
  supervised renewal loop remains opt-in and retries without replacing the
  current identity after a failed renewal.
- `services/agent/cmd/hexdns-agent/main.go:1130-1215` — the renewal path stages
  identity material and verifies the renewed Manager connection when the secure
  HTTPS/mTLS boundary is active.

## Dockerized verification

- `make test-agent` — pass for every Agent package.
- Dockerized Go 1.22 `gofmt` on the changed files — pass.
- `git diff --check` — pass.

## Boundary and remaining qualification

This is a configuration fail-closed guard, not production certificate
issuance, CA custody, revocation, rollover, or live reconnect evidence. Agent
identity rotation remains separate from application/workload certificate
rotation, which belongs to SecureCommKit/HexShield or the approved site trust
plane. B0013 remains **In Progress**.

## Current-head rollback correction — `6964904`

The renewal failure path now preserves the previous private key whenever
`HEXDNS_AGENT_CERTIFICATE_KEY_ROTATION_ENABLED=true`. If the post-renewal
mTLS reconnect or the subsequent state-metadata write fails, the Agent restores
the previous certificate, Manager CA, and matching private key as one complete
identity. The earlier path restored only the certificate and CA, which could
leave the old certificate paired with the newly generated key.

Evidence:

- `services/agent/cmd/hexdns-agent/main.go:1130-1215` — captures the prior key
  before renewal and restores the complete identity on both failure paths.
- `services/agent/cmd/hexdns-agent/main.go:1200-1212` — fail-closed helper
  selects key-aware restoration when key rotation is enabled.
- `services/agent/cmd/hexdns-agent/main_test.go:1341-1454` — regression test
  rotates to a replacement identity, restores the previous pair, verifies the
  old fingerprint, and requires a usable TLS key pair.

Dockerized verification at this source passed:

- `make test-agent`
- `make test-manager`
- `make fmt-check`
- `make lint`
- `make test-security`
- `make lab-up; make test-regression; make lab-down` — pass at source
  `2584836c` (code under test is `6964904`), including the Agent secure smoke
  and the full workflow/DNS/HA sequence; scheduler QA was `61/61` across 41
  migrations with exact zero-resource teardown. Retained evidence is
  `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-2584836c-1784464901-995.json`
  with SHA-256
  `914c925b2f6ef6f44843b6a6b49b1d71525436df35513e8a75baa60046c55044`.
- `git diff --check`

This closes a local rollback defect only. It does not prove production mTLS,
CA custody/rollover, revocation, multi-replica continuity, or application /
workload certificate lifecycle, which remains SecureCommKit/HexShield or site
PKI scope.

## Current-head Manager metadata correction — `58df95c6`

The Agent now treats Manager certificate-renewal metadata as part of the
certificate activation contract. `RenewCertificate` rejects renewal responses
missing `nodeCertificate`, `caCertificate`, `certificateFingerprint`, or
`certificateExpiresAt`, and rejects a non-canonical renewal expiry before the
caller can stage local identity material. When a Manager-issued node
certificate is present during enrollment or renewal, the command path requires
the Manager-provided fingerprint and expiry to be present and to exactly match
the parsed certificate before local activation or state metadata persistence.

Evidence:

- `services/agent/internal/enrollment/enrollment.go` rejects incomplete or
  malformed certificate-renewal responses at the Agent client boundary.
- `services/agent/cmd/hexdns-agent/main.go` requires certificate metadata
  fingerprint and expiry, then compares them to the parsed active certificate.
- `services/agent/internal/enrollment/enrollment_test.go` covers missing
  renewal fingerprint, missing renewal expiry, and non-canonical renewal
  expiry.
- `services/agent/cmd/hexdns-agent/certificate_reconnect_test.go` covers
  missing and mismatched Manager metadata before activation for both renewal
  and enrollment, and keeps the reconnect/CA-rollover fixtures on the complete
  metadata contract.
- `services/agent/cmd/hexdns-agent/main_test.go` keeps the wrong-identity
  renewal regression on a complete Manager metadata response so identity
  validation remains the failure under test.

Dockerized verification at this source passed:

- `docker run --rm -v "$PWD/services/agent:/app" -w /app golang:1.24.6 go test ./internal/enrollment -run 'TestRenewCertificateRequiresCompleteManagerMetadata|TestEnrollRequiresCredentialExpiry|TestRotateCredentialRequiresReplacementExpiry' -count=1 -v`
- `docker run --rm -v "$PWD/services/agent:/app" -w /app golang:1.24.6 go test ./cmd/hexdns-agent -run 'TestRenewAgentCertificate(RejectsMismatchedManagerMetadataBeforeActivation|RestoresPreviousIdentityWhenReconnectFails|AcceptsNewNodeCAWithCurrentManagerTrust|RejectsMismatchedNodeIdentityWithoutReplacement)|TestEnrollRejectsMismatchedCertificateMetadataBeforeActivation' -count=1 -v`
- `make test-agent`
- `make fmt-check`
- `make secret-scan`
- `git diff --check`

This is bounded source and Dockerized test evidence only. It does not prove
production mTLS reconnect, CA custody/rollover, revocation distribution,
multi-replica continuity, workload/application certificate lifecycle,
independent QA/UAT, production, or GA. `HDNS-B0013` remains **In Progress**.
