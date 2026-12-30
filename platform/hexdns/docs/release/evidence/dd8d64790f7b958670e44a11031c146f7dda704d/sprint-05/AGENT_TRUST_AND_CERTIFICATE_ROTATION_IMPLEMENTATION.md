# B0013 Agent Trust and Certificate Rotation Implementation Candidate

## Scope and evidence boundary

This record describes a bounded current-worktree candidate for `HDNS-B0013` against immutable source baseline `dd8d64790f7b958670e44a11031c146f7dda704d`. It is source, pinned Go 1.22 unit/integration, local PostgreSQL migration, and repository regression evidence. The current candidate now includes an opt-in supervised Agent renewal loop with bounded interval/window validation and fail-closed retry behavior, plus a packaged/on-prem explicit-mTLS guard. It is not an end-to-end mTLS handshake/reconnect run, production CA custody, anti-replay generation/fencing proof, independent QA, UAT, release, or GA evidence.

## Expected-red evidence

- A configured Agent verification key was overridden by an attacker-controlled embedded key and the attacker-signed payload verified.
- Required operational mTLS configuration and checked Manager-client construction APIs were absent; expiry enforcement accepted missing `expiresAt`, missing `issuedAt`, stale issue time, and no nonce.
- Agent configuration accepted unknown security fields, unsafe auth combinations, invalid security booleans, and invalid desired-state maximum ages.
- Certificate storage accepted an empty certificate, accepted a certificate for another private key, and followed a certificate-path symlink into an unrelated file.
- Manager PKI had no identity-scoped CSR signer; enrollment and renewal copied caller-selected Subject and DNS/IP SAN values.
- Manager had no bounded previous-fingerprint overlap field; the old certificate was rejected immediately after renewal.
- Manager overlap configuration accepted zero, nonnumeric, and greater-than-one-day windows.
- Review-driven expected-red tests then proved that mixed-case `MTLS` passed validation without normalization, a desired-state validity interval could exceed the configured maximum age, and an unknown Subject OID could bypass the CSR extra-attribute check.

## Implemented candidate

- An Agent with `verifyDesiredStateSignature=true` must configure a local Ed25519 trust-key file. The configured key is authoritative; embedded key metadata must match it and cannot replace it.
- Desired-state expiry enforcement now requires `nonce`, `issuedAt`, and `expiresAt`, rejects invalid or expired intervals, rejects issue time more than five minutes in the future, and bounds both current age and the complete issue-to-expiry interval. Reconciliation also requires the response `nodeId` to exactly match local node identity before rendering or activation.
- Agent JSON config rejects unknown fields and trailing values. Explicit mTLS requires an HTTPS Manager plus readable CA, node certificate, and node private key; missing or invalid material returns an error instead of falling back to a bearer-only/default client. `auto` over HTTP remains an explicit lab-compatibility path and is not mTLS. Plain HTTP is rejected unless the new `allowInsecureHTTP=true` JSON field or `HEXDNS_AGENT_ALLOW_INSECURE_HTTP=true` environment variable is explicitly set. The default is false, the three HTTP lab fixtures opt in visibly, and the on-prem VM3 profile remains HTTPS/mTLS with `HEXDNS_AGENT_REQUIRE_MTLS=true`; diagnostics reports the effective flag.
- Agent enrollment and renewal validate that the returned node certificate matches the locally held private key, is currently valid, chains to the returned or existing Manager CA, and has client-auth usage. Fully validated CA/certificate bytes are individually replaced with synced temporary files and atomic rename, replacing rather than following destination symlinks. Actual stored certificate fingerprint/expiry are derived locally rather than trusted from response metadata.
- Manager enrollment binds CSR Common Name and the complete DNS SAN set to the requested node hostname. Renewal binds both to the already authenticated node hostname. Standard or unknown extra Subject attributes, email/URI identities, IP SANs, alternate DNS SANs, or a different Common Name are rejected.
- Migration 021 adds fingerprint-only `node_certificate_overlaps` records with expiry and revocation fields. Renewal records the previously active fingerprint and changes the active fingerprint in one Manager database transaction. Certificate authentication accepts the previous fingerprint only until the overlap expires and never for a disabled node.
- `HEXDNS_NODE_CERT_ROTATION_OVERLAP_MINUTES` defaults to 15 and is constrained to 1..1440. The Agent secure-lab script now pins the Manager signing public key before enabling signature/expiry verification.
- Agent node-identity renewal can be enabled explicitly with `HEXDNS_AGENT_CERTIFICATE_RENEWAL_ENABLED=true`. The loop checks the local certificate immediately and at a bounded interval (`HEXDNS_AGENT_CERTIFICATE_RENEWAL_INTERVAL_SECONDS`, default 3600) and requests renewal only inside a bounded expiry window (`HEXDNS_AGENT_CERTIFICATE_RENEWAL_WINDOW_SECONDS`, default 30 days). Check, Manager, certificate validation and storage failures leave the active material untouched; after a metadata-persistence failure following validated replacement, the Agent attempts to restore the previous identity before retrying. Default paths now write the node certificate followed by the Manager CA chain to an immutable mode-0600 generation under `certs/node-identity-generations/` and atomically replace `certs/node-identity.current`; pointer validation rejects traversal and symlink targets. A missing pointer falls back to the compatibility `node-identity.pem` bundle, and explicit direct-file paths retain the mode-0600 rotation journal for interrupted writes. The default remains disabled and no workload/application certificate is handled by this loop.
- The packaged Agent image and on-prem VM3 profile now default to explicit `mtls` with `HEXDNS_AGENT_REQUIRE_MTLS=true`; missing or non-mTLS operational configuration fails closed. Commit `146e87a` strengthens this boundary so required mTLS also rejects configuration unless desired-state signature verification and expiry enforcement are enabled. The lab secure-agent smoke intentionally uses `auto` over HTTP as a compatibility-only path, so this setting does not constitute live production handshake, reconnect, signing, expiry, or rollout evidence.
- The on-prem VM3 profile additionally sets `HEXDNS_AGENT_VERIFY_DESIRED_STATE_SIGNATURE=true`, `HEXDNS_AGENT_DESIRED_STATE_EXPIRY_ENFORCED=true`, and a fixed public-key path under an operator-provisioned read-only trust directory. A missing or malformed verification key fails closed when an envelope is verified; the signing private key is not mounted. This is configuration/unit evidence, not key-custody, rotation, or live signed-delivery proof.
- Reconciliation and renewal share a process-local `agentStateMu` around their state read-modify-write paths so a successful certificate metadata update cannot be overwritten by a concurrent desired-state snapshot.

## Tests and gates

- Focused Agent signing, mTLS, config, desired-state scope/freshness, certificate-storage, command and reconciliation tests pass in pinned `golang:1.22-alpine`.
- `TestLoadEnforcesExplicitMTLSWhenRequired` now proves the secure profile retains signed/expiring desired-state policy, and `TestLoadRejectsRequiredMTLSWithoutSignedExpiringDesiredState` proves either missing policy fails closed. Dockerized `make test-agent`, `make lint`, and full `make test` pass at commit `146e87a`.
- Focused Manager PKI proves exact identity acceptance plus Common Name, SAN and subject-injection denial. Manager API integration proves malicious enrollment/renewal rejection, valid renewal, and immediate old-certificate retry acceptance during overlap.
- A focused store test proves a previous fingerprint is accepted only before its overlap deadline and remains rejected for a disabled node.
- Repository-wide `make test` passes every Manager and Agent package after the correction.
- At exact committed source `4413235d`, the authorized same-daemon ARM64 frontend aggregate `t0395-4413235d-48620` passed BFF PostgreSQL custody 16/16, BFF/session/OIDC 101/101, SSR/CSP 24+6, builds, zero-error lint, scans, and 144/144 browser/API/mock contracts with zero skipped/flaky/unexpected results. Retained evidence is `.hexdns-airgap-work/frontend-quality-evidence/t0395-4413235d-48620.json` with SHA-256 `9ebecfe67c573d6643485082e082eff1cb6d2b5082b38e05725d6a825ea28143`; exact cleanup and source stability passed. This is same-daemon evidence only and does not close clean-target `HDNS-T0398`.
- A static migration test proves ordered, gap-free migration names and the required migration 021 table, foreign key, expiry, revocation, check, and partial-index clauses.
- Fresh local PostgreSQL migrations, including migrations 020 and 021, completed during the Manager security, workflow, DNS, and secure-Agent lab smokes. The secure-Agent smoke then enrolled a node, pinned the Manager desired-state verification key, verified the signed desired state, completed the health gate, and reported the result. Its `authMode: auto` connection remained HTTP lab compatibility, so this is not mTLS handshake or reconnect evidence.
- Review-driven focused reruns pass for authentication-mode normalization, bounded validity interval, unknown Subject OID rejection and a positive configured-trust-key signature.
- `make build-manager`, `make build-agent`, `make fmt-check`, `make lint`, and Bash syntax checks for the changed lab scripts pass. Two sandboxed parallel/standalone format or Agent-build attempts were denied Docker-socket access before compilation; their authorized serial reruns passed.
- Final synchronization passes 38 documents plus 12 ADRs, 526 tracker rows with 77 Done and zero Ready, 386/386 traceability, 116/116 validator tests, 179/179 route parity, 13/13 version projections, 11/11 Compose renders, secret scan and diff hygiene. The 362 strict runtime-hardening findings remain open. Incremental worktree fingerprint: `bd8fd542f8ea406d8ca6ca3cdf8ba3d703825c9362daa59907658a162b69050f`.
- The final lab cleanup stopped and removed all project containers and networks; persistent lab volumes were intentionally retained by `make lab-down`.

## Current-source secure-Agent smoke refresh

On 2026-07-18 the secure Agent smoke first exposed a stale harness assertion
that required flat `node-cert.pem` and `manager-ca.pem` files. The current
default path intentionally writes a validated mode-0600 generation under
`certs/node-identity-generations/` and atomically activates it with
`certs/node-identity.current`; the private key remains `node-key.pem`. The
harness was corrected to validate the safe pointer basename and resolved
generation bundle, with the legacy split-file path retained for compatibility.

The corrected `make lab-agent-secure-smoke` then passed enrollment, pinned
desired-state verification, signed desired-state processing, health-gated
promotion/reporting, lease renewal, sanitized dead-letter retry, certificate
fingerprint reporting and certificate renewal. `make test-agent` passed all
Agent packages in pinned Go 1.22. The smoke's `authMode=auto`/HTTP transport is
an explicit `allowInsecureHTTP=true` lab compatibility path and does not claim
live production mTLS handshake/reconnect, CA rollover, or workload/application
certificate custody. A plain HTTP Agent configuration without that explicit
flag now fails closed before the Agent starts.

```text
qa_contract_correction=flat split-file expectation -> generation-pointer validation
secure_agent_smoke=pass
agent_unit=pass
production_mtls=unverified
workload_certificate_owner=SecureCommKit/HexShield or approved site trust plane
plain_http_default=disabled; explicit_lab_opt_in_required
product=NO-GO / UNVERIFIED
```

## Manager-to-PowerDNS API TLS boundary

The Manager PowerDNS provider now has a separate, explicit transport boundary
for the PowerDNS HTTP API. When `HEXDNS_POWERDNS_API_URL` is HTTPS, the client
can load an operator-provided CA bundle, enforce TLS 1.2 or newer, set an
explicit server name when required by routed deployments, and present an
optional client certificate/key pair for PowerDNS mTLS. A client certificate
without its key (or the reverse), unreadable or malformed trust material, and
TLS settings on an HTTP URL fail startup. The implementation does not expose
an insecure-skip-verification switch, and rejects injected custom HTTP clients
whenever an HTTPS URL or TLS setting is configured so test/dependency
injection cannot bypass the configured transport policy.

The on-prem VM1 template mounts `/pdns-tls` read-only and exposes the matching
environment variables, while retaining HTTP as the explicit lab/default
compatibility path. This boundary does not provision or rotate the PowerDNS
server certificate. The PowerDNS listener certificate and its renewal,
revocation, and CA custody remain site-PKI/HexShield/SecureCommKit
responsibilities. Likewise, application/workload certificates remain outside
HexDNS; its ACME DNS-01 code publishes temporary TXT proof only. Agent
node-identity renewal is the separate opt-in Manager/Agent PKI path described
above.

Evidence:

- `services/manager-api/internal/dns/powerdns.go:20-147`
- `services/manager-api/internal/dns/powerdns_test.go:20-117`
- `services/manager-api/internal/config/config.go:80-91,180-187`
- `services/manager-api/cmd/hexdns-manager/main.go:275-290`
- `deploy/onprem/docker-compose.vm1-management.yml:54-75`
- `deploy/onprem/.env.example:117-128`
- `deploy/onprem/README.md:142-159`
- `docs/architecture/AS_BUILT_HEXDNS_V1.md:214-231`

Classification: `VERIFIED_CODE`, `VERIFIED_CONFIGURATION`, `VERIFIED_TEST`,
`PARTIAL_RUNTIME`. No production PowerDNS TLS listener, certificate lifecycle,
or live mTLS qualification is claimed.

## Security and recovery review

- Manager still stores only certificate fingerprint/subject/expiry and overlap fingerprints; node private keys remain Agent-local.
- Old-fingerprint overlap mitigates response-loss lockout, and the opt-in renewal loop retries bounded failures. The pointer journal restores the previous active generation after an interrupted pointer write, while direct-file paths retain the complete-pair journal. HTTPS `mtls`/`auto` renewal now performs a bounded authenticated heartbeat with the new identity and restores the prior identity if that probe fails; HTTP/bearer lab mode skips it. Manager renewal also purges expired/revoked overlap rows in the same transaction before retaining the prior fingerprint, and the Manager housekeeping worker repeats that purge at a validated interval; this is metadata cleanup, not renewal or an explicit revocation workflow. Live production reconnect evidence, explicit retirement/revocation workflow, CA rollover protocol, key policy and external-CA/HSM custody evidence remain open.
- The default certificate generation is atomically switched only after complete validation, so a TLS reader cannot observe a new certificate with an old CA or vice versa. Pointer and generation paths reject traversal/symlink targets and retain the previous generation for recovery. Explicit direct-file paths are each atomically replaced only after complete validation and use a mode-0600 journal to restore the previous pair after an interrupted write. This is local generation activation, not proof of CA rollover or live trust retirement.
- The raw Agent configuration default remains bearer for developer compatibility, while the packaged image and on-prem VM3 profile force explicit `mtls` with `HEXDNS_AGENT_REQUIRE_MTLS=true` plus signed/expiring desired-state verification; `auto` permits HTTP only for lab compatibility. No live production deployment proves the handshake, reconnect, signing-key custody/rotation or expiry policy end to end.
- Signed-state freshness is not a durable monotonic anti-replay protocol. Highest-seen generation/hash, zone/recovery epoch, lease, fencing, trusted time, key-ID rotation bundle, and durable inbox remain absent.
- The Agent state file still contains the bearer node credential in plaintext under `0600`; no encryption-at-rest control was added.

## Status

### Latest bounded overlap-retirement checkpoint

The current worktree adds `POST /api/v1/nodes/{id}/certificates/revoke`. It requires `nodes:write` plus a human principal and a valid SHA-256 fingerprint, refuses the active node fingerprint, marks only a live retained overlap revoked, appends a redacted audit event, and keeps the SeedStore and PostgreSQL implementations behaviorally aligned. Focused API and store tests prove an API token is denied, the active identity remains usable, the previous identity is rejected after human retirement, and repeat/missing/active requests fail closed. This is a control-plane retirement record; it does not revoke a live workload certificate, rotate a CA, or prove Agent reconnect.

Evidence:

- `services/manager-api/internal/api/node.go:339-369`
- `services/manager-api/internal/store/node_postgres.go:375-422`
- `services/manager-api/internal/store/node_seed.go:385-426`
- `services/manager-api/internal/api/node_certificate_revocation_test.go`
- `services/manager-api/internal/store/node_certificate_overlap_test.go`
- `services/manager-api/openapi/openapi.yaml:/api/v1/nodes/{id}/certificates/revoke`

The implementation is source-tested and OpenAPI route parity is `191/191`; independent PostgreSQL/Agent reconnect, production mTLS enforcement, CA/key custody/rollover, and workload-certificate lifecycle evidence remain open.

`HDNS-B0013` is **In Progress**, not Done. The bounded trust-key, freshness/scope, CSR-binding, certificate-storage, fingerprint-overlap, renewal-time and interval-based expired/revoked-overlap cleanup, generation-pointer activation, crash-recovery journal, post-activation HTTPS reconnect probe, and local migration defects are corrected in source and pinned tests. Commit `146e87a` now makes the explicit required-mTLS profile fail closed unless signed and expiring desired-state policy is configured. The opt-in supervised renewal check/retry loop and metadata-failure identity restoration are source-tested, but mandatory live TLS/reconnect and response-loss QA, CA/key custody and rollover, durable monotonic anti-replay/fencing, independent QA, UAT, release and GA evidence remain open; the new endpoint is source-tested bounded retirement only. Product, release, UAT, and GA remain **NO-GO / UNVERIFIED**.

### Latest heartbeat identity-boundary checkpoint

The Manager heartbeat handler now clears certificate fingerprints from bearer-authenticated telemetry and from TLS peers that match only a retained overlap. It persists a fingerprint only when the peer certificate fingerprint matches the node's current Manager identity. Focused API tests prove that a bearer payload cannot claim an identity and that an old overlap heartbeat cannot roll the active fingerprint back after renewal. This closes an unverified telemetry-to-identity write path; it does not prove live production mTLS, reconnect-before-retirement, CA rollover, or workload-certificate lifecycle.

The SeedStore and PostgreSQL `RecordNodeHeartbeat` implementations now preserve certificate fields only in the heartbeat observation row; they no longer update Manager-owned node certificate fingerprint or expiry metadata. Certificate renewal remains the only normal active-identity writer, and focused store coverage proves telemetry cannot replace the current identity.

Certificate authentication now also fails closed when the active node certificate has a populated expiry that is past or malformed. PostgreSQL applies the expiry predicate in the fingerprint lookup, while SeedStore mirrors the same behavior and retains compatibility only for legacy records with no expiry metadata. Retained overlap certificates continue to use their independent `valid_until` and revocation checks.

Evidence:

- `services/manager-api/internal/api/node.go:839-858`
- `services/manager-api/internal/api/node_certificate_security_test.go`
- Dockerized focused command: `go test ./internal/api -run "TestNodeCertificate|TestBearerHeartbeatCannotClaimNodeCertificateFingerprint" -count=1`
