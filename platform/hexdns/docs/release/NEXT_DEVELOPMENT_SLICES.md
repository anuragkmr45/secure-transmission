# Next Development Slices

Date: 2026-06-16

Version basis: `0.22.0-rc2`

These slices are ordered to move from internal UAT readiness toward production GA readiness.

## Slice A: Browser UAT Coverage Expansion

Goal: Expand browser E2E coverage beyond the now-green core suite.

Why needed: `make e2e-all`, `make lab-e2e-smoke`, and strict browser contract suites now pass. Remaining browser work is broader coverage, multi-browser confidence, and real API login users for every role.

Deliverables:

- Add lab-seeded role users for Platform Admin, DNS Admin, DNS Operator, Auditor, and App Owner if backend supports it safely.
- Keep mock mode and API mode distinct.
- Ensure all high-risk buttons are hidden/disabled for restricted roles.
- Add optional Firefox/WebKit runs if UAT requires cross-browser certification.

Tests:

- `make e2e-all`
- `make lab-e2e-smoke`
- `make lab-e2e-full-contract`
- `make e2e-role-matrix`
- `make e2e-no-secrets`

Acceptance criteria:

- All browser E2E targets continue to pass.
- No core page silently uses mock data in API mode.
- All exposed mutations have idempotency proof.

## Slice B: Production Installer Execution

Goal: Move from installer dry-run planning to guarded production install execution.

Why needed: Current installer assets validate and plan, but do not safely execute production deployment.

Deliverables:

- Production host preflight.
- Offline image/package installation workflow.
- Reversible install steps.
- Generated operator execution plan.
- Install state tracking and resumability.
- Dry-run remains default.

Tests:

- Production-like VM/container integration tests.
- Offline bundle verification.
- Installer acceptance and rollback smoke.

Acceptance criteria:

- Installer can execute in a controlled production-like environment only after explicit confirmation.
- Failed install produces safe rollback or clear recovery steps.

## Slice C: Production Service Reload Validation

Goal: Certify agent reload/restart/status/validation behavior for real systemd and container targets.

Why needed: No-op mode is safe, but production DNS changes require validated service reload.

Deliverables:

- Systemd test harness.
- Container command test harness.
- Service-specific validation commands for PowerDNS, Unbound, and dnsdist.
- Reload rollback drill.
- Production service controller runbook.

Tests:

- Reload success/failure/timeout.
- Health-gated reload rollback.
- No secret leakage in command output.

Acceptance criteria:

- Production reload remains disabled by default.
- When explicitly enabled, reload is validated in a production-like environment with rollback evidence.

## Slice D: Encrypted Restore And Key Custody

Goal: Complete encrypted backup restore and production key custody.

Why needed: Backups can be encrypted, but restore execution and custody ceremony are incomplete.

Deliverables:

- Encrypted restore execution.
- Key file custody validation.
- Escrow/recovery procedure.
- Backup decryption smoke.
- Rotation and loss scenarios.

Tests:

- Encrypted backup restore.
- Wrong key failure.
- Missing key recovery warning.
- Support bundle redaction.

Acceptance criteria:

- Operators can restore encrypted backups in a controlled environment without exposing keys.

## Slice E: Enterprise Identity Runtime

Goal: Implement real LDAP/AD/OIDC and MFA enforcement paths.

Why needed: Enterprise identity is currently foundation-only.

Deliverables:

- LDAP bind/search/group mapping.
- FreeIPA/AD profile validation.
- OIDC auth code flow.
- MFA policy enforcement with TOTP/WebAuthn decision.
- Local break-glass fallback.

Tests:

- Local test LDAP/IdP harness.
- Role mapping tests.
- Lockout/session/token interactions.

Acceptance criteria:

- Local auth remains fallback.
- LDAP/OIDC disabled by default.
- MFA policy can be enforced in production mode.

## Slice F: DNSSEC Production Signing

Goal: Implement production DNSSEC signing and rollover for internal zones.

Why needed: DNSSEC is only a disabled foundation today.

Deliverables:

- PowerDNS signing enablement.
- DNSKEY/DS/trust-anchor export.
- Unbound trust-anchor rollout.
- KSK/ZSK rollover plan and execution.
- Health/validation probes.

Tests:

- Signed internal zone proof.
- Resolver validation proof.
- Rollover rehearsal.
- Private key redaction.

Acceptance criteria:

- DNSSEC remains disabled by default.
- Signed internal zones can be proven in lab and production-like environments.

## Slice G: Live Secure DNS Transport Proof

Goal: Prove live DoT/DoH service paths and finalize DoQ decision.

Why needed: Secure DNS is modeled/rendered but not production-proven.

Deliverables:

- Internal CA-issued listener certs.
- dnsdist DoT/DoH live listener validation.
- Cert expiry monitoring.
- DoQ support decision and proof or formal deferral.

Tests:

- Classic DNS still works.
- DoT/DoH query success.
- External recursion remains blocked.
- Private key redaction.

Acceptance criteria:

- Secure DNS remains disabled by default.
- DoT/DoH can be enabled in lab with documented runbook and proof.

## Slice H: Production HA Orchestration

Goal: Move HA deployment/failover from dry-run planning to controlled production operations.

Why needed: HA topology and runbooks exist, but production execution is not implemented.

Deliverables:

- Wave execution state machine.
- Operator approval gates.
- Node-by-node apply/reload verification.
- Failover execution or explicitly operator-run playbooks.
- Recovery tracking.

Tests:

- Two-site production-like topology drill.
- Partial failure rollback.
- Replication health gates.

Acceptance criteria:

- Production topology apply remains disabled by default.
- Explicitly enabled HA operations are auditable, reversible, and health-gated.

## Slice I: Performance, Scale, And Chaos

Goal: Establish capacity, latency, and resilience evidence.

Why needed: Current evidence is functional/lab-focused.

Deliverables:

- API load tests.
- Zone/record scale tests.
- Agent fleet simulation.
- DNS query volume tests.
- HA failure/partition drills.

Tests:

- Soak tests.
- Resource usage profiles.
- Recovery time measurements.

Acceptance criteria:

- UAT scale assumptions are documented.
- Production sizing guidance is evidence-based.

## Slice J: GA Release, Legal, And Security Hardening

Goal: Close GA release requirements after production features are complete.

Why needed: RC docs are strong, but production GA needs legal/security/release evidence.

Deliverables:

- Real SBOM.
- Vulnerability scan.
- License review.
- Threat model update.
- Pen test findings and fixes.
- Idempotency replay cache.
- Observability retention/alert routing decision.
- Final GA runbooks.

Tests:

- Secret scans.
- Bundle scans.
- Vulnerability/license checks.
- GA validation runner.

Acceptance criteria:

- Release artifact is legally reviewable, security-reviewed, and operationally supported.
