---
title: Current Dockerized security gate
status: current-source evidence
source_sha: 140d5948535c1990b7cb0162b06b68e35f6854a5
scope: Log redaction, security hardening, audit integrity, compliance, identity, and secret scanning
owner_role: Security Engineer
last_reviewed_sha: 140d5948535c1990b7cb0162b06b68e35f6854a5
last_reviewed_date: 2026-07-20
supersedes: docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/CI_CURRENT_14324BD_EVIDENCE.md
related_requirements: NFR-SEC-001;NFR-SEC-005;NFR-SEC-006;NFR-SEC-009
related_adrs: ADR-0029;ADR-0030
---

# Current Dockerized security gate

## Result

`make test-security` passed at committed source
`140d5948535c1990b7cb0162b06b68e35f6854a5`. The six
security phases all passed:

- `log-redaction-smoke`
- `security-hardening-smoke`
- `audit-integrity-smoke`
- `compliance-smoke`
- `identity-smoke`
- `secret-scan`

The repository-supported `make lab-down` cleanup then removed the shared lab
containers and network. Pre-existing named lab volumes were retained by the
documented policy.

## Evidence

Evidence:

- `scripts/dev/log-redaction-smoke.sh` passed redacted logs without leaking
  sensitive values.
- `scripts/dev/security-hardening-smoke.sh` passed password policy, session
  listing, token rotation, and break-glass-disabled defaults in an isolated
  Docker project.
- `scripts/dev/audit-integrity-smoke.sh` passed audit-chain integrity checks.
- `scripts/dev/compliance-smoke.sh` passed compliance-summary and evidence
  boundary checks.
- `scripts/dev/identity-smoke.sh` passed identity-provider/RBAC foundation
  checks.
- `scripts/dev/secret-scan.sh` reported no high-confidence repository secrets.
- `make lab-down` left no running lab containers or `lab_lab` network; named
  lab database volumes remained retained as designed.

## Scope limits

This is same-daemon Docker/lab security evidence. It does not prove production
MFA ceremonies, identity HA/failover, trusted time, production certificate or
secret lifecycle, independent UAT, clean-target `HDNS-T0398`, release
provenance, or GA acceptance. The security hardening and identity lanes remain
foundation/fixture evidence where the repository documents them as such.
