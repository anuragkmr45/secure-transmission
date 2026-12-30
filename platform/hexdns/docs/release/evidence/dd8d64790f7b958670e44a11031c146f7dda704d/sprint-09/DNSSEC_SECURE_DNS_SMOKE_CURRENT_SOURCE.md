---
title: Current-source DNSSEC and secure-DNS foundation smokes
status: bounded-runtime-evidence
scope: Disabled-by-default DNSSEC and DoT/DoH/DoQ policy surfaces
owner_role: DNS Engineer
last_reviewed_sha: ced09c4
last_reviewed_date: 2026-07-19
supersedes: []
related_requirements: [PRD-FUNC-023, PRD-FUNC-024, TRD-DNSSEC-001, TRD-SDNS-001]
related_adrs: [ADR-0031]
---

# Current-source DNSSEC and secure-DNS foundation smokes

## Outcome

The two supported foundation smokes passed against the current source:

- `make lab-dnssec-smoke` returned `status=not_signed`,
  `provider=powerdns`, and `supported=True`. The control-plane surface is
  available while signing remains disabled rather than being claimed active.
- `make lab-secure-dns-smoke` passed classic DNS and external-refusal checks,
  reported DoT and DoH as planned, and reported DoQ as
  `DOQ_UNSUPPORTED_DOCUMENTED`.

## Evidence

Evidence:

- `scripts/dev/lab-dnssec-smoke.sh:1-180` — starts the Manager and checks the
  DNSSEC status/plan/validation surfaces.
- `scripts/dev/lab-secure-dns-smoke.sh:1-180` — checks classic DNS, strict
  external refusal, and truthful DoT/DoH/DoQ status.
- `services/manager-api/internal/api/dnssec.go:1-430` — exposes disabled,
  planned, and provider-backed DNSSEC state without returning private keys.
- `services/manager-api/internal/api/secure_dns.go` — exposes secure-DNS
  listener policy and planned/unsupported protocol status.

## Verification

- `make lab-dnssec-smoke` — pass: `not_signed`, `powerdns`, `supported=True`.
- `make lab-secure-dns-smoke` — pass: classic DNS, external refusal, planned
  DoT/DoH, and documented DoQ unsupported state.
- `make lab-down` — pass after each smoke; lab containers and network were
  removed.

## Boundary and remaining qualification

These are disabled-by-default foundation results. They do not prove online
DNSSEC signing or rollover, private-key custody, DoT/DoH certificate issuance
or serving, DoQ implementation, independent client verification, UAT, or
production acceptance. Product, release, production, and GA remain
**NO-GO / UNVERIFIED**.
