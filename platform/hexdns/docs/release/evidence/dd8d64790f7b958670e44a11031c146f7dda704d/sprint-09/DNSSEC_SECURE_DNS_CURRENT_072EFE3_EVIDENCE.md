---
title: Current DNSSEC and secure-DNS smoke evidence at 072efe3
status: evidence
scope: DNSSEC control-plane safety, classic DNS routing, recursive refusal, secure-DNS planning, and lab cleanup
owner_role: DNS Engineer
last_reviewed_sha: 072efe36f9e6d0e0e7f63508449cf682e4dab7ab
last_reviewed_date: 2026-07-20
supersedes: docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/DNSSEC_SECURE_DNS_SMOKE_CURRENT_SOURCE.md
related_requirements: FRD-DNSSEC;FRD-SECURE-DNS;NFR-SEC-001
related_adrs: ADR-0024
---

# Current DNSSEC and secure-DNS smokes

Evidence:

- Branch: `codex/hexdns-v1-architecture-maturity`.
- Source commit: `072efe36f9e6d0e0e7f63508449cf682e4dab7ab`.
- `make lab-dnssec-smoke` passed. The DNSSEC status was `enabled=false` by
  default; planning reported `configEnabled=false`; enable was rejected with
  the expected `DNSSEC_DISABLED` response; validation returned
  `status=not_signed`, `provider=powerdns`, and `supported=true`. Responses and
  metrics were checked for private DNSSEC material.
- `make lab-secure-dns-smoke` passed classic DNS routing and external recursion
  refusal/blocking. DoT and DoH remained explicitly planned/disabled, and DoQ
  returned the documented `unsupported` status. Listener/policy responses and
  metrics were checked for private keys, bearer values, and other secret
  material.
- The supported `make lab-down` teardown removed the lab containers and
  network. A post-teardown Compose/container and network query returned no
  resources for the lab project.

Interpretation:

- The current lab proves safe DNSSEC defaults, honest unsigned-zone status,
  classic authoritative/recursive/edge routing, and truthful secure-DNS
  capability reporting.
- It does not prove online DNSSEC signing/key rollover, production DNSSEC key
  custody, DoT/DoH serving, DoQ support, workload certificate issuance or
  rotation, independent DNS observation, or production/GA acceptance.

