---
title: Current Docker-first CI evidence
status: current-source-bounded
scope: HexDNS V1 repository-wide CI at 39b6c11
owner_role: Tech Lead
last_reviewed_sha: 39b6c11
last_reviewed_date: 2026-07-20
supersedes: []
related_requirements: [GA-CONTRACT-001, NFR-REL-001, NFR-SEC-001]
related_adrs: [ADR-0023, ADR-0029, ADR-0031]
---

# Current Docker-first CI evidence

## Result

`make ci` passed against committed source `39b6c110f9427a3013226607075d13f456e273b7`
(the CI project name is
`hexdns_ci_39b6c110_1784534097_49134`). The run passed documentation,
tracker, traceability, validator, OpenAPI route parity `191/191`, version,
Compose rendering `11/11`, Manager and Agent Go suites, API fixtures,
PowerDNS/Unbound/dnsdist DNS smoke, governed workflow, secure-Agent,
service-health, HA DNS, scheduler QA `61/61` across 41 migrations,
log-redaction, audit-integrity, compliance, identity and secret scan.

The scheduler record is retained at
`.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-39b6c110-1784534667-53025.json`
with SHA-256
`4d5a38e981fba2a7dda4293eb6cfb4e58f51c6f8b2235f88560e805940518b80`.
The CI teardown verifier reported zero labeled containers, volumes or
networks.

## Boundaries

The CI gate explicitly skipped broad browser UAT because the repository guard
requires `HEXDNS_CI_INCLUDE_UAT=true`; this is not an acceptance bypass. The
run also emitted the known linux/amd64 Unbound-on-ARM64 emulation warning and
the unavailable optional Docker SBOM CLI plugin warning. Clean-target
`HDNS-T0398`, independent egress/UAT, production PKI and identity lifecycle,
failover/PITR, release provenance and GA acceptance remain open.
