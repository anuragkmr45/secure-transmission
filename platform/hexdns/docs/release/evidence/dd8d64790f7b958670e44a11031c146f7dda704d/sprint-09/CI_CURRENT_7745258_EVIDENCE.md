---
title: Current Docker-first CI evidence
status: current-source-bounded
scope: HexDNS V1 repository-wide CI at 7745258
owner_role: Tech Lead
last_reviewed_sha: 7745258
last_reviewed_date: 2026-07-20
supersedes: [CI_CURRENT_39B6C11_EVIDENCE.md]
related_requirements: [GA-CONTRACT-001, NFR-REL-001, NFR-SEC-001]
related_adrs: [ADR-0023, ADR-0029, ADR-0031]
---

# Current Docker-first CI evidence

## Result

`make ci` passed against committed source
`7745258ec7497e2ab4d67b1c013e66c3befeb5df` (short SHA `7745258`; the exact
source SHA is recorded by Git). The isolated CI project was
`hexdns_ci_7745258e_1784536234_64747`. Documentation, tracker, traceability,
validator `140/140`, OpenAPI route parity `191/191`, version checks, Compose
rendering `11/11`, Manager and Agent Go suites, API fixtures,
PowerDNS/Unbound/dnsdist DNS smoke, governed workflow, secure-Agent,
service-health, HA DNS, scheduler QA `61/61` across 41 migrations,
log-redaction, audit-integrity, compliance, identity and secret scan all
passed.

Scheduler evidence is retained at
`.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-7745258e-1784537024-68803.json`
with SHA-256
`95f2e1c7aec50515ab3f43ca505dda2b74fc66568d7e425431122c3d294f0502`.
The CI teardown verifier reported zero labeled containers, volumes or
networks.

## Boundaries

The CI gate explicitly skipped broad browser UAT because the repository guard
requires `HEXDNS_CI_INCLUDE_UAT=true`; this is not an acceptance bypass. The
run also emitted the known linux/amd64 Unbound-on-ARM64 emulation warning and
the unavailable optional Docker SBOM CLI plugin warning. Clean-target
`HDNS-T0398`, independent egress/UAT, production PKI and identity lifecycle,
failover/PITR, release provenance and GA acceptance remain open.
