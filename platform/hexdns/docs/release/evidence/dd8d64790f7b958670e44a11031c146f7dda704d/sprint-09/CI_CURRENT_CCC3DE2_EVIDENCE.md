---
title: Current Docker-first CI evidence
status: current-source-bounded
scope: HexDNS V1 repository-wide CI at ccc3de2
owner_role: Tech Lead
last_reviewed_sha: ccc3de2
last_reviewed_date: 2026-07-20
related_requirements: [GA-CONTRACT-001, NFR-REL-001, NFR-SEC-001]
related_adrs: [ADR-0023, ADR-0027, ADR-0029, ADR-0031]
---

# Current Docker-first CI evidence

## Result

`make ci` passed against committed source `ccc3de29` (the exact source SHA is
recorded by Git) in isolated project
`hexdns_ci_ccc3de29_1784539148_83230`.

The run passed documentation/tracker/traceability validation, the complete
validator suite `140/140`, OpenAPI route parity `191/191`, version consistency
`13/13`, Compose rendering `11/11`, security-hardening smoke, Dockerized
Manager and Agent Go suites, API contract fixtures, PowerDNS/Unbound/dnsdist
DNS smoke, governed workflow, secure-Agent, service-health, HA DNS, scheduler
QA `61/61` across 41 migrations, log redaction, audit integrity, compliance,
identity, and secret scan. Exact CI teardown reported zero labeled containers,
volumes, and networks.

Scheduler evidence is retained at
`.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-ccc3de29-1784539724-87135.json`
with SHA-256
`a0651ae883526c1219108358740400dd3845ca7759af32999d40ded0f3e0a183`.

## Boundaries

The CI guard intentionally skipped broad browser UAT because
`HEXDNS_CI_INCLUDE_UAT=true` was not supplied. This is not a product pass
claim. The known linux/amd64 Unbound emulation warning on the ARM64 host, the
364 non-strict runtime-hardening findings reported by Compose validation, and
the unavailable optional Docker SBOM plugin remain visible limitations.

Clean-target `HDNS-T0398`, independent public-egress attestation, broad role
UAT, production identity/PKI and certificate lifecycle, failover/PITR, release
provenance, and GA remain open.
