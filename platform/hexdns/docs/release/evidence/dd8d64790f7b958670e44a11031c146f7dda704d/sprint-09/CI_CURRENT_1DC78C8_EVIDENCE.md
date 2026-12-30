---
title: Current Docker-first CI evidence after ACME token-scope correction
status: current-source evidence
source_sha: 1dc78c85f2a3d7dbbfe5e779eae98ed137f33cb5
scope: Repository CI, Manager/Agent tests, DNS lab, workflow, HA, scheduler, security, and cleanup
---

# Current Docker-first CI

## Result

`make ci` passed with exit code 0 at source
`1dc78c85f2a3d7dbbfe5e779eae98ed137f33cb5`.

## Evidence

Evidence:

- Documentation, tracker, traceability, validator `140/140`, OpenAPI
  `191/191`, version, and Compose checks passed.
- Dockerized Manager and Agent suites passed. PowerDNS, Unbound, dnsdist,
  governed workflow, secure-Agent, service-health, and HA DNS smokes passed.
- Scheduler QA run `t0370-1dc78c85-1784528499-4495` passed `61/61` across 41
  migrations. Retained evidence is
  `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-1dc78c85-1784528499-4495.json`
  with SHA-256
  `e660376f66b2c08f2fde53e3c5165b42cae1c0ebd4fea0d3d06f6054ac2f9502`.
- Log redaction, append-only audit integrity, compliance, identity, security
  hardening, and high-confidence secret scanning passed.
- CI teardown verified zero labeled containers, volumes, and networks.

## Limits

Broad browser UAT was explicitly skipped by the repository gate. The run also
reported linux/amd64 Unbound emulation on the ARM64 host and an unavailable
optional Docker SBOM plugin. Clean-target `HDNS-T0398`, independent egress and
role UAT, production PKI/certificate lifecycle, failover/PITR, release
provenance, and GA remain open.
