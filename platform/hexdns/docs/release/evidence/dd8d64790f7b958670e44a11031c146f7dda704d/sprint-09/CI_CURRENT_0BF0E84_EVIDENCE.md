---
title: Current Docker-first CI evidence
status: current-source evidence
source_sha: 0bf0e8438a969dc01d1ad7e57db2e0a6f468098f
scope: Repository CI, contracts, security smokes, DNS lab paths, Agent delivery, HA DNS, and scheduler QA
---

# Current Docker-first CI evidence

## Result

`make ci` passed at current source
`0bf0e8438a969dc01d1ad7e57db2e0a6f468098f` with exit code 0. The run passed
repository governance, Dockerized Manager and Agent suites, API fixtures,
PowerDNS/Unbound/dnsdist DNS smoke, governed workflow, secure-Agent,
service-health, HA DNS, scheduler QA, log-redaction, audit-integrity,
compliance, identity, security-hardening, and high-confidence secret scanning.

## Evidence

Evidence:

- Documentation, tracker, traceability, OpenAPI, version, and Compose checks
  passed. The validator suite passed `140/140`, and OpenAPI route parity passed
  `191/191`.
- Manager and Agent Go suites completed in Dockerized Go toolchain containers.
  DNS smoke covered direct PowerDNS, Unbound stub resolution, dnsdist UDP/TCP
  routing, Manager-backed PowerDNS provider read-back/delete, and external
  recursion refusal. Workflow, secure-Agent, service-health, and HA smokes
  passed their signed-delivery, health-gated activation, restart/idempotency,
  topology, and replication checks.
- Scheduler QA passed `61/61` across `41` migrations. Retained evidence is
  `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-0bf0e843-1784523041-66263.json`
  with SHA-256
  `f394ca4f36b3d376a8748465202e26ba4a2f488fed1848ba336302ddcc89f1c0`.
  It records source fingerprint
  `8134ed9ae8ac0207dd29222891ce7333fab52aaca6658f79757d9d777038c784` and
  exact cleanup of zero labeled containers, volumes, and networks.
- Log redaction, append-only audit integrity, compliance, identity, security
  hardening, and the high-confidence secret scan passed.

## Limits

This is same-daemon ARM64 evidence, not clean-target `HDNS-T0398`
qualification. The run emitted the known linux/amd64 Unbound image emulation
warning on the shared ARM64 host and the optional Docker SBOM CLI plugin
warning. Broad browser UAT was explicitly skipped by the repository CI gate.
Production PKI/certificate lifecycle, multi-replica identity continuity,
failover/PITR, independent DNS observation, renewable PowerDNS writer fencing,
release provenance, and GA readiness remain open.
