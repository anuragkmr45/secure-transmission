---
title: Current Docker-first CI evidence
status: current-source evidence
source_sha: 14324bd4f821d3c221a6a1a48e065144d910975b
scope: Repository CI, contracts, security smokes, DNS lab paths, Agent delivery, HA DNS, and scheduler QA
---

# Current Docker-first CI evidence

## Result

`make ci` passed at source `14324bd4f821d3c221a6a1a48e065144d910975b` with
exit code 0. The run passed documentation, tracker, traceability, validator,
OpenAPI route-parity, version, Compose, security-hardening, Manager and Agent
Dockerized suites, API contract fixtures, PowerDNS/Unbound/dnsdist DNS smoke,
governed workflow, secure-Agent, service-health, HA DNS, scheduler QA,
log-redaction, audit-integrity, compliance, identity, and secret scanning.

## Evidence

Evidence:

- `scripts/ci/ci.sh` ran the repository's Docker-first CI entry point.
- Documentation/tracker/traceability checks passed; the validator suite passed
  `140/140`, and OpenAPI route parity passed `191/191`.
- Manager and Agent Go suites completed in Dockerized toolchain containers.
  DNS smoke covered PowerDNS, Unbound, dnsdist routing, and external recursion
  refusal. Workflow, secure-Agent, service-health, and HA smokes passed their
  signed delivery, health-gated activation, restart/idempotency, topology, and
  replication checks.
- Scheduler evidence was retained at
  `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-14324bd4-1784516353-13472.json`;
  SHA-256 is
  `ff099c740622a1e7d1f89a4f2d2ea53522888d9ad951e18d94a1578dde186796`.
  It records `61` passed scenarios across `41` migrations, current-source
  fingerprints, and exact cleanup of zero containers, volumes, and networks.
- The high-confidence secret scan passed with no findings. CI teardown reported
  no labeled containers, volumes, or networks. Broad browser UAT was explicitly
  skipped by the repository gate.

## Limits

This is current-source same-daemon evidence, not clean-target
`HDNS-T0398` qualification. The run emitted the known linux/amd64 Unbound
emulation warning on the shared ARM64 host and the optional Docker SBOM CLI
plugin warning. It does not prove production PKI/certificate lifecycle,
multi-replica identity continuity, failover/PITR, independent DNS observation,
renewable PowerDNS writer fencing, broad role UAT, release provenance, or GA.
