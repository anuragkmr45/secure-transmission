---
title: Current Docker-first CI evidence
status: current-source evidence
source_sha: f9a865f22169fcb6b30a2d3ee8d155cdbe33930e
scope: Repository CI, contracts, security smokes, DNS lab paths, Agent delivery, HA DNS, and scheduler QA
---

# Current Docker-first CI evidence

## Result

`make ci` passed at source
`f9a865f22169fcb6b30a2d3ee8d155cdbe33930e` with exit code 0. The run passed
the repository checks, Dockerized Manager and Agent suites, API fixtures,
PowerDNS/Unbound/dnsdist DNS smoke, governed workflow, secure-Agent,
service-health, HA DNS, scheduler QA, log-redaction, audit-integrity,
compliance, identity, security-hardening, and high-confidence secret scanning.

## Evidence

Evidence:

- `scripts/ci/ci.sh` ran the repository's Docker-first CI entry point.
- Documentation, tracker, traceability, OpenAPI, version, and Compose checks
  passed before the Dockerized suites. The validator suite passed `140/140`,
  and OpenAPI route parity passed `191/191`.
- Manager and Agent Go suites completed in Dockerized Go toolchain containers.
  DNS smoke covered direct PowerDNS, the Unbound stub path, dnsdist UDP/TCP
  routing, Manager-backed PowerDNS provider read-back/delete, and external
  recursion refusal. Workflow, secure-Agent, service-health, and HA smokes
  passed their signed-delivery, health-gated activation, restart/idempotency,
  topology, and replication checks.
- Scheduler evidence was retained at
  `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-f9a865f2-1784520399-49168.json`;
  SHA-256 is
  `d8a47dcde55d9034b50636215fd0b680d31adaa7e19ea9724393436e37276f80`.
  It records `61` passed scenarios across `41` migrations, source and image
  fingerprints, and cleanup of zero labeled containers, volumes, and networks.
- Log redaction, append-only audit integrity, compliance, identity, security
  hardening, and the high-confidence secret scan passed. CI teardown reported
  no labeled containers, volumes, or networks.

## Limits

This is current-source same-daemon evidence, not clean-target
`HDNS-T0398` qualification. The run emitted the known linux/amd64 Unbound
image emulation warning on the shared ARM64 host and the optional Docker SBOM
CLI plugin warning. Broad browser UAT was explicitly skipped by the repository
CI gate. The run does not prove production PKI/certificate lifecycle,
multi-replica identity continuity, failover/PITR, independent DNS observation,
renewable PowerDNS writer fencing, release provenance, or GA readiness.
