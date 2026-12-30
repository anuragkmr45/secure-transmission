---
title: Current Docker-first CI evidence
status: current-source evidence
source_sha: de5d60e4369466386d0f0d6552d8178602b40f2b
scope: Repository CI, contracts, security smokes, DNS lab paths, Agent delivery, HA DNS, and scheduler QA
---

# Current Docker-first CI evidence

## Result

`make ci` passed at source `de5d60e4369466386d0f0d6552d8178602b40f2b` with
exit code 0. The run included documentation, tracker, traceability, 140
validator tests, OpenAPI route parity (191/191), version and Compose checks,
security-hardening, Manager and Agent Dockerized suites, API contract fixtures,
PowerDNS/Unbound/dnsdist DNS smoke, governed workflow, secure-Agent,
service-health, HA DNS, scheduler QA (61/61 across 41 migrations), log
redaction, audit integrity, compliance, identity, and secret scanning.

## Evidence

Evidence:

- `scripts/ci/ci.sh` ran the repository's Docker-first CI entry point.
- Manager and Agent Go suites completed successfully in pinned Docker
  toolchain containers.
- DNS smoke proved direct PowerDNS, Unbound stub, dnsdist UDP/TCP routing, and
  external recursion refusal. Workflow smoke proved Manager-backed apply and
  governed execution. Secure-Agent and service-health smokes passed signed
  desired-state verification, enrollment, restart/idempotency, and fail-closed
  reporting. HA smoke passed both site paths and topology/replication status.
- Scheduler evidence was retained at
  `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-de5d60e4-1784513456-90617.json`;
  SHA-256 is
  `7fae9ae51c27958678265644c4bdc955feef1a04a20044a324e295bb8cc57bac`.
  It records 61 passed scenarios, fresh PostgreSQL, source unchanged, and
  zero containers, volumes, or networks after cleanup.
- Secret scanning passed with no high-confidence secrets. The repository's
  CI intentionally skipped broad browser UAT through its explicit gate.

## Limits

This is current-source same-daemon CI evidence, not clean-target
`HDNS-T0398` qualification. The run emitted the known linux/amd64 Unbound
emulation warning on the shared ARM64 host and a missing optional Docker SBOM
CLI plugin warning. It does not prove production PKI/certificate lifecycle,
multi-replica identity continuity, failover/PITR, independent DNS observation,
PowerDNS renewable writer fencing, broad UAT, release provenance, or GA.
