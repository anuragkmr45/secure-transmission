---
last_reviewed_sha: e61ae873afeaa8dae41fb21382e1e1cde84fbffa
---

# Docker-first CI evidence at `e61ae87`

## Verified from the supported gate

`make ci` passed at the committed source. The first attempt was stopped before
runtime checks because a stale repository-owned `lab_lab` network overlapped
the CI subnet; `make lab-down` removed that test network and the unchanged CI
run passed. No source or assertion was changed to obtain the pass.

The successful isolated project was
`hexdns_ci_e61ae873_1784546878_42385`. It passed:

- documentation, tracker, traceability, and `140/140` validator tests;
- OpenAPI route parity `191/191`, version consistency `13/13`, and Compose
  rendering `11/11` (with the documented non-strict runtime-hardening warning);
- Dockerized Manager and Agent Go suites;
- API fixtures, PowerDNS/Unbound/dnsdist DNS smoke, governed workflow,
  secure-Agent, service-health, and HA DNS smoke;
- scheduler QA `61/61` across 41 migrations;
- log-redaction, audit-integrity, compliance, identity, and high-confidence
  secret scanning;
- exact teardown with no labeled containers, volumes, or networks retained.

Retained scheduler evidence is
`.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-e61ae873-1784547462-46348.json`
with SHA-256
`beb32d586e344350e8a8968194d3f7430046bd2fdfb4c67405ac2865f4c02a28`.
The source fingerprint was
`4dc186e39f4f7163666cc598388e4d86536bb7eea0de629442af2ded23d43ca8`; the
Manager, PostgreSQL, and QA images were respectively
`sha256:35f9aadebfaaae632ad5c175d378fb9bcc426b421d4765258dbc1bcd120b56bd`,
`sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`,
and `sha256:a2fbbc057adbb57ab7d21abf103cea2e6bb84e582964cb647ac5c5a7e00f33e8`.

## Limitations

The repository's CI guard intentionally skipped browser UAT. The shared ARM64
daemon still emitted the known linux/amd64 Unbound emulation warning, the
optional Docker SBOM plugin was unavailable, and the non-strict Compose scan
reported 364 hardening findings. Clean-target `HDNS-T0398`, independent egress
attestation, independent role UAT, production PKI/certificate lifecycle,
Agent-only writer fencing, failover/PITR, release provenance, and GA remain
open.

## Evidence classification

- **VERIFIED_CODE/CONFIG:** the current committed source and Docker-first gate
  configuration.
- **VERIFIED_TEST/RUNTIME:** all passing checks and retained image/evidence
  digests above.
- **PARTIAL:** same-daemon development/QA evidence; it is not a production or
  clean-target release qualification.
