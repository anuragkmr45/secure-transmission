---
title: Current-source Docker-first CI aggregate
status: current-source evidence
source_sha: 1c751e7c867fd56836e2b1ec55a3a823fb356612
scope: HexDNS repository static, unit, integration, regression, security, and cleanup gates
---

# Current-source Docker-first CI aggregate

## Result

The canonical `make ci` command passed at commit `1c751e7`. It preserved the
tracked and non-ignored worktree fingerprint, used an isolated Compose project,
and removed its containers, volumes, and network during teardown.

## Evidence

Evidence:

- `scripts/ci/ci.sh` — canonical sequence, isolated project identity,
  fingerprint preservation, bounded teardown, and cleanup verification.
- `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-1c751e7c-1784482942-33370.json`
  — retained scheduler/regression evidence; SHA-256
  `65530d0eae9d11ddb9e1169a734982829135105f4e7d364d04508ff1a563b4af`.
- `docs/planning/PROGRESS_LOG.md` — current run and limitations.

## Verification

- Documentation, tracker, traceability, OpenAPI, version, and Compose checks:
  PASS; validator suite `140/140`.
- Dockerized Manager and Agent Go tests: PASS.
- API fixtures, PowerDNS, Unbound, dnsdist, workflow, secure-Agent,
  service-health, and HA DNS paths: PASS.
- Scheduler QA: `61/61` across `41` migrations, including CAS races, timeout,
  PostgreSQL failure recovery, durable worker, lease recovery, and outbox
  startup recovery.
- Security hardening, log redaction, audit integrity, compliance, identity,
  and high-confidence secret scan: PASS.
- Cleanup: zero CI project containers, volumes, or networks.

## Limitations

The repository `test-uat` target intentionally remains blocked because broad
Dockerized browser UAT is unfinished; `make ci` therefore reports UAT as
skipped unless explicitly requested, but the target still exits blocked. This
run is same-daemon ARM64 evidence and does not close `HDNS-T0398`, independent
egress attestation, broad role UAT, production PKI lifecycle, failover/PITR,
release, or GA acceptance. The known AMD64 Unbound emulation warning remains.
