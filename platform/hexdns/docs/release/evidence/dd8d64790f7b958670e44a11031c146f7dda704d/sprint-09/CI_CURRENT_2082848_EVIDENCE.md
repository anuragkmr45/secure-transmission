---
title: Current-source Docker-first CI aggregate at 2082848
status: current-source evidence
source_sha: 20828482746c54c1a3594d7dcbc3ef14ef4c1e27
scope: HexDNS static, unit, integration, regression, security, scheduler, and cleanup gates
---

# Current-source Docker-first CI aggregate

## Result

The canonical `make ci` command passed at committed source
`20828482746c54c1a3594d7dcbc3ef14ef4c1e27`. The isolated CI Compose project
completed its enabled checks and was removed with zero labeled containers,
volumes, and networks. The repository fingerprint remained stable.

## Evidence

Evidence:

- `scripts/ci/ci.sh` — canonical sequence, isolated project identity,
  fingerprint preservation, bounded teardown, and cleanup verification.
- `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-20828482-1784485717-67456.json`
  — retained scheduler evidence; SHA-256
  `28dc331172e3857de817a694449087162da49ae1de7dfc6385bbdc22336a3c05`.
- `docs/planning/PROGRESS_LOG.md` and
  `docs/planning/CODEX_EXECUTION_STATE.yaml` — synchronized current-run
  pointers and qualification limits.

## Verification

- Documentation, tracker, traceability, OpenAPI, version, and Compose checks:
  PASS; validator suite `140/140`; API fixtures `18/18`.
- Dockerized Manager and Agent Go tests: PASS.
- PowerDNS, Unbound, dnsdist, Manager provider read-back/delete,
  governed workflow, secure-Agent, service-health, and HA DNS paths: PASS.
- Scheduler QA: `61/61` across `41` migrations, including CAS races,
  timeout/PostgreSQL failure recovery, durable worker, lease recovery, and
  workflow-outbox startup recovery.
- Log-redaction, security-hardening, audit-integrity, compliance, identity,
  and high-confidence secret scan: PASS.
- Cleanup: zero CI project containers, volumes, or networks.

## Limitations

The repository `test-uat` target intentionally remains blocked because broad
Dockerized browser UAT is unfinished; `make ci` therefore reports UAT as
skipped unless explicitly requested, while the target itself still exits
blocked. This is same-daemon Linux ARM64 evidence and does not close clean-target
`HDNS-T0398`, independent egress attestation, broad role UAT, production PKI
lifecycle, failover/PITR, release, or GA acceptance. The known pinned
linux/amd64 Unbound emulation warning remains.
