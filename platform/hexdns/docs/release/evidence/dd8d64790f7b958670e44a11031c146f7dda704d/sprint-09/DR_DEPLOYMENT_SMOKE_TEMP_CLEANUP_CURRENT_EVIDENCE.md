---
title: DR and deployment smoke temp cleanup evidence
status: current-source evidence
truth_classification: IMPLEMENTED_AND_RUNTIME_VERIFIED
related_tasks: [HDNS-S005, HDNS-B0014]
---

# DR And Deployment Smoke Temp Cleanup Evidence

Date: 2026-07-28

Source commit: `898a07e9b77971fb1bc660be7be0acc330587dce`

## Summary

`scripts/dev/lab-dr-drill.sh` now captures child smoke output in a private
`mktemp -d` directory and removes that directory through exit, interrupt, and
termination traps instead of leaving `/tmp/hexdns-dr-backup.out` and
`/tmp/hexdns-dr-restore.out`.

`scripts/dev/lab-deployment-plan-smoke.sh` now writes its deployment payload and
blocked topology-apply response to a private `mktemp -d` directory instead of
leaving non-evidence files under `.hexdns-airgap-work/smoke`.

The deployment-plan smoke also now uses the lab admin human session for
deployment planning, plan simulation, rollback-plan readback, and topology
apply-block verification. These routes require a human principal; machine API
tokens correctly receive generic audited 403 responses before mutation.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `scripts/dev/lab-dr-drill.sh` | `41c337d417e459d06e30c04896ce26cc709afb27be932d41f9f8f38291ca407d` |
| `scripts/dev/lab-deployment-plan-smoke.sh` | `c67cdb2587eea3237c9b952e361438bdf85fb22fc39b380a617ed458165fce28` |

## Verification

Passed before the source commit:

- `bash -n scripts/dev/lab-dr-drill.sh scripts/dev/lab-deployment-plan-smoke.sh`
- `make lab-deployment-plan-smoke`
- `make lab-dr-drill`
- `make lab-down`
- `docker volume rm lab_manager-db-data lab_pdns-db-data`
- `make fmt-check`
- `make secret-scan`
- `git diff --check`

`make lab-deployment-plan-smoke` validated the production two-site deployment
payload, created deployment plan
`3c8096cf-4f11-4090-bc22-9a9b83b1e56f`, simulated it, read the rollback plan,
and confirmed production topology apply remains blocked by default.

`make lab-dr-drill` passed by running `lab-backup-smoke` and
`lab-restore-plan-smoke`, requiring both PASS markers, and reporting backup
verification plus restore planning completed without destructive restore.

## Cleanup

The temporary deployment payload, blocked apply response, backup output, and
restore-plan output are test inputs or captured child output, not release
evidence. The scripts remove them automatically.

After the runtime smokes, `make lab-down` removed the project lab containers and
network, and `docker volume rm lab_manager-db-data lab_pdns-db-data` removed the
remaining project lab volumes. Post-run audits found no project-scoped
lab/HexDNS containers, volumes, or networks, no `.hexdns-airgap-work/smoke`, no
`.hexdns-lab`, no Python cache, no coverage output, and no old or new audited
temporary DR/deployment smoke paths under `${TMPDIR:-/tmp}`.

## Remaining Limits

This is bounded Docker lab smoke and smoke-script hygiene evidence only. It does
not prove PostgreSQL/WAL/PITR restore, isolated destructive restore,
recovery-epoch assignment, post-restore Manager/PowerDNS reconciliation,
stale-writer rejection after restored database state, production topology apply,
production HA rollout/failover, production VIP/observer proof, clean-target
HDNS-T0398, independent UAT, release, or GA readiness. `HDNS-S005` and
`HDNS-B0014` remain In Progress.
