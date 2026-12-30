---
title: HexDNS Sprint 01 workflow-decision stable regression evidence
status: bounded-stable-cross-layer-regression-accepted
scope: HDNS-T0365 at source baseline dd8d64790f7b958670e44a11031c146f7dda704d
owner_role: QA Lead
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-14
supersedes: []
related_requirements: [FRD-WF-005, GA-CONTRACT-001, NFR-MAINT-002, PRD-FUNC-010, TRD-API-004, TRD-TEST-001, TRD-TEST-002, TRD-TEST-003, TRD-TEST-004]
related_adrs: [ADR-0027, ADR-0028, ADR-0029, ADR-0031]
---

# Sprint 01 workflow-decision stable regression

## Claims boundary

This record proves the bounded HDNS-T0365 stable cross-layer regression at reviewed repository HEAD `4bac9408ce1a8da6f38923869b417b0eaf5e5b42`. The accepted evidence combines one complete default Docker CI run with the maintained Dockerized frontend-quality aggregate after T0363, T0367, and T0364. Together they preserve the strict workflow-decision body/security scenarios, PostgreSQL-backed integration paths, broader DNS and Agent regression gates, and the 40-test browser/API contract set without weakening discovery or cleanup assertions.

The default CI deliberately skipped role-based browser UAT. This evidence therefore does not close T0366. It also does not prove retained idempotent-response replay or timeout-after-commit recovery, T0398 clean-target offline qualification, all 362 strict Compose-hardening findings, production operation, release-candidate readiness, or GA. Product and GA remain **NO-GO / UNVERIFIED**.

## Default Docker CI

```text
Command             make ci
Result              PASS, exit 0
Compose project     hexdns_ci_4bac9408_1784028160_99853
Repository HEAD     4bac9408ce1a8da6f38923869b417b0eaf5e5b42
Source baseline     dd8d64790f7b958670e44a11031c146f7dda704d
UAT                  SKIP by the default CI contract
Final cleanup       0 project containers, 0 project volumes, 0 project networks
```

The accepted run produced these bounded results:

| Layer | Result | Meaning |
|---|---:|---|
| Documentation, tracker, and contract validators | `108/108` PASS | Current canonical contracts and regression guards remained internally consistent |
| Fixed route/method parity | `179/179` PASS | Every registered fixed Manager route retained an OpenAPI operation |
| Source-version parity | `13/13` PASS | Maintained version sources remained aligned |
| Compose rendering | `11/11` PASS | Maintained Compose sets rendered under deterministic validation identities |
| Strict Compose hardening | `362` OPEN findings | The inventory remained explicit; rendering success is not hardening closure |
| Manager and Agent Go suites | PASS | Unit and affected package behavior remained green |
| DNS and workflow integration | PASS | PowerDNS/Unbound/dnsdist DNS paths and the create/approve/execute workflow smoke remained green in the lab |
| Agent and platform regression | PASS | Secure Agent, service health, and HA gates remained green |
| Security regression | PASS | Log redaction, security hardening, audit integrity, compliance, identity, and secret gates remained green |
| Role-based browser UAT | SKIP | Default CI does not claim human or role-based acceptance coverage |

These are repository lab and test-fixture results. DNS/workflow smoke success does not certify a production serving topology, production key custody, HA failover, backup recovery, or upgrade safety.

## Maintained browser aggregate

`make frontend-quality-all` passed the exact maintained Dockerized browser/API contract aggregate:

```text
Evidence run                 t0395-4bac9408-6234
Compose project              hexdns_frontend_4bac9408_t0395-4bac9408-6234
Reviewed-source fingerprint  4ffd6950a2f815c7a2ab0a9aaa42c70786fc8121603823d989382a4c7429f209
Frontend quality image       sha256:501e39e795bb0a7eb15e619917aac88363743f460c662fe58d113c035b58b9f9
Discovered/executed          40/40
Skipped/flaky/unexpected     0/0/0
Build                        PASS
Lint                         PASS: 156 files, 0 errors, 21 existing warnings
Cleanup                      PASS with zero project and runner resources
```

Sanitized retained evidence is `.hexdns-airgap-work/frontend-quality-evidence/t0395-4bac9408-6234.json`, SHA-256 `c484bc026c4b863229189288e2c448e295703ecf93fe9701e1979e568dfb5194`. It binds the result to product version `0.22.0-rc3`, `linux/arm64`, the reviewed HEAD and source fingerprint, exact image identities, browser revision, build/lint outcomes, 40-test discovery, unchanged source, removed transient run root, and zero generated runtime residue.

The run used approved images already present on the populated Docker daemon. It is current-source same-daemon regression evidence, not the deferred T0398 clean-target import, public-egress-denial, or offline-acquisition proof.

## Defects discovered and corrected during regression

| Defect | Failure mode | Correction and regression proof |
|---|---|---|
| Static-gate leakage of Compose runtime selection | `COMPOSE_FILE`, `COMPOSE_PROJECT_NAME`, and `HEXDNS_LAB_NETWORK` were exported before static validators, allowing runtime/ambient Compose identity to affect supposedly deterministic static checks | CI now captures the requested Compose file, unsets all three variables for documentation/tracker/contract gates, and exports isolated runtime values only after static validation; the executable CI lifecycle test proves the ordering and preserves caller-selected Compose-file behavior without accepting hostile project/network identity |
| Empty optional array on Bash 3.2 | The secure-Agent smoke expanded an empty optional `container_identity` array under `set -u`, which fails on the macOS Bash 3.2 execution path | The command array now starts with the required Docker arguments and conditionally appends optional name/label arguments; a focused fake-Docker regression proves the empty case succeeds without emitting `--name` or `--label` |

Both corrections are test-harness and CI portability fixes. They do not change Manager API behavior, database schema, desired state, provider state, DNS serving state, certificates, or production configuration.

## Review and recovery

Independent regression review returned **ACCEPT** for the bounded T0365 claim after the final CI and frontend aggregate passed and exact project cleanup was independently confirmed.

No production database, Agent node, certificate, DNS provider, or serving generation was mutated. Failure recovery for these runs is exact project teardown and removal of the run-owned transient frontend root. Reverting either defect correction would restore a demonstrated false-regression or platform-portability failure and must be rejected by the focused validator tests.

## Remaining non-passes

- T0366 role-based browser UAT remains unrun and is not inferred from the 40-test maintained contract aggregate.
- T0446 retained response replay, parallel/restart/expiry behavior, and timeout-after-commit recovery remain open.
- T0398 initially empty ARM64 target import, externally attested public-egress denial, execution, and cleanup remain blocked/deferred pending suitable capacity.
- The `11/11` Compose render result is syntax/interpolation evidence only; all `362` strict hardening findings remain explicitly open.
- Broader release-candidate, disaster-recovery, production, and GA gates remain **NO-GO / UNVERIFIED**.
