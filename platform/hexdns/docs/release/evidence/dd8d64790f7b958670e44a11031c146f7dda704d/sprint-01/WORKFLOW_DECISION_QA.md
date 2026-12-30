---
title: HexDNS Sprint 01 workflow-decision independent QA evidence
status: bounded-current-source-runtime-accepted
scope: HDNS-T0364 at source baseline dd8d64790f7b958670e44a11031c146f7dda704d
owner_role: QA Lead
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-14
supersedes: []
related_requirements: [FRD-WF-005, GA-CONTRACT-001, NFR-MAINT-002, PRD-FUNC-010, TRD-API-004]
related_adrs: [ADR-0028, ADR-0029]
---

# Sprint 01 workflow-decision independent QA

## Claims boundary

This record proves the bounded HDNS-T0364 independent runtime matrix for Manager approval and rejection against a fresh PostgreSQL project. The matrix covers positive optional-body behavior, strict input failures, authentication and authorization failures, requester separation, terminal/idempotency conflicts, and pre-commit client cancellation. It also proves the decision, ledger, audit, and workflow-event counts after the scenarios, exact denied-audit accounting, current migration application, secret-scanned Manager logs, source stability, and exact project cleanup.

The run used the mock DNS provider. It did not execute, publish, reload, or query DNS serving state. HTTP calls originated from a non-root, read-only QA client on the internal-only Compose frontend network; the Manager had no host-published port and neither test network provided public egress.

This is not browser regression or role-based UAT evidence. It does not prove retained idempotent-response replay, restart/expiry behavior, parallel decision races, timeout-after-commit recovery, production or release-candidate operation, GA readiness, or clean-daemon ARM64 execution. Those exclusions remain non-passes rather than implicit coverage.

## Runtime matrix

| Scenario group | Executed result | State and audit assertion |
|---|---:|---|
| Positive approval/rejection | `4` accepted calls | Approve with omitted body, approve with note, reject with `{}`, and reject with note each produced one decision |
| Input and authorization negatives | `26` controlled failures | No successful decision mutation; workflow decision state remained unchanged; API-token use metadata was allowed to advance |
| Authentication/authorization denied audit | `12` events | Exact denied-audit count covered missing/invalid credentials, forbidden roles, pre-decode authorization ordering, and requester separation |
| Conflict responses | `3` conflicts | Two successful setup decisions followed by three non-mutating conflicts across a five-step sequence |
| Pre-commit cancellation | `2` timed-out calls | No successful decision mutation and no workflow-decision state change |

The negative input set exercised both actions with unknown fields, malformed JSON, top-level `null`, `note:null`, an oversized body, and missing or too-short decision keys. The authorization set exercised missing and invalid bearers, a forbidden principal, forbidden requests with malformed and oversized bodies, and requester self-decision through both session and owned API-token credentials. These are HTTP-to-PostgreSQL checks, not only handler-unit assertions.

## Database and transaction observations

- A fresh Manager database applied all `20` ordered migrations, including migration 020 for principal-scoped workflow decision keys.
- The four positive scenarios plus the two successful conflict setup steps produced six persisted decisions.
- Final database counts were `6|6|6|6`: six workflow decisions, six decision-key ledger rows, six successful decision audit events, and six workflow decision events.
- The 26 negative cases and two pre-commit cancellations did not add a successful decision or decision-key reservation.
- The 12 authorization denials produced the expected denied audit events without exposing bearer or note contents in the retained evidence.

## Execution identity and retained evidence

```text
Command                    make lab-workflow-decision-qa
Result                     PASS
Repository HEAD            4bac9408ce1a8da6f38923869b417b0eaf5e5b42
Immutable source baseline  dd8d64790f7b958670e44a11031c146f7dda704d
Source fingerprint         4ffd6950a2f815c7a2ab0a9aaa42c70786fc8121603823d989382a4c7429f209
Manager image              sha256:7be3e4afd6dc9551a7743a65d3c490ad5591d4b3ccab28b20259115ddac3f714
PostgreSQL image           sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777
QA client image            sha256:501e39e795bb0a7eb15e619917aac88363743f460c662fe58d113c035b58b9f9
Compose project            hexdns_t0364_4bac9408_1784027120_86271
```

The sanitized retained record is `.hexdns-airgap-work/workflow-decision-qa-evidence/t0364-4bac9408-1784027120-86271.json`, SHA-256 `823edafb8df2ce6a65046a8f337346a6c3541a807286c062b5277c24a806da48`. It reports `sourceUnchanged: true`, `managerLogSecretScan: pass`, migration count 20, migration 020 present, the scenario counts above, and zero remaining project containers, volumes, and networks.

The retained JSON is a local runtime artifact, not a tracked release bundle. Its digest binds this canonical description to the reviewed run without turning the work directory into a source artifact.

## Security and isolation evidence

- Credentials were supplied to the internal client over standard input and were not placed in container arguments, environment variables, evidence, or command output.
- The QA client ran as `10001:10001`, with a read-only root filesystem, all capabilities dropped, `no-new-privileges`, bounded PIDs and memory, and only a temporary `/tmp` mount.
- The Manager remained on internal Compose networks and exposed no host port; the client shared only the frontend network required to call it.
- Manager logs were checked against the run's generated credential patterns before acceptance.
- Cleanup was scoped to the exact Compose project. The final retained inventory contains zero containers, zero volumes, and zero networks.

## Remaining non-passes

- T0446 still owns canonical request identity, retained response replay, expiry, restart, parallel-race, and timeout-after-commit behavior.
- T0365 still owns stable cross-layer regression; this run includes no browser aggregate claim.
- T0366 still owns role-based UAT; this run includes no browser or human acceptance claim.
- The mock DNS provider makes this a control-plane decision test, not PowerDNS, Unbound, dnsdist, Agent, publication, or propagation proof.
- T0398 clean-daemon ARM64 execution remains deferred until suitable ARM64 capacity is available.
- Production, release, RC, and GA remain **NO-GO / UNVERIFIED**.
