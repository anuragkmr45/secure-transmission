---
title: HexDNS Sprint 01 Docker-first CI quality baseline
status: verified-runtime-bounded
scope: HDNS-B0019, HDNS-B0020, HDNS-B0021 and HDNS-B0022 at source baseline dd8d64790f7b958670e44a11031c146f7dda704d
owner_role: QA Lead
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-13
supersedes: []
related_requirements: [PRD-AC-001, PRD-AC-002, NFR-SEC-001, TRD-TEST-001, TRD-TEST-002, TRD-TEST-003, TRD-TEST-004, GA-SEC-002]
related_adrs: [ADR-0027, ADR-0031]
---

# Sprint 01 Docker-first CI quality baseline

## Claims boundary

This record proves the bounded repository CI lifecycle and its current included tests against immutable product/source baseline `dd8d64790f7b958670e44a11031c146f7dda704d` plus the content-hashed planning/quality worktree. It does not prove browser UAT, strict OpenAPI/version parity, strict runtime hardening, recovery/PITR, production DNS topology, production security, release-candidate validation or GA readiness.

The default `make ci` explicitly skips browser UAT because `make test-uat` is still a blocking placeholder. Product/GA therefore remains **NO-GO / UNVERIFIED**.

## Recovery and clean start

1. Docker Desktop server `29.5.3` was reachable, but the stale project `hexdns_ci_dd8d6479_50326` repeatedly failed project-only removal with containerd metadata BoltDB I/O.
2. An explicitly authorized `docker desktop restart` created a new Desktop session without changing socket permissions or daemon security.
3. Project-only `docker compose ... down --volumes --remove-orphans` then removed the seven stale containers, two volumes and one network.
4. Label-filtered inventory returned no remaining project resource and the complete Docker container inventory was empty before the clean CI run.

No `sudo`, global prune, unrelated-project mutation, socket-permission change or daemon-wide data deletion was used.

## Defects found by executable evidence

| Defect | Failing evidence | Correction | Focused proof |
|---|---|---|---|
| `HDNS-B0020` | Initial `make ci` reached integration with no lab lifecycle | Unique project/network, bounded base-service start, serial shared-state aggregates, derived Agent network and EXIT cleanup | Executable fake-command lifecycle harness, repeated clean runtime, fixed-port partial-start failure and first-smoke failure under inherited parallel Make flags |
| `HDNS-B0021` | `secret-scan.sh` classified a test regex containing an `API_KEY` assignment token as a credential assignment | Regex-equivalent `[=]`; no scanner allowlist or pattern change | Isolated temporary-root test accepts the regex reference, rejects a runtime-built assignment and does not print its canary value |
| `HDNS-B0022` | Independent review found cleanup checked only running Compose containers and suppressed query errors | Fail-closed project-label queries for all containers including stopped entries, volumes and networks | Focused regression failed before correction, then passed; full CI and an independent post-run label inventory were empty |

The `HDNS-B0021` finding was a false positive, not a credential disclosure. No credential rotation or artifact quarantine was required.

## Successful command

```text
make ci
```

Final reviewed candidate project: `hexdns_ci_dd8d6479_1783880750_9425`.

Result: `PASS` with exit code `0`.

Verified included layers:

- canonical document, tracker, traceability, known-deviation contract/version and Compose-render checks;
- 30 positive/negative validator tests;
- Dockerized Manager and Agent Go unit suites;
- PowerDNS, Unbound and dnsdist UDP/TCP/refusal plus Manager provider apply/delete;
- workflow create/approve/execute DNS path;
- Agent enrollment, development mTLS, signed desired state, validation and reporting;
- service-health behavior and HA two-site DNS/topology smoke;
- API fixture contract, log redaction, password/session/token/break-glass hardening, audit integrity, compliance and identity smokes;
- repository secret scan;
- content/index mutation fingerprint;
- project-scoped container, volume and network teardown with fail-closed inventory queries.

Independent post-run Docker label inventory returned no containers, volumes or networks for `hexdns_ci_dd8d6479_1783880750_9425`, and no unrelated containers existed.

## Controlled failure evidence

- Port canary `hexdns-b0020-port-canary` retained the same container identity and running state while project `hexdns_ci_dd8d6479_1783881226_13538` failed nonzero when PowerDNS attempted to bind occupied loopback port 5300 after partial database startup. The helper and independent inventory found zero generated containers, volumes and networks.
- Smoke canary `hexdns-b0020-smoke-canary` retained the same identity, running state and restart count while `make -j8 ci MANAGER_URL=http://127.0.0.1:9` ran project `hexdns_ci_dd8d6479_1783881324_14549`. Unit prerequisites inherited parallelism, the integration submake forced `-j1`, the first DNS smoke failed nonzero before later aggregates, and teardown left zero generated resources.
- Both canaries were intentionally removed after their unchanged post-run state was recorded. Neither drill used global prune, broad labels or unrelated deletion.

## Explicit non-passes

- Browser UAT: `SKIP`, not `PASS`; Dockerized runner is not implemented.
- Fixed route/method parity: a subsequent `HDNS-T0362` static check passes 179/179; response-schema/frontend parity remains outside this CI record.
- Strict version parity: seven tracked deviations remain.
- Strict runtime hardening: 341 findings remain scheduled across later slices.
- Production/GA: `NO-GO / UNVERIFIED`.

## Evidence classification

| Claim | Classification |
|---|---|
| Corrected CI lifecycle completed and cleaned its generated project | `VERIFIED_RUNTIME` |
| Included unit/integration/regression/security smokes passed | `VERIFIED_RUNTIME` |
| Secret scanner still detects a synthetic assignment without value disclosure | `VERIFIED_TEST` |
| Browser UAT | `UNVERIFIED` |
| Production readiness and GA | `UNVERIFIED` |
