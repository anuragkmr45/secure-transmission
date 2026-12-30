---
title: HexDNS Sprint 01 Dockerized frontend quality implementation evidence
status: accepted-bounded-runtime
scope: HDNS-T0395 frozen-lock Docker build, lint, browser preparation, and exact contract runner
owner_role: Tech Lead
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-15
supersedes: []
related_requirements: [GA-INSTALL-002, NFR-AIR-001, PRD-AC-001, PRD-AC-002, TRD-TEST-002, TRD-TEST-003]
related_adrs: [ADR-0027]
---

# Sprint 01 Dockerized frontend quality implementation evidence

## Claims boundary

This record covers only `HDNS-T0395`. The accepted implementation replaces supported host-dependent frontend build, lint, preparation, and exact-contract entry points with a frozen-lock Docker path. It does not close broad browser UAT, multi-browser support, cold-cache mirrored acquisition, signed supply-chain provenance, strict release-candidate validation, production, or GA.

Runtime disposition is **PASS for the bounded local `linux/arm64` contract**. The user authorized `make frontend-quality-image` and `make frontend-quality-all`; the final source-bound run completed image approval, build, lint, lock-matched Chromium preparation, every discovered exact API/mock contract, artifact scans, unchanged-source verification, retained evidence, and exact cleanup. The result is not a release or production acceptance.

## Implemented boundary

| Boundary | Implementation |
|---|---|
| Dependency authority | `package.json` declares `bun@1.3.5`; `bun.lock` contains exact `@playwright/test`, `playwright`, and `playwright-core` 1.60.0; image install uses `--frozen-lockfile --ignore-scripts` |
| Image identity | Bun and Playwright bases are digest-pinned and platform-checked at `linux/arm64`; exact reviewed build context hash and a protected local approval record bind normal execution to one quality-image ID |
| Manager fixture identity | Explicit acquisition builds and approves a current-source Manager fixture; PostgreSQL is separately approved by local ID; normal Compose receives only immutable IDs and uses `pull_policy: never` plus `--pull never` |
| Browser-runner isolation | Non-root invoking UID/GID, read-only root, dropped capabilities, no-new-privileges, bounded PIDs/memory/CPU/time, hard 1 GiB artifact tmpfs, no Docker socket, and no host network; the reused Manager fixture image remains subject to the separately open runtime-hardening inventory |
| Fixture network | Dedicated Compose topology has no published ports, one internal Manager/PostgreSQL backend, a separate internal Manager-only frontend network, mock DNS provider, and no Agent or runtime dependency fetch |
| Build/lint/browser proof | Build requires server/client outputs and the canonical version in compiled client JavaScript; ESLint writes machine-counted JSON; browser preparation records locked Chromium revision/version after launch |
| Contract proof | Exact `e2e:full-contract` runs with `CI=true`; nonzero discovery must equal executed results with zero skip, flaky, or unexpected counts |
| Secret/evidence safety | Username and password are protected file mounts, never ordinary container environment values; generic patterns and exact credential bytes are scanned under time and size bounds |
| Cleanup | Container ownership is verified by exact ID/name/image/labels; project, networks, volumes, artifact paths, credential paths, and run root are removed only after ownership proof and exact absence is checked |

## Supported commands

```text
make frontend-quality-image
make frontend-quality-preflight
make frontend-quality-build
make frontend-quality-lint
make frontend-quality-prepare
make frontend-quality-contract
make frontend-quality-all
```

`frontend-quality-image` is the explicit network-capable acquisition/approval phase. The later commands never invoke it automatically; they use `--pull never` and fail if the exact current-source approvals are absent. `make test-uat` remains blocked because this bounded exact contract is not broad UAT.

## Static and negative evidence

| Check | Current result |
|---|---|
| Validator matrix | PASS: 80/80, including exact context exclusion, both-credential scan, hard bounds, no-host Make paths, internal fixture, pre-existing run-root canary preservation, ambient-secret rejection, process-group timeout, fail-closed copy-out/evidence retention, and isolated hydrated route loops |
| Shell/Python syntax | PASS for wrapper, entrypoint, harness, context/fingerprint/scanner helpers |
| Strict source contracts | PASS: 179/179 OpenAPI fixed routes and 13/13 version projections |
| Compose rendering | PASS: 11/11 including the standalone frontend-quality fixture; strict production/runtime hardening remains separately open |
| Independent code review | ACCEPT for the final source-bound executable implementation |
| Independent QA/security review | ACCEPT for the bounded run, origin-guarded context initialization, exact artifacts, and cleanup; broader product-security and release gates remain open |

## Accepted live evidence

| Item | Accepted result |
|---|---|
| Source | baseline `dd8d64790f7b958670e44a11031c146f7dda704d`; source HEAD `34f28e317969f03b3b96edd863028674b7647ed3`; exact fingerprint `767d138824a4f3d683d5441a27a038f9a7c9dbae92645727c097b1863b1db300` |
| Reviewed frontend context | SHA-256 `153ca42e2abeed88b2ea1e0ea8c2e3e37fda39ac497cbdd15b8b875edd027b7f` |
| Images | quality `sha256:7afc27c75d920c7e2483186e615aa829dc7d85f1b5a499d5e8177ad593945bc2`; Manager `sha256:6c34ed7bc007fa1e1ebd5f6fb49520382ae0ba7a9c107e9dd069fdca3d7c13b7`; Bun `sha256:e90cdbaf9ccdb3d4bd693aa335c3310a6004286a880f62f79b18f9b1312a8ec3`; Playwright `sha256:9bd26ad900bb5e0f4dee75839e957a89ae89c2b7ab1e76050e559790e946b948`; PostgreSQL `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777` |
| Build | PASS: server entry, 74 client JavaScript files, and compiled `0.22.0-rc3` projection |
| Lint | PASS: 175 files, zero errors, 16 warnings |
| Browser preparation | PASS: Bun 1.3.5, Playwright 1.60.0, Chromium revision 1223/version 148.0.7778.0, `linux/arm64` |
| Exact contract | PASS: 136 discovered, expected, and executed; zero skipped, flaky, or unexpected |
| Cleanup | PASS: zero project containers, networks, volumes, or runner containers; transient run root removed; source unchanged; independent project cleanup verifier passed |
| Retained record | `.hexdns-airgap-work/frontend-quality-evidence/t0395-34f28e31-88130.json`, SHA-256 `48f80eae741f063301a8cfb69dffb489ffea6aaac79e7c9d90a90b7ec1c3229e` |

This same-daemon run is the current source-bound frontend aggregate. It proves the exact Docker fixture is available and the BFF, permission, truthfulness, route-state, mock-isolation, workflow, and record-publication browser contracts execute together without test skips. It does not convert their remaining independent QA, role UAT, production-session, Manager-observation, live DNS publication, or clean offline-import requirements into passes.

## Rejected and superseded candidates

- The first two-worker candidate passed build, lint, preparation, copy-out, and scans but produced 24 pass, two flaky, and four failures after Chromium reported `ERR_INSUFFICIENT_RESOURCES`; it is rejected evidence.
- The first one-worker candidate produced 26 pass, one flaky, and three failures. A diagnostic rerun produced 26 pass and four failures in the same four long-lived route-loop tests. Observed PIDs peaked below the 256 cap with `pids.events max=0`; memory peaked below the 3 GiB cap with zero memory events; shared memory, file descriptors, host file pool, and ephemeral ports remained healthy. The measurements disprove cgroup PID or memory exhaustion. The exact internal Chromium resource was not identified.
- The failures correlated with repeated navigation in four long-lived `Page` instances. The correction isolates every route in a fresh page and waits for hydration while retaining the same worker and resource caps. An intermediate isolated-page candidate was interrupted and rejected when review found the BrowserContext authentication initialization lacked an exact-origin guard.
- The final correction derives the allowed console origin through the same API-base contract and returns before token storage on `about:blank` or foreign origins. Dynamic review proved allowed-origin storage and absence on foreign/blank origins before the final accepted aggregate.

No rejected, interrupted, or pre-origin-guard candidate is pass evidence.

## Remaining security and release boundaries

- Hydrated role assertions and deterministic route isolation passed. Manager-side RBAC was unchanged and remains authoritative.
- Separate product behavior remains open: server rendering and unknown-role fallback can expose privileged UI before hydration. `HDNS-T0473`/`HDNS-R032` track fail-closed rendering; this is not an observed Manager API authorization bypass.
- The quality profile disables trace, screenshots, and video and scans retained artifacts. Potential bearer-token serialization in retry traces from ordinary non-quality Playwright runs remains under `HDNS-T0470`/`HDNS-R030`.
- `HDNS-T0398` owns clean-daemon prebuilt-artifact import/execution; its source/static candidate exists but the live run using externally issued, independently hashed public-egress-denial evidence is Blocked. `HDNS-T0396` independent QA and `HDNS-T0397` stable regression follow only after that pass. This T0395 run does not prove clean-daemon import, offline dependency rebuild or mirror completeness, signed provenance, multi-architecture or multi-browser support, broad UAT, strict RC, production, or GA.

## Recovery and non-claims

This task changes test tooling, browser-test isolation, and local ephemeral fixtures only. It does not mutate a production database, certificate, DNS provider, or serving generation. Failure recovery is fail-closed teardown of only verified run-owned containers, networks, volumes, credentials, and artifacts; it does not use global prune or broad host deletion.

OpenAPI is intentionally unchanged because T0395 adds no Manager route, request, response, or schema. Product/GA remains **NO-GO / UNVERIFIED**.
