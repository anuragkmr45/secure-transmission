---
title: HexDNS Sprint 01 Dockerized frontend quality contract evidence
status: verified-documentation-contract
scope: HDNS-T0399 current frontend-tool inventory and target Docker quality boundary at source baseline dd8d64790f7b958670e44a11031c146f7dda704d
owner_role: Technical Writer
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-13
supersedes: []
related_requirements: [GA-INSTALL-002, NFR-AIR-001, PRD-AC-001, PRD-AC-002, TRD-TEST-002, TRD-TEST-003]
related_adrs: [ADR-0027]
---

# Sprint 01 Dockerized frontend quality contract evidence

## Claims boundary

This record closes only the documentation prerequisite `HDNS-T0399` after independent review. It inventories the current frontend tool paths, defines the fail-closed target contract for T0395–T0398, synchronizes requirements and release claims, and explains why OpenAPI is not applicable.

It does not create a frontend quality Dockerfile or wrapper, repair the dependency lock, change a Make target, run build/lint/Playwright inside the target container, or prove cold-cache air-gap execution. No Dockerized frontend-quality, broad browser UAT, strict release-candidate, production, or GA pass follows from this document.

## Verified current state

| Boundary | Repository evidence | Finding |
|---|---|---|
| Frontend build/lint | `Makefile:338-343` | Host `npm` and ambient installed dependencies are required |
| Playwright preparation | `Makefile:351-352` | Host `npx` installs Chromium and may require a public/cache source |
| Browser/contract targets | `Makefile:354-400`; `hexdns-console/package.json:12-26` | Maintained API/mock selections execute through host npm/Chromium |
| Default CI/UAT | `scripts/ci/ci.sh:48-75`; `Makefile:94-96` | Default CI skips UAT; requesting UAT reaches an intentionally blocked target |
| Stable version regression | `scripts/release/version-parity-regression.sh:299,449-458,502-506`; `scripts/dev/lab-version-parity-e2e.sh:99-103,200-213` | Fresh console image semantics plus bounded browser behavior passed, but browser execution still required host npm |
| Production console build | `deploy/onprem/images/console.Dockerfile:1-6,26-39` | Bun 1.3.5 builds; Node 22 serves; tags are not digests; install is mutable; no lint/browser quality stage exists |
| Package authority | `hexdns-console/package.json:87-106`; `hexdns-console/bun.lock:1-4,64-82` | Bun lock is the only committed lock, but it omits declared `@playwright/test`; no exact package-manager/host-Node declaration exists |
| Frontend test shape | `hexdns-console/package.json:7-28` | No unit-test script exists; current executable frontend contract tests are Playwright selections |
| Browser topology | `hexdns-console/playwright.config.ts:3-18,21-66` | API/mock Vite servers and Manager defaults use host loopback; container execution needs explicit isolated networking |
| Planned artifacts | `docs/planning/HEXDNS_DELIVERY_TRACKER.csv:445-449` | Quality Dockerfile/wrapper are intentionally absent future T0395 artifacts, not T0399 outputs |

Repository searches also found no npm/pnpm/yarn lock, `.nvmrc`, `.node-version`, browser-quality Dockerfile, QA Compose service, or repository-hosted external CI workflow.

## Target contract handed to T0395–T0398

The canonical contract is in `docs/operations/DOCKER_FIRST_DEVELOPMENT.md` and `docs/quality/TEST_STRATEGY.md`. Its essential acceptance boundary is:

1. One Bun dependency authority, exact tool declaration, complete frozen `bun.lock`, and no automatic host fallback.
2. Explicit preflight, build, lint, Playwright preparation, exact `e2e:full-contract` execution, artifact scan, and cleanup order.
3. Lock-matched Playwright/Chromium identity; `CI=true`; nonzero discovery; a credential-free browser launch; no listing-only false pass.
4. Approved local digest/platform identity with implicit pulls disabled during normal execution.
5. Read-only source, run-owned writable state, unchanged candidate fingerprint, bounded processes/resources/output, process-group termination, secret-safe artifacts, and exact cleanup.
6. Non-root, dropped capabilities, no-new-privileges, no Docker socket, no host network, and only the unique non-production lab network required by the selected contract tests.
7. Protected ephemeral credential files or equivalent secret mounts; no credential in image layers, argv, ordinary Docker-visible environment, logs, caches, or evidence.
8. Fail-closed negatives for stale lock, missing image/browser, package skew, unknown/conflicting operation, empty selection, `.only`/unexpected skip, wrong Manager identity, public-fetch attempt, path/symlink escape, source mutation, timeout/signal, scan failure, and cleanup error/residue.

Local T0395 evidence will not prove signed images, multi-architecture support, cold-cache mirror completeness, broad browser UAT, strict RC, production, or GA.

## Canonical synchronization

- PRD/TRD now distinguish the bounded T0392 result from the absent Dockerized frontend quality and broad-UAT gates.
- NFR/GA now require locally available pinned build/test/browser images, frozen dependencies, and a supported tool-image matrix without undeclared host runtimes.
- RTM-056 now records T0391/T0392 as passed at bounded scope and maps the frontend-quality air-gap/environment boundary.
- As-built, Docker, test, QA, limitations, release checklist, sprint plan, and risk register consistently identify the same current defect and target ownership.
- `HDNS-R031` records false reproducibility and air-gap evidence risk from ambient host tools and incomplete lock state.

No Manager route, request, response, schema, persisted API state, migration, database, certificate, provider, or DNS serving behavior changes. `services/manager-api/openapi/openapi.yaml` is therefore reviewed and intentionally unchanged for T0399.

## Security and recovery boundary

The documentation requires exact run ownership before teardown; no global prune, broad host deletion, Docker socket, host network, secret-bearing argv/environment/evidence, or automatic public download is permitted. Artifact scanning and cleanup verification must fail closed on both success and failure paths.

This documentation can be reverted without runtime recovery. It changes no product binary, image, dependency lock, database, certificate, DNS provider, or serving generation. The safe implementation response to a future runner failure is to reject its evidence, retain source and unrelated state, remove only proven run-owned output, correct the quality contract, and rerun without host fallback.

## Validation and disposition

| Check or review | Final result |
|---|---|
| Canonical docs | PASS: 38 documents, 12 ADRs, zero warnings and zero errors |
| Tracker and traceability | PASS: 521 rows, 56 Done after T0399 closure, zero Ready, 386/386 formal inventory/RTM/bounded acceptance coverage |
| Validator matrix | PASS: 58/58 positive and isolated fail-closed negative cases |
| Strict contracts | PASS: 179/179 fixed routes, 13/13 version projections, and 10/10 Compose renders; 341 runtime-hardening findings remain open |
| Secret and source checks | PASS: high-confidence repository secret scan and `git diff --check` |
| Semantic review | PASS: current host-tool/lock/image/test assertions independently sampled; stale T0391/T0392 open claims removed from current canonical docs; no runtime or release pass inferred |
| Independent reviews | ACCEPT: documentation/technical, QA/traceability, and security reviewers accepted the synchronized docs-only contract and its retained boundaries |

T0399 is Done only for this reviewed documentation contract. OpenAPI remains intentionally unchanged and implementation evidence remains absent.

T0395 is selected In Progress after its owned paths were re-anchored to the existing `hexdns-console` and `scripts/quality` directories. No placeholder file was created. Its first cohesive implementation must create the real quality Dockerfile and wrapper, after which exact file-level tracker paths and evidence must replace the directory-level readiness anchors.
