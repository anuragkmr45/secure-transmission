---
title: HexDNS V1 Test Strategy
status: proposed-human-acceptance-pending
scope: HexDNS Version 1 unit, contract, integration, regression, UAT, security, failure, recovery, HA, and release verification
owner_role: QA Lead and Tech Lead
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-17
supersedes: []
related_requirements: [FRD, NFR, TRD, GA, RTM]
related_adrs: [ADR-0020, ADR-0021, ADR-0022, ADR-0023, ADR-0024, ADR-0025, ADR-0026, ADR-0027, ADR-0028, ADR-0029, ADR-0030, ADR-0031]
---

# HexDNS V1 Test Strategy

## 1. Status and evidence boundary

This document defines the target quality strategy for the in-place maturation of HexDNS Version 1. It is not itself a test pass. At the reviewed source baseline, the bounded default `make ci` project `hexdns_ci_dd8d6479_1783880750_9425` exited zero with 30 validator tests, its included Dockerized unit/integration/regression/HA/security smokes, and verified project cleanup. Later T0392 evidence passed the expanded validator matrix and a bounded applicable API/mock browser subset with explicit opposite-project guards, but Playwright still ran through the host dependency tree. Exact current-run counts belong in external evidence rather than bundle inputs.

`ENV-DOCKER-001` is resolved for this bounded gate after an authorized Docker Desktop restart and project-only cleanup. Browser UAT was explicitly skipped, and recovery/PITR, strict RC, browser, production and GA gates remain unrun or failing; the default-CI pass cannot substitute for them.

Historical reports under `docs/release/` are point-in-time documentation. They are not current-SHA evidence until their commands are rerun and captured under this strategy.

## 2. Quality principles

1. The primary quality path is Docker-first and must not require host Go, Node, npm, Bun, PostgreSQL, PowerDNS, Unbound, dnsdist, or Playwright.
2. Static inspection, Compose rendering, unit tests, real-service integration, independent QA, regression, UAT, security, and recovery are separate evidence layers.
3. A narrow check cannot prove a broader requirement. Provider HTTP success does not prove DNS convergence, and Compose rendering does not prove container runtime health.
4. Every required layer is blocking unless the tracker records `N/A` with a requirement-specific reason approved during readiness review.
5. Tests run against the current SHA from a known clean environment. A dirty tree is recorded and prevents release evidence unless the exact diff is deliberately in scope.
6. Tests are not weakened, deleted, skipped, or rewritten merely to obtain a pass.
7. Negative and failure behavior is part of acceptance, especially for DNS correctness, authorization, replay protection, writer fencing, recovery, and control-plane outages.
8. Test fixtures contain no production credentials, private keys, DNSSEC private material, TSIG secrets, bearer tokens, or unredacted challenge values.
9. DNS serving from the last independently verified state must continue when Manager, signer, observer, or Agent control communication is unavailable.
10. A feature is not Done until code, schema, OpenAPI, frontend contracts, documentation, RTM, tracker, tests, and evidence agree at one SHA.

## 3. Execution classes

The execution class must be recorded for every command so a blocked daemon is never confused with a failed test or a passed static check.

| Class | Meaning | Current examples | Docker daemon required | Evidence strength |
|---|---|---|---:|---|
| `S0` | Repository-static validation | `git diff --check`, `make api-contract-smoke`, `make secret-scan` | No | Source/contract evidence only |
| `S1` | Compose render/static container metadata | `docker compose -f deploy/lab/docker-compose.yml config` and profile variants | No daemon; Docker Compose CLI required | Configuration syntax and interpolation only |
| `H0` | Legacy host-tool path | Direct host Playwright/package scripts and retained diagnostic E2E targets | No daemon for some commands, but host npm/Chromium required | Supplemental; cannot satisfy the Docker gate |
| `D1` | Containerized unit/static build | `make test`, `make lint`, `make build-manager build-agent` | Yes | Unit/build evidence |
| `D2` | Real-service Docker integration | Lab DNS, workflow, Agent, backup, topology, DNSSEC, and security smokes | Yes | Integration evidence |
| `D3` | Browser/full-stack Docker lab | `make frontend-quality-contract`, `make frontend-quality-all`; legacy `make e2e-all`/`lab-e2e-*` remain supplemental | Yes; the T0395 path is container-only, while legacy paths may still need host npm/Chromium | Bounded T0395 same-daemon user/API evidence is recorded; T0398 clean-daemon import/execution and broader integration/UAT remain separate |
| `D4` | Controlled failure/recovery/HA | failover, transfer, restore, partition, crash, PITR, and forward-recovery drills | Yes | Operational and recovery evidence |

`make rc-validate` is Docker-dependent even in its `static` mode because it runs Go commands through `docker run` and performs package/image work. The architecture-maturity runner now calls non-mutating `make fmt-check` and fixture verification, requires a clean committed candidate, and compares a content/index fingerprint on exit. Git-ignored generated build/bundle output is deliberately excluded; tracked and non-ignored untracked candidate content is not. These source guards and the bounded default-CI pass do not replace unrun browser UAT, recovery, strict RC or production gates.

## 4. Current test inventory

### 4.1 Unit and package tests

Current Go tests live beside Manager and Agent packages and are invoked by:

```text
make test-manager
make test-agent
make test
```

The Makefile executes these inside `golang:1.22-alpine`, so they are `D1`, not daemon-independent checks. Existing packages cover API behavior, authentication, RBAC, DNS validation, provider encoding, workflow policy, topology, replication, backup, signing, Agent rendering, apply validation, service control, mTLS, state, and DNS probes.

### 4.2 Contract and static tests

`make api-contract-smoke` validates selected OpenAPI paths, the declared version, server route strings, frontend fixtures, fixture JSON, and forbidden secret markers. It does not prove complete route/OpenAPI parity, request/response schema parity, or runtime behavior.

`make secret-scan` is a local high-confidence pattern scan. It is not a substitute for dependency, image, SBOM, provenance, or external security review.

Compose `config` checks prove parsing/interpolation only. They do not pull images, create networks/volumes, start services, run health checks, or prove DNS behavior.

### 4.3 Real-service integration tests

Repository-defined integration commands include:

- `make lab-dns-smoke`
- `make lab-workflow-smoke`
- `make lab-workflow-schedule-ops`
- `make lab-workflow-schedule-qa`
- `make lab-rollback-smoke`
- `make lab-agent-smoke`
- `make lab-agent-secure-smoke`
- `make lab-service-health-smoke`
- `make lab-ha-smoke`
- `make lab-zone-replication-smoke`
- `make lab-tsig-transfer-smoke`
- `make lab-failover-smoke`
- `make lab-ixfr-smoke`
- `make lab-dnssec-smoke`
- `make lab-secure-dns-smoke`
- `make backup-smoke`
- `make restore-plan-smoke`
- `make fullstack-smoke`

These are current V1 foundation tests. They do not yet prove the complete target outbox/Agent-inbox protocol, per-zone generation/fencing, independent observer, forward recovery, PITR, or trusted-time architecture. The BFF suite covers encrypted shared PostgreSQL custody, one-time OIDC transactions, serialized refresh, shared peer/account/API budgets, HMAC overlap, exact trusted-proxy parsing, issuer-origin-validated revocation, conservative exact-`invalid_grant` containment, redacted event emission, confidential-client secret custody, dedicated BFF-to-Manager mTLS, and bounded OIDC plus local-browser action reauthentication. Commits `6814b92` and `f8df639` test authorization-request `acr_values`/`max_age`, exact configured ACR/AMR selection, signed `auth_time`, assurance caps, and refresh non-extension. Commit `05b005e` adds the equivalent Manager access-token matrix before identity binding and RBAC. Commit `d7d0be6` adds wrong-purpose certificate denials. Commits `b1574a9` through `ed86e21` add the OIDC stale-write and same-subject callback path. Commit `01d6a78` adds the local same-user browser path, and commit `e9b77fd` adds the authoritative direct-Manager local/OIDC human-action matrix, PostgreSQL timestamp proof, API-token separation, stale password-change denial, and deliberate new-login retry. Fresh PostgreSQL BFF integration passes 16/16, complete BFF/session/OIDC tests pass 101/101, and focused direct-Manager runtime QA passes all 41 migrations. Dynamic style attributes retain one isolated `style-src-attr 'unsafe-inline'` exception. Provider MFA-ceremony acceptance, high-risk API-token policy, complete local chain/revocation policy, production credential lifecycle and trusted time, mixed-version/database/proxy/HA qualification, independent broad UAT, and production acceptance remain separate open requirements.

The exact-digest `make live-oidc-smoke` journey covers confidential authorization code/PKCE, private BFF-only secret custody, durable binding, stale-write denial, password-only same-subject step-up, deliberate retry, replacement refresh, real Manager authorization over a non-CA explicit-`clientAuth` mTLS leaf, encrypted least-privilege PostgreSQL custody, logout-only provider revocation, and browser token isolation. The separate local path has bounded Dockerized browser/BFF plus PostgreSQL-replica evidence, not a new live-provider dependency. Focused direct-Manager runtime QA separately proves the authoritative human-action gate. Remaining requirements include accepted production client-secret provisioning/rotation, complete local chain/revocation policy, production certificate lifecycle and CA rollover, rolling restart/rollback, provider outage/signing-key rotation/clock-skew, restart/replica/database-failover/load, protected proxy/link/HA, reuse evidence beyond generic `invalid_grant`, event operations, accepted provider MFA ceremony, high-risk API-token policy, and independent broad UAT/production acceptance.

The scheduling commands have intentionally different scopes. `lab-workflow-schedule-ops` retains the accepted T0373 manual-dispatch proof. `lab-workflow-schedule-qa` now covers both T0370 endpoint behavior and the B0015 durable-worker candidate. It runs against a fresh migration-complete PostgreSQL project and proves strict schedule/bodyless/query handling, auth/RBAC/idempotency precedence, state CAS, cancelled and in-flight dependency failures, execution-start CAS, global conflict-only execution keys, per-item compatibility-scanner outcomes, migration 022 backfill, automatic due execution without `run-due`, unexpired-claim preservation, expired-claim recovery, audit/log redaction, immutable source and exact cleanup. The current 22-migration run passed 59 scenarios through the process-local mock provider. This is bounded automated QA, not independent acceptance or DNS publication.

The stable `test-regression` target invokes that schedule QA harness only after the maintained backend, contract, DNS, Agent, service-health, and HA prerequisites complete. The recipe clears the CI-owned Compose file/project/network variables before starting the harness's unique fresh project. This is the T0371 implementation path, but static integration alone is not regression acceptance: the transitive current-fingerprint `make ci` and exact browser aggregate must still pass without skipped, flaky, or unexpected cases.

Browser scheduling tests must cover both ordinary and uncertain outcomes. Schedule/unschedule/execute success requires a GET-observed exact Manager state; schedule also requires the same instant. Status 0, 408, 5xx and contradictory 2xx envelopes trigger no mutation retry and keep only the affected request locked. Definitive 4xx responses use sanitized copy, arbitrary server messages are hidden, and only an exact safe echo of the browser-owned request ID may render. The lock is component-memory only and must not be credited as reload/restart-safe idempotency. T0446 owns durable outcome replay. T0370 QA, T0371 regression and T0372/T0378 real-role UAT are Done at bounded scope. T0378 adds one direct PowerDNS authoritative UDP/TCP observation; broader publication and production acceptance remain open.

### 4.4 Browser tests

The Playwright configuration defines `api` and `mock` projects. Existing specifications cover login, routes, DNS operations, workflow, roles, nodes, topology, security/audit, backup/DR presentation, observability/release pages, mock mode, API-mode hard failure, request contracts, route crawling, role/API/UI alignment, secret exposure, and API/mock authentication isolation. `mock-isolation.spec.ts` runs in both projects: API mode proves demo role controls are absent and an unauthenticated deep link redirects without any Manager request; mock mode proves login, deep-link and refresh behavior creates no Manager token and no `/api/v1/` traffic.

Production-mode qualification must also exercise the Vite build guard. A default or explicit consistent API build must succeed. Explicit mock mode, conflicting mode/boolean values, and invalid mode/boolean values must fail before bundling, and diagnostic output must not echo the rejected value. A browser inspection of the default production output must show Manager authentication and no mock role selector. These T0443 checks now pass through the exact pinned same-daemon Docker path; independent QA/UAT remains separate.

T0445 adds a separate source/evidence contract. Route origin must be one of API, Walkthrough or Static and evidence must be one of Observed, Stale, Historical, Unverified or Foundation. Missing/invalid observation metadata, a non-positive freshness window, excessive future clock skew and unknown routes fail closed. The exact freshness threshold is Observed and the first millisecond beyond it is Stale. Focused classifiers, impacted browser regression, and route crawlers pass inside the current 142/142 exact pinned same-daemon Docker aggregate. Canonical Manager per-value observation metadata and independent QA/UAT remain open.

The supported build/lint/preparation/exact-contract Make paths now use the T0395 Docker wrapper. Legacy diagnostic scripts may still exist, but they cannot satisfy the gate. Browser evidence remains mandatory and must come from the approved pinned browser image without host package-manager dependencies.

### 4.5 Dockerized frontend qualification contract

T0399 defines the prerequisite contract; it is not runtime proof. T0395 implements and has passed the bounded local contract: `package.json` pins Bun 1.3.5 and Playwright 1.60.0, the regenerated `bun.lock` contains that exact browser toolchain, supported build/lint/preparation/contract Make paths delegate to `scripts/quality/frontend-docker.sh`, and normal operations require separately approved local image IDs. Exact source `d7d0be605b27c4b06e49da9839d7db37c35777bb` completed image approval, all 41 migrations, PostgreSQL BFF integration 14/14, BFF/OIDC 85/85, client/SSR builds, dedicated 2/2 error-page and 6/6 CSP/SSR tests, zero-error lint, Chromium preparation, 143/143 exact API/mock tests with zero skips/flaky/unexpected results, scans, source verification, and exact cleanup as `t0395-d7d0be60-97603`. Retained JSON SHA-256 is `c1fc858a5993309b1512c685127194004b3e20e2a24651063d85b3e1cc9d7f68`; source fingerprint is `c802e1ef31c5e4258013ad182a1df3f72821eeb4a83334e775d054390e630964`. The opaque BFF session, encrypted shared custody, shared peer/account/API budgets, HMAC rotation bridge, trusted-proxy enforcement, browser-bearer-free Keycloak journey, invalid-grant containment, provider cleanup, executable nonce cases, signed assurance, and CA-validated BFF-to-Manager client transport with a non-CA explicit-`clientAuth` leaf passed. The separate live lifecycle passed as `b0008-live-oidc-d7d0be60-98281`; retained SHA-256 is `6c9d7a1e5c841439279eefdb453f7e2273fc0a241e7b6c1f2a94562b80191093`. Committed-source security and lab-backed regression passed; scheduler run `t0370-d7d0be60-1784328271-3052` passed 61/61 scenarios across all 41 migrations with retained SHA-256 `9f1869c914c00c7ef47fe62c6eb8d9b74771d531a03eab6bf8b7f7a61fe25c06` and exact cleanup. T0398 adds a real five-image source export/self-verification plus Docker-free out-of-band-digest verification, explicit local-Unix-socket clean-context import, target-local approvals, and one-shot execution gated by externally issued, independently hashed public-egress-denial evidence. Its live clean-target layer has not run and remains Blocked.

The T0395 wrapper implements these ordered layers; its accepted bounded result includes the recorded positive and failure proof:

| Layer | Required positive proof | Required failure proof |
|---|---|---|
| Tool and lock preflight | Exact package-manager version, frozen complete `bun.lock`, exact image digest/platform, no host dependency use | Missing/stale/malformed lock, undeclared package, Playwright mismatch, floating or substituted image |
| Build | Exact root version reaches the compiled console and a run-owned output; source fingerprint is unchanged | Missing/malformed/conflicting version, build timeout, source/output mutation |
| Lint | Repository ESLint configuration completes with machine-counted errors/warnings | Invalid configuration, nonzero lint error, killed/timeout process |
| Playwright preparation | Locked Playwright/browser pair, project/spec discovery, and a credential-free Chromium launch self-check | Missing browser, package/browser skew, attempted host install/download, launch failure |
| Contract | Exact `e2e:full-contract` API/mock selection actually executes with `CI=true` in the quality container against a unique non-production fixture | Empty selection, forbidden `.only`, unexpected skip, wrong/shared Manager identity, dependency unavailable, test failure |
| Artifact and cleanup | Run-owned report/result paths are scanned, bounded, and removed or retained by explicit policy; exact absence queries succeed | Secret canary, path/symlink escape, scanner error, cleanup query error or residue |

The wrapper shall accept an explicit operation allowlist and reject unknown or conflicting inputs. It shall mount source read-only; use a non-root, capability-dropped, no-new-privileges container without Docker socket or host networking; bound process, memory, PID, and output use; forward termination to children; and keep credentials in protected ephemeral files or equivalent secret mounts rather than argv, ordinary Docker-visible environment, logs, layers, caches, or evidence. Normal execution shall disable implicit image pulls and fail if an approved local digest is absent. No command may silently fall back to host Node, npm, Bun, npx, Playwright, Chromium, or `node_modules`.

Primary local execution requires only Git, Make or the documented wrapper entry point, Docker/Compose, and the already approved images. Networked dependency acquisition is a distinct, recorded image-build phase. T0398 transfers exactly five prebuilt `linux/arm64` images, but source and target Docker `.Id` values are store-local observations: portable verification binds platform-manifest/config/rootfs/label/runtime identities and archive hashes, then records target-local IDs separately. A passing source export, same-daemon runner, or focused transfer suite is not clean-target runtime or cold-cache rebuild proof; the live T0398 run requires an initially empty local-Unix-socket target plus independently hashed external evidence for the selected egress-denied target, and later release qualification must additionally prove mirror completeness, offline rebuild/install, signatures/provenance, and the supported topology.

T0398's 27/27 focused tests reject missing, extra, duplicate, tampered, linked, traversal/unsafe, unreferenced, stale, wrong-platform, and portable/runtime-substituted content; manifest or attestation digest mismatch; ambient or non-local Docker selection; host-root import; context/daemon/inventory drift; non-clean targets; pre-existing outputs or approvals; load-result mismatch; partial/tampered inner evidence; stale egress windows; and surviving harness descendants. Verification completes before the first image load, and exact import/inner evidence plus final egress validity are rechecked before no-clobber outer publication. These source/static simulations do not promote the unrun clean-target journey to `G3`, `G5`, or `G8` evidence.

The implementation may map existing `frontend-build`, `frontend-lint`, and Playwright Make targets to the Docker wrapper to preserve the supported interface. Any retained host shortcut must be explicitly named non-gating, must never be selected automatically, and cannot satisfy PRD-AC-001, PRD-AC-002, TRD-TEST-002, TRD-TEST-003, or release evidence.

## 5. Test layers and required gates

| Gate | Purpose | Minimum evidence | Blocking conditions |
|---|---|---|---|
| `G0 Static` | Detect malformed docs/contracts/configuration before runtime work | Non-mutating diff/format checks, document/path/link/command validation, tracker/RTM validation, OpenAPI-route parity, version consistency, Compose rendering | Invalid path, command, enum, dependency, route, version, or generated drift |
| `G1 Unit` | Prove deterministic package behavior and error handling | Manager and Agent package tests, race/concurrency tests where applicable, build and vet | Any failed or unexplained skipped test |
| `G2 Integration` | Prove Manager PostgreSQL, Agent, and real DNS-engine boundaries | Fresh migrations, API/store transactions, PowerDNS/Unbound/dnsdist behavior, Agent delivery/apply, contract runtime checks | Reused state, mock-only proof, unhealthy service, unexplained retry/timeout |
| `G3 Independent QA` | Validate acceptance criteria without implementation assumptions | Clean isolated environment, QA-authored scenarios, API/DNS observable results, teardown proof | Same mutable environment as development, missing expected result, untracked defect |
| `G4 Regression` | Prove the slice did not break stable cross-cutting behavior | Impacted suite plus auth, RBAC, audit, migration, contract, DNS, backup, and UI contracts | Any P0/P1 regression or untriaged failure |
| `G5 UAT` | Prove user/operator journeys | Role-appropriate workflow, human-readable outcomes, audit/evidence, no false success messaging | UI claims propagation/Active without required evidence; journey requires unsupported manual bypass |
| `G6 Security and failure` | Prove fail-closed trust boundaries and abuse resistance | Authorization, replay, stale writer, secret, session, outage, partition, crash and malformed-input tests | Auth bypass, secret disclosure, unsafe retry, dual writer, replay acceptance |
| `G7 Recovery and HA` | Prove forward recovery, PITR, fencing, and serving continuity | Isolated restore, new recovery epoch, Agent anti-replay, primary failure/fencing, secondary serving, post-restore reconciliation | Destructive in-place-only restore, stale primary writes, generation rollback, loss of serving state |
| `G8 Release` | Prove the supported offline artifact at one SHA | Docker-first aggregate, clean install/upgrade, signed manifest, SBOM/provenance, full regression/UAT/security/recovery evidence | Missing artifact identity, stale evidence, skipped blocking layer, open P0/P1 |

No gate is considered passed while its execution class is blocked. A blocked result is recorded as blocked, not skipped or passed.

## 6. Target-specific mandatory tests

### 6.1 DNS state and RRsets

The B0010 current-worktree candidate supplies bounded SeedStore/mock-provider regression for deterministic grouping, direct add/remove, workflow add/remove, same-workflow projection, cross-zone isolation and TTL failure. Its Manager-only `hexdns-dns-v1` suite freezes stable RRset/zone SHA-256 vectors, every supported record-type normalization, ordering/deduplication, explicit delete-target hashing and malformed/ambiguous-state rejection. It does not replace required Agent/observer interoperability, PostgreSQL/PowerDNS, concurrency, stale-generation, multi-record-type publication, authoritative-query or independent-observer coverage below.

- Add, edit, and remove one sibling while preserving the complete A, AAAA, TXT, MX, and SRV RRset.
- Stable sorting, duplicate removal, case/FQDN normalization, TXT quoting, and canonical hashing across Manager, Agent, and observer.
- CNAME exclusivity, apex SOA/NS policy, delegation/glue policy, wildcard behavior, reverse-zone rules, and unsupported record-type rejection.
- Expected generation/hash mismatch returns conflict without changing desired or serving state.
- Two concurrent updates cannot both commit the same next generation.
- Multi-RRset change-set validation is evaluated on the resulting zone.

### 6.2 Delivery and ordering

B0012 supplies bounded Agent-package evidence for immediate polling, bounded jitter/exponential retry, cancellation, fail-closed polling configuration, atomic `0600` state replacement, symlink-safe replacement, version-based duplicate/dry-run suppression, active-plus-LKG restart completion and uncertain-state blocking. B0011 adds fresh-PostgreSQL evidence for immutable issuance, a durable inbox/high-water, renewable oldest-generation claims, dead-letter operations, exact replay, acknowledged-token purging, permanent retirement of unleased/tokenless delivery and acknowledged-terminal capacity compaction. Focused tests prove two compaction cycles, chained summaries, high-water/stale-replay preservation, persisted diagnostics, and refusal to prune unresolved, unacknowledged, malformed or claim-bearing evidence. Commit `42353d0` tests a latched process-local Manager wall-versus-monotonic jump guard. Commits `747e3a3`/`00901ab` add a separate required-observation gate: Manager validates, persists and signs `activationProbes`; a real apply validates at least one required delivered probe before mutation, requires every required result to pass afterward, withholds LKG/terminal success otherwise, and repeats observation for restart recovery and active-version no-op acknowledgement. Missing, invalid, optional-only and failing definitions/results are negative cases; safe dry-run must remain non-mutating and report probes skipped. Commit `4767cbe` tests exact workflow provider read-back; commit `11297e7` proves compatibility direct, workflow, and rollback record paths share the same complete-RRset/exact-absence verifier. Success retains equal zone-bound hashes, serial and time; extra answers, duplicates, TTL/value/zone differences, invalid content and unavailable read-back remain ambiguous without blind replay or false success. Dry-run performs no read-back, and rollback ambiguity does not set rolled-back state. The full Manager and Agent suites and vet pass, and fresh 31-migration service-health plus PowerDNS workflow UAT labs pass. The basic enrollment and signed-delivery labs explicitly opt out and cannot be cited as activation proof. This remains bounded code/lab evidence: signed Agent probes are API-supplied and subset-matched, while provider read-back is synchronous and performed by the same Manager against the same PowerDNS endpoint. The suite still does not prove production reload, independent primary observation, secondary quorum, resolver/fleet convergence, a rollback-resistant per-zone fence, common Agent-only mutation routing, general corrupt/unresolved/ambiguous Agent-inbox repair, non-root production containers, outage serving continuity, forward recovery or release behavior.

- Approved desired generation and outbox row commit atomically.
- In the required-observation cases above, rejection before mutation means before active-file promotion or service action; staged rendering has already occurred and must remain safe/disposable.
- Duplicate delivery returns the durable prior result without a second mutation.
- Out-of-order delivery is rejected or held until the per-zone predecessor completes.
- Claim expiry followed by a late worker cannot commit after a newer fence is issued.
- A long-running apply renews only its authenticated node's exact live task/token before half-life. Claim and renewal responses carry Manager time; the Agent derives a conservative local monotonic deadline from the bounded Manager-authored window and request start. Missing/malformed, non-positive, excessive, transit-expired, wrong, cross-node, expired and non-advancing renewals fail closed without token/audit disclosure. Deliberately skewed host wall clocks do not alter the accepted Manager window. Transient Manager failure may retry only inside the last acknowledged local deadline, and actual loss cancels validation/action/probe work before terminal success.
- Manager restart retains pending work and attempt history.
- Agent restart after inbox persistence but before/after PowerDNS mutation converges idempotently.
- A real Agent apply cannot mutate when its required probe definition is missing, unreadable, malformed, empty or optional-only; after promotion it cannot report success unless at least one required result exists and all required results pass. Restart/no-op paths must not manufacture success from local markers, while dry-run remains non-mutating without probes.
- Bounded retry uses backoff/jitter; poison work reaches dead-letter and requires explicit requeue authorization. The node desired-state queue now enforces this through `nodes:desired_state`, an idempotency key, exact action/reason validation and append-only disposition/audit evidence; scheduler dead-letter operations remain separate and incomplete.

### 6.3 Writer fencing and anti-replay

- Invalid signature, expired bundle, wrong node, unauthorized zone, unsupported critical version, old zone epoch, old recovery epoch, lower generation, reused stale fence, and expected-before mismatch all fail before mutation.
- Agent certificate renewal rejects unbound Subject/SAN/scope, preserves the old identity on staging/reconnect failure, atomically activates certificate plus CA, proves new-identity reconnect during bounded overlap, then retires/revokes the old fingerprint according to explicit key-rotation policy.
- A restored Agent with old highest-seen state cannot replay pre-restore work.
- A partition with two candidate writers permits only the current fenced writer to commit.

### 6.4 Observation and reconciliation

- Primary read-back, each required secondary, direct authoritative query, and resolver path are recorded independently.
- Agent false success cannot produce Active state when observer evidence disagrees.
- Secondary lag produces Converging/Degraded according to policy rather than false Active.
- Manual PowerDNS drift is classified without destructive automatic repair.
- High-risk unexpected records, delegation, DNSSEC, or ownership drift never auto-repair by default.
- Negative caching and TTL convergence are represented in expected observation windows.

### 6.5 Forward recovery and availability

- LKG content is emitted as a newer generation and effective serial.
- Manager/signing/observer outage stops new governed mutations while authoritative secondaries continue serving the last verified state.
- PowerDNS succeeds and the Agent crashes before acknowledgement; redelivery converges without data loss or duplicate semantic mutation.
- Hidden-primary/Agent outage does not remove client-serving secondary answers.
- Restore or recovery-authority invalidation creates a new recovery epoch and invalidates stale authority. Ordinary content recovery uses a newer zone deployment generation and effective serial under a valid current/new fence.

### 6.6 Human and machine lanes

- Requester cannot approve their own request; configured one/two-person approval quorum is enforced.
- Direct normal writes are denied after cutover; break glass is local/management-only, scoped, expiring, fenced, audited, and reconciled.
- ACME principal can only present/check/clean exact automation-owned `_acme-challenge` TXT values in allowed zones and TTL bounds.
- ACME cannot mutate other names, types, zones, topology, DNSSEC, users, or general records.
- Machine operations use the same complete-RRset, idempotency, fencing, and observation requirements.

### 6.7 Management security

- Secure/HttpOnly/SameSite cookie attributes, session rotation, expiry, revocation, logout, and fixation resistance.
- CSRF denial for missing/invalid token and acceptance only for valid same-session token.
- CSP blocks prohibited script execution; exact CORS denies unlisted origins.
- Server-side RBAC and zone scope remain authoritative when UI controls are bypassed.
- OIDC refresh tests distinguish exact HTTP 400 `invalid_grant` from provider outage and malformed/non-400 failures; require atomic same-issuer/subject containment, unrelated-subject preservation, legacy-row handling, projected-identity tamper rejection, database deletion before a frozen allowlisted event and bounded provider cleanup, ordinary-outage event silence, sink-failure continuation, generic browser output, and no browser token storage. Live log ingestion/alerting and provider replay/reuse evidence remain separate acceptance tests.
- OIDC assurance tests require `acr_values` and `max_age` on authorization, exact case-sensitive ACR-any and AMR-all matching in both the BFF ID-token and Manager access-token paths, signed bounded `auth_time`, generic rejection of missing/malformed/unapproved/stale/future claims before Manager binding/RBAC, cookie/server-row caps, and refresh non-extension of the original assurance deadline. Action-step-up tests additionally require stale non-safe denial before Manager transport, safe reads, one-time same-session/same-subject provider callback, validated return paths, deliberate retry, no browser token, no automatic replay, replacement refresh and logout revocation. Direct-Manager tests require server-derived local/OIDC freshness after authentication/RBAC, no client assertion, stale password-change denial, safe reads/logout, machine-token separation, redacted audit, and deliberate full-authentication retry. Provider ceremony requires separate acceptance.
- Raw server-rendered HTML and delayed/malformed/unknown-role browser cases now expose only the neutral session boundary under `HDNS-T0473`: commit `ad51785` passed the dedicated 6/6 CSP/SSR set and 143/143 exact API/mock browser contracts in source-bound run `t0395-32db81ad-77049`. Independent no-JavaScript/failed-bundle execution across every supported real role, live role lifecycle, Manager-403 review and broad UAT remain required before T0473/R032 can close.
- Rate limiting/lockout plus local-auth and direct-Manager step-up behavior for privileged operations.
- Browser storage and rendered pages contain no Manager bearer/API token or secret material. Authenticated retry traces outside the T0395 quality profile must also be scanned or disabled; T0470/R030 remains open until absence is proven.

### 6.8 Database, time, DNSSEC, and release

- Migration/runtime/backup roles are denied operations outside their responsibilities; cross-host database TLS validation fails closed.
- WAL archive continuity, pgBackRest integrity, PITR to an identified point, isolated restore, and post-restore reconciliation.
- Database stale-primary fencing during failover.
- Trusted-time healthy, stale, unavailable, backward-jump, and excessive-skew behavior.
- DNSSEC prepublish/activate/retire/emergency rollover, interrupted rollover, signature-expiry alerting, trust-anchor sequencing, and restore behavior.
- Tampered, mixed-version, unsigned, or rollback release bundles are rejected offline.

## 7. Docker-first environment requirements

Each Docker-dependent run must use:

- a unique Compose project name;
- fresh, isolated volumes and networks unless a test explicitly verifies upgrade/restart persistence;
- pinned test images, with image digests recorded for release evidence;
- no privileged container or Docker socket mount;
- non-root/read-only/capability restrictions where the target component requires them;
- bounded CPU, memory, timeout, and log capture;
- an explicit teardown that verifies the test project left no running containers;
- preloaded images and dependencies for air-gapped execution;
- redacted environment capture containing names and safe values only.

Reusing developer databases or `.hexdns-*` generated artifacts is forbidden for independent QA and release evidence unless the test explicitly validates an upgrade from a declared fixture.

## 8. Evidence format and retention

Concise reviewable evidence should be stored under:

```text
docs/release/evidence/<sha>/<gate>/<run-id>/
```

Each run summary must record:

- repository SHA, branch, describe value, and clean/dirty state;
- tracker task, requirements, ADRs, gate, execution class, and environment ID;
- exact command and exit code;
- start/end timestamps and duration;
- Compose project, profiles, service/image identities, and safe configuration fingerprint;
- test counts and explicit pass/fail/blocked/skipped totals;
- failure/defect IDs;
- paths and SHA-256 values for retained external artifacts;
- teardown status;
- reviewer and independent-QA role.

Do not commit database dumps, private keys, bearer tokens, challenge values, full raw logs, browser videos, or generated binaries. Store large sanitized artifacts outside Git and record their path, retention, and SHA-256. A short failure excerpt must be redacted before inclusion.

## 9. Current commands versus required quality automation

The architecture-maturity worktree defines the master-prompt entry targets `make help`, `make docs-check`, `make tracker-check`, `make contract-check`, `make ci`, `make test-unit`, `make test-integration`, `make test-regression`, `make test-uat`, and `make test-security`. The default `make ci` now owns an isolated lab lifecycle and passed its included layers at the reviewed baseline; `make test-uat` intentionally exits blocked until broad Dockerized browser UAT is delivered. The bounded T0395 exact contract is a separate prerequisite, not a substitute for that gate. The route/version baseline permits only the exact current contradictions recorded in `docs/planning/KNOWN_STATIC_DEVIATIONS.json`; `make contract-check-strict` permits none. Full container/image controls are checked separately by `make runtime-hardening-check` because that gate depends on later Agent, security, and release slices rather than Sprint 01 contract parity alone.

These interfaces must mature further before release. `HDNS-B0020` and `HDNS-B0022` now provide unique-project base-service startup, serial shared-state aggregates, derived Agent networks, scoped teardown and fail-closed inventory. Clean success, fixed-port partial-start failure, first-smoke failure under inherited parallel Make flags, and unrelated-canary preservation passed. Legacy full labs still have fixed host ports/subnets. T0395 adds and has exercised a parallel-safe internal fixture with machine-readable build/lint/browser/run evidence for its bounded exact contract, but broad UAT and release integration remain unexecuted. The targets must ultimately:

- run the primary path inside pinned containers;
- fail non-zero on failure;
- remain non-mutating for validation targets;
- isolate projects and artifacts;
- emit machine-readable summaries;
- preserve focused existing targets rather than silently replacing their coverage;
- include browser regression rather than assuming `make rc-validate` currently runs it.

## 10. Resolved `ENV-DOCKER-001` incident

Resolution evidence:

```text
docker --version                  -> CLI present
docker compose version           -> Compose present
docker desktop restart             -> authorized; new healthy Desktop session
project-only stale cleanup         -> seven containers, two volumes and one network removed
default CI result                  -> project hexdns_ci_dd8d6479_1783880750_9425; exit 0; 30 validators; included aggregates PASS; UAT SKIP
cleanup verification               -> zero project-labeled containers, volumes and networks; independent inventory agrees
fixed-port failure drill           -> nonzero after partial startup; generated project empty; unrelated canary unchanged
first-smoke failure drill          -> nonzero under inherited -j8; integration forced -j1; generated project empty; unrelated canary unchanged
```

The incident was recovered without `sudo`, socket-permission changes, daemon-wide prune or unrelated-project deletion. The original blob/metadata I/O failures remain historical evidence; they are not a current blocker.

Remaining evidence boundaries:

- browser UAT is `SKIP`, not `PASS`;
- strict OpenAPI/version and runtime-hardening gates remain open;
- recovery/PITR, strict RC, browser and production execution remain unverified;
- the default CI result proves only its enumerated local-lab scope.

## 11. Readiness and completion

### Post-accepted BFF client-key custody candidate

Commit `f5d3595` was developed fail-first against the previously accepted immutable frontend quality image with current source mounted read-only. Unsafe exposed, symbolic-link, empty, and oversized client-key cases produced a 1/4 expected-red result and pass 4/4 after correction. The corrected repository-layout BFF/OIDC unit run passes 67/67; a server-only mount that omitted `deploy/onprem/images/console-server.mjs` failed with `ENOENT` and is explicitly rejected as evidence. Pinned formatting, lint, serial secret scanning, and diff hygiene pass. Exact reviewed source `8ebca251` then passed the 41-migration frontend aggregate with PostgreSQL BFF 14/14, focused BFF/OIDC 67/67 and browser contracts 143/143; the live confidential Keycloak/Manager mTLS lifecycle; complete security; and the lab-backed stable regression including scheduler 61/61. This accepts `HDNS-B0028` only at its internal startup-custody scope. Same-daemon/network-capable execution, independent broader identity QA/UAT, clean-target offline qualification, and production certificate lifecycle remain separate gates.

### BFF Manager client-credential validation candidate

Commit `fac09fa` was also developed fail-first against the immutable quality image. The new malformed-or-mismatched and outside-validity-window cases were 0/2 before correction. Runtime-generated OpenSSL clientAuth pairs avoid committed test secrets; corrected valid/invalid credential and key-custody selection passes 6/6, and complete BFF/OIDC units pass 69/69. Exact source then passed the 41-migration aggregate with PostgreSQL BFF 14/14 and browser contracts 143/143, live confidential Keycloak/Manager mTLS, complete security, and stable regression including scheduler 61/61. This accepts `HDNS-B0029` only at local startup current-pair scope; chain/EKU policy, revocation, hot reload, trusted-time operations, production lifecycle, independent UAT, and clean-target qualification remain separate gates.

### BFF OIDC authentication-assurance candidate

Commits `6814b92` and `f8df639` were developed fail-first against the immutable quality image. The new assurance selection and session-cap cases were 0/12 before correction; final targeted coverage is 13/13 after the review-added refresh non-extension regression, and complete BFF/OIDC coverage is 82/82. Exact source `f8df6393cb489691626feebbd548cc6fb1a8b582` passed aggregate `t0395-f8df6393-55100` with all 41 migrations, PostgreSQL BFF 14/14, and browser contracts 143/143; live run `b0008-live-oidc-f8df6393-55733`; complete security; and stable regression including scheduler 61/61. This accepts `HDNS-B0030` only at provider-signed session-establishment assurance scope. At that checkpoint, direct Manager assurance remained separately tracked by `HDNS-B0031`; provider MFA-ceremony mapping, action-specific step-up, clean-target ARM64 qualification, broader independent UAT, and production acceptance remain separate gates.

### Manager OIDC access-token authentication-assurance candidate

Commit `05b005e` was developed fail-first in two checkpoints. The prior implementation passed 0/4 new configuration/constructor denials; after the configuration scaffold, the signed-claim matrix was 4/21 because all 17 denial cases were accepted. Corrected new focused coverage is 39/39, and the complete Manager suite plus Dockerized vet pass. Exact source `a2818ef235573bc021e65278c448beb1e414b896` passed aggregate `t0395-a2818ef2-81368` with all 41 migrations, PostgreSQL BFF 14/14, BFF/OIDC 82/82, and browser contracts 143/143; live run `b0008-live-oidc-a2818ef2-81993` separately records provider and Manager assurance; complete security passes; and stable regression including scheduler `t0370-a2818ef2-1784325657-86057` remains 61/61. This accepts `HDNS-B0031` only for exact signed access-token assurance before identity binding/RBAC. Provider MFA-ceremony mapping, action-specific step-up, clean-target ARM64 qualification, broader independent UAT, and production acceptance remain separate gates.

Commits `b1574a9` through `ed86e21` were developed fail-first through 0/5 initial action cases, two separate 0/1 callback/security reviews, and a 91/92 provider-grant checkpoint after the live Keycloak refresh exposed RFC 7009 cascade behavior. Final BFF/session/OIDC coverage is 92/92. Exact source `ed86e2152c5923ec1409cf68ab07d07668a70fb3` passed aggregate `t0395-ed86e215-25252` with all 41 migrations, PostgreSQL BFF 15/15 and browser contracts 143/143; live run `b0008-live-oidc-ed86e215-25941` proves the bounded action journey; complete security passes; and stable regression including scheduler `t0370-ed86e215-1784335357-30000` remains 61/61. This accepts `HDNS-B0033` only for OIDC browser action freshness. Provider MFA-ceremony mapping, direct-Manager action assurance, clean-target ARM64 qualification, broader independent UAT, and production acceptance remain separate gates.

Commit `01d6a78211c4227e5d44da662a5c4ddad9f49a39` was developed from 92/96 server and 7/13 focused client checkpoints. Exact aggregate `t0395-01d6a782-57339` passes all 41 migrations, PostgreSQL BFF 16/16, BFF/session/OIDC 101/101, client/error 16/16, CSP/SSR 6/6, and browser contracts 144/144; complete security passes; and stable regression including scheduler `t0370-01d6a782-1784341563-59237` remains 61/61. This accepts `HDNS-B0034` only for local-browser action freshness. Direct-Manager action assurance, clean-target ARM64 qualification, broader independent UAT, and production acceptance remain separate gates.

Commit `e9b77fdb4fbe8f668cda55c7fe7a6925a3073fc9` was developed from a direct local expected-red case in which a six-minute-old session reached the protected handler. Exact aggregate `t0395-e9b77fdb-80816` passes all 41 migrations and browser contracts 144/144. Focused run `b0035-e9b77fdb-1784346297-81524` proves the complete direct local operator journey plus stale password-change denial, safe read, redacted audit, no replay, no sensitive output, and exact cleanup. Complete security passes; stable regression including scheduler `t0370-e9b77fdb-1784346806-85676` remains 61/61. This accepts `HDNS-B0035` only for bounded direct-Manager human-action freshness. Provider MFA ceremony, high-risk API-token policy, trusted-time/HA qualification, clean-target ARM64 qualification, broader independent UAT, and production acceptance remain separate gates.

### BFF Manager client-certificate purpose candidate

Commit `d7d0be6` was developed fail-first against the prior immutable quality image. Generated serverAuth-only, no-EKU, and CA-marked certificates were accepted by the old implementation, producing 0/3. After correction, the focused Manager mTLS matrix passes 9/9 and complete BFF/OIDC coverage passes 85/85. Exact source `d7d0be605b27c4b06e49da9839d7db37c35777bb` passed aggregate `t0395-d7d0be60-97603`, live run `b0008-live-oidc-d7d0be60-98281`, complete security, and stable regression including scheduler `t0370-d7d0be60-1784328271-3052` at 61/61. This accepts `HDNS-B0032` only for non-CA explicit-`clientAuth` startup validation. Complete local chain/revocation policy, exclusive-EKU minimization, hot reload, trusted time, production issuance/rotation/CA rollover, clean-target ARM64 qualification, broader independent UAT, and production acceptance remain separate gates.

A slice may enter implementation only when its test requirements, negative cases, environment, fixture, evidence path, QA owner, regression impact, UAT journey, security tests, and recovery tests are explicit in the tracker.

A slice is Done only when every applicable gate passes at the same SHA, independent QA has reproduced acceptance in a clean environment, no slice-caused P0/P1 remains open, and OpenAPI, schema, frontend, canonical documents, RTM, tracker, known limitations, and evidence are synchronized.

## B0036 API-token credential-administration coverage

API-token credential-administration acceptance adds a fail-first four-route matrix and `make lab-api-token-credential-policy-qa`. The isolated harness applies every migration to fresh PostgreSQL, creates human and scoped machine credentials, denies machine create/rotate/POST-revoke/DELETE-revoke before effects, proves target usability and prefix-only inventory, then proves deliberate fresh-human rotation and revocation. It checks persisted token/audit counts, raw-token/hash exclusion, unchanged-source binding, immutable image IDs, sanitized retained evidence, and zero run-owned resources. This does not qualify unrelated high-risk machine routes.

OIDC identity-binding administration adds fail-first machine create/revoke coverage and `make lab-oidc-binding-administration-qa`. The isolated harness enables only the Manager's bounded OIDC configuration against a non-contacted fixture URL, applies every migration to fresh PostgreSQL, denies scoped-machine binding create before a row exists, permits a fresh human create, denies machine revoke while the row remains active, and permits deliberate fresh-human revoke. It checks metadata-only machine inventory, exact binding/audit counts, credential/subject exclusion from denial audit and Manager logs, unchanged-source binding, immutable image IDs, sanitized retained evidence, and exact cleanup. Provider-token authentication remains separately covered by the pinned live Keycloak lifecycle; neither harness alone is production identity acceptance.

Exact B0037 acceptance at source `247e0acd66e0baad8df5332c11dfff643ca58e0a` combines the fresh-PostgreSQL lifecycle, pinned Keycloak provider authentication, complete Manager and security coverage, the 144/144 browser aggregate, and stable 61/61 scheduler regression. The expected-red mutation matrix was 0/2 before correction. This accepts only human-principal binding administration; subject verification/linking/recovery, provider MFA ceremony, other high-risk machine-route policy, production identity operations, broad UAT, and clean-target qualification remain separate gates.
