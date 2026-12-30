---
title: HexDNS V1 Docker-First Development and Quality Environment
status: proposed-human-acceptance-pending
scope: HexDNS Version 1 local development, lab, quality, and runtime container foundations
owner_role: Platform Engineer and Tech Lead
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-14
supersedes: []
related_requirements: [NFR, TRD, GA, RTM]
related_adrs: [ADR-0020, ADR-0021, ADR-0023, ADR-0024, ADR-0027, ADR-0030]
---

# HexDNS V1 Docker-First Development and Quality Environment

## 1. Status and claims boundary

This document separates the Docker support present at the reviewed SHA from the target Docker-first engineering system. It does not claim that the target quality path, Agent container, runtime hardening, integration environment, or production topology exists.

This document was initially prepared without runtime execution. After an authorized Docker Desktop restart and project-only stale cleanup, `make ci` project `hexdns_ci_dd8d6479_1783880750_9425` exited zero with 30 validators, the included Dockerized unit/integration/regression/HA/security smokes, and zero project-labeled containers, volumes or networks. Browser UAT was explicitly skipped; the bounded result is not production or GA evidence.

Compose rendering is static configuration evidence only. It does not prove that images can be pulled, containers start, health checks pass, migrations complete, or DNS queries succeed.

## 2. Current Docker topology

### 2.1 Base lab

`deploy/lab/docker-compose.yml` defines the default data-plane foundation:

| Service | Current purpose | Published lab ports | Persistence/inputs |
|---|---|---|---|
| `manager-db` | Manager PostgreSQL | `15432:5432` | Named data volume and init SQL |
| `pdns-db` | PowerDNS PostgreSQL | `15433:5432` | Named data volume and PowerDNS schema/seed SQL |
| `pdns-auth` | Authoritative DNS and HTTP API | Loopback `5300` UDP/TCP and `8081` | Read-only PowerDNS configuration |
| `unbound` | Strict internal resolver/stub layer | Loopback `5301` UDP/TCP | Read-only Unbound configuration |
| `dnsdist` | DNS client edge | Loopback `5302` UDP/TCP and `8083` | Read-only dnsdist configuration |

PostgreSQL services have Compose health checks. The base PowerDNS, Unbound, dnsdist, and optional Manager API services do not have equivalent Compose health checks.

### 2.2 Profiles

The source Compose file declares two profiles:

- `manager`: `manager-migrate` and `manager-api`.
- `ha`: isolated primary/secondary PowerDNS databases, a PowerDNS primary and secondary, two Unbound instances, and two dnsdist instances.

There is no declared `agent` profile or Agent service in the Compose file. `make lab-down` nevertheless includes `--profile agent`; this does not establish an Agent runtime. The current `make run-agent` target starts an ephemeral `golang:1.22-alpine` container that runs the Go source and publishes the Agent local HTTP port.

### 2.3 Compose variants

| File | Current role | Important boundary |
|---|---|---|
| `deploy/lab/docker-compose.private.yml` | Private-stack lab with no published host ports | Manager DB, PowerDNS DB, PowerDNS API, and implementation services remain on an internal network |
| `deploy/lab/docker-compose.exposed.yml` | Exposure overlay for a private network | Publishes dnsdist DNS and Manager TLS only; does not publish databases or PowerDNS API |
| `deploy/lab/docker-compose.lan.yml` | Lab LAN exposure | Publishes DNS and Manager HTTP to a selected LAN IP; not a production security profile |
| `deploy/lab/docker-compose.network.yml` | Lab container-to-container reachability aliases | Explicitly described as lab-only network readiness |
| `deploy/lab/docker-compose.l3-tls.yml` | Lab Manager HTTPS/mTLS overlay | Uses externally generated lab files; not production certificate proof |

The on-prem directory provides four separate VM Compose templates for management, databases, DNS data plane, and a trust/CA placeholder. They are deployment templates, not a production installer or HA proof. There is no on-prem Agent service.

## 3. Current command inventory

### 3.1 Dockerized today

The following Make targets use `docker run` or Docker Compose and therefore require a working Docker daemon:

| Area | Current targets | Notes |
|---|---|---|
| Go unit tests | `make test-manager`, `make test-agent`, `make test` | Run in `golang:1.22-alpine` |
| Go analysis/build | `make lint`, `make build-manager`, `make build-agent` | `lint` runs `go vet`; builds write binaries only inside the disposable container |
| Manager migration/run | `make migrate-manager`, `make run-manager` | Source tree is bind-mounted into a Go container |
| Agent run | `make run-agent` | Ephemeral source-run container, not packaged/supervised Agent runtime |
| Lab lifecycle | `make lab-up`, `make lab-down`, `make lab-logs` | Base Compose lifecycle |
| Fresh workflow scheduling Ops | `make lab-workflow-schedule-ops` | Fresh isolated Manager/PostgreSQL; process-local mock provider; scheduler disabled then explicitly enabled across restart; no DNS-publication or production claim |
| Fresh workflow scheduling QA | `make lab-workflow-schedule-qa` | Candidate T0370 endpoint-negative/concurrency/failure harness against fresh Manager/PostgreSQL and a process-local mock provider; final accepted run evidence is pending |
| Real-service smokes | DNS, workflow, rollback, Agent, HA, transfer, DNSSEC, backup, restore-plan, security, observability and related smoke targets | Shell wrappers use Docker/Compose plus host utilities |

`make fmt` also runs in a Go container, but it writes the source tree. It is a formatting action, not a non-mutating quality check.

### 3.2 Static or host-dependent today

| Area | Current targets/commands | Limitation |
|---|---|---|
| API fixture/contract check | `make api-contract-smoke` | Host Ruby and Python; checks selected paths/fixtures, not complete runtime parity |
| Secret pattern scan | `make secret-scan` | Host shell tools; high-confidence repository scan only |
| Frontend build/lint | `make frontend-build`, `make frontend-lint` | Delegates to the approved T0395 Docker image; the bounded local `linux/arm64` path passed, while image acquisition remains an explicit separate phase |
| Browser tests | `make e2e-full-contract` is Dockerized; other direct `e2e-*` diagnostics remain legacy | The exact contract uses the internal fixture; legacy selections can still require host npm/npx/Chromium and cannot satisfy the primary gate |
| Full browser orchestration | `make e2e-all`, `make lab-e2e-*` | Lab is Dockerized, browser runner remains host-dependent |
| Release validation | `make rc-validate` | Mixed path: Docker Go commands, host npm, Python, Ruby, shell, and lab services |
| Compose render | `docker compose ... config` | Requires Docker Compose CLI but not a daemon; proves syntax/interpolation only |

Many lab scripts additionally require host `curl`, `dig`, Python, Ruby, OpenSSL, or shell utilities. The current repository is therefore Docker-assisted, not yet fully Docker-first for the complete quality path.

### 3.3 Bounded workflow scheduling operations proof

`make lab-workflow-schedule-ops` is the reproducible T0373 control-plane operations path. It starts a unique fresh PostgreSQL/Manager project from immutable locally approved image IDs with `pull_policy: never`, applies every ordered migration present in the source tree, and uses only internal Compose networks. The Manager has no host-published port. Its QA client runs as UID/GID 10001 on a read-only root filesystem with all capabilities dropped, `no-new-privileges`, bounded PIDs/memory, and a no-exec temporary filesystem.

The run creates distinct requester and operator principals. Generated session/API credentials are passed through protected temporary files and standard input rather than ordinary container environment, command arguments, or retained evidence. Manager logs are checked for the exact generated/runtime credential values. The scheduler flag begins disabled, then the Manager is restarted with it enabled solely to prove an explicit `run-due` call; enabling the flag does not create a resident scheduler. Compose readiness, HTTP calls, PostgreSQL operations, and due-time waits are bounded. The source fingerprint and Git HEAD must remain stable, teardown is scoped to the unique project, and the retained sanitized JSON is mode `0600`.

The accepted final run proved schedule/unschedule persistence, early-execution denial, due direct execution, disabled due-batch denial, Manager-restart persistence, a bounded two-second no-auto-execution observation, and enabled explicit due dispatch. It used the process-local mock provider, which has no DNS listener. It therefore proves no PowerDNS, dnsdist, Unbound, Agent, DNS publication, propagation, production, release, GA, offline, or clean-target ARM64 behavior. The operations client has no Docker healthcheck: its usable state is container running plus successful internal `exec` verification, not Docker `healthy`. Endpoint-negative QA, stable promotion, and real-role UAT remain T0370, T0371, and T0372/T0378. Exact identities, the historical retained-evidence wording erratum, and limitations are recorded in `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-01/WORKFLOW_SCHEDULE_OPS.md`.

### 3.4 Candidate workflow scheduling endpoint QA

`make lab-workflow-schedule-qa` is the repository-defined T0370/B0015 qualification command. It uses a fresh isolated Manager/PostgreSQL project, all current migrations, internal-only networks, no host-published Manager port, a non-root read-only QA client and immutable locally approved images with pulls disabled. The harness checks strict schedule JSON, zero-byte bodyless operations, exact `due` parsing, authentication/RBAC/idempotency precedence, truthful state conflicts, explicit compatibility dispatch, schedule/unschedule and execution-start compare-and-set races, authenticated cancellation, PostgreSQL loss/recovery, global execution-key collision, migration 022 backfill, automatic worker execution, valid-claim preservation, expired-claim recovery, audit/state/provider counts, secret/log exclusion and exact project cleanup.

The current source-identical run `t0370-3fbb0a58-1784112356-96846` passed 59 scenarios with 22 migrations, source fingerprint `07fee93b857eef7e22f3e1a1585ce481d221a664ef98b3c63c3fc2ada45e7a4e`, Manager image `sha256:141e27c37ba716b3d1a6eecfcb16f2270275d3465d8fb7a85360a84f7ec4b3a6` and exact zero-resource cleanup. Retained JSON SHA-256 is `f191b50fd23a2b2b07668dc90945ee3b4eb326795f6affb8617985e59ca5eb64`. Its process-local `mock` provider exposes no DNS listener, so it proves no PowerDNS, dnsdist, Unbound, Agent, observed serving state, publication, real-role browser UAT, production, release or GA. It also does not prove claim heartbeat or T0446 retained response replay. T0370 independent acceptance, T0371 stable regression and T0372/T0378 real-role UAT remain open.

`make test-regression` now promotes the same schedule QA harness after its existing backend, contract, DNS, Agent, service-health, and HA prerequisites. Its final recipe clears CI-owned `COMPOSE_FILE`, `COMPOSE_PROJECT_NAME`, and `HEXDNS_LAB_NETWORK` before executing the fresh-project harness, so the nested proof cannot inherit or mutate the caller's already-running Compose identity. Static promotion tests pass, but no T0371 runtime pass is claimed until the current fingerprint can be exercised with the canonical locally approved images.

## 4. Current runtime/container gaps

The following remain open in the active lab/on-prem Compose and Dockerfiles:

- explicit non-root `USER` in the Manager and console runtime Dockerfiles;
- `read_only: true` root filesystems;
- `cap_drop` declarations;
- `security_opt: [no-new-privileges:true]` or equivalent;
- bounded writable `tmpfs` mounts;
- CPU or memory limits;
- logging driver size/rotation limits;
- Docker secrets or an equivalent repository-provided secret mount model;
- health checks for Manager, console, PowerDNS, Unbound, and dnsdist in the on-prem templates (the opt-in Agent shadow profile has a health check);
- release image digests.

The lab uses floating `latest` tags for PowerDNS, Unbound, and dnsdist. On-prem images use `REPLACE_ME` placeholders. These are acceptable indicators for a lab/template foundation, not immutable air-gap release identity.

The Manager and console Dockerfiles use multi-stage builds, but their final stages do not declare a non-root user. The console listens on port 443, which also affects the capability/non-root design that must be resolved rather than bypassed with a privileged runtime.

## 5. Target Docker-first quality path

The target main path must require only an approved Docker client/Compose plugin, Make or an equivalent entrypoint, Git, and locally available signed/pinned images. It must not require host Go, Node, npm, Bun, PostgreSQL, PowerDNS, Unbound, dnsdist, or Playwright.

Frontend runtime mode is also part of the build boundary. `vite dev` defaults to the walkthrough lane unless API mode is explicitly selected; production `vite build` defaults to API mode and refuses mock authentication/data. Consistent explicit API values are accepted. Conflicting or invalid mode variables fail before bundling with diagnostics that do not contain the rejected value. Mock browser tests therefore run through an explicitly configured development server; they are not production artifacts.

The master quality interface is intended to include:

```text
make help
make docs-check
make tracker-check
make contract-check
make test-unit
make test-integration
make test-regression
make test-uat
make test-security
make ci
```

These targets exist, but presence is not a pass. `docs-check`, `tracker-check`, and the known-deviation contract baseline are non-Docker static entry points. The current bounded default `make ci` passed its enumerated layers and cleanup, including controlled partial-start and first-smoke failure drills. `test-uat` intentionally exits blocked. T0395 routes the supported frontend build/lint/preparation/exact-contract commands through pinned Docker tooling; the exact current-worktree local `linux/arm64` path passed 30/30 browser contracts with zero skipped/flaky/unexpected results and exact cleanup, but it remains outside default `ci`. No narrow run may be reported as broad browser UAT, strict RC, recovery, production, or completed target-quality topology. `contract-check-strict` is the no-deviation route/version gate for Sprint 01. The separate `runtime-hardening-check` intentionally remains a later production/release gate because it includes Agent packaging and Compose/image controls scheduled across Sprints 05, 09, and 11.

The eventual `make ci` path must:

1. Record SHA, branch, dirty state, Docker/Compose versions, and image identities.
2. Run non-mutating document, tracker, RTM, path, command, version, OpenAPI/route, and Compose validators.
3. Build pinned Manager, Agent, console/BFF, observer, migration, and browser-test images.
4. Run Go and frontend unit/static checks inside containers.
5. Start a unique isolated integration project with fresh databases and state.
6. Apply migrations and verify repeatability/compatibility.
7. Run real PowerDNS, Unbound, dnsdist, Agent, observer, and Manager integration tests.
8. Run browser regression from a pinned browser image.
9. Run required security and failure tests.
10. Emit concise machine-readable evidence and verify teardown.

Full UAT, PITR, HA, air-gap install/upgrade, load/soak, and release-candidate evidence may be longer separate gates, but they use the same pinned Docker-first foundation.

### 5.1 Sprint-01 frontend quality-runner contract

`HDNS-T0399` defines this target boundary. T0395 has passed its bounded local pinned-image implementation gate. T0398 now has 27/27 focused checks and a real five-image source export/self-verification pass, but remains Blocked before the required initially empty local-Unix-socket target import/execution/cleanup using externally issued, independently hashed public-egress-denial evidence. Neither result is broad UAT, offline dependency-rebuild or mirror-completeness proof, or release evidence.

The historical baseline had three materially different frontend tool paths:

| Historical baseline path | What it does | Why it is not the target quality path |
|---|---|---|
| Make targets and lab/browser scripts | Invoke host `npm` or `npx`; expect host-installed dependencies and Chromium | The repository has no npm lockfile, and a developer's host dependency tree can determine the result |
| Production console image build | Uses `oven/bun:1.3.5-alpine`, copies `bun.lock`, runs mutable `bun install`, and builds with Bun | The base is tag-pinned rather than digest-pinned; install is not frozen; this image does not run lint or browser preparation |
| T0392 stable regression | Builds the console image but runs Playwright from the host dependency tree | Useful bounded version/API/browser evidence, but not Dockerized frontend-quality or broad UAT proof |

The only committed frontend lockfile is `bun.lock`, so the Sprint-01 quality implementation shall use Bun as its one dependency resolver. The production server may continue to execute on Node; “no host Node/npm/Bun” means those tools execute only inside reviewed containers. Before the new path can pass:

1. `package.json` declares `bun@1.3.5` and exact Playwright 1.60.0, and the regenerated `bun.lock` contains `@playwright/test`, `playwright`, and `playwright-core` 1.60.0. The bounded approved-image acquisition and execution path is verified at the recorded `linux/arm64` source fingerprint. Source/static five-image transfer checks pass, but clean-daemon import/execution and cold-cache mirror/rebuild qualification remain open.
2. Dependency installation shall use frozen-lockfile mode and fail before build, lint, or test discovery when the lock is missing, stale, malformed, or would be rewritten. No npm lockfile or implicit `node_modules` may become a second authority.
3. `hexdns-console/Dockerfile.quality` and `scripts/quality/frontend-docker.sh` provide explicit `build`, `lint`, `playwright-prepare`, `contract`, and aggregate operations after preflight. Existing Make entry points delegate to them and do not silently fall back to a host package manager.
4. `build` shall inject the exact root product version and produce the same compiled projection contract as the supported console image. `lint` shall run the repository ESLint configuration. Because there is no frontend unit-test script today, the initial `contract` operation shall run the exact `e2e:full-contract` package script until a separately reviewed selection or unit suite supersedes it; an empty selection or test-list-only command is not contract execution.
5. `playwright-prepare` shall verify a Playwright package/browser-image pair derived from the frozen lock, discover the intended projects/specifications, and launch Chromium in a credential-free self-check. It shall not download a browser to the host or treat test listing alone as browser readiness. Full API/mock journeys remain later QA/regression/UAT gates.
6. Base and browser images shall be immutable by digest in acceptance evidence, with their platform and package/browser versions recorded. Normal runs shall use an already approved local image with implicit pulling disabled and fail if it is absent. A tag, an ambient local image selected only by name, or a host `node_modules` directory is insufficient identity.
7. Source shall be read-only to runtime containers. Writable dependency caches, build output, Playwright reports, traces, screenshots, and videos shall use bounded run-owned paths; the candidate content/index fingerprint must be identical before and after. Cleanup shall delete only those owned paths and fail closed when absence cannot be verified.
8. Containers shall use a non-root user, dropped capabilities, no-new-privileges, a read-only root where compatible, bounded tmpfs/PIDs/memory/time, no Docker socket, no host network namespace, and only the network needed to reach the selected lab endpoints. Contract execution shall set `CI=true` so Playwright rejects `.only`. API-mode tests shall use a unique non-production project and fixture, never a shared or production Manager. Credentials shall be supplied through protected ephemeral files or an equivalent secret mount and shall not enter image layers, argv, Docker-visible ordinary environment, command echo, or evidence.
9. Normal execution shall not fetch from the public Internet. Building the pinned images is a separate, explicitly recorded, potentially network-capable acquisition phase. T0398 transfers the resulting five-image `linux/arm64` closure and requires externally issued, independently hashed evidence that public egress is denied for the selected target before one-shot qualification; it does not rebuild dependencies. The implementation binds the evidence to the target/context/manifest/run and a bounded active validity window. Later Sprint-11 air-gap certification must also prove approved mirror/artifact completeness, offline rebuild/install, signatures/provenance, and the supported release topology. Neither a source export, a T0395 same-daemon pass, nor T0398 focused tests prove those runtime gates.

Required negative acceptance includes unknown operation, missing Docker or local image with no implicit pull, missing or stale lock, package/browser mismatch, mutable/floating image identity, attempted host-tool fallback, empty contract selection, `.only` or unexpected skip, wrong/shared Manager identity, source mutation, unsafe output path, timeout or interrupted child, scanner/inventory error, secret-pattern artifact, and cleanup residue. Artifacts are scanned on success and failure. Teardown begins only after exact run ownership is proven; every case must fail nonzero without printing the rejected secret or deleting unrelated state.

This contract changes no Manager API, OpenAPI schema, database, certificate, DNS provider, or serving state. OpenAPI synchronization remains reasoned `N/A`. T0395 owns the accepted bounded implementation and same-daemon runtime proof. T0398 owns clean-daemon prebuilt-artifact import/execution and is Blocked before live qualification; T0396 and T0397 remain dependency-ordered independent QA and stable regression.

#### 5.1.1 T0398 image-transfer commands

After `make frontend-quality-image` has explicitly acquired and approved the five source images, export creates an absent private bundle below `.hexdns-airgap-work`:

```text
make frontend-quality-image-bundle-export
```

The printed manifest SHA-256 is not trusted when copied beside the bundle; deliver it independently. Verification is Docker-free and requires that value:

```text
HEXDNS_FRONTEND_QUALITY_MANIFEST_SHA256=<independent-sha256> \
  make frontend-quality-image-bundle-verify
```

Import requires an explicit context and expected daemon ID, rejects ambient Docker selection, verifies the complete candidate before the first load, and requires zero target images, containers, volumes, or user-defined networks:

```text
HEXDNS_FRONTEND_QUALITY_MANIFEST_SHA256=<independent-sha256> \
HEXDNS_FRONTEND_QUALITY_DOCKER_CONTEXT=<clean-context> \
HEXDNS_FRONTEND_QUALITY_DAEMON_ID=<expected-daemon-id> \
  make frontend-quality-image-bundle-import
```

The one-shot target additionally requires canonical `hexdns.external-egress-denial/v1` evidence issued outside the candidate and a digest supplied independently from that evidence. The implementation binds the evidence to the daemon identity, local context descriptor, image manifest, qualification run ID, and active validity window:

```text
HEXDNS_FRONTEND_QUALITY_MANIFEST_SHA256=<independent-sha256> \
HEXDNS_FRONTEND_QUALITY_DOCKER_CONTEXT=<clean-context> \
HEXDNS_FRONTEND_QUALITY_DAEMON_ID=<expected-daemon-id> \
HEXDNS_FRONTEND_QUALITY_RUN_ID=<unique-lowercase-run-id> \
HEXDNS_FRONTEND_QUALITY_EGRESS_ATTESTATION=<external-egress-evidence.json> \
HEXDNS_FRONTEND_QUALITY_EGRESS_ATTESTATION_SHA256=<independent-sha256> \
  make frontend-quality-offline-qualify
```

The repository validates but does not create the network-control attestation. Source Docker `.Id` and imported target `.Id` values are separate engine/store observations; the portable comparison uses the selected platform-manifest digest, config digest, rootfs identity, labels, runtime configuration, and archive hash. Target operations require a local Unix-socket context on the disposable host; TCP/SSH contexts are rejected. The preferred acceptance environment is a disposable VM running the repository locally.

The current source-side export passed for all five `linux/arm64` images at source fingerprint `1739f984072fc3670f4d4e35fffa508a6efaa674b0fa990d20b7b27523a6899e`; its manifest SHA-256 is `6ff103331eafa328f370a1b6eb13ebcf6a7f89565d549ca919209e794741bce9`. This is save/self-verification evidence only, not target import/execution evidence.

The one-shot implementation is designed and source/static-tested to remove its containers, volumes, user networks, and transient run root. It intentionally retains and reports its five imported images and generated target-local approvals for operator inspection. Clean-target cleanup and retention behavior have not run. No global prune or shared-daemon cleanup is authorized.

### 5.2 Planned service/profile map

This table is a target allocation for the maintained `deploy/lab/docker-compose.yml` family, not a claim that the services or overlays already exist.

| Target service | Profile/gate | Networks | Durable/writable state | Startup/readiness dependency |
|---|---|---|---|---|
| Manager migration job | `manager`, before Manager | Manager-database only | migrations read-only; no runtime state | Manager PostgreSQL healthy; exits successfully before API readiness |
| Manager API | `manager` | management and Manager-database | support/audit outputs only; secrets read-only | migration success and Manager database healthy |
| Console BFF/static UI | `console` | client ingress and management | no durable browser token; bounded tmpfs | Manager readiness; BFF session store where configured |
| Agent | `agent-shadow`, then `agent-canary` | management only; service control sockets through volumes | identity, inbox/high-water, LKG and staging volumes | valid identity/trusted time; shadow defaults non-mutating |
| PowerDNS writer gateway/activation broker | `agent-canary` on the hidden-primary node | loopback/private primary API plus shared service Unix socket | fence high-water and read-only credential secret; no general shell | PowerDNS local readiness and current fence; fails closed |
| PowerDNS primary/database | `authoritative-primary` | database, transfer and private node-management only | separate database volume; config mounted read-only | database healthy, schema ready, configuration valid |
| PowerDNS secondaries | `authoritative-secondary` | authoritative transfer and client-authoritative backend | per-secondary database/config volumes | transfer identity and primary SOA available; client serving does not depend on Manager |
| Unbound + activation broker | `recursive` | recursive backend and service-specific Unix control socket | read-only versioned config; bounded runtime state | offline validation, authenticated `unbound-control`, authoritative backends healthy per policy |
| dnsdist authoritative/recursive edges + brokers | `edge` | separate client ingress and backend pools; service Unix control socket | read-only versioned config and bounded runtime state | config check plus required backend health; no catch-all pool |
| Independent QA verifier | `canary-verify` | primary read-only projection/DNS, secondary and resolver paths; no writer network | immutable evidence output only | canary generation available; required before Sprint-06 canary can be Active |
| Permanent observer | `observer` | read-only DNS/projection, secondary/resolver and Manager evidence ingress | observation cursor/cache only | shadow first; never blocks DNS serving and has no writer credential |
| pgBackRest repository/job | `recovery` | database backup network only | encrypted repository/WAL volume | database backup role and repository checks; restore uses a separate isolated project |
| Browser QA runner | `qa` | client ingress only | disposable browser artifacts/evidence | healthy BFF/API and seeded fixture; no host Node/Playwright dependency |

Service-specific Unix sockets use distinct named control volumes and fixed UID/GID groups; sharing one broad control volume is forbidden. Configuration volumes are read-write for the Agent and read-only for the corresponding DNS daemon. No component mounts the Docker socket. The Agent cannot signal an unrelated process: a non-root broker owns only its daemon child and typed fixed commands as specified by ADR-0027.

## 6. Isolation rules

Every automated integration, QA, regression, UAT, security, and recovery run must use:

- a unique Compose project name derived from task/run ID;
- unique networks, volumes, ports, certificate state, Agent state, backup repository, and evidence directory;
- fresh state unless the test explicitly begins from an immutable upgrade or restore fixture;
- bounded startup/readiness and test timeouts;
- an explicit teardown limited to that project;
- a post-teardown check showing no project containers remain;
- no `docker system prune`, global volume deletion, or shared developer-state mutation;
- no Docker socket mount and no privileged test container;
- redacted environment capture and no secret values in command lines/evidence.

Parallel runs must not share fixed container names, static named volumes, or host ports. Tests that need deterministic network addresses must scope them to the unique project network and prevent subnet collisions.

## 7. Target runtime hardening

The following controls are required unless a component-specific incompatibility is documented, reviewed, and tested:

| Control | Required target behavior |
|---|---|
| Non-root identity | Fixed non-root UID/GID; files and mounted directories owned narrowly |
| Read-only root | `read_only: true`; executable/image layers immutable |
| Capabilities | Drop all capabilities, add back only a documented minimum; avoid binding privileged ports through container privilege where a safer mapping exists |
| No privilege escalation | `no-new-privileges` enabled |
| Writable paths | Explicit named volume/bind mount for durable data; bounded `tmpfs` for temporary files |
| Secrets | Read-only files or approved secret provider; never image layers, ordinary environment dumps, logs, or tracker evidence |
| Health | Component-specific liveness and readiness; readiness includes required local dependency state without falsely requiring Manager for DNS serving |
| Resources | CPU/memory/PID limits and bounded timeouts appropriate to measured capacity |
| Logging | Structured logs with size/rotation limits and secret redaction |
| Networking | Separate management, database, authoritative transfer, resolver, and client ingress boundaries |
| Images | Version-pinned development images and digest-pinned release/air-gap manifests |

Database containers retain only their database volumes and bounded runtime temporary space. Manager retains only defined backup/support/audit state. Agent retains durable identity, inbox, highest-seen generation/epochs, LKG snapshots, and bounded working state. DNS configuration is mounted read-only except at the constrained Agent activation boundary.

## 8. Target Agent container

ADR-0027 requires a production Agent image and Compose profile with:

- continuous jittered polling and bounded backoff;
- graceful shutdown and durable claim/inbox recovery;
- unique mTLS identity and read-only trust material;
- separate record-deployment and service-configuration modules;
- local-only fenced PowerDNS management access;
- staged validation, atomic activation, effective read-back, probes, and evidence;
- non-root/read-only/capability restrictions;
- health/readiness that remains meaningful during Manager outage;
- durable LKG state so stopping or upgrading Agent does not stop last-verified DNS serving.

The B0012 current-worktree candidate adds the no-command/`run` supervised loop while retaining `poll-once` and CLI diagnostics. `services/agent/Dockerfile` and the opt-in VM3 `agent` Compose profile now provide a non-root, read-only-root shadow runtime with bounded resources and health checking. Both the packaged image and on-prem profile select the explicit `production` runtime profile, requiring HTTPS, mTLS, signed/expiring desired-state envelopes, and an operator-provisioned verification key; missing or malformed material fails closed. Its default apply flag remains false; this is packaging/shadow evidence only, not a qualified writer cutover. Typed activation brokers, effective daemon read-back, live mandatory-mTLS handshake/reconnect, and independent outage/restart evidence remain open. The lab secure-agent smoke intentionally retains `auto`/HTTP plus opt-in signing/expiry compatibility and is not production evidence.

Current source defaults are `pollIntervalSeconds=30`, `pollJitterPercent=20`, `pollRetryMinSeconds=2`, and `pollRetryMaxSeconds=60`. The matching environment overrides are `HEXDNS_AGENT_POLL_INTERVAL_SECONDS`, `HEXDNS_AGENT_POLL_JITTER_PERCENT`, `HEXDNS_AGENT_POLL_RETRY_MIN_SECONDS`, and `HEXDNS_AGENT_POLL_RETRY_MAX_SECONDS`. Interval/retry values must be 1 through 86400 seconds, jitter must be 0 through 50, and retry maximum must not be below retry minimum; invalid values stop startup before polling. These knobs do not authorize apply, service reload, or weaker authentication.

Agent bearer node-credential rotation is enabled by default but only acts when the Agent has a Manager-issued `credentialExpiresAt` value. `HEXDNS_AGENT_NODE_CREDENTIAL_ROTATION_INTERVAL_SECONDS` defaults to 3600 seconds and accepts 60 through 31536000 seconds. `HEXDNS_AGENT_NODE_CREDENTIAL_ROTATION_WINDOW_SECONDS` defaults to 604800 seconds and accepts 60 through 31536000 seconds; the window cannot be shorter than the interval while rotation is enabled. The supervised loop checks local metadata immediately and on each interval, calls the bodyless bearer-authenticated Manager rotation route only when expiry is inside the configured window, and persists the replacement prefix and expiry atomically. By default the replacement credential is stored in `state.json`. If `HEXDNS_AGENT_NODE_CREDENTIAL_FILE` or `nodeCredentialFile` is configured, the Agent reads a regular, non-symlink, owner-only mode-0600 file, atomically replaces that file with the returned credential, and keeps only non-secret prefix/expiry metadata in `state.json`. The manual `hexdns-agent credential-rotate` command uses the same validation and persistence path. A literal `HEXDNS_AGENT_NODE_CREDENTIAL` config/env override remains an operator-supplied external secret and is not rotated automatically; it is mutually exclusive with the file-custody path. Lost Manager responses remain bounded by the Manager's previous-credential overlap; broad external secret-store plugin custody remains a production integration gap.

Agent node-identity certificate renewal and key rotation are mandatory for the `production` runtime profile and remain disabled only by the raw lab-compatible default. `HEXDNS_AGENT_CERTIFICATE_RENEWAL_INTERVAL_SECONDS` defaults to 3600 seconds and accepts 60 through 604800 seconds. `HEXDNS_AGENT_CERTIFICATE_RENEWAL_WINDOW_SECONDS` defaults to 2592000 seconds (30 days) and accepts 60 through 31536000 seconds; the window cannot be shorter than the interval. The supervised loop checks the locally stored certificate immediately and at each interval, calls the existing authenticated CSR renewal endpoint only when expiry is within the window, and keeps failures non-fatal. `HEXDNS_AGENT_CERTIFICATE_KEY_ROTATION_ENABLED` is rejected at configuration load unless renewal is also enabled; in production it is required. When enabled, each renewal generates a new in-memory ECDSA key, submits a CSR for that key, and atomically commits the matching key and certificate together; failed issuance, validation, reconnect, or metadata persistence leaves the old key/certificate usable. Default paths write a validated certificate-plus-CA generation under `certs/node-identity-generations/` and atomically switch `certs/node-identity.current`; readers validate the pointer and retain a compatibility fallback to `certs/node-identity.pem`. For HTTPS `mtls`/`auto` operation, the Agent then performs a bounded authenticated heartbeat with the new identity and restores the prior identity if that reconnect probe fails; HTTP/bearer lab mode intentionally skips this probe. The Manager renewal transaction purges expired/revoked overlap rows before retaining the previous fingerprint, and its housekeeping worker repeats that purge every `HEXDNS_NODE_CERT_OVERLAP_CLEANUP_INTERVAL_SECONDS` (default 900; accepted range 60..86400). A fresh human operator with `nodes:write` can retire a retained previous fingerprint early using `POST /api/v1/nodes/{id}/certificates/revoke`; this does not revoke the active identity or issue a new one. Explicit direct-file overrides remain compatibility-only. Manager, validation and storage failures leave active material untouched; after a metadata-persistence failure following validated replacement, the Agent attempts to restore the prior identity before retrying. This is an Agent identity lifecycle, not application/workload certificate rotation; SecureCommKit/HexShield remains responsible for workload certificate issuance, installation, renewal and revocation. Live production reconnect evidence, CA rollover, key-custody/rotation operations and reconnect-before-retirement remain production gaps.

Current source also defaults `requireDNSProbeSuccess=true`, exposed as `HEXDNS_AGENT_REQUIRE_DNS_PROBE_SUCCESS`. For polled real apply, the Manager validates, persists and signs `activationProbes`; after staged rendering but before active-file promotion or service action, the Agent requires the delivered list to contain at least one valid `required` probe. All required probes must pass after promotion before last-known-good or terminal success, including restart recovery and active-version no-op acknowledgement. Safe dry-run reports the phase as skipped. The node-local probe file remains for manual apply and periodic diagnostics rather than signed polled activation. `false` is an explicit bounded opt-out used by the enrollment/transport/render laboratories; it must not be treated as publication or activation evidence. The service-health laboratory embeds required UDP/TCP/refusal probes in each desired-state request.

These probes are desired-state and signature bound, but they are API-supplied rather than derived from the approved RRset/hash/serial and are executed by the mutating Agent. Matching is subset-based, so unconfigured additional answers are not rejected. They do not prove independent primary read-back, secondary/resolver/fleet convergence, and do not replace the target observer or typed activation gateway. Automatic rollback remains disabled by default; a post-promotion observation failure can leave local state uncertain when rollback is disabled or fails.

Heartbeat certificate metadata is fail-closed at the API boundary: bearer payloads and old-overlap TLS peers cannot rewrite the active node fingerprint; only a TLS peer fingerprint matching the current Manager identity is persisted. This is telemetry protection, not workload-certificate rotation; SecureCommKit/HexShield remains the workload certificate owner.

## 9. Air-gap dependency and image policy

- All base images, Go modules, frontend packages, browser binaries, OS packages, and test tools must be mirrored or included in the approved offline artifact set.
- Release manifests record image digests and dependency identities, not floating tags.
- Build steps run with network disabled after the local mirror/cache completeness check where practical.
- A clean offline build/install test must prove no public lookup or download occurs.
- Build credentials and signing keys are not copied into images or retained in layers.
- Generated evidence records artifact hashes but does not commit large images, binaries, raw logs, or secrets.

## 10. Evidence requirements

Each Docker-dependent run records:

- current SHA, branch, dirty state, command, exit code, timestamps, and duration;
- Compose files, profiles, project name, network/volume identities, and safe feature flags;
- image references and digests;
- service health/readiness and test totals;
- failure/defect IDs and sanitized diagnostic paths;
- teardown result;
- SHA-256 and external location for large retained artifacts.

Evidence belongs under `docs/release/evidence/<sha>/<gate>/<run-id>/` or references an approved external local artifact. Existing generated `.hexdns-*` directories and historical release reports are not automatically current evidence.

## 11. Resolved `ENV-DOCKER-001` incident

Current execution-state evidence records:

```text
docker --version                  -> Docker CLI present
docker compose version           -> Docker Compose present
docker info --format '{{.ServerVersion}}' -> 29.5.3
authorized Docker Desktop restart -> healthy replacement session
stale project cleanup -> seven containers, two volumes and one network removed project-only
default CI result -> hexdns_ci_dd8d6479_1783880750_9425; exit 0; 30 validators; included aggregates PASS; UAT SKIP
cleanup helper plus independent inventory -> zero labeled containers, volumes and networks
controlled failure projects -> nonzero for fixed-port partial start and first-smoke failure; zero generated resources; unrelated canaries unchanged
```

Recovery used no `sudo`, socket-permission change, global prune or unrelated-resource deletion. The original containerd blob/metadata I/O evidence remains in the progress log as incident history.

The remaining blockers are product/gate specific: fixed routes pass 182/182, strict source parity passes, T0391 has bounded local public/fleet/browser proof over an explicitly non-mTLS path, and T0392 has rebuilt and re-established local current-worktree image/bundle/API/Agent/browser parity. Broad browser UAT is still unimplemented, strict runtime hardening remains open, and signing/provenance, cold-cache air-gap supply, recovery/PITR, strict RC and production/GA execution are unverified.

## 12. Evidence references

| Current fact | Evidence |
|---|---|
| Go tests/builds use Docker | `Makefile` targets `test-manager`, `test-agent`, `lint`, `build-manager`, and `build-agent` |
| Lab profiles/topology | `deploy/lab/docker-compose.yml` service `profiles` entries |
| Private/exposure overlays | `deploy/lab/docker-compose.private.yml`, `deploy/lab/docker-compose.exposed.yml` |
| Fresh scheduling/manual-dispatch Ops proof | `Makefile` target `lab-workflow-schedule-ops`, `scripts/dev/lab-workflow-schedule-ops.sh`, and `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-01/WORKFLOW_SCHEDULE_OPS.md` |
| Fresh scheduling endpoint QA candidate | `Makefile` target `lab-workflow-schedule-qa` and `scripts/dev/lab-workflow-schedule-qa.sh`; no final accepted evidence file is claimed here |
| Supported frontend quality path is container-only; legacy diagnostics remain | `Makefile` targets `frontend-quality-*`, `frontend-build`, `frontend-lint`, `e2e-install`, and `e2e-full-contract`; `scripts/quality/frontend-docker.sh` |
| Manager/console final images lack explicit non-root users | `deploy/onprem/images/manager-api.Dockerfile`, `deploy/onprem/images/console.Dockerfile` |
| Agent source candidate runs local HTTP plus continuous reconciliation with jitter/backoff/cancellation and retains `poll-once`; a non-root shadow image/profile exists, while production activation remains unproven | `services/agent/cmd/hexdns-agent/main.go`, `services/agent/internal/reconcile`, `services/agent/internal/state`, `services/agent/Dockerfile`, `deploy/onprem/docker-compose.vm3-dns-data-plane.yml` |
| Real Agent apply requires signed desired-state activation probes by default; bounded transport/render labs explicitly opt out | `services/manager-api/internal/api/node_activation_probes.go`, `services/manager-api/migrations/031_node_desired_state_activation_probes.sql`, `services/agent/cmd/hexdns-agent/main.go`, `scripts/dev/lab-service-health-smoke.sh`, `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-05/AGENT_SIGNED_ACTIVATION_PROBES_IMPLEMENTATION.md` |
| Bounded CI and cleanup evidence | `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-01/CI_QUALITY_BASELINE.md`, `scripts/ci/verify-project-cleanup.sh` |
| Target Agent/runtime decision | `docs/adr/0027-docker-first-agent-runtime-service-activation.md` |
| Target quality gates | `docs/quality/TEST_STRATEGY.md`, `docs/quality/QA_REGRESSION_UAT_PLAN.md` |
