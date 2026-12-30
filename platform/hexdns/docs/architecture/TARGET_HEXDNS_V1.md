---
title: Target HexDNS Version 1 Architecture
status: proposed-human-acceptance-pending
scope: HexDNS Version 1 in-place architecture improvement
owner_role: Principal Architect
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-12
supersedes: []
related_requirements: [BRD-BIZ, PRD-FUNC, FRD, NFR, TRD, GA]
related_adrs: [ADR-0020, ADR-0021, ADR-0022, ADR-0023, ADR-0024, ADR-0025, ADR-0026, ADR-0027, ADR-0028, ADR-0029, ADR-0030, ADR-0031]
---

# Target HexDNS Version 1 Architecture

## 1. Scope and status

This is a target architecture for the existing HexDNS Version 1 product. It is not evidence that the target is implemented, runtime-proven, or production-ready. Migration must be incremental, feature-flagged, observable, canaried, and reversible until the legacy path is deliberately retired.

HexShield, general Envoy/OPA application access, and SecureCommKit runtime implementation are out of scope. HexDNS's restricted ACME DNS-01 automation lane remains in scope.

## 2. Component authority

| Component | Target authority | Explicit non-authority |
|---|---|---|
| Manager | approved intent, DNS validation, policy, workflow, audit, immutable desired generations, deployment coordination and signed break-glass authorization | no PowerDNS credential or direct provider route after cutover, including break glass |
| Agent | only normal logical fenced writer of its assigned hidden-primary zones; local service configuration | no policy/approval bypass; no unassigned-zone mutation; no raw PowerDNS credential |
| Node-local writer/activation gateways | enforce fence/high-water state and fixed PowerDNS/config activation operations for the Agent | no policy, approval, arbitrary shell, Docker API or cross-service authority |
| PowerDNS hidden primary | authoritative serving database and effective SOA serial policy | no user-facing management API |
| PowerDNS secondaries | read-only authoritative serving copies | no normal API record writes |
| Independent observer | read-only collection of primary, secondary and resolver evidence | no mutation or repair authority |
| Unbound | recursive/stub/forwarding and validation policy | no authoritative source of truth |
| dnsdist | separate DNS ingress, ACL, health, rate/abuse controls | no record lifecycle authority |
| Manager PostgreSQL | intent, workflow, delivery and evidence ledger | not the live serving database |
| PowerDNS PostgreSQL | effective authoritative serving state | not the governance source of truth |

## 3. Target topology

```mermaid
flowchart LR
    Browser[Admin browser]
    BFF[Console BFF and secure session]
    Manager[Manager API]
    MDB[(Manager PostgreSQL)]
    Outbox[(Transactional outbox)]
    Agent[Node-scoped Agent]
    Inbox[(Durable Agent inbox)]
    Gateway[Node-local writer and activation gateways]
    Primary[Hidden PowerDNS primary]
    PDB[(Primary PDNS PostgreSQL)]
    SecondaryA[Authoritative secondary A]
    SecondaryB[Authoritative secondary B]
    Observer[Independent observer]
    Resolver[Unbound resolver pool]
    AuthEdge[dnsdist authoritative listener and pool]
    RecEdge[dnsdist recursive listener and pool]
    Clients[DNS clients]
    ACME[External ACME controller or SecureCommKit adapter]
    CA[Private CA such as step-ca]
    Workload[Application workload]

    Browser -->|Secure HttpOnly session + CSRF| BFF --> Manager
    Manager -->|one transaction| MDB
    MDB --> Outbox
    Agent -->|mTLS claim/poll + signed bundle| Manager
    Agent --> Inbox
    Agent -->|signed claim + local constrained RPC| Gateway
    Gateway -->|loopback fenced complete-RRset write| Primary --> PDB
    Primary -->|NOTIFY + scoped TSIG AXFR/IXFR| SecondaryA
    Primary -->|NOTIFY + scoped TSIG AXFR/IXFR| SecondaryB
    Observer -->|DNS query / read-only projection| Primary
    Observer -->|authoritative queries| SecondaryA
    Observer -->|authoritative queries| SecondaryB
    Observer -->|resolver-path verification| Resolver
    Observer -->|observed evidence| Manager
    Clients -->|authoritative query policy| AuthEdge
    AuthEdge --> SecondaryA
    AuthEdge --> SecondaryB
    Clients -->|recursive query policy| RecEdge
    RecEdge --> Resolver
    Resolver --> SecondaryA
    Resolver --> SecondaryB
    ACME -->|ACME order with workload CSR; key remains external| CA
    ACME -->|scoped DNS-01 TXT present/check/cleanup| Manager
    CA -->|challenge lookup through approved DNS path| RecEdge
    CA -->|issued certificate, never through HexDNS| ACME
    ACME -->|install/rotate certificate; no key enters HexDNS| Workload
```

## 4. Non-negotiable invariants

1. Exactly one valid fenced writer may mutate a zone in a zone epoch.
2. An Agent may write only zones and nodes present in its signed authorization.
3. Normal changes deploy complete canonical RRsets, never an isolated sibling value.
4. Multi-RRset consistency uses an immutable zone-scoped change set.
5. Every mutation carries the expected zone generation/hash, proposed zone generation/hash, canonicalizer version and affected RRset hashes; generation is zone-scoped.
6. Delivery is at-least-once and idempotent with durable Manager outbox and Agent inbox.
7. Per-zone order is durable and stale workers are rejected through lease plus fencing token.
8. Desired and observed state are independent records.
9. Provider success alone never establishes Active state.
10. Active requires required primary read-back, authoritative query, secondary quorum and resolver-path evidence.
11. Recovery is forward-only: LKG content is emitted as a newer generation and effective serial.
12. Manager/signer outage stops new governed mutation but does not stop last-verified DNS serving.
13. PowerDNS owns the effective serving serial; Manager records observed serial and propagation evidence.
14. Human-governed and machine-automation lanes have separate principals, permissions and policies.
15. Recursive and authoritative ingress have separate policies, health and failure domains.

### 4.1 Partition-safe writer enforcement

PowerDNS does not interpret HexDNS fencing tokens. The enforced V1 boundary is therefore the combination of a serialized Manager lease allocator, a signed non-overlapping lease, trusted-time/quiescence checks, an exclusive durable local Agent writer lock, and a node-local gateway that alone holds the loopback-only PowerDNS credential and persists the fence high-water mark. A successor lease begins only after prior expiry plus maximum request and clock-skew margin unless an independently verified platform hard fence proves the old writer cannot run. The central Manager and the Agent process itself never receive the raw provider credential.

Cross-node promotion also advances zone epoch and rotates or rebinds NOTIFY/transfer authorization so secondaries accept only the current primary. The old hidden primary is never client ingress; after rejoin it is reseeded before reuse. If the lease, time, local lock, API isolation, hard-fence/non-overlap, or transfer-authorization proof is missing, the system denies mutation/promotion and continues serving the last verified state from secondaries.

## 5. Complete RRset model

The target has one zone-scoped ordering/concurrency generation and one provider mutation unit per complete RRset:

```text
zone
owner FQDN
record type
TTL
canonical ordered unique values
zone deployment generation
expected previous zone generation and desired-zone hash
new desired-zone hash
per-RRset canonical hash
canonicalizer/schema version
```

Canonicalization must be deterministic across Manager, Agent, observer, tests and supported rolling versions. Adding, editing or removing one user-visible value first computes the complete intended RRset. A deterministic desired-zone hash covers all canonical RRsets in the resulting zone snapshot. The required API concurrency key is the expected zone generation plus expected desired-zone hash; mismatch returns `409` without allocating a generation or outbox item. A canonical no-op retains the current generation and serial. CNAME exclusivity, apex rules, NS/glue/delegation, wildcards, TXT quoting, MX/SRV priority fields and supported record-type rules are evaluated on the resulting zone/change set.

For a multi-RRset change set, the Agent sends all affected replacements/deletes in one PowerDNS zone `PATCH`, then reads every affected RRset and the effective serial. The HTTP response is never sufficient for `Active`, and the call is not assumed transactionally atomic: an unknown timeout remains `Verifying`; evidenced partial application is `Drifted`/`Failed` and is repaired only through a linked newer generation.

## 6. Governed lifecycle

Human approval state and deployment state are separate durable records. Approval never implies execution or serving convergence.

### 6.1 Human change request

```mermaid
stateDiagram-v2
    [*] --> Draft
    Draft --> Submitted
    Draft --> Cancelled
    Submitted --> Approved
    Submitted --> Rejected
    Submitted --> Cancelled
    Approved --> Superseded: replaced before deployment
    Rejected --> [*]
    Cancelled --> [*]
    Superseded --> [*]
```

An Approved request may cause the Manager transaction to create a distinct desired generation and Queued deployment while the immutable approval record remains Approved; it may later be related to a Superseded successor. A failed submit-time validation rejects the command and leaves the request Draft with validation evidence. Rejection, cancellation, validation failure, and execution failure are not the same state.

### 6.2 DNS deployment

```mermaid
stateDiagram-v2
    [*] --> Queued
    Queued --> Applying
    Queued --> DeadLetter: delivery exhausted
    Queued --> Cancelled: allowed only before claim
    Applying --> Verifying
    Applying --> Failed
    Verifying --> Converging: primary valid, propagation pending
    Verifying --> Active: all evidence already satisfied
    Verifying --> Drifted: contradictory or partial serving state
    Verifying --> Failed
    Converging --> Active: required evidence satisfied
    Converging --> Degraded: quorum/SLO incomplete
    Converging --> Failed
    Degraded --> Active: evidence recovers
    Degraded --> Drifted: contradictory serving state
    Degraded --> Failed
    Active --> Drifted: observed mismatch
    Active --> Superseded: newer generation active
    Drifted --> Superseded: repair/recovery generation active
    Failed --> Superseded: recovery generation active
    DeadLetter --> Superseded: replacement task/generation active
```

`Rejected` and `Cancelled` are workflow terminals; `DeadLetter` is a delivery terminal; `Failed`, `Degraded`, `Drifted`, and `Superseded` are deployment outcomes. Forward recovery does not rewrite a failed deployment to “RolledBack”: it creates a newer deployment linked through `recovery_of`, while the failed record and evidence remain immutable.

## 7. Delivery model

The Manager transaction commits together:

- approved immutable desired generation;
- workflow and audit transition;
- deployment ledger record;
- outbox task with idempotency and per-zone sequence;
- expected-before and desired hashes.

The dispatcher may deliver repeatedly. The Agent durably records task identity before mutation, validates node/zone/signature/expiry/generation/epoch/fencing, and returns the prior result for a duplicate completed task. Claims expire; a worker may not start a provider request unless its lease remains valid beyond the request/skew margin, and a successor lease may not overlap that quiescence interval. Repeated poison work moves to a durable dead-letter state with operator evidence.

## 8. Agent runtime

The production Agent is a non-root, continuously supervised container with:

- mTLS unique node identity;
- jittered polling and exponential backoff;
- graceful shutdown and claim recovery;
- durable inbox and highest-seen generation/zone epoch;
- separate record-deployment and service-configuration modules;
- local-only access to typed writer/activation gateways; no Docker socket or raw PowerDNS key;
- atomic file activation and LKG files;
- validation, read-back, DNS probes and evidence reporting;
- explicit readiness/liveness and bounded resource use;
- safe behavior during Manager outage.
- supervised Agent certificate renewal with authenticated-node CSR binding, atomic cert/CA staging, bounded old/new overlap, reconnect proof before old-fingerprint retirement, and explicit key-rotation policy.

Unknown critical protocol fields or unsupported canonicalizer versions cause safe rejection.

## 9. Verification and reconciliation

The observer is independent of the writer, has no native PowerDNS API key, and records:

- hidden-primary read-back and effective serial;
- each required secondary's RRset/serial and lag;
- direct authoritative answers;
- Unbound and dnsdist path answers and negative-cache convergence;
- unexpected, missing or changed high-risk data;
- DNSSEC and service-health evidence where in scope.

Primary evidence comes from authoritative DNS queries, a read-only database/metrics identity, or an enforcing read-only projection gateway. A native PowerDNS API key is not called read-only merely by convention because it can authorize mutation.

Before the permanent observer service is delivered, the exclusive Sprint-06 canary uses an out-of-process QA verifier container with a separate non-writer identity and network policy. It queries the primary through an enforcing read-only channel plus required secondaries and resolver/edge paths and stores signed/current-SHA evidence. A canary may become `Active` only if that verifier satisfies the configured canary evidence policy; otherwise it remains `Verifying`/`Converging` and cannot pass the cutover gate. The permanent Sprint-07 observer is required before expansion beyond the bounded canary.

Repair modes are `observe`, `alert`, `approval-required`, and narrowly policy-approved `automatic`. High-risk, infrastructure, delegation, DNSSEC and unexpected records never auto-repair by default.

## 10. Security target

- Browser BFF with Secure, HttpOnly, SameSite sessions, rotation and short TTL.
- CSRF tokens, CSP, exact CORS, rate limits and step-up controls.
- Server-side RBAC plus zone-scoped authorization.
- mTLS Manager/Agent with unique identities and revocation.
- Signed node/zone-scoped expiring bundles.
- Generation, highest-seen, epoch and fencing anti-replay.
- Least-privileged migration/runtime/backup/database roles and database TLS.
- Management-only/local PowerDNS API.
- Candidate PowerDNS online DNSSEC signer on the hidden primary with non-exportable HSM custody; native PKCS#11 is experimental and must pass pinned-profile production qualification or DNSSEC remains blocked pending a later signer ADR. Manager/Agent payloads contain policy/public metadata only, and software/plaintext keys remain lab-only.
- Trusted-time health gates for signed deployment and DNSSEC.
- Secret-redacted logs, evidence, support bundles and tracker data.

## 11. Backup, restore and HA target

pgBackRest with WAL archiving and PITR is the primary Manager and PowerDNS PostgreSQL recovery mechanism. Portable JSON export remains supplemental. Restore occurs into isolation, validates compatibility and integrity, creates a new recovery epoch, prevents stale Agent replay, and reconciles serving evidence before cutover.

Production HA requires an approved Manager/PostgreSQL failover design with stale-primary fencing. DNS serving availability is independent of the Manager and continues from secondaries during Manager, Agent or hidden-primary outage.

## 12. Docker-first target

The main quality path runs without host Go, Node, package managers, PostgreSQL or DNS engines. Production/test images are pinned; release manifests use digests when available. Runtime containers use non-root users, read-only roots, dropped capabilities, no-new-privileges, tmpfs, health checks, resource/log limits, isolated networks and volumes, and no Docker socket or privileged mode.

## 13. Readiness boundary

The target is not achieved until current-SHA executable evidence proves implementation, failure recovery, independent QA, regression, UAT, security, restore, HA and air-gap release behavior. The GA checklist remains a no-go gate until that evidence exists.
