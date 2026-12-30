---
title: HexDNS V1 Decision Log
status: active
scope: Resolved program defaults and decisions pending formal ADR capture
owner_role: Principal Architect and Product Manager
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-12
supersedes: []
related_requirements: [BRD-BIZ, PRD-FUNC, FRD, NFR, TRD, GA]
related_adrs: [ADR-0020, ADR-0021, ADR-0022, ADR-0023, ADR-0024, ADR-0025, ADR-0026, ADR-0027, ADR-0028, ADR-0029, ADR-0030, ADR-0031]
---

# Decision Log

Formal architecture decisions are recorded in ADRs. This log records program-level defaults supplied by the approved orchestration prompt until the corresponding ADR is accepted.

| Decision | Current program default | Formalization state |
|---|---|---|
| Product line | HexDNS Version 1 in-place improvement; no Version 2 product | Propagated to canonical V1 documents |
| Review SHA metadata | `last_reviewed_sha`/execution `current_sha` identify the immutable product/source baseline inspected; the documentation commit may be a descendant because a file cannot contain its own commit hash. Validators require ancestry and reject product/runtime path changes after that baseline. | Active validation convention |
| Canonical tracker | `docs/planning/HEXDNS_DELIVERY_TRACKER.csv` | PLAN-1 passed: 386/386 bounded formal coverage, 205/205 checklist mappings and 33/33 backlog mappings; implementation statuses remain evidence-gated |
| Normal DNS writer | Fenced Agent writes local hidden primary after canary cutover | Proposed ADR-0020/0021/0024 |
| Break-glass mutation | Central Manager/operator identities never regain a PowerDNS credential. A separately authorized signed emergency envelope uses the same exclusive node-local Agent/writer gateway and current epoch/fence as normal work. | Proposed ADR-0020/0024 |
| Agent scope | Separate record-deployment and service-configuration modules | Proposed ADR-0027 |
| SOA serial | PowerDNS owns effective serial; Manager records desired generation and observed serial | Proposed ADR-0022/0025 |
| DNS generation/hash scope | One monotonic zone deployment generation; per-RRset hashes plus a deterministic desired-zone hash; stale expected zone generation/hash is `409`, and a canonical no-op does not allocate work | Proposed ADR-0022 |
| Delivery semantics | At-least-once, idempotent, durable outbox/inbox, ordered and fenced | Proposed ADR-0023/0024 |
| Polling | Continuous jittered polling first; streaming-compatible protocol boundary | Proposed ADR-0027 |
| Runtime packaging | Container first; optional systemd later | Proposed ADR-0027 |
| Agent service activation | Service-specific named config/control volumes and typed non-root activation gateways; no Docker socket, arbitrary shell or raw PowerDNS key | Proposed ADR-0027 |
| Recovery | Forward-only newer generation/serial containing LKG content | Proposed ADR-0026 |
| Backup/DR | pgBackRest/WAL/PITR primary; portable JSON supplemental | Proposed ADR-0030 |
| Browser security | BFF with Secure/HttpOnly/SameSite sessions before enterprise IdP selection | Proposed ADR-0029 |
| Key custody | Software keys lab-only; production interfaces require HSM/KMS-capable custody | Proposed ADR-0031 |
| DNSSEC V1 signer | Candidate PowerDNS hidden-primary online signer with non-exportable HSM custody; native PKCS#11 is upstream-experimental and cannot be production-eligible without exact pinned-profile qualification. Failure keeps production DNSSEC blocked pending a later signer ADR. | Proposed ADR-0031; qualification gate open |
| SecureCommKit/HexShield | Runtime implementation out of scope; stable HexDNS DNS-01 contract in scope | Recorded scope boundary |
| Workload/application certificates | The CA/ACME controller (for example step-ca with SecureCommKit or a cert-manager adapter) issues and renews the certificate; HexDNS supplies only scoped DNS-01 TXT present/check/cleanup and does not store or rotate the workload private key/certificate | Proposed ADR-0028 scope consequence |
| HexDNS Agent identity certificate | Current HexDNS PKI exposes enrollment, an explicit `cert-renew` CSR flow, and an opt-in bounded renewal scheduler. Production lifecycle/custody, reconnect-before-retirement, and CA rollover remain target work | Current code plus ADR-0027/0031 |
| Manager/console/DNS transport TLS certificates | Site CA/trust-plane operations own issuance and rotation; HexDNS processes must reload/restart safely after file replacement. Development generation scripts are not production rotation proof | Proposed ADR-0027/0029/0031 |
