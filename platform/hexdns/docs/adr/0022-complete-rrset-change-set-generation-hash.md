---
title: Complete RRset, Zone Change-Set, Generation and Hash Semantics
status: proposed
scope: HexDNS Version 1 DNS domain model
owner_role: DNS Engineer and Tech Lead
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-12
supersedes: [ADR-0002 single-value provider assumptions, ADR-0004 item-level execution semantics]
related_requirements: [BRD-MAT-003, PRD-MAT-003, FRD-MAT-003, NFR-MAT-003, TRD-MAT-003, GA-MAT-003]
related_adrs: [ADR-0023, ADR-0025, ADR-0026]
---

# ADR 0022: Complete RRset, Zone Change-Set, Generation and Hash Semantics

## Status

Proposed. Cross-role content review completed on 2026-07-12; human decision acceptance and complete implementation evidence remain pending. The B0010 current-worktree candidate supplies sibling-preserving compatibility projection plus an unconsumed Manager-only `hexdns-dns-v1` RRset/zone hash implementation and golden vectors. It does not persist hashes, allocate generations, expose the stale-write API contract, or provide Agent/observer interoperability, so the ADR is not accepted or implemented as a whole.

## Context

At the reviewed baseline, Manager schema represents record sets and sibling values, but generic provider execution constructs a PowerDNS replacement from one selected value. Because the PowerDNS API replaces an RRset, a single-value mutation can delete intended siblings. Current persisted records have no monotonic DNS generation or deterministic desired hash. The B0010 current-worktree candidate corrects the bounded sibling projection and implements deterministic hashes in memory; the persisted concurrency model remains absent.

## Decision

- The provider mutation unit is the complete canonical RRset identified by zone, owner and type; the ordering/concurrency unit is one monotonically increasing **zone deployment generation** shared by every RRset in a zone-scoped change set. There is no independent RRset generation counter.
- Value-level UI operations always compute the full intended sibling set. Each canonical RRset has its own deterministic content hash, and the complete resulting zone snapshot has a deterministic desired-zone hash computed from sorted RRset identities, TTLs and RRset hashes.
- Canonicalization removes duplicates, normalizes type-specific values and sorts deterministically. Delete is an explicit empty-target operation and is not represented by silently omitting siblings from a replacement.
- Every immutable zone change set carries schema/canonicalizer version, required expected zone generation and expected desired-zone hash, proposed new zone generation, resulting desired-zone hash, and the before/after hash for every affected RRset.
- The Manager API uses the expected zone generation plus expected desired-zone hash as its optimistic-concurrency key. A stale or mismatched pair returns HTTP `409 Conflict` with the current generation/hash and performs no desired-state, outbox or provider mutation.
- A request whose canonical resulting desired-zone hash equals the current hash is a no-op: it may be audited, but it does not allocate a generation, create a deployment/outbox item or change the PowerDNS serial.
- Multiple RRsets requiring consistency are grouped into one immutable zone-scoped change set and validated as the resulting zone. The Agent submits all affected RRset replacements/deletes in one PowerDNS zone `PATCH`; that request is the smallest supported serving operation but is not assumed to be transactionally atomic.
- PowerDNS owns effective serial; Manager records desired generation and observer-reported serial.
- PowerDNS HTTP success is only apply evidence. The Agent must read back every affected RRset and the effective serial; independent authoritative/secondary/resolver evidence is still required for `Active`. A timeout with unknown outcome remains `Verifying` while bounded read-back resolves it. Observed partial content is `Drifted` (or `Failed` before any serving change is evidenced), triggers no inverse write, and requires an explicitly linked newer forward-recovery generation.

## Consequences

Manager, Agent and observer must share versioned canonicalization test vectors. Mixed versions reject unsupported critical canonicalization rather than silently producing different hashes.

The approved Manager desired-state transaction is atomic, but that does not prove serving-side atomicity. Before production enables a multi-RRset change whose correctness requires all-or-none visibility, the supported PowerDNS/PostgreSQL profile must pass injected-failure tests proving all-or-none behavior at every RRset/commit/response boundary. If it cannot, that class of change remains disabled/ineligible and must be redesigned; forward recovery limits damage but is compensation, not atomic publication. This is tracked as `HDNS-R026` / `HDNS-T0426`.

## Migration and recovery

Expand schema, deterministically backfill from all active values, compare live PowerDNS read-only state, and record conflicts. Keep legacy reads during compatibility. Recovery emits LKG content as a newer generation.

## Verification required

- Multi-value add/edit/remove for A, AAAA, TXT, MX and SRV.
- CNAME exclusivity, apex/delegation, wildcard and TXT encoding cases.
- Deterministic cross-component hash vectors.
- Concurrent stale zone write returns 409 with no generation allocation or outbox/provider side effect; a canonical no-op does not increment generation or serial.
- No sibling loss through PowerDNS round-trip.
- Multi-RRset timeout and partial-success fixtures prove read-back classification, no false `Active`, and newer-generation forward recovery.
- Supported-profile failure injection proves required all-or-none publication, or the production eligibility gate rejects consistency-required multi-RRset changes.
