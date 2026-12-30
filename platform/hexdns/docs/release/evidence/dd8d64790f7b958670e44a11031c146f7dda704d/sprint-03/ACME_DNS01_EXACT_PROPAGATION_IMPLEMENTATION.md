---
title: HexDNS Sprint 03 ACME DNS-01 exact propagation implementation
status: bounded-candidate
scope: HDNS-B0018 partial correction at source baseline dd8d64790f7b958670e44a11031c146f7dda704d
owner_role: Tech Lead
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-15
supersedes: []
related_requirements: [BRD-MAT-009, PRD-MAT-009, FRD-MAT-009, NFR-MAT-009, TRD-MAT-009, GA-MAT-009]
related_adrs: [ADR-0028]
---

# Sprint 03 ACME DNS-01 exact propagation implementation

## Outcome

The Manager ACME DNS-01 propagation check now requires exact equality between the expected logical challenge value and decoded TXT RDATA at the exact challenge owner. The previous substring search could return `propagated=true` when the provider served only a longer prefix/suffix-containing value.

PowerDNS quoted TXT output is decoded with Go string-escape rules before comparison. Unquoted mock-provider output remains supported. Missing TXT RDATA and malformed quoted values fail closed.

The polling loop now bounds each wait by the remaining deadline. The former fixed two-second sleep made a 25-millisecond source-level timeout take about 2.01 seconds; the corrected focused suite completes in about 35 milliseconds.

This is a bounded HDNS-B0018 correction, not completion of the separated automation lane. Present and cleanup still mutate the Manager record projection and then call the provider directly; they do not use a durable generation/outbox, Agent fencing, independent authoritative query, or end-client propagation observation. Cleanup now performs a read-before-delete reconciliation when Manager state is already absent: stale authoritative TXT state is deleted, while already-absent provider state remains idempotently successful. The compatibility provider fence now binds record mutations to an operation/RRset-scoped idempotency key and returns retained verified read-back evidence on an exact successful replay without redispatch. HDNS-B0018 remains `In Progress`.

## Expected-red reproduction

The focused test was added before the parser change:

```text
docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run TestExportContainsTXTValueRequiresExactRDATA -count=1
```

Result: non-zero. Both `served value only has expected prefix` and `served value only has expected suffix` returned true when false was required. Review then added a non-TXT CAA line whose RDATA contained a `TXT` token; that case also failed expected-red because the first parser revision searched for the type token anywhere in the line. No database, provider, certificate, Agent, or DNS serving state changed.

The short-timeout test also failed expected-red: a requested 25-millisecond timeout elapsed for about 2.01 seconds because the loop slept for a fixed two seconds before checking again.

## Current verification

The exact-value and timeout-focused command passes after replacing substring search with exact owner/type-field TXT RDATA extraction, quoted-value decoding, and deadline-bounded polling. The table covers exact unquoted mock output, exact quoted PowerDNS output, a longer prefix match, a longer suffix match, and a non-TXT record whose RDATA contains a `TXT` token. The short timeout returns without the former two-second overshoot.

Broader Manager, formatting, vet, static-contract, documentation, tracker, secret, and diff gates are recorded in `docs/planning/CODEX_EXECUTION_STATE.yaml` after synchronization.

## Exact ACME retry and multi-record cleanup fence

The fail-first regression `TestACMEDNS01ExactIdempotencyReplayDoesNotRedispatchProvider`
observed two provider upserts for two identical requests carrying the same
idempotency key. The corrected record-mutation path derives a bounded,
deterministic key from the operation, normalized RRset owner and caller key,
passes it to `BeginZoneProviderMutation`, and returns the retained verified
read-back when the ledger reports `Replayed`. A second stale-cleanup record in
the same request therefore receives a separate reservation instead of a false
same-key conflict. The caller's audit/correlation idempotency key is not
exposed or rewritten.

Evidence:

- `services/manager-api/internal/api/server.go:2875-2950`
- `services/manager-api/internal/api/acme_dns01.go:503-554`
- `services/manager-api/internal/api/acme_dns01_test.go:28-104`
- `services/manager-api/internal/api/acme_dns01_test.go:445-548`
- `services/manager-api/internal/store/zone_provider_mutation.go:62-83,130-171`

Classification: `VERIFIED_CODE`, `VERIFIED_TEST`, `PARTIAL_RUNTIME`.
The remote provider call remains synchronous and PostgreSQL cannot commit
atomically with PowerDNS; no asynchronous ACME outbox, Agent-only writer,
independent authoritative observation, UAT or production claim is made.

## Security and failure review

- False-positive propagation can cause an ACME client to continue before the requested proof value exists. Exact equality removes that bounded failure mode.
- Comparison remains scoped to the normalized challenge owner and TXT type.
- The expected value is not logged or returned by this path; existing challenge-value and provider-error redaction remains unchanged.
- A retry after Manager-side cleanup has already disabled the record now observes the authoritative provider first and removes a stale TXT RRset when present; it does not claim success without checking provider state.
- Malformed quoted provider content is rejected rather than treated as a match.
- Polling cancellation and short deadlines do not retain the normal two-second wait.
- The on-prem PowerDNS provider boundary now defaults its HTTP API source allow-list to the Manager VM address (`/32`) and requires an explicit `HEXDNS_PDNS_WEBSERVER_ALLOW_FROM` override for approved HA or routed Manager CIDRs; the prior `0.0.0.0/0` default is no longer used by the on-prem template.
- This code checks provider-export state only. It does not prove publication through dnsdist, cache expiry, delegation correctness, or end-client visibility.
- No production integration, independent QA, UAT, release, or GA pass is claimed.

## Evidence

- `services/manager-api/internal/api/acme_dns01.go:682-730`
- `services/manager-api/internal/api/acme_dns01_test.go:238-270,303-353`
- `services/manager-api/internal/dns/powerdns.go:193-231`
- `services/manager-api/internal/dns/mock.go:223-254`
- `deploy/onprem/docker-compose.vm3-dns-data-plane.yml:68-75`
- `deploy/onprem/.env.example:109-114`
- `docs/integrations/SECURECOMMKIT_ACME_DNS01.md`
- `docs/integrations/SECURECOMMKIT_ADAPTER_CONTRACT.md`

Classification: `VERIFIED_CODE`, `VERIFIED_TEST`, `PARTIAL`, `UNVERIFIED_RUNTIME`.

Product, release, and GA remain **NO-GO / UNVERIFIED**.
