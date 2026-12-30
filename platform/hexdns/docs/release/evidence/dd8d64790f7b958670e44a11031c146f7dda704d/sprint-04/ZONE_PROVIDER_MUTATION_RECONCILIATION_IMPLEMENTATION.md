---
title: HexDNS Sprint 04 verified provider-mutation reconciliation implementation
status: bounded-candidate
scope: HDNS-B0011 safe operator reconciliation at source 6cdf956094789e39a2039081cb3db0234c3a9659
owner_role: Tech Lead
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-16
supersedes: []
related_requirements: [BRD-MAT-004, PRD-MAT-004, FRD-MAT-004, NFR-MAT-004, TRD-MAT-004, GA-MAT-004]
related_adrs: [ADR-0022, ADR-0023]
---

# Verified provider-mutation reconciliation implementation

## Outcome and boundary

Commit `c68820b2782370f373b4dd837a9fcca96e031a95` adds a privileged, read-back-only recovery path for an `ambiguous` compatibility-provider attempt. It never retries the retained mutation and provides no force-clear operation. A fresh observation from the same configured provider must reproduce the retained exact expected hash before one PostgreSQL transaction may change the attempt to `succeeded`, clear its safe error code, release the per-zone reservation, append one immutable actor/reason/idempotency decision, and append audit evidence.

The API exposes only unresolved inventory at `GET /api/v1/zones/{id}/provider-mutations` with `dns:export`, and reconciliation at `POST /api/v1/zones/{id}/provider-mutations/{attemptId}/reconcile` with `dns:apply`. The POST requires an idempotency key, exactly one JSON `reason` of 10–512 trimmed non-control characters, and a body no larger than 4 KiB. Responses omit expected/observed hashes, record values, provider bodies, credentials, and ACME challenge material.

Migration 034 creates the append-only `zone_provider_mutation_reconciliations` ledger. Migration 035 forward-repairs databases that already applied an earlier migration-033 shape without `manager_zone_metadata_hash`; it deterministically derives the canonical metadata hash, validates it, and never rewrites applied migration history. Commit `c8a3f58362edb5af1f8659392f5b382d1ba8d4f9` separately normalizes omitted desired-state activation probes to a signed/stored empty array, fixing the real PostgreSQL constraint failure found by the aggregate secure-Agent journey.

Classification: `VERIFIED_CODE`, `VERIFIED_SCHEMA`, `VERIFIED_TEST`, `VERIFIED_POSTGRESQL`, `VERIFIED_LAB`, `VERIFIED_RUNTIME`, `PARTIAL`.

This remains same-Manager/same-provider verification. It is not the target Agent-only writer, an independent observer, a prior-non-activation proof, a repair for mismatched/corrupt state, or forward recovery. `HDNS-B0011` remains **In Progress**.

## Test-first and senior-review evidence

The expected-red pass first failed to compile because the store/API reconciliation contracts and statuses did not exist. During implementation, a compile failure exposed an incorrect `DispatchStartedAt` field reference; the production model uses `StartedAt`. The live PostgreSQL upgrade then exposed the historical migration-033 table-shape mismatch, leading to migration 035 rather than modifying the already-applied migration.

The final tests prove:

- authorization and strict request decoding fail before provider/store mutation;
- exact RRset presence and exact RRset absence may reconcile;
- exact zone metadata and exact zone absence may reconcile, with absence retaining serial `0`;
- mismatch, duplicate/invalid read-back, unavailable provider, and configured-provider mismatch retain `ambiguous` quarantine;
- an exact idempotency replay performs no second provider observation, while changed reason/key/hash/serial tuples conflict;
- two PostgreSQL reconcilers have one winner and one conflict;
- the attempt transition, reconciliation ledger row, fence release, and audit append share one transaction;
- the reconciliation ledger rejects update/delete and permits only one decision per attempt; and
- failure responses and audit evidence remain redacted.

Senior review added the explicit RRset-deletion/exact-absence case so deletion recovery is not inferred from presence-only coverage.

Evidence:

- `services/manager-api/internal/api/provider_mutation_reconciliation.go`
- `services/manager-api/internal/api/provider_mutation_reconciliation_test.go`
- `services/manager-api/internal/store/zone_provider_mutation.go`
- `services/manager-api/internal/store/zone_provider_mutation_postgres.go`
- `services/manager-api/internal/store/zone_provider_mutation_test.go`
- `services/manager-api/internal/store/zone_provider_mutation_postgres_integration_test.go`
- `services/manager-api/internal/store/zone_change_set_postgres_integration_test.go`
- `services/manager-api/internal/api/node.go`
- `services/manager-api/internal/api/node_activation_observation_test.go`
- `services/manager-api/internal/store/node_postgres.go`
- `services/manager-api/migrations/034_zone_provider_mutation_reconciliations.sql`
- `services/manager-api/migrations/035_zone_provider_mutation_metadata_repair.sql`
- `services/manager-api/openapi/openapi.yaml`

## Developer, PostgreSQL, regression, and security gates

The committed source passed:

```text
make fmt
make test-manager
make test-agent
make lab-zone-change-set-qa
make contract-check-strict
make quality-self-test
make lint
make build-manager
make frontend-quality-image
make frontend-quality-all
make lab-up
make test-regression
make test-security
make lab-down
git diff --check
```

The live zone/change-set harness migrated a populated database through migrations 031–035, including the legacy migration-033 repair. It proved exact provider reconciliation for RRset/zone presence and absence, one-winner concurrency, idempotent replay, reservation release, append-only ledgers, redaction, and zero run-owned resources. Strict contract validation passed `190/190` routes, `13/13` version projections, `11/11` Compose renders, and retained the 362 known runtime-hardening findings. Validator self-tests passed `122/122`.

The complete regression passed Manager and Agent suites, 18/18 API fixtures, PowerDNS/Unbound/dnsdist UDP/TCP/refusal checks, Manager provider apply/delete, governed workflow publication, secure Agent enrollment/lease/apply/reporting, Manager-restart service health, laboratory HA, and the workflow scheduler matrix. Scheduler run `t0370-6cdf9560-1784217425-68984` passed `61/61` scenarios across all 35 migrations, retained mode-`0600` evidence at `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-6cdf9560-1784217425-68984.json`, and cleaned its project to zero containers, networks, and volumes. Retained JSON SHA-256 is `a437ab621374a19dccfd6bec1fbeffec624514d1f5ecdc6a9a35558a72829bce`.

The separate security gate passed log redaction, runtime hardening, audit integrity, compliance, identity, and high-confidence secret scanning. Broad `make test-uat` remains an explicit unfinished gate and was not misreported as passing.

## Exact frontend and BFF security evidence

Exact committed source `6cdf956094789e39a2039081cb3db0234c3a9659` passed the supported Docker frontend aggregate as `t0395-6cdf9560-67033`: all 35 migrations, client and SSR builds, lint across 181 files with zero errors and 16 warnings, Playwright preparation, artifact/browser-secret scans, and `142/142` API/mock browser contracts with zero skipped, flaky, or unexpected outcomes. The opaque BFF session contract and Keycloak browser-bearer-free contract both passed: the browser retained only the opaque session cookie and did not place Keycloak/Manager bearer material in local storage or browser API requests.

Frontend identities:

- retained local evidence: `.hexdns-airgap-work/frontend-quality-evidence/t0395-6cdf9560-67033.json` (mode `0600`)
- retained JSON SHA-256: `008108c560f2a78e63cb07957378167a391745ca5fb9f4ac489a052a53e1d3e7`
- source fingerprint: `0901ee18c86f53d86fc5ac033eafa9512a27c37e8c6b9b71964ca25c1ddf4831`
- source context SHA-256: `29601998a8c160e61584fdd99ea011ccc42bd3cde2ed4156a77ff0ace3110569`
- quality image: `sha256:2f7787a1fd547e38c5311da3a19ec7dc9164f255a5858d40fb82e7cd3c3eec48`
- Manager image: `sha256:70005ca67dd43672fd73d1f1ccedc1e8c3b3716ce1f19347f8446bd9b69ecb01`
- PostgreSQL image: `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`
- Bun image: `sha256:e90cdbaf9ccdb3d4bd693aa335c3310a6004286a880f62f79b18f9b1312a8ec3`
- Playwright image: `sha256:9bd26ad900bb5e0f4dee75839e957a89ae89c2b7ab1e76050e559790e946b948`
- duration: 360 seconds
- cleanup: zero project/runner containers, networks, and volumes; source unchanged

The first BuildKit acquisition attempt stalled inside the cold-cache frozen-lock install and was cancelled. A disposable exact-image diagnostic completed the same frozen-lock install successfully in 13.93 seconds; the unchanged repository command then completed normally. This is same-daemon, network-capable qualification after acquiring the exact pinned Bun and Playwright digests. It is not T0398 clean-target/offline evidence.

## Explicit remaining gaps

- DNSSEC mutations, workflow zone creation, and Agent publication do not use this compatibility fence.
- The PowerDNS writer does not enforce an Agent zone generation, epoch, renewable lease, or fencing token.
- Read-back is synchronous from the same Manager to the same configured provider; no independent primary/secondary/resolver quorum exists.
- The endpoint can confirm only exact retained expected state. It cannot force-clear mismatch, prove that an ambiguous mutation never activated, or repair corrupt/unresolved Agent state.
- No multi-Manager/database-failover, stale-primary fencing, restart-persistent trusted-time, or newer-generation forward-recovery proof exists.
- The BFF contracts do not substitute for live Keycloak lifecycle, shared durable sessions/revocation, reuse detection, MFA/step-up, or independent security acceptance.

T0398 clean-target ARM64 qualification remains deferred/Blocked. Product, release, and GA remain **NO-GO / UNVERIFIED**.

## Evidence markers

```text
implementation_sha=c68820b2782370f373b4dd837a9fcca96e031a95
activation_probe_fix_sha=c8a3f58362edb5af1f8659392f5b382d1ba8d4f9
quality_source_sha=6cdf956094789e39a2039081cb3db0234c3a9659
review=accepted
dev=pass
qa=pass: bounded Manager/PostgreSQL exact-reconciliation contract
regression=pass
security=pass
uat=partial: no dedicated operator UI, independent observer, fleet, or production journey
recovery=partial: exact same-provider success reconciliation only; forward recovery open
product=NO-GO / UNVERIFIED
```
