---
title: HexDNS Sprint 04 governed workflow zone-creation fence implementation
status: bounded-candidate
scope: HDNS-B0011 governed create-zone identity, provider reservation, exact read-back, and scheduler regression at source a770c02b45f7a398991cd84a81fe53b483783ab7
owner_role: Tech Lead
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-16
supersedes: []
related_requirements: [BRD-MAT-004, PRD-MAT-004, FRD-MAT-004, NFR-MAT-004, TRD-MAT-004, GA-MAT-004]
related_adrs: [ADR-0022, ADR-0023]
---

# Governed workflow zone-creation fence implementation

## Outcome and boundary

Commit `c4c633c87a08828dba14ae78e8ad8c7b7381d47b` brings governed workflow `create_zone` into the existing Manager per-zone provider-mutation reservation. `RecordExecutionStart` now creates the Manager zone, captures its generated UUID in the resolved desired state, and stores that exact state in the workflow outbox in the same Manager transaction. The API reloads the durable outbox before marking provider dispatch and refuses a missing or shape-mismatched payload.

The provider call now starts only after `BeginZoneProviderMutation` binds the generated zone ID, canonical zone metadata, complete Manager desired-state hash, intended provider-state hash, provider identity, operation, and a stable per-item workflow idempotency identity. Provider-reported success is not sufficient: structured `ReadZone` metadata must hash to the exact intended state before the attempt and workflow execution finish successfully. Provider, read-back, or local-finalization uncertainty leaves an unresolved per-zone quarantine that blocks covered later writes.

The workflow idempotency identity is scoped to the approved item and remains bounded to the provider-fence limit. Overlength inputs use a deterministic SHA-256 identity. This slice intentionally does not enable retained provider-attempt replay for workflow update/record paths whose higher-level execution replay semantics are not yet complete.

No database migration, OpenAPI route, or response schema changed. The implementation uses migrations 024–025 for the workflow outbox/attempt and migrations 033–036 for the existing per-zone provider fence.

Classification: `VERIFIED_CODE`, `VERIFIED_TEST`, `VERIFIED_POSTGRESQL`, `VERIFIED_LAB`, `VERIFIED_RUNTIME`, `PARTIAL`.

`HDNS-B0011` remains **In Progress**. PostgreSQL and PowerDNS do not share a transaction, the Agent is not the only normal writer, and there is no independent serving-path observer or newer-generation forward recovery.

## Test-first implementation evidence

Expected-red API tests first returned `500 DNS_APPLY_FAILED` because governed zone creation reached the provider without the generated Manager zone identity or a provider reservation. The corrected tests prove:

- the Manager zone UUID and resolved outbox commit before provider dispatch;
- a `dispatching` per-zone provider attempt exists before `CreateZone`;
- successful create requires exact structured metadata read-back;
- a provider failure becomes ambiguous and blocks legacy Manager mutation;
- each workflow item receives a stable, distinct and bounded provider idempotency identity; and
- fresh PostgreSQL stores the outbox `zoneId` as the exact committed Manager zone UUID.

Senior review found that blindly appending an item suffix to the maximum accepted workflow key could exceed the provider-fence bound. The final helper hashes only overlength derived identities. Review also kept idempotency integration create-only because a retained successful attempt must not cause update or record redispatch.

Evidence:

- `services/manager-api/internal/api/server.go`: `executeChangeRequestInternal`, `workflowProviderMutationIdempotencyKey`, `executeWorkflowItem`, `executeAndVerifyProviderZoneMutation`
- `services/manager-api/internal/api/workflow_execution_atomicity_test.go`
- `services/manager-api/internal/store/store.go`: SeedStore `RecordExecutionStart`
- `services/manager-api/internal/store/workflow_postgres.go`: PostgreSQL `RecordExecutionStart`, `applyDesiredStateTx`
- `services/manager-api/internal/store/zone_provider_mutation_postgres_integration_test.go`
- `services/manager-api/internal/store/zone_change_set_test.go`
- `services/manager-api/migrations/024_workflow_execution_outbox.sql`
- `services/manager-api/migrations/025_workflow_execution_attempts.sql`
- `services/manager-api/migrations/033_zone_provider_mutation_fence.sql`
- `services/manager-api/migrations/036_zone_provider_mutation_idempotency.sql`

## QA defect found and corrected

The first full scheduler regression correctly failed the expired-claim recovery scenario at attempt 2. Bounded diagnostics added by commits `4b7410d` and `c3f9809` proved the request failed before any provider attempt with:

```text
ERROR: invalid input syntax for type uuid: "system" (SQLSTATE 22P02)
```

The new provider-fence audit event had copied the system principal `system` into `audit_events.actor_user_id`, which is a nullable UUID foreign key. Commit `88b413d0e63217737b431b8645c88124011376f7` corrects the actor boundary: system and other non-user actors leave `actor_user_id` null, direct users retain their user UUID, and API-token mutations retain attribution to the token owner's user UUID. Textual `actor_id`, `actor_type`, and display attribution remain intact.

The expected-red actor-boundary test first failed for the system actor. Senior review then added the API-token owner case, which caught an over-broad provisional fix before acceptance. The focused test, complete Manager suite, formatting, Manager/Agent vet, and Manager build pass after the final correction.

Evidence:

- `services/manager-api/internal/api/server.go`: `zoneProviderMutationEvent`, `actorUserID`
- `services/manager-api/internal/api/workflow_execution_atomicity_test.go`: `TestZoneProviderMutationEventKeepsSystemActorOutOfUserUUID`
- `services/manager-api/migrations/001_control_plane_foundation.sql`: nullable UUID `audit_events.actor_user_id`
- `scripts/dev/lab-workflow-schedule-qa.sh`: bounded terminal-state and redacted-cause diagnostics

## PostgreSQL, regression, security, and contract gates

The bounded implementation passed:

```text
make fmt-check
make test-manager
make lint
make build-manager
make lab-zone-change-set-qa
make frontend-quality-image
make frontend-quality-all
make test-regression
make test-security
make contract-check-strict
git diff --check
```

The fresh PostgreSQL zone/change-set harness passed the outbox identity and provider-fence contracts across all 36 migrations. The final `make test-regression` passed:

- complete Manager and Agent Go suites;
- all 18 API contract fixtures;
- direct PowerDNS, Unbound, dnsdist UDP/TCP, and blocked-recursion checks;
- Manager-to-PowerDNS mutation proof;
- governed workflow publication;
- signed and leased Agent apply/report behavior;
- Manager-restart service-health recovery; and
- two-site HA DNS and topology-health smoke.

The promoted scheduler run `t0370-a770c02b-1784227050-44178` passed `61/61` scenarios and all 36 migrations. It proved the previously failing valid-claim preservation, expiry, recovery, and completion on attempt 2, plus automatic dispatch, compare-and-set behavior, database-loss recovery, idempotency conflict, and startup outbox recovery without provider replay.

Scheduler identities:

- retained local evidence: `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-a770c02b-1784227050-44178.json` (mode `0600`)
- retained JSON SHA-256: `5e712f5ee394de08c5d7f8e9965b750ff11bba4e748afabadb121127a5f6e2e9`
- source fingerprint: `9abc2205e4a28a2329e48696b5a86def7d4b58dc99f96f133c32fb64a016ad5d`
- Manager image: `sha256:e4b6ed2ca487ec8c6379063c888ad2af5331df88538ac80d2f471f5b8a6dc37f`
- QA client image: `sha256:70902e17a5a9b98687912879cfaaab07c5702dbf3828bb479671ad9633587005`
- PostgreSQL image: `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`
- cleanup: zero run-owned containers, networks, and volumes; source unchanged

The dedicated security gate passed log redaction, password/session/token hardening, break-glass default, audit integrity, compliance, identity, and high-confidence secret scanning. Strict contract validation passed `190/190` OpenAPI route parity, `13/13` version projections, and `11/11` Compose renders. The existing 362 non-strict runtime-hardening findings remain open.

## Exact frontend and BFF evidence

Exact source `a770c02b45f7a398991cd84a81fe53b483783ab7` passed `make frontend-quality-all` as `t0395-a770c02b-42305`: all 36 migrations, client and SSR builds, lint across 181 files with zero errors and 16 warnings, artifact/browser-secret scans, and `142/142` API/mock browser contracts with zero skipped, flaky, or unexpected outcomes.

The BFF contracts prove the supported browser boundary: the browser discovers and uses an opaque session cookie, does not retain a Keycloak access or refresh token, does not send an Authorization bearer to application routes, and does not use localStorage for token custody. These are bounded contract/runtime-fixture results; live Keycloak, shared production session storage, cluster-wide revocation/reuse detection, and MFA/step-up remain open.

Frontend identities:

- retained local evidence: `.hexdns-airgap-work/frontend-quality-evidence/t0395-a770c02b-42305.json` (mode `0600`)
- retained JSON SHA-256: `4eac1f805821b44ffa725d686f09220ed52df2cec2de04788060dc8c2ecd8f72`
- source fingerprint: `9abc2205e4a28a2329e48696b5a86def7d4b58dc99f96f133c32fb64a016ad5d`
- source context SHA-256: `29601998a8c160e61584fdd99ea011ccc42bd3cde2ed4156a77ff0ace3110569`
- quality image: `sha256:70902e17a5a9b98687912879cfaaab07c5702dbf3828bb479671ad9633587005`
- Manager image: `sha256:e4b6ed2ca487ec8c6379063c888ad2af5331df88538ac80d2f471f5b8a6dc37f`
- PostgreSQL image: `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`
- platform: `linux/arm64`
- duration: 359 seconds
- cleanup: zero project/runner containers, networks, and volumes; source unchanged

This is supported same-daemon ARM64 evidence, not the deferred T0398 initially empty clean-target/offline import qualification.

## Explicit remaining gaps

- The Agent/PowerDNS publication path does not enforce this Manager reservation, a per-zone generation, epoch, renewable writer lease, or fencing token.
- The same mutating Manager performs provider read-back; there is no independent primary/secondary/resolver observation or quorum.
- Manager desired state and the provider side effect cannot commit atomically. Uncertainty is quarantined, not rolled back automatically.
- A create-zone execution commits the Manager desired zone before provider dispatch; ambiguous provider state is visible through the workflow/quarantine evidence, but a separate serving-state projection remains incomplete.
- Zone-create rollback remains unsupported in important cases.
- Exact completed provider-attempt replay is not yet generalized safely across all workflow item types.
- Multi-Manager/database failover, stale-primary exclusion, rollback-resistant state, and newer-generation forward recovery are unproved.
- The scheduler QA uses a process-local mock provider and claims no DNS publication. The full regression proves live DNS paths separately but does not constitute real-role PowerDNS create-zone UAT.
- Broad `make test-uat` is unfinished, and T0398 remains deferred/Blocked pending a suitable initially empty ARM64 target.

Product, release, and GA remain **NO-GO / UNVERIFIED**.

## Evidence markers

```text
implementation_sha=c4c633c87a08828dba14ae78e8ad8c7b7381d47b
defect_fix_sha=88b413d0e63217737b431b8645c88124011376f7
quality_source_sha=a770c02b45f7a398991cd84a81fe53b483783ab7
review=accepted
dev=pass
qa=pass: bounded Manager/PostgreSQL workflow create-zone fence
regression=pass
security=pass
uat=partial: no real-role PowerDNS create-zone acceptance
recovery=partial: ambiguity quarantine and exact reconciliation; forward recovery open
product=NO-GO / UNVERIFIED
```
