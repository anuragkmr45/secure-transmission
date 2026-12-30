# Common Record Mutation Read-back Implementation

## Scope and status

Commit `11297e71226c0657d481e8ae8dfd77e3eb32fd13` routes compatibility direct record upsert/delete, governed workflow record upsert/delete, and workflow rollback record upsert/delete through one exact RRset mutation/read-back implementation. A provider-reported mutation is not returned as successful unless structured read-back exactly equals the complete intended sibling-preserving RRset or exact absence.

Classification: `VERIFIED_CODE`, `VERIFIED_TEST`, `VERIFIED_LAB`, `VERIFIED_RUNTIME`, `PARTIAL`.

`HDNS-B0011` remains **In Progress**. This removes duplicated verification behavior from those Manager record paths, but it does not establish the target Agent-only normal writer, per-zone fence, independent observer, ACME routing, zone-mutation unification, or newer-generation recovery.

## Test-first defect reproduction

Expected-red tests were added before production code changed. The first Dockerized Manager run failed in five intended cases:

- successful direct record upsert returned no read-back evidence;
- successful direct record delete returned no read-back evidence;
- a direct upsert whose read-back contained an extra answer returned HTTP 200 success;
- successful workflow rollback returned no durable read-back evidence;
- rollback whose read-back contradicted the intended absence returned HTTP 200 and marked the request rolled back.

The new tests also retain a green safety constraint: a direct dry-run performs neither provider read-back nor mutation.

Evidence:

- `services/manager-api/internal/api/rrset_preservation_test.go`: `TestApplyDNSActionPreservesCompleteRRSetSiblings`, `TestDeleteDNSActionPreservesRemainingRRSetSiblings`, `TestDirectApplyProviderReadbackMismatchIsAmbiguous`, and `TestDirectRecordPlanDoesNotReadBackOrMutateProvider`
- `services/manager-api/internal/api/server_test.go`: `TestRollbackRecordCreateRequiresConfigAndCanSucceed` and `TestRollbackProviderReadbackMismatchIsAmbiguous`

## Implemented behavior

- `executeAndVerifyProviderRecordMutation` canonicalizes and hashes the complete intended RRset or absence before calling the provider. Dry-run returns the provider plan without read-back.
- `verifyProviderRecordMutation` performs exactly one structured `ReadZone` after a provider-reported successful mutation. It validates zone identity/kind, canonical target uniqueness, exact TTL and value equality or absence, and records the observed hash, serial, and time.
- Direct record upsert now constructs the same `providerRecordMutation` used by the compatibility delete/workflow/rollback helpers. `applyProviderRecordMutationWithProjection` invokes the shared execute-and-verify path, so workflow sibling projection remains intact.
- Governed workflow execution continues to persist exact read-back on each item. Successful and failed rollback items now also persist their read-back evidence.
- Missing or mismatched read-back returns HTTP `502 DNS_APPLY_OUTCOME_UNKNOWN`. Direct apply records an `unknown`, non-applied failure result and never emits `dns.engine.applied`. Rollback records failure evidence without setting `rolledBackAt` or the request status to `rolled_back`.
- Fixed client errors do not include record values or provider bodies. Mismatch tests prove the fabricated observed value does not enter the response or audit error evidence.

Evidence:

- `services/manager-api/internal/api/server.go`: `executeDNSAction`, `applyWorkflowProviderRecordMutation`, `executeAndVerifyProviderRecordMutation`, `verifyProviderRecordMutation`, `applyProviderRecordMutationWithProjection`, and `writeDNSError`
- `services/manager-api/internal/models/workflow.go`: `ExecutionItemResult` and `ProviderReadbackEvidence`
- `services/manager-api/internal/dns/canonical.go`: exact RRset state hashing

## Verification

Developer, review, security, and failure gates passed:

- expected-red Dockerized Manager run failed only the five intended assertions;
- the complete Dockerized Manager and Agent suites passed after implementation;
- Dockerized formatting and Manager/Agent vet passed;
- strict OpenAPI parity `186/186`, version projections `13/13`, Compose rendering `11/11`, and frontend fixtures `18/18` passed;
- tracker/traceability and validator checks passed at the pre-synchronization source state;
- log-redaction, security-hardening, audit-integrity, compliance, identity, and secret scans passed;
- a fresh service-health laboratory applied all 31 migrations and passed signed leased delivery, live-claim Manager restart, exact replay, and invalid-report denial.

Exact implementation source passed the supported frontend quality path:

```text
make frontend-quality-image
make frontend-quality-all
```

Run `t0395-11297e71-852` applied all 31 migrations, built client and SSR artifacts, linted 181 files with zero errors and 16 warnings, passed artifact/browser-secret scans, and passed 142/142 API/mock browser contracts with zero skipped, flaky, or unexpected results. The opaque BFF session and Keycloak browser-bearer-free cases remained green. Duration was 370 seconds; source was unchanged; cleanup found zero project/runner containers, networks, or volumes.

Frontend evidence identities:

- retained local evidence: `.hexdns-airgap-work/frontend-quality-evidence/t0395-11297e71-852.json` (`0600`)
- retained JSON SHA-256: `204ec314f5b9f5c2deac8a5b44852a12e9ea936edcf7a60c0ee515d0d8809803`
- source fingerprint: `6130387c7b7e407df4c5701bfce29e29bf7e1e4a0fff8d2bd3d780ee12ac9bb5`
- Manager image: `sha256:3fca8127b5e92b4e577408ba4ab87381b7bd079e488f75939ac7f8e9aa0029da`
- quality image: `sha256:1bc1bec30b81f4bc05ce13b5f07386341b2dae3c6937e6caf0168d70058266ed`
- PostgreSQL image: `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`

The same implementation commit passed workflow-actions UAT v3 as `t0378-11297e71-1784188097-99828`. Fresh PostgreSQL retained equal expected/observed RRset hashes and a positive observed PowerDNS serial. The distinct requester/approver browser remained bearer-free. Direct authoritative UDP and TCP queries returned exactly `10.20.30.60`. Source was unchanged; duration was 52 seconds; cleanup found zero containers, networks, or volumes.

Workflow UAT evidence identities:

- retained local evidence: `.hexdns-airgap-work/workflow-actions-uat-evidence/t0378-11297e71-1784188097-99828.json` (`0600`)
- retained JSON SHA-256: `c8c9896218b068107b0a49eef2cb9168733f151626caaaba3ecfeb450a204cac`
- source fingerprint: `5db03eb05aa7a6252ffc29980b045337d75ac969670851e8fe74ed30a8379ed3`

## Explicit limitations

This remains synchronous same-Manager/same-provider observation. The direct-authoritative UAT query is a separate client check but still bypasses dnsdist, Unbound, secondary quorum, caches, fleet nodes, and external reachability.

The common helper covers Manager record mutations for direct apply, governed workflow execution, and workflow rollback. Zone create/update remains separately verified only on the governed workflow path. ACME DNS-01 and manual Agent operations do not use this helper. None of these Manager paths has yet been cut over to the target Agent-only normal writer.

There is no per-zone generation, writer lease/fencing token, independent observed-state store, production reload qualification, rollback-resistant Agent state, automatic reconciliation, or newer-generation forward repair. PostgreSQL and PowerDNS still cannot commit atomically; ambiguous evidence prevents a false success but does not resolve the remote state.

T0398 clean-target ARM64 qualification remains deferred/Blocked. Product, release, and GA remain **NO-GO / UNVERIFIED**.
