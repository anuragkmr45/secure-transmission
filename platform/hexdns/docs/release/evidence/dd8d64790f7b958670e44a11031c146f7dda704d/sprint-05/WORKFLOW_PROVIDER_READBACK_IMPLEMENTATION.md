# Workflow Provider Read-back Implementation

## Scope and status

Commit `4767cbeaa75877121778b68175e7344b3b8c5852` requires the governed Manager workflow path to read structured state back from the configured DNS provider after a reported successful zone or RRset mutation. Workflow success now requires exact intended-state equality. A missing, invalid, duplicate, extra, or different read-back becomes the durable ambiguous outcome `DNS_APPLY_OUTCOME_UNKNOWN`; the Manager does not blindly retry that provider call.

Classification: `VERIFIED_CODE`, `VERIFIED_TEST`, `VERIFIED_LAB`, `VERIFIED_RUNTIME`, `PARTIAL`.

`HDNS-B0011` remains **In Progress**. This is synchronous Manager-to-PowerDNS verification by the same control-plane process that issued the mutation. It is not the target fenced Agent writer, an independent observer, secondary/resolver/fleet convergence, or newer-generation forward recovery.

## Test-first defect reproduction

Expected-red tests were added before the implementation. The first Dockerized Manager test run failed because the provider contract and implementations had no `ReadZone`, apply and workflow result models had no read-back evidence, and workflow execution could not prove an exact post-mutation state.

The red cases required:

- exact successful RRset evidence with a positive observed serial;
- mismatch caused by an extra answer to remain ambiguous rather than succeed;
- unavailable read-back to remain ambiguous without inventing observed state;
- exact absence after deleting the final RRset value;
- structured PowerDNS read-back that ignores disabled values and normalizes TXT presentation.

Evidence:

- `services/manager-api/internal/api/workflow_execution_atomicity_test.go:78-195`
- `services/manager-api/internal/api/workflow_execution_atomicity_test.go:436-482`
- `services/manager-api/internal/api/rrset_preservation_test.go:229-269`
- `services/manager-api/internal/dns/powerdns_test.go:240-309`
- `services/manager-api/internal/dns/canonical_test.go`

## Implemented behavior

- `dns.Provider` now exposes structured `ReadZone`. PowerDNS uses `GET /api/v1/servers/{server}/zones/{zone}`, returns the canonical zone name/kind, effective serial, and deterministic RRsets, ignores disabled provider records, and converts TXT presentation to logical unquoted values. Unknown PowerDNS zone kinds fail closed.
- The existing versioned canonicalizer now supports exact read-back RRsets, zone-bound present/absent RRset hashes, and zone metadata hashes. Expected state is canonicalized and hashed before provider mutation.
- Workflow create/update zone verifies canonical name and kind after mutation. Workflow record upsert/delete prepares the complete sibling-preserving intended RRset or exact absence, then requires exactly one equal target RRset or no target RRset respectively. TTL, value, extra-answer, duplicate-RRset, name, type, zone-name, and zone-kind differences fail equality.
- Successful evidence records `verified`, scope, target identity, equal expected/observed SHA-256 hashes, provider-observed serial, and observation time. Mismatch records distinct observed evidence when available; unavailable read-back retains only the pre-mutation expected hash and does not invent an observed hash/time.
- Read-back failure after a provider-reported apply returns `DNS_APPLY_OUTCOME_UNKNOWN`. The workflow item, execution result, provider attempt, and outbox retain the ambiguity, preventing blind replay of a possibly successful mutation.
- Safe client errors identify only the bounded target and never include record values or raw provider response bodies.
- OpenAPI exposes the optional read-back evidence on workflow and DNS apply result models. The workflow-actions UAT v3 contract requires durable verified hashes and a positive observed serial before acceptance.

Evidence:

- `services/manager-api/internal/dns/dns.go`
- `services/manager-api/internal/dns/powerdns.go:149-228`
- `services/manager-api/internal/dns/canonical.go:107-271`
- `services/manager-api/internal/models/workflow.go:182-205`
- `services/manager-api/internal/api/server.go:2455-2630`
- `services/manager-api/openapi/openapi.yaml`
- `scripts/dev/lab-workflow-actions-uat.sh:174-326`

## Verification

The implementation passed:

- focused expected-red/green canonical, PowerDNS, exact-success, mismatch, unavailable, sibling-preservation, and final-value deletion tests;
- the complete Dockerized Manager and Agent suites through `make test`;
- formatting, Manager/Agent vet/lint, strict OpenAPI route parity `186/186`, source/version parity `13/13`, maintained Compose rendering `11/11`, and all 18 API fixtures;
- validator self-tests `122/122`;
- log-redaction, security-hardening, audit-integrity, compliance, identity, and secret scanning;
- the signed all-31-migration service-health lab, including Agent enrollment, leased desired-state application, Manager restart, exact replay, and fail-closed invalid reports.

Exact implementation commit `4767cbeaa75877121778b68175e7344b3b8c5852` passed the supported frontend image and aggregate:

```text
make frontend-quality-image
make frontend-quality-all
```

Run `t0395-4767cbea-88433` applied all 31 migrations, built client and SSR artifacts, linted 181 files with zero errors and 16 warnings, passed artifact/browser-secret scans, and passed 142/142 API/mock browser contracts with zero skipped, flaky, or unexpected results. The opaque BFF session and Keycloak browser-bearer-free contracts remained green. Duration was 357 seconds and cleanup found zero project/runner containers, networks, or volumes with unchanged source.

Frontend evidence identities:

- retained local evidence: `.hexdns-airgap-work/frontend-quality-evidence/t0395-4767cbea-88433.json` (`0600`)
- retained JSON SHA-256: `708a32fd121abd1edacc9dd23597fd36fca200cb6ff48aef012819af2523ca22`
- source fingerprint: `f9c6ff47e6c9cce71f3497ee65f6d34f504b12ee760b7cfb584d55c1559c296a`
- Manager image: `sha256:ee1224157c25d43b5ce59f5156c1ddc3a373d954ecc42d1c09f75102eec6aab9`
- quality image: `sha256:5748a97fce389028fc93f654271e3d772f1d9d836bb5baada740a7d2e072e3cd`
- PostgreSQL image: `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`

Exact implementation commit `4767cbeaa75877121778b68175e7344b3b8c5852` also passed workflow-actions UAT v3 as run `t0378-4767cbea-1784186268-89020`. Fresh PostgreSQL retained one successful PowerDNS workflow execution whose RRset expected and observed hashes were equal and whose observed serial was positive. The distinct requester/approver browser used an opaque BFF cookie with no Manager bearer or local-storage token. Direct queries to disposable PowerDNS returned exactly `10.20.30.60` over UDP and TCP. Source was unchanged and cleanup found zero containers, networks, or volumes.

Workflow UAT evidence identities:

- retained local evidence: `.hexdns-airgap-work/workflow-actions-uat-evidence/t0378-4767cbea-1784186268-89020.json` (`0600`)
- retained JSON SHA-256: `6727387435e404def033aeed0ff07469c5c0a0ce15eef39f6970303d7b488db0`
- source fingerprint: `17ef82e849aa88616e0a540e09a70dd4379f2621e77f3a48d395c697dfb3fb94`

## Explicit limitations

The Manager remains the workflow writer and read-back observer. The synchronous PowerDNS API GET proves only one immediate response from the same provider endpoint. It does not independently query a non-writer observer, required secondaries, dnsdist, Unbound, caches, fleet members, or an external client path.

The verification is applied only to the governed workflow create/update-zone and record upsert/delete path. Direct apply, rollback, ACME DNS-01, and manual Agent operations do not all share it. `PowerDNSProvider.UpdateZone` still has no provider metadata mutation for Manager-only attributes, so this checkpoint must not be cited as proof that owner/default-TTL metadata changed in PowerDNS.

There is no per-zone generation, recovery epoch, or PowerDNS-enforced writer fence. Manager and Agent can still represent competing mutation paths, and the workflow outbox cannot atomically commit with PowerDNS. A mismatch is safely retained as ambiguous, but no automated independent reconciliation or newer-generation repair is implemented.

Production service reload, primary/secondary/resolver quorum, rollback-resistant local state, database/Manager failover, and release qualification remain open. T0398 clean-target ARM64 qualification remains deferred/Blocked. Product, release, and GA remain **NO-GO / UNVERIFIED**.
