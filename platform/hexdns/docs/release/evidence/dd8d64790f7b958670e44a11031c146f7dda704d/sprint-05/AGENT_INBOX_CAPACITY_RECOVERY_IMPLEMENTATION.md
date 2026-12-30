# B0011 Agent Inbox Capacity-Recovery Checkpoint

## Scope and disposition

Implementation commit `0c7a428` adds bounded automatic capacity recovery to the Agent delivery inbox. When the 1,024-entry limit is reached, the Agent may remove up to 256 terminal entries whose Manager acknowledgement is already durably retained, compact the ledger toward the 768-entry target, retain a cumulative count plus chained SHA-256 summary and timestamp, and then persist the new receipt. This closes permanent capacity exhaustion caused solely by acknowledged terminal history. It does not repair corrupt or rollbacked state, unresolved work, unacknowledged results, ambiguous activation, a Manager dead letter, or serving-state drift. `HDNS-B0011` remains **In Progress**. Product, release, RC and GA remain **NO-GO / UNVERIFIED**. `HDNS-T0398` remains separately deferred/Blocked.

## Expected-red evidence

- Tests were changed first to require persisted prune-summary fields, a compaction target, capacity recovery, fail-closed preservation of unacknowledged and claim-bearing evidence, diagnostics, and persistence through `retainDesiredDelivery`.
- The first `make test-agent` run failed to compile only because `DeliveryInboxPrunedEntries`, `DeliveryInboxPrunedDigest`, `DeliveryInboxLastPrunedAt`, and `DeliveryInboxCompactionTarget` did not exist.
- After implementation, the focused tests also exercise two compaction cycles, digest chaining, generation high-water preservation, stale replay rejection, malformed-summary rejection and exact refusal to mutate an inbox that cannot be safely compacted.

## Implemented contract

- Normal retention remains capped at 1,024 entries. Compaction runs only when accepting another verified delivery would otherwise hit that capacity.
- Eligible entries must be `completed` or `rejected` and have a non-empty Manager acknowledgement time. `received`, `applying`, terminal-but-unacknowledged, malformed and claim-bearing acknowledged evidence is never selected.
- The oldest eligible entries are selected in retained insertion order, up to 256 entries per compaction attempt, moving the inbox toward the 768-entry target. If there are no eligible entries to admit a new receipt, the operation changes nothing and returns `ErrDeliveryInboxFull`.
- Before any compaction, full inbox validation fails closed on corrupt identities, transitions, results, high-water state or prune summaries. Acknowledged result JSON must be an object and must not retain `deliveryClaimToken`.
- Successful compaction keeps `HighestSeenGeneration`, appends the new receipt, increments the cumulative pruned count, records an RFC3339 timestamp, and chains the previous digest plus canonical removed entries under a domain-separated SHA-256 hash.
- `hexdns_agent_delivery_inbox_pruned_entries` and the redacted diagnostic snapshot expose the cumulative count, last-pruned time and digest. The digest is an integrity summary for diagnostics, not an authenticated audit chain or rollback defense.

## Verification performed

- Complete Agent tests passed after the expected-red run. Complete Manager tests, Agent/Manager `go vet`, formatting, strict 186/186 OpenAPI parity, 13/13 version checks, 11/11 Compose renders, 18/18 API fixtures, log-redaction, security-hardening, audit-integrity, compliance, identity and secret gates passed.
- A fresh scoped service-health lab applied all 30 migrations, verified the migration-027 upgrade/backfill and append-only guards, enrolled an Agent, pinned desired-state signing trust, applied a signed leased delivery, retained exact replay, and rejected unissued and mismatched reports. Scoped teardown and an independent cleanup check found zero project containers, volumes or networks.
- Exact reviewed source `60d16a753ab275616f793cdda22030fed3bae2e3` passed `make frontend-quality-image` and `make frontend-quality-all` as run `t0395-60d16a75-86454`. Fresh PostgreSQL applied all 30 migrations; client and SSR builds passed; lint covered 181 files with zero errors and 16 warnings; artifact/browser-secret scans passed; and 142/142 API/mock browser contracts passed with zero skipped, flaky or unexpected results.
- The exact browser aggregate retained the required BFF boundary: the browser held only the opaque session cookie, OIDC presented Keycloak, and browser requests/storage remained bearer-free. Keycloak access and refresh token custody stayed server-side in the BFF candidate.
- Source fingerprint was `b361a964b3221a36490ea2de28bfd4a1beba07dade72de9ba68b47ab4cea0ba2`. Manager image was `sha256:87367f0d4832ccfbccce36164bd15d1e61be1bab4c2d48f7ad9cf1ae1a2cb38b`; quality image was `sha256:f2cc143a496c73491d834875654d63a383c14b6a32089a39a48861471280891b`; PostgreSQL was the approved `linux/arm64` image `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`.
- Retained mode-`0600` JSON `.hexdns-airgap-work/frontend-quality-evidence/t0395-60d16a75-86454.json` has SHA-256 `2dcc33ca1be053961d60895d2abf16a21b7045bd71a129093c3f38bc399ac4bf`; duration was 351 seconds. Built-in cleanup reported zero project and runner resources.

## Security and recovery boundary

- Compaction deliberately discards detailed local copies only after Manager acknowledgement. The Manager's append-only issuance, apply-result, task, disposition and audit records remain the control-plane evidence, but this test does not prove backup or restore of those records.
- The chained digest detects some accidental local-history changes when compared across observations; it is stored in the same mode-`0600` state file and is neither keyed nor independently anchored. A privileged rollback can restore the inbox, high-water and digest together.
- There is no command that repairs a corrupt summary, malformed entry, unresolved receipt, unacknowledged result, uncertain active/LKG state, or Manager/Agent disagreement. Those states continue to block rather than silently discard evidence.
- Capacity recovery is node-wide. It does not introduce per-zone generation, epoch, writer fencing, PowerDNS enforcement, independent DNS observation or newer-generation forward recovery.
- Pending acknowledgement still requires the raw claim token locally. Direct apply, workflow provider mutation, ACME DNS-01, manual Agent commands and rollback remain outside one common Agent-only fenced path.

## Repository evidence

- `services/agent/internal/state/state.go:19-38`
- `services/agent/internal/state/inbox.go:54-116`
- `services/agent/internal/state/inbox.go:119-180`
- `services/agent/internal/state/inbox.go:183-245`
- `services/agent/internal/state/state_test.go:188-289`
- `services/agent/cmd/hexdns-agent/main_test.go:449-495`
- `services/agent/internal/diagnostics/diagnostics.go:37-56`
- `services/agent/internal/diagnostics/diagnostics.go:65-95`
- `scripts/dev/lab-service-health-smoke.sh`

Classification: `PARTIAL`, `VERIFIED_CODE`, `VERIFIED_TEST`, `VERIFIED_LAB`, `VERIFIED_ACKNOWLEDGED_INBOX_CAPACITY_RECOVERY`, `VERIFIED_BROWSER_REGRESSION`, `UNVERIFIED_CORRUPT_STATE_REPAIR`, `UNVERIFIED_ROLLBACK_RESISTANCE`, `UNVERIFIED_PER_ZONE_FENCING`, `UNVERIFIED_DNS_OBSERVATION`, `PRODUCTION_GAP`.
