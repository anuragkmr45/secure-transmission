# B0011 Agent Desired-State Inbox Implementation Checkpoint

## Scope and disposition

This record accepts a bounded implementation checkpoint for `HDNS-B0011`, not the complete ADR-0023 delivery design. Implementation commit `da94092` adds a durable Agent-local receipt/result ledger; review-manifest commit `cbf99f2b7c6abd63243ef2da557a0ff3cb5c982e` binds the exact same-daemon aggregate. `HDNS-B0011` remains **In Progress**. Product, release, RC and GA remain **NO-GO / UNVERIFIED**. `HDNS-T0398` remains separately deferred/Blocked pending an initially empty suitable ARM64 target and external egress-denial evidence.

## Expected-red evidence

Tests were added before the implementation for content-bound idempotency, unresolved-delivery ordering, state transitions, terminal result retention, acknowledgement, corrupt/full state, result size, receipt-before-validation, restart resumption, changed-identity rejection, later-delivery blocking and non-sensitive diagnostics. The first `make test-agent` run failed to compile because `DeliveryInbox`, `ReceiveDelivery`, status constants, transition functions and delivery errors did not exist. A focused source-guard test also failed before the service-health harness asserted the inbox outcome. Both failures reproduced missing behavior rather than a Docker or product-runtime failure.

## Implemented behavior

- After desired-state node-scope and configured signature/expiry verification, the Agent removes signature/payload-hash fields from a copy, canonicalizes the remaining envelope and records its SHA-256 content identity.
- A nonce-bearing delivery is saved as `received` through the existing mode-`0600`, file-sync, atomic-rename and directory-sync state path before disk inspection, rendering, validation, staging, service action or DNS probe.
- Delivery identity is permanently bound to the config version and canonical content hash. Exact replay is idempotent; changed reuse fails closed without overwriting the retained entry or applying the replacement.
- A new delivery is refused while any earlier entry is `received` or `applying`. The guard is node-wide, not per-zone sequencing.
- The pre-apply atomic save moves the receipt to `applying` together with the pending-config checkpoint. A terminal apply/no-op/validation outcome is retained as `completed` or `rejected` before Manager reporting.
- Manager acknowledgement time is retained before the one pending outbound result is cleared. A restart resumes a retained `received` delivery, and an acknowledged exact duplicate remains a no-op with its evidence intact.
- State validation fails closed on malformed, duplicate or unknown status entries, more than 1,024 entries, or a terminal result larger than 256 KiB.
- Metrics and diagnostic snapshots expose only aggregate inbox counts/status/pending values. They do not expose delivery IDs, canonical hashes or retained result bodies.

## Verification

- Complete Agent package tests passed repeatedly after the expected-red run.
- Complete Manager and Agent tests, `go vet`, formatting and format-check passed.
- Validator coverage passed 121/121; OpenAPI/API fixtures passed 182/182 and 18/18; secret scan, shell syntax and diff hygiene passed.
- An isolated signed-Agent `lab-service-health-smoke` applied all current Manager migrations, exercised migration 027 upgrade/backfill/append-only protection and Manager result binding/replay/rejection, then verified one Agent inbox entry with the issued delivery ID, SHA-256 content hash, `completed` status, retained result and acknowledgement time. Exact teardown left no project resources.
- Exact reviewed source `cbf99f2b7c6abd63243ef2da557a0ff3cb5c982e` passed `make frontend-quality-image` and `make frontend-quality-all` as run `t0395-cbf99f2b-53601`: all 27 migrations, client/SSR build, lint across 181 files with zero errors and 16 warnings, scans, and 142/142 browser contracts with zero skipped, flaky or unexpected results.
- The browser aggregate explicitly retained the bearer-free BFF and Keycloak secure-session contracts: the browser stores an opaque secure cookie and no OAuth bearer; access/refresh token custody remains server-side.
- The source fingerprint remained `b77df80102cfddc12e1375280cf85531a0dd28c9126798ce25c6de918fde562c`. Manager image was `sha256:589200637d9b39caff9330dd6b7ddec60e0060e555bf0335ac8548d04c036858`, quality image was `sha256:b7a40d0247d0f99907a3c593f5882ab91360951abcfa1d937256644f92118786`, and PostgreSQL was `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777` on `linux/arm64`.
- Retained mode-`0600` evidence `.hexdns-airgap-work/frontend-quality-evidence/t0395-cbf99f2b-53601.json` has SHA-256 `6ef4d50e781c528b00d043942424347a923465aa9983269425783999adfe39ed`. Independent cleanup verification found zero project containers, volumes or networks.

## Security and recovery boundary

- Receipt follows the current scope/signature/expiry check. Invalid-signature, wrong-scope or expired input is rejected before inbox insertion, so this checkpoint does not implement the target requirement to retain every rejected envelope as durable evidence.
- Desired-state signing, expiry and mTLS remain optional in the default profile. This checkpoint does not make the production trust profile mandatory.
- The local file contains the node credential and retained operational result detail. Permission and atomicity controls apply, but encryption at rest does not.
- Capacity/result limits fail closed. No retention expiry, pruning command, dead-letter/repair state, operator reconciliation action or alert acceptance exists; a full/corrupt inbox blocks later work.
- Legacy nonce-less reconciliation and manual render/apply/rollback commands remain outside the inbox protocol.
- A crash after durable receipt can resume. A crash during apply still relies on existing active/LKG/pending disk-state recovery. This checkpoint does not independently read PowerDNS or query a DNS client before declaring convergence.

## Remaining work

- asynchronous leased Manager-to-Agent delivery with bounded retry and poison/dead-letter disposition;
- monotonic per-zone generation/high-water state, zone/recovery epochs, writer fence and stale/downgrade rejection;
- expected-before/desired hash enforcement and per-zone rather than node-wide ordering;
- inbox retention, prune, repair and operator/alert workflows;
- mandatory mTLS/signature/expiry profile and legacy identity-free cutover;
- independent PowerDNS plus authoritative/client DNS observation, drift classification and newer verified generation recovery; and
- common governed delivery across workflow, direct apply, ACME DNS-01, manual Agent operations and rollback.

## Repository evidence

- `services/agent/internal/state/inbox.go:9-224`
- `services/agent/internal/state/state.go:19-96`
- `services/agent/internal/state/state_test.go:112-196`
- `services/agent/cmd/hexdns-agent/main.go:350-412`
- `services/agent/cmd/hexdns-agent/main.go:560-578`
- `services/agent/cmd/hexdns-agent/main.go:741-807`
- `services/agent/cmd/hexdns-agent/main_test.go:369-542`
- `services/agent/internal/diagnostics/diagnostics.go:37-99`
- `services/agent/internal/diagnostics/diagnostics_test.go:17-58`
- `scripts/dev/lab-service-health-smoke.sh:285-335`
- `scripts/quality/tests/test_validators.py:4110-4125`

Classification: `PARTIAL`, `VERIFIED_CODE`, `VERIFIED_TEST`, `VERIFIED_LAB`, `VERIFIED_SAME_DAEMON_AGGREGATE`, `UNVERIFIED_MONOTONIC_FENCING`, `UNVERIFIED_DNS_OBSERVATION`, `PRODUCTION_GAP`.
