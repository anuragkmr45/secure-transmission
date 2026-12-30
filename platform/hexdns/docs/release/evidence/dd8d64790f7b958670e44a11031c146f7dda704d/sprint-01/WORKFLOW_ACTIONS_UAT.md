---
title: HexDNS truthful workflow actions and decision-body real-role UAT evidence
status: bounded-current-source-uat-accepted-with-superseding-authoritative-observation
scope: HDNS-T0366 and HDNS-T0378; original role UAT at 71da35b2d2f805dadfb4f6b27af542e163c84994 and superseding direct-authoritative observation at bf0555386460d362113aa3b58a0477cb27e2a370
owner_role: Product Manager
last_reviewed_sha: bf0555386460d362113aa3b58a0477cb27e2a370
last_reviewed_date: 2026-07-15
supersedes: []
related_requirements: [BRD-STK-003, FRD-WF-005, GA-CONTRACT-001, NFR-MAINT-002, NFR-OPS-001, PRD-FUNC-010, PRD-FUNC-011, PRD-UX-002, PRD-UX-006, TRD-API-004]
related_adrs: [ADR-0028, ADR-0029]
---

# Truthful workflow actions and decision-body real-role UAT

## Acceptance and role boundary

HDNS-T0366 and HDNS-T0378 are accepted at bounded real-API UAT scope. A distinct DNS Admin API-token principal created and submitted two change requests. A different browser-authenticated Platform Admin user approved one request, scheduled and unscheduled it, explicitly executed it, and rejected the second request. The browser used the same-origin BFF session and sent no Manager bearer token.

`Product Manager` is the tracker owner role, not a HexDNS runtime RBAC role. The runtime roles were authoritative Manager roles. The requester token and administrator credentials existed only in temporary mode-`0600` files. The harness verified persisted requester/decision principal separation and removed the files before retaining evidence.

The original result proves truthful action separation, exact note-only decision requests, durable control-plane state, one PowerDNS provider execution result, and one unapplied rejected item. A later exact-source rerun independently observed the applied A value directly from PowerDNS over both UDP and TCP. Neither run proves dnsdist/Unbound routing, cache propagation, external reachability, production scheduling, Agent-only writer cutover, release, RC or GA.

## Accepted journey

Command: `make lab-workflow-actions-uat`

Fixed source: `71da35b2d2f805dadfb4f6b27af542e163c84994`

Run: `t0378-71da35b2-1784135890-56659`

1. The harness starts a fresh Manager/PostgreSQL/PowerDNS project with low-risk auto-approval disabled, scheduling enabled and the automatic worker disabled.
2. It bootstraps the browser administrator, then provisions a separate requester user and scoped API token. The Playwright worker creates a Manager zone and uses guarded direct apply only to create the corresponding disposable PowerDNS zone.
3. The requester creates and submits two low-risk record requests. Both enter `pending_approval`; neither contains an execution result.
4. The browser opens the first request. The approval dialog says approval does not schedule or execute, omits the forbidden `Approve & execute` label, and sends exactly `{ "note": "UI approval" }` to `/approve` with a unique idempotency key.
5. Manager persists `approved`. The test observes no execution result and no schedule or execute browser call.
6. The browser schedules the request for a future time. Manager persists `scheduled`, while execution remains absent. The browser then unschedules it, observes `approved`, and the dialog states that unscheduling does not execute or publish DNS.
7. The browser separately chooses `Execute now`, acknowledges the `EXECUTE` phrase, and observes `succeeded`. Manager reports `provider: powerdns` with one applied item while the console still states that Manager success does not prove publication.
8. The browser opens the second request and rejects it with exactly `{ "note": "UI rejection" }`. Manager persists `rejected`; its item remains unapplied and no execution result exists.
9. The browser mutation sequence is exactly `approve`, `schedule`, `unschedule`, `execute`, `reject`. Every request has a distinct idempotency key and no `Authorization` header. Browser `localStorage` has no token-like material.
10. The BFF development session cookie is `HttpOnly`, `SameSite=Strict` and bounded to a maximum 15-minute absolute lifetime. The HTTP-only lab cannot set `Secure`; the separate production BFF contracts require the `__Host-` and `Secure` attributes under HTTPS.
11. The harness verifies two terminal requests, two decisions, two durable decision keys, one successful PowerDNS execution, one applied item, one rejected unapplied item, six expected audit actions, a clean Manager-log secret scan and zero project resources.

The browser test passed 1/1 in 8.2 seconds and the complete isolated harness took 51 seconds.

## Decision QA and regression

The same fixed source reran `make lab-workflow-decision-qa` as project `hexdns_t0364_71da35b2_1784136521_58016`. It passed:

- four positive optional-body and note-persistence cases;
- 26 strict-input, authentication, authorization and requester-separation negatives;
- three conflict responses across five conflict-sequence steps;
- two pre-commit timeout/cancellation cases;
- 12 denied audit events;
- all 23 Manager migrations; and
- matching durable decision, decision-key, audit and workflow-ledger counts of `6|6|6|6`.

The run scanned Manager logs for generated credentials and bearer values, preserved source fingerprint `51232e996c9462d96604ae0ee977f3855d9fb0c44888fbebdbfb1b52dbff519c`, and removed all project resources.

The complete 120-test repository validator suite passed. The exact Docker frontend aggregate built client and SSR output, linted 181 files with zero errors and 16 warnings, prepared pinned Bun 1.3.5/Playwright 1.60.0/Chromium 148, scanned artifacts and browser output, and passed 142/142 maintained API/mock contracts with zero skipped, flaky or unexpected results. The phase-selected real-role UAT remains a separate test and is not hidden inside that aggregate.

## Expected-red findings incorporated

- The first real-browser candidate used a broad `/approve.*execute/` negative assertion. It correctly matched the truthful sentence explaining that approval does not execute. The final assertion rejects only the misleading exact label `Approve & execute` while positively requiring the truthful sentence.
- The first full validator attempt rejected the newly committed frontend spec because its bytes were not yet pinned in the reviewed-input manifest. The manifest was updated before any quality-image acceptance, and all 120 tests then passed.
- A sandboxed Docker attempt was denied access to the host socket. The authorized host-Docker run is the retained runtime evidence; both the expected-red and accepted Compose projects were independently verified clean.

These findings changed test and evidence orchestration only. They did not weaken product assertions or alter Manager, database, provider or serving-state code.

## Security, recovery and publication boundary

- Browser JavaScript never receives the requester API token, Manager session token, Keycloak access token or Keycloak refresh token. Browser workflow POSTs use the opaque BFF cookie and carry no bearer header.
- The accepted HTTP lab cookie is deliberately named `hexdns_dev_session` and is not `Secure`. Production HTTPS uses the separately tested `__Host-hexdns_session` cookie with `HttpOnly`, `Secure`, `SameSite=Strict`, bounded absolute/idle expiry and server-side token custody.
- Manager RBAC, distinct-principal approval/rejection, idempotency, strict body decoding, workflow state transitions and audit persistence remain authoritative. UI visibility is not treated as authorization.
- The current-source decision QA proves malformed, oversize, unauthenticated, forbidden, self-decision, conflict and timeout cases do not create unauthorized success state.
- Recovery is exact-project teardown because all accepted mutations target new disposable databases and a unique Compose project. No production generation is reverted.
- In the original run, PowerDNS `applied` was provider-operation evidence only and retained evidence correctly set `dnsClientAnswerClaim` to `false`.

## Superseding direct-authoritative observation

Exact committed source `bf0555386460d362113aa3b58a0477cb27e2a370` reran the same bounded distinct-role journey as `t0378-bf055538-1784176533-43861`. After asserting the exact applied record in fresh Manager PostgreSQL, the harness queried the disposable PowerDNS endpoint at `127.0.0.1:5300` with `dig` over UDP and TCP. Both queries for `api-approved.workflow-actions-1784176573704-z114i2.dev.internal. A` returned exactly `10.20.30.60`.

The v2 retained evidence sets `dnsClientAnswerClaim` to `true` only for this direct-authoritative boundary. It explicitly leaves dnsdist, Unbound, recursive caches, fleet convergence and external client reachability unverified. See `WORKFLOW_AUTHORITATIVE_DNS_OBSERVATION.md` for the expected-red record, rejected candidates, classifications and exact hashes.

## Retained evidence

| Evidence | Accepted value |
|---|---|
| Workflow UAT JSON | `.hexdns-airgap-work/workflow-actions-uat-evidence/t0378-71da35b2-1784135890-56659.json` |
| Workflow UAT JSON mode / SHA-256 | `0600` / `647608a21af49459fab2ebe57abf25462fd2c16b009ebe440b7e26ad1731f503` |
| Workflow UAT source fingerprint | `432efa76834ca30fe1969b0fb593f3feea5dad7e75703f1aae6185dd7f952725` |
| Decision QA JSON | `.hexdns-airgap-work/workflow-decision-qa-evidence/t0364-71da35b2-1784136521-58016.json` |
| Decision QA JSON mode / SHA-256 | `0600` / `b5fdf5e8804ffae3a7b40d562844e0b3d0528989cea11de233ec9857b6921206` |
| Frontend aggregate JSON | `.hexdns-airgap-work/frontend-quality-evidence/t0395-71da35b2-57312.json` |
| Frontend aggregate JSON mode / SHA-256 | `0600` / `4b7b0d9715c60da496e33947316d7a67897396d91d0b334a2e186239725393b7` |
| Frontend source fingerprint / context | `51232e996c9462d96604ae0ee977f3855d9fb0c44888fbebdbfb1b52dbff519c` / `84b7edb800794b0e0b80a02a1bcd1e33e9787e3b79ae4cbf99a1dcdc2a07a301` |
| Quality / Manager / PostgreSQL images | `sha256:2954d420650a7c29a99eaa27e5bed26a69187e1cd9f989ab7a77fbeb40d259d3` / `sha256:bf02e703cab6d4a249c4e98884cec75ff8b525df2a87fe2aec59f2b33100f701` / `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777` |
| Cleanup | zero containers, volumes and networks for every retained project |
| Superseding workflow/DNS JSON | `.hexdns-airgap-work/workflow-actions-uat-evidence/t0378-bf055538-1784176533-43861.json` |
| Superseding JSON mode / SHA-256 | `0600` / `b7d9ef3d6cff39ded2b5f9f03f88c04d0eaade6716ce6cd384eee52ac7f290c2` |
| Superseding observation | direct PowerDNS UDP and TCP answer `10.20.30.60` |
| Current frontend aggregate | `t0395-bf055538-44459`; 142/142; JSON SHA-256 `dd12bfea0c45fec20f706cb8078ceea2968352951b8f67f0fd2e969fd0d9c4f1` |

## Evidence

- `scripts/dev/lab-workflow-actions-uat.sh`: isolated distinct-role runner, protected credentials, database assertions, secret scan, exact cleanup and retained evidence
- `hexdns-console/e2e/specs/workflow-actions-uat.spec.ts`: real browser/API action sequence, exact decision bodies, intermediate-state and BFF-session assertions
- `scripts/dev/lab-workflow-decision-qa.sh`: current-source strict-body, authorization, idempotency, conflict, timeout, audit and log-redaction QA
- `hexdns-console/e2e/specs/workflow-decision-contract.spec.ts`: maintained decision UI/API/error regression
- `hexdns-console/e2e/specs/workflow-schedule-contract.spec.ts`: maintained schedule/unschedule/execute state and failure regression
- `hexdns-console/server/bff-session.mjs`: opaque cookie lifetime, production security attributes and server-side bearer custody
- `services/manager-api/internal/api/server.go`: authoritative decision, schedule and execute handlers
- `services/manager-api/internal/store/workflow_postgres.go`: durable decisions, state transitions and workflow audit ledger
- `scripts/quality/tests/test_validators.py`: source-level UAT wiring, credential, evidence and cleanup invariant

Classification: `VERIFIED_CODE`, `VERIFIED_CONFIGURATION`, `VERIFIED_SCHEMA`, `VERIFIED_TEST`, `VERIFIED_RUNTIME`, `BOUNDED_UAT`.
