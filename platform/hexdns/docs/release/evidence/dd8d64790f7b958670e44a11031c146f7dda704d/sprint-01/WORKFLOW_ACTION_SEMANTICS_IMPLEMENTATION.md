---
title: HexDNS Sprint 01 workflow action-semantics implementation
status: bounded-dev-regression-accepted
scope: HDNS-B0002 and HDNS-T0375 at source baseline dd8d64790f7b958670e44a11031c146f7dda704d
owner_role: Tech Lead
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-14
supersedes: []
related_requirements: [BRD-STK-003, GA-CONTRACT-001, NFR-OPS-001, PRD-FUNC-010, PRD-FUNC-011, PRD-UX-002, PRD-UX-006]
related_adrs: [ADR-0028]
---

# Sprint 01 workflow action-semantics implementation

## Accepted change

The request-detail approval dialog now describes approval only, confirms with `Approve request`, and reports `Approval recorded`. That outcome is accurate whether or not the decision satisfies quorum. The rejection dialog states that rejection closes the request without applying the change and is recorded in the audit log; it no longer claims that HexDNS notified the requester.

The handlers remain intentionally narrow. Approval sends exactly `{ "note": "UI approval" }` to `/api/v1/change-requests/{id}/approve`; rejection sends exactly `{ "note": "UI rejection" }` to `/api/v1/change-requests/{id}/reject`. The maintained browser contract observes approve, reject, schedule, execute and run-due routes and requires the request-detail journey to emit only the selected approve or reject call. No scheduling, execution, provider, desired-state or DNS-serving code changed.

Evidence:

- `hexdns-console/src/routes/_app.requests.$id.tsx:177-215`
- `hexdns-console/e2e/specs/workflow-decision-contract.spec.ts:25-187`
- route SHA-256 `d0b6e67a72e9d39c2edaebca72af64ecf426f986bfc622b7c647ee977e937c2d`
- test SHA-256 `fc02f7579cf51464f359ba7b50548e6245346cd5a5162b31789f7ccde53bd09c`

Classification: `VERIFIED_CODE`, `VERIFIED_TEST`.

## Test-first and rejected candidates

The expected-red quality image `sha256:b0c4cfa9ea1d5efa5f5fc3d7f5345ef6019e0fdf797cadb76da72f558c399431`, fingerprint `b00c12976bc4908fd3929c9ce0b944d0687a285f9e63eba01ff72823abdd781b`, baked the new assertions while production still said `Approve and execute`, `Approve & execute`, queued execution, and requester notification. Project `hexdns_frontend_4bac9408_t0395-4bac9408-24484` failed at those exact request-detail assertions. The run was deliberately process-group terminated after deterministic failures to avoid repeated expected timeouts, so exit 143 is recorded as interrupted expected-red, not a completed aggregate and never as pass evidence. Independent cleanup found zero project containers, volumes or networks.

Project `hexdns_frontend_4bac9408_t0395-4bac9408-25898` was rejected after four Prettier failures and a fail-closed artifact scan. Project `hexdns_frontend_4bac9408_t0395-4bac9408-26592` passed 40/40 against superseded bytes, but independent code review rejected its `Request approved` outcome because the Manager may retain `pending_approval` until quorum. That candidate is not closure evidence. The final source and test use `Approval recorded`.

Classification: `VERIFIED_TEST`.

## Final Docker evidence

The exact command `make frontend-quality-all` passed for run `t0395-4bac9408-32304` and Compose project `hexdns_frontend_4bac9408_t0395-4bac9408-32304`:

| Check | Result |
|---|---|
| Source fingerprint | `33b25176dac7e12192a429d3f8cea261261b870a8c0787832f8be4b021bffb00` |
| Build context | `716c6f0df8a74a5dd3977384e077484ddee1ad9f6369c0d0dee9823e0af10855` |
| Quality image | `sha256:d971e683eafb5210bb1b4a4e6bae79bd4a5a06ea6c99a68ffe45dd138a87ccf3` |
| Manager image | `sha256:7be3e4afd6dc9551a7743a65d3c490ad5591d4b3ccab28b20259115ddac3f714` |
| PostgreSQL image | `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777` |
| Build/lint | pass; 75 JavaScript files built; 156 linted with 0 errors and 21 retained warnings |
| Browser contract | 40 discovered, 40 executed, 40 passed; 0 skipped, flaky or unexpected |
| Artifact and browser scans | pass on staged and retained evidence |
| Source/cleanup | unchanged source; 0 project/runner containers, volumes and networks |

Sanitized retained evidence is `.hexdns-airgap-work/frontend-quality-evidence/t0395-4bac9408-32304.json`, mode `0600`, SHA-256 `1c8f3be1bab6c9749798d4dae613f7a5702c8ac858369a0205d1b09ecb7c9abb`. A separate invocation of `scripts/ci/verify-project-cleanup.sh hexdns_frontend_4bac9408_t0395-4bac9408-32304` confirmed zero labeled resources after the aggregate.

Classification: `VERIFIED_RUNTIME`, `VERIFIED_TEST`.

## Security, recovery and acceptance boundary

The UI role gate remains a convenience check, not authoritative authorization. Manager authentication, `approvals:approve` RBAC, requester separation, principal-bound decision idempotency, atomic audit writes and the separate `dns:apply` execution guard were not weakened. Independent security review passed the bounded source and tests, `make test-manager`, `make secret-scan`, sanitized failure behavior and diff hygiene.

This copy/test correction mutates no schema, database row, certificate, provider, desired state, Agent state or DNS-serving generation. Reverting the executable copy would restore B0002 and fail the maintained browser contract; DNS recovery is therefore not applicable.

Independent code and QA reviews accepted the final bytes at bounded Dev/regression scope. The browser test intercepts Manager routes and is not a real-role Product Manager UAT or provider-publication test. HDNS-T0366 and HDNS-T0378 remain open for a distinct real-API role journey. Scheduling field/window/state and execute-dialog/body claims remain HDNS-T0369 and related tasks. B0024 loading/API-error/not-found differentiation, T0444 browser-session hardening, T0446 retained response replay, production and GA remain open.

Product, release and GA remain **NO-GO / UNVERIFIED**.
