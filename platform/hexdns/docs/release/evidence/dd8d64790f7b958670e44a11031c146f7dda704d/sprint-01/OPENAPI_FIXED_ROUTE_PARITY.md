---
title: HexDNS Sprint 01 fixed-route and OpenAPI parity evidence
status: verified-static-and-focused-test
scope: HDNS-B0004 and HDNS-T0359 through HDNS-T0362 at source baseline dd8d64790f7b958670e44a11031c146f7dda704d
owner_role: Technical Writer
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-13
supersedes: []
related_requirements: [BRD-BIZ-007, FRD-API-001, GA-CONTRACT-001, NFR-MAINT-002, TRD-API-001, TRD-ARCH-006]
related_adrs: [ADR-0029]
---

# Sprint 01 fixed-route and OpenAPI parity

## Claims boundary

This record proves fixed HTTP method/path parity and focused current-handler contract coverage for the three pre-existing Manager security routes that were absent from OpenAPI. It does not prove complete response-schema parity across the API, frontend field parity, browser UAT, version consistency, release validation, or production readiness.

## Before-change proof

The focused route-inventory expectation was changed first from the known 176-operation baseline to zero missing/extra routes and 179 operations on both sides. It failed with exactly:

- `GET /api/v1/security/auth-events`
- `POST /api/v1/security/users/{id}/reset-password`
- `POST /api/v1/security/users/{id}/unlock`

No other route or method differed.

## Contract synchronized

| Operation | Authoritative handler boundary | OpenAPI contract |
|---|---|---|
| List authentication/security events | Bearer plus `security:read`; filters selected audit rows to `auth.`, `authn.`, or `security.` actions | No request body/query contract; typed `AuthEventListResponse`; 200/401/403/500 |
| Reset a local user's password | Bearer plus `security:write`; path ID; required idempotency key; strict JSON; active runtime password policy plus a hard 12-UTF-8-byte hashing floor; audited redacted user response | Required `ResetPasswordRequest.newPassword`, unknown properties denied, write-only password, typed `AuthUserResponse`; the byte floor is described rather than mis-modeled as JSON Schema character `minLength`; 200/400/401/403/404/500 |
| Unlock a local user | Bearer plus `security:write`; path ID; required idempotency key; body currently ignored; audited redacted user response | No request body contract; typed `AuthUserResponse`; 200/400/401/403/404/500 |

The additions follow the repository convention: global Bearer security, shared `ID` and `IdempotencyKey` parameters, and no partial introduction of operation IDs or tags.

## Executable evidence

```text
focused route expectation before correction -> FAIL with exactly the three routes above
focused route expectation after correction  -> PASS
strict route checker                         -> code=179 spec=179 known=0 errors=0
allow-known route checker                    -> code=179 spec=179 known=0 errors=0
focused Manager security-route test          -> PASS
full Manager package suite                   -> PASS
default CI project 1783884299_33405          -> PASS; browser UAT SKIP; built-in and independent cleanup PASS
```

The focused Manager test proves missing authentication, insufficient permission, required idempotency, unknown JSON rejection, weak-password rejection, missing-user behavior, successful password update, an exact reduced user-response field set, clearing of failed-login/lock state, auth-event filtering, absence of the new password from returned audit events, and controlled deadline failures for each documented 500 response. Conflict is not an applicable operation state in either supported reset/unlock store implementation; no 409 contract is claimed.

## Security and compatibility

- No handler, route registration, database schema, runtime feature flag, DNS state, certificate, secret, or serving configuration changed.
- Password values are write-only in the contract and absent from response/audit assertions.
- Reset and unlock remain guarded by authoritative server-side `security:write`; auth-event listing remains guarded by `security:read`.
- The change is additive documentation for already registered operations. Reverting it changes no runtime or DNS state, but would restore a known contract defect and must fail route parity.

## Remaining non-passes

- Seven tracked version/display/image-source deviations remain.
- Workflow body/field, frontend actor/permission, response-schema and UI truthfulness gaps remain in later Sprint-01 tasks.
- Browser UAT is unimplemented; strict runtime hardening has 341 findings.
- Product/GA remains **NO-GO / UNVERIFIED**.

`HDNS-B0004` and tasks `HDNS-T0359` through `HDNS-T0362` close the bounded fixed route/method, focused handler-contract, Dev, QA, and regression scope. They explicitly exclude live-PostgreSQL and browser certification. Version-parity documentation row `HDNS-T0394` is the next selected task; seven version deviations remain until that separate loop passes.
