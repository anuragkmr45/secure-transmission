# BFF OIDC action-specific step-up implementation

## Scope and disposition

`HDNS-B0033` is **Done** at a bounded browser-OIDC action-freshness scope. Commits `b1574a9` through `ed86e2152c5923ec1409cf68ab07d07668a70fb3` deny every stale non-safe Manager-bound browser request before transport, return a bounded `OIDC_STEP_UP_REQUIRED` response, start a same-origin one-time OIDC reauthentication transaction with `prompt=login`, require the same issuer, subject, browser session and transaction at callback, replace only encrypted server-side tokens, and require the operator to retry the mutation deliberately. Safe reads remain available and the denied mutation is never forwarded or automatically replayed.

The primary `__Host-hexdns_session` cookie remains HttpOnly, Secure, SameSite=Strict and short-lived. Because a standards-compliant cross-site provider callback does not send that Strict cookie, the callback locates the encrypted session only through a separately bound, one-time, HttpOnly/Secure/SameSite=Lax transaction. If a session cookie is present but malformed or does not match the bound session, the callback fails before token exchange. Absolute, cross-origin and malformed return paths are rejected.

This does not implement a HexDNS authenticator or MFA challenge. Keycloak owns the authentication ceremony and the site must prove that the configured ACR/AMR policy maps to the accepted ceremony. The action gate applies to OIDC browser sessions crossing the BFF; local-auth browser writes and direct Manager API callers retain their existing authentication and RBAC boundaries without this action-specific reauthentication path.

## Fail-first development and review

- The initial five focused cases passed **0/5** against the prior implementation: stale writes reached Manager and no same-session/same-subject step-up transaction existed.
- A strict-cookie callback regression passed **0/1** before correction: the callback returned `400` because it incorrectly required the SameSite=Strict session cookie on the cross-site return. The transaction-bound lookup corrected that behavior.
- Senior review added a malformed-present-session case. It initially passed **0/1** because the transaction alone allowed a callback despite a contradictory browser cookie; the corrected path fails before token exchange.
- Browser and live-provider review added same-origin navigation, password-only Keycloak reauthentication, and bounded failure diagnostics without weakening cookie, token, or replay assertions.
- Live run `b0008-live-oidc-3a260890-22186` completed step-up and the deliberate mutation retry, but the next refresh returned `401`. Revoking the replaced refresh token had invalidated the active Keycloak grant. RFC 7009 permits revocation to cascade to related tokens or the underlying authorization grant.
- A new provider-grant regression then passed **91/92**, with only the old mid-session revocation behavior failing. Commit `ed86e21` removes that revocation during successful in-place step-up. The replaced values remain encrypted and server-only until provider expiry; normal logout still revokes the active provider grant. Final BFF/session/OIDC coverage is **92/92**.
- A first schema-v7 live run completed the journey but was rejected by the host verifier because it still required schema v6. The verifier was corrected to require every new step-up evidence field; the successful final run below is authoritative.

## Exact current-source evidence

Exact source commit: `ed86e2152c5923ec1409cf68ab07d07668a70fb3`

Reviewed source fingerprint: `0a476e594da72cb601cb0663936ed5a9443e6b677678deef79d2ae928e8ba218`

- `make frontend-quality-all` run `t0395-ed86e215-25252` passed all 41 migrations, PostgreSQL BFF integration 15/15, BFF/OIDC 92/92, client/error 9/9, CSP/SSR 6/6, client and SSR builds, lint over 192 files with zero errors and 16 warnings, scans, and 143/143 browser/API/mock contracts with zero skipped, flaky, or unexpected outcomes. Exact source and cleanup checks passed. Retained evidence SHA-256: `02437e3b4160a8aefe2e26a72b8960767cb254b08f767ccc44f62a58c2579c5c`.
- `make live-oidc-smoke` run `b0008-live-oidc-ed86e215-25941` passed the schema-v7 stale-mutation denial, no-forwarding proof, same-origin navigation, password-only Keycloak reauthentication without a username prompt, same-identity callback, deliberate retry, replacement-token refresh, Manager authorization over mTLS, logout-only provider revocation, retained-refresh rejection after logout, one encrypted session row before logout and zero afterward, zero browser bearer headers, zero localStorage/sessionStorage tokens, and exact cleanup. Retained evidence SHA-256: `8c11f93b503698a06f6e5e2f26d338762a7a7031b1aa8d14b584c49563731dfa`.
- `make test-security` passed log redaction, security hardening, audit integrity, compliance, identity, and high-confidence secret scanning.
- With the documented lab running, unchanged `make test-regression` passed Manager and Agent suites, API fixtures, DNS, workflow, secure-Agent, service-health/restart, HA, and scheduler run `t0370-ed86e215-1784335357-30000` at 61/61 across all 41 migrations. Retained scheduler evidence SHA-256: `4f97ed9d02a2204bad0fc7f9fbb39f4116110fa207ec36766801e776b26b035a`. Exact scheduler and final lab cleanup passed.

The bounded UAT journey is the final live stale-write denial, provider reauthentication as the same identity, return to the same-origin page, deliberate retry, refresh and logout sequence. Broad product UAT remains unfinished. Same-daemon execution, mutable DNS lab tags, AMD64-emulated Unbound, and network-capable fixture acquisition are development/QA evidence rather than clean-target offline or production qualification.

## Security tradeoff, recovery and remaining gates

Successful in-place step-up does not revoke the credentials it replaces because provider revocation can terminate the active authorization grant and break the newly issued replacement refresh token. Both old and new values remain inaccessible to browser JavaScript and encrypted in server custody; the active grant is revoked at logout. A provider that requires stronger old-token invalidation must supply and qualify token-family semantics that preserve the replacement grant.

Recovery may increase the action-freshness interval only within the already accepted session-assurance age, or roll back the candidate while keeping release **NO-GO**. It must never restore browser bearer storage, disable signature/assurance checks, weaken Manager RBAC, auto-replay a mutation, or alter database schema, Agent state, certificate state, desired state, or DNS serving state.

`HDNS-B0008` remains **In Progress**. Local-auth action reauthentication, action-specific direct-Manager assurance, accepted provider MFA ceremony, production client-secret and certificate lifecycle, complete local certificate chain/revocation policy, provider outage/signing-key rotation, subject linking/recovery, external event operations, mixed-version/cross-replica behavior, database failover/load/key rotation, protected proxy/link/HA, broad independent UAT, clean-target `HDNS-T0398`, release, production, and GA remain open. Certificate issuance, delivery, renewal, revocation and CA rollover remain owned by the approved site trust plane, SecureCommKit, or HexShield; HexDNS may publish an authorized DNS-01 proof but does not rotate the application certificate. Product, release, production, and GA remain **NO-GO / UNVERIFIED**.
