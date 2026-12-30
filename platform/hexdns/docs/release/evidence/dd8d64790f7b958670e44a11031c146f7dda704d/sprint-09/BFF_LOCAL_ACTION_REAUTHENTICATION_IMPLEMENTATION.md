# BFF local action reauthentication implementation

## Scope and disposition

`HDNS-B0034` is **Done** at a bounded local-browser action-freshness scope. Commit `01d6a78211c4227e5d44da662a5c4ddad9f49a39` validates the local Manager login actor/user contract, retains only the immutable Manager user ID, normalized username, authentication time, and Manager bearer in encrypted server-side session state, and denies stale non-safe Manager-bound requests before transport. The browser receives `LOCAL_STEP_UP_REQUIRED`, follows only a validated same-origin `/reauthenticate` path, submits a password without a username, and must retry the original action deliberately.

The BFF authenticates the server-held username against Manager, requires the returned actor and user to match the same immutable user ID and normalized username, and replaces only the encrypted server-held Manager token. It never exposes a Manager bearer to the browser or automatically replays the denied mutation. The primary cookie remains opaque, HttpOnly, Secure, SameSite=Strict, and bounded by the existing session lifetime. No database migration, Manager API change, Agent change, certificate change, desired-state change, or DNS serving-state change is required.

This scope does not add action-specific assurance to direct Manager API clients and does not replace Manager RBAC or its password policy. It is not broad independent UAT or production identity acceptance.

## Fail-first development and senior review

- The initial server run passed 92/96, with the four new stale-local-session and password-reauthentication cases failing before correction.
- The initial focused browser-client run passed 7/13, with six new local recovery and deliberate-retry cases failing before correction.
- Final memory-store tests cover stale/future/missing freshness, same-session token rotation, same immutable identity, browser username rejection, wrong credentials, malformed Manager responses, missing legacy identity, store failure, and concurrent session removal.
- PostgreSQL integration proves stale local reauthentication and encrypted token replacement across independent connection pools. Production code writes the existing encrypted session JSON, so no schema migration is needed.
- Senior review found that a wrong-password `401` cleared the browser's CSRF value while retaining the server session, which would break a second password attempt. The corrected BFF returns a fresh CSRF header on the bounded Manager credential error, and the client retains it. Unit and browser cases prove a wrong password followed by the correct password without username or bearer exposure.

## Exact current-source evidence

Exact source commit: `01d6a78211c4227e5d44da662a5c4ddad9f49a39`

Reviewed source fingerprint: `ea0b33be5a1098b8e61109845b8e97e12fe0a465d25d0b3ce029a1f3586f7dd7`

- `make frontend-quality-all` run `t0395-01d6a782-57339` passed all 41 migrations, PostgreSQL BFF integration 16/16, BFF/session/OIDC 101/101, client/error 16/16, CSP/SSR 6/6, client and SSR builds, zero-error lint, scans, and 144/144 browser/API/mock contracts with zero skipped, flaky, or unexpected outcomes. The local browser case proves password-only retry, renewed CSRF, no username, no `Authorization`, no local-storage token, validated return, and no mutation replay. Exact cleanup passed. Retained evidence SHA-256: `49ce5288f3a95dcdabb7dc61db616b66cbd22a30f4045c11bde7e8105258027f`.
- `make test-security` passed log redaction, security hardening, audit integrity, compliance, identity, and high-confidence secret scanning.
- With the documented lab running, unchanged `make test-regression` passed Manager and Agent suites, 18 API fixtures, PowerDNS/Unbound/dnsdist UDP/TCP/refusal, direct provider mutation, governed workflow publication, signed Agent delivery, service health/restart, two-site HA, and scheduler `t0370-01d6a782-1784341563-59237` at 61/61 across all 41 migrations. Retained scheduler evidence SHA-256: `2535a4afcb120d8b9c9c070d27d6da93d0ef2c4a5c803fc9287006f7c77d0558`. Exact scheduler and final lab cleanup passed.

The first regression attempt reached and passed HA but stopped before scheduler assertions because committing the implementation changed the source fingerprint and intentionally invalidated the pre-commit local Manager-image approval. That environment-only result is rejected. The supported `make frontend-quality-image` path rebuilt and approved the exact committed fixtures; the unchanged complete aggregate and regression then passed. No approval control was bypassed.

The bounded UAT evidence is the Dockerized browser/BFF journey plus the independent-pool PostgreSQL rotation proof: a stale local mutation is denied, the password-only page preserves retry after wrong credentials, correct same-user authentication returns to the validated local page, and the user deliberately retries. This is relevant component UAT, not an independently operated production journey.

## Security tradeoff, recovery, and remaining gates

The default local action window is five minutes and cannot exceed 24 hours or the existing absolute session lifetime. The BFF holds the session-store mutation lock while making the bounded Manager login request so competing replicas cannot replace the same token concurrently. Replaced Manager-token revocation is best effort; Manager token expiry remains the failure bound. These behaviors have focused and PostgreSQL coverage but no production load, failover, or soak qualification.

Recovery may increase the local action window only within the already accepted session lifetime, or revert the candidate and require full sign-in. It must never restore browser bearer custody, accept a browser-selected username, weaken CSRF/origin checks or Manager RBAC, automatically replay a mutation, or alter database schema, Agent state, certificate state, desired state, or DNS serving state.

`HDNS-B0008` remains **In Progress**. Action-specific direct-Manager assurance, accepted provider MFA ceremony, production OIDC secret and certificate lifecycle, complete local certificate chain/revocation policy, provider outage/signing-key rotation, external containment-event operations, mixed-version/cross-replica behavior, database failover/load/key rotation, protected proxy/link/HA, broad independent identity UAT, clean-target `HDNS-T0398`, release, production, and GA remain open. Certificate issuance, delivery, renewal, revocation, and CA rollover remain owned by the approved site trust plane, SecureCommKit, or HexShield; HexDNS may publish an authorized DNS-01 proof but does not rotate the application certificate. Product, release, production, and GA remain **NO-GO / UNVERIFIED**.
