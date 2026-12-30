# Manager direct action reauthentication implementation

## Scope and disposition

`HDNS-B0035` is **Done** at a bounded direct-Manager human-action freshness scope. Commit `e9b77fdb4fbe8f668cda55c7fe7a6925a3073fc9` preserves immutable local-session creation time and verified OIDC `auth_time` only in internal authentication context, then applies a five-minute default action window after authentication and RBAC. Non-safe requests made with stale, missing, invalid, or disallowed-future human authentication fail before handler execution with non-cacheable `428 ACTION_REAUTHENTICATION_REQUIRED` and one redacted denial audit.

Safe `GET`, `HEAD`, and `OPTIONS` requests remain available while the credential is otherwise valid. Logout remains available so a stale operator can recover. Password change is a human mutation and therefore requires fresh authentication. A new full local login or freshly authenticated OIDC token permits only a deliberate retry; Manager never replays the denied request and never trusts a client freshness header or body field.

Scoped API tokens remain distinguishable machine principals on their existing scope-and-RBAC path. They are not treated as fresh human sessions and cannot use the human password-change route. Broader production policy for high-risk API-token mutations remains separate.

## Implementation and review

- `services/manager-api/internal/auth/auth.go` carries credential method, local/OIDC/API-token classification, and verified authentication time internally.
- `services/manager-api/internal/store/postgres.go` loads the existing immutable `auth_sessions.created_at`; no schema migration was required.
- `services/manager-api/internal/identity/oidc.go` retains only the signed, validated OIDC `auth_time` needed by the Manager boundary.
- `services/manager-api/internal/api/security.go` enforces the action window after RBAC, preserves authentication/authorization error precedence, writes the bounded denial response and redacted audit, and protects password change while preserving logout.
- `services/manager-api/internal/config/config.go`, `cmd/hexdns-manager/main.go`, on-prem Compose, and `.env.example` add `HEXDNS_ACTION_AUTH_MAX_AGE_SECONDS` with a 300-second default and fail-closed 1-to-86,400-second bounds.
- Senior review found that password change used the general authentication wrapper rather than the permission wrapper. The final implementation applies the same human-action gate there and adds runtime proof that a stale session cannot change the password.

Expected-red coverage at planning source `9b5606c` proved that a six-minute-old direct local session reached the protected mutation handler and returned `204`. Final unit coverage includes local and OIDC fresh/stale/future/missing matrices, safe methods, authentication and RBAC precedence, denial auditing, no header bypass, API-token behavior, password-change/logout behavior, configuration bounds, and PostgreSQL timestamp loading.

## Exact current-source evidence

Exact source: `e9b77fdb4fbe8f668cda55c7fe7a6925a3073fc9`

Reviewed source fingerprint: `c11d34f91820d6249ff4b1f28bdec8acc02f0586ec9ca4355a6e2d169baea326`

- `make frontend-quality-all` run `t0395-e9b77fdb-80816` passed all 41 migrations, PostgreSQL BFF 16/16, BFF/session/OIDC 101/101, client/error 16/16, CSP/SSR 6/6, client and SSR builds, zero-error lint, scans, and 144/144 browser/API/mock contracts with zero skipped, flaky, or unexpected outcomes. Exact cleanup and unchanged-source verification passed. Retained evidence SHA-256: `21a791e596a41ae17d492c891b2d321f472c954b42247a3f844a6af6fd47dc9b`.
- `make lab-manager-action-reauth-qa` run `b0035-e9b77fdb-1784346297-81524` used the exact Manager, PostgreSQL, and non-root read-only QA-client images on internal-only networks with no host-published Manager port. It passed all 41 migrations and proved fresh mutation `201`, stale mutation `428`, stale password change `428`, safe read `200`, new-login deliberate retry `201`, old-session retry `428`, exactly two intended zones, three denial audits, no automatic replay, no sensitive output exposure, and zero run-owned resources after cleanup. Retained evidence SHA-256: `06f54ac3eb6ad8beb36fa55d756e62ebca93a55f1112708e25ab9e370628d6f8`.
- `make test-security` passed log redaction, hardening, audit integrity, compliance, identity, and high-confidence secret scanning.
- With the complete lab running, unchanged `make test-regression` passed Manager and Agent suites, 18 API fixtures, PowerDNS/Unbound/dnsdist UDP/TCP/refusal, direct provider mutation, governed workflow publication, signed Agent delivery, service health/restart, two-site HA, and scheduler run `t0370-e9b77fdb-1784346806-85676` at 61/61 across all 41 migrations. Retained scheduler evidence SHA-256: `4fc2631165e97b7fdd21c110154e2a3c6da5ef392ca01d8c89a4d1028a0766a4`; exact scheduler and final lab cleanup passed.

The first focused runtime invocation and first regression invocation were sandbox/precondition diagnostics: the former could not inspect Docker images from the restricted socket, and the latter reached the DNS smoke without the complete lab topology. Authorized identical execution and the documented `make lab-up` prerequisite corrected those environmental conditions without source, assertion, or policy changes.

## Security boundary, recovery, and remaining work

This closure does not claim provider MFA-ceremony acceptance, high-risk API-token policy acceptance, production trusted-time qualification, production identity/certificate lifecycle, database or proxy HA/failover/load/key-rotation qualification, broad independent UAT, clean-target `HDNS-T0398`, release, production, or GA acceptance. Local database timestamps fail closed when future-dated; OIDC retains the existing bounded clock-skew allowance. Production still requires one accepted trusted-time design across Manager and identity-provider infrastructure.

Recovery may raise the Manager action window only within already accepted local-session and OIDC authentication lifetimes, or revert the candidate and require new full authentication. Recovery must never disable RBAC, accept client-asserted freshness, classify API tokens as human sessions, restore browser bearer custody, replay a mutation, or alter Agent, desired-state, certificate, or DNS serving state.

Application and BFF/Manager certificate issuance, delivery, renewal, rotation, revocation, and CA rollover remain owned by the approved site trust plane, SecureCommKit, or HexShield. HexDNS may publish an authorized ACME DNS-01 proof; it does not rotate the application certificate.
