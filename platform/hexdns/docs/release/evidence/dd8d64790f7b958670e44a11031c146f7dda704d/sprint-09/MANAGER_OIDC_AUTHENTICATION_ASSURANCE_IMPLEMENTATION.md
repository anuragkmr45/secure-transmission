# Manager OIDC access-token authentication-assurance implementation evidence

## Disposition and bounded scope

`HDNS-B0031` is **Done** at reviewed source `a2818ef235573bc021e65278c448beb1e414b896` for the bounded Manager access-token assurance scope. When Manager OIDC is active, startup now requires a maximum authentication age and at least one exact approved ACR or AMR selector. Every signed access token must satisfy that policy before the Manager returns a principal, performs durable subject binding, or evaluates RBAC.

This closes the direct-Manager bypass left by the browser-BFF control. It does not make HexDNS an authenticator, prove that a provider value represents an approved MFA ceremony, implement action-specific step-up, or qualify production identity-provider and Manager high availability. Product, release, production, and GA remain **NO-GO / UNVERIFIED**.

## Implemented contract

- `services/manager-api/internal/config/config.go` parses `HEXDNS_OIDC_REQUIRED_ACR_VALUES`, `HEXDNS_OIDC_REQUIRED_AMR_VALUES`, and `HEXDNS_OIDC_MAX_AUTH_AGE_SECONDS`. Active OIDC fails startup unless at least one selector is present and the age is an integer from 1 through 86,400 seconds.
- Selector configuration is exact, case-sensitive, single-space-separated visible ASCII, with at most 16 values and 256 bytes per value. Empty, duplicate, malformed, oversized, and excessive lists fail closed.
- `services/manager-api/internal/identity/oidc.go` accepts any configured exact ACR and requires every configured exact AMR. A present claim must remain well formed even when the other selector type would independently satisfy policy.
- Signed `auth_time` is mandatory, nonnegative, integral, not implausibly future, and no older than the configured maximum plus the existing bounded clock skew. The exact age-plus-skew boundary is accepted; one second older is rejected.
- Assurance validation runs after signature, issuer, audience, authorized-party, and token-time validation but before returning `Principal`. Denials use the generic `ErrInvalidOIDCToken` contract and do not expose which signed assurance value failed.
- `services/manager-api/cmd/hexdns-manager/main.go` passes the loaded policy into the authoritative access-token authenticator. The management Compose and environment example configure the same site policy used by the BFF.

The browser custody contract is unchanged: it stores only the opaque `__Host-hexdns_session` cookie. Keycloak access and refresh tokens remain encrypted in the BFF PostgreSQL projection and are never returned to browser JavaScript.

## Test-first and review evidence

The initial fail-first Manager configuration/constructor checkpoint was `0/4`: the prior implementation accepted active OIDC without a selector, zero maximum age, a malformed selector list, and an authenticator without any assurance policy. After the bounded configuration scaffold, the signed-claim table was intentionally red at `4/21`: all four positive cases passed while all 17 missing, malformed, duplicate, unapproved, stale, or future denial cases were incorrectly accepted by the old claim path.

Commit `05b005e` implemented the exact configuration and signed-claim enforcement. Senior review confirmed ACR-any, AMR-all, exact case-sensitive comparison, the age/skew boundary, validation ordering before identity binding/RBAC, and generic denial behavior. Commit `a2818ef` corrected the retained live-evidence formatting without changing runtime semantics. The final new focused matrix is `39/39`, the complete Manager suite passes, and Dockerized `go vet ./...` passes.

## Exact current-source QA evidence

`make frontend-quality-image` produced exact quality image `sha256:e5cc744d408959b22d1c8ec34e0c5c8297d72229eb468fd3cb860571870e8608` for source fingerprint `632db0650107adc5187cbe794cbc4dd98737444e214f1b2059e53be9659f473c`.

`make frontend-quality-all` run `t0395-a2818ef2-81368` retained `.hexdns-airgap-work/frontend-quality-evidence/t0395-a2818ef2-81368.json` with SHA-256 `6f83185ffe6a3bfbd874b335474ac0ffa77f16af71042f70cd64443cc21d98be`. It passed all 41 migrations, PostgreSQL BFF tests `14/14`, BFF/OIDC tests `82/82`, client and SSR builds, error/CSP tests, lint with zero errors and 16 pre-existing warnings, and browser/API/mock contracts `143/143` with zero skipped, flaky, or unexpected results. Source stability and exact project cleanup passed.

`make live-oidc-smoke` run `b0008-live-oidc-a2818ef2-81993` retained `.hexdns-airgap-work/live-oidc-evidence/b0008-live-oidc-a2818ef2-81993.json` with SHA-256 `fbb35b30719be28f56520d7d175ec7225d48f44c6622bd9df7cf7a3e7d5fcc06`. It passed against Keycloak `26.7.0`. The record separately marks provider and Manager authentication assurance as enforced, records three Manager-authorized requests over CA-validated mTLS, one encrypted session row before logout and zero afterward, one successful refresh followed by retained-token rejection, no browser bearer headers, and zero browser storage token entries.

`make test-security` passed log redaction, password/session/token/break-glass controls, audit integrity, compliance, identity, and high-confidence secret scanning.

The unchanged stable regression passed after the initial restricted Docker-socket invocation was rerun with the approved socket permission. Scheduler run `t0370-a2818ef2-1784325657-86057` retained `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-a2818ef2-1784325657-86057.json` with SHA-256 `1c6538390d2d396f377223b6a60f8c9ee7883e5aa5e67b11e71ed52c2c8ca6ba`. It passed `61/61`, all 41 migrations, Manager and Agent suites, API fixtures `18/18`, PowerDNS/Unbound/dnsdist UDP/TCP/refusal paths, approval execution, signed Agent delivery, service health/restart, and HA scenarios. Exact isolated cleanup passed.

## UAT, recovery, and remaining acceptance

Bounded UAT combines the live browser login, refresh, Manager-authorized overview, and logout journey with the deterministic signed-token denial matrix. A correctly signed direct access token without the configured assurance is denied before identity binding or RBAC. The live fixture proves the positive provider mapping used by the lab; it does not independently certify an enterprise MFA ceremony.

Recovery from a bad policy is to restore the reviewed exact ACR/AMR selector and maximum age on both BFF and Manager, restart/canary the affected service, and require reauthentication if necessary. Do not recover by disabling access-token verification, removing the production selector, restoring browser bearer custody, weakening RBAC, or mutating database, Agent, desired-state, certificate, or DNS serving state.

Still open before production identity acceptance:

- the site identity provider must prove that the selected values map to its approved authentication ceremony;
- action-specific step-up and recent-authentication policies are not implemented;
- production identity-provider/Manager/PostgreSQL HA, outage, clock, revocation, linking, secret rotation, certificate rotation, and recovery drills require independent evidence;
- `HDNS-B0008` therefore remains In Progress;
- `HDNS-T0398` remains the sole formal Blocked task pending an initially empty ARM64 local-Unix-socket target and independently supplied public-egress-denial evidence.

The successful runs used the populated, network-capable local Docker daemon and an AMD64-emulated Unbound image where applicable. They do not substitute for T0398, a release candidate, or production qualification.

Evidence:

- `services/manager-api/internal/config/config.go`: fail-closed assurance configuration
- `services/manager-api/internal/config/oidc_test.go`: configuration positive and denial matrix
- `services/manager-api/internal/identity/oidc.go`: signed ACR, AMR, and `auth_time` validation before principal return
- `services/manager-api/internal/identity/oidc_test.go`: exact policy, boundary, malformed, stale, and future claim coverage
- `services/manager-api/cmd/hexdns-manager/main.go`: runtime policy wiring
- `deploy/onprem/docker-compose.vm1-management.yml`: Manager assurance environment wiring
- `hexdns-console/e2e/live-oidc/lifecycle.mjs`: distinct provider and Manager assurance observations
- `.hexdns-airgap-work/frontend-quality-evidence/t0395-a2818ef2-81368.json`: exact aggregate record
- `.hexdns-airgap-work/live-oidc-evidence/b0008-live-oidc-a2818ef2-81993.json`: exact live identity record
- `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-a2818ef2-1784325657-86057.json`: unchanged stable-regression record
