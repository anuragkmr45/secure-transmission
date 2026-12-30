# BFF OIDC authentication-assurance implementation evidence

## Disposition and bounded scope

`HDNS-B0030` is **Done** for the bounded provider-signed session-establishment assurance scope at reviewed HEAD `f8df6393cb489691626feebbd548cc6fb1a8b582`. Production TLS OIDC now requires a maximum authentication age and at least one exact approved ACR or AMR selector. The BFF requests `acr_values` and `max_age`, validates the signed `acr`, `amr`, and `auth_time` claims, and caps both the encrypted server-side session and opaque browser cookie at the verified assurance deadline.

This is not a claim that HexDNS implements an authenticator ceremony, MFA enrollment, or action-specific step-up. The configured identity provider remains responsible for satisfying the requested authentication context. Direct Manager callers do not inherit this browser-BFF control. Independent production identity-provider, high-availability, and recovery acceptance remains open, so the product, release, production, and GA decisions remain **NO-GO / UNVERIFIED**.

## Implemented contract

- `hexdns-console/server/oidc-client.mjs` parses bounded exact ACR and AMR policies plus `HEXDNS_BFF_OIDC_MAX_AUTH_AGE_SECONDS`, fails closed for production TLS OIDC without a selector, sends `acr_values` and `max_age`, validates signed assurance claims, and returns an immutable assurance expiry.
- ACR policy is any configured exact, case-sensitive value. AMR policy requires every configured exact, case-sensitive value. Missing, malformed, oversized, stale, or implausibly future claims fail with a generic authentication error.
- `hexdns-console/server/bff-session.mjs` caps the encrypted PostgreSQL row and `__Host-hexdns_session` cookie at the original assurance deadline. Refresh validates the subject and the currently configured assurance policy, but cannot extend that original deadline.
- `deploy/onprem/images/console-server.mjs`, both environment examples, and the management Compose configuration expose the bounded settings without placing provider access or refresh tokens in browser storage.
- `hexdns-console/e2e/live-oidc/server.mjs` and `lifecycle.mjs` exercise the live confidential-client authorization-code/PKCE path and record non-secret assurance observations.

Browser custody remains only the opaque `__Host-hexdns_session` cookie with `HttpOnly`, `Secure`, and `SameSite=Strict`. Keycloak access and refresh tokens remain encrypted in PostgreSQL and are removed at logout.

## Test-first and review evidence

The focused tests were executed against the prior immutable frontend quality image before implementation. The new assurance-selection suite failed `0/11` and the new BFF assurance-cap case failed `0/1`, for an expected-red total of `0/12`. No assertion was skipped or weakened.

Commit `6814b92d9e225464fb40ac397a5d3ea280e9ec1a` implemented the contract. A subsequent senior review identified that the refresh non-extension invariant deserved a direct regression test. Commit `f8df6393cb489691626feebbd548cc6fb1a8b582` added it. Final targeted coverage is `13/13` (`12/12` original focused cases plus the review regression), and the complete mounted BFF/session/OIDC suite is `82/82`.

## Exact current-source QA evidence

`make frontend-quality-image` at `f8df6393cb489691626feebbd548cc6fb1a8b582` produced:

- source fingerprint `96dfecc582374ba9780ecdb591d080ed128f7af2b439789203378770bff49df7`
- build-context SHA-256 `3b46e46845cdcce8b6ad5f824be0d67d4c6db6bb0eff075be4108d9a749f9890`
- frontend quality image `sha256:21c79fd40bb9dc8a9868fb414852e6abaa605248165c5168738662bc475c23fd`

`make frontend-quality-all` run `t0395-f8df6393-55100` retained `.hexdns-airgap-work/frontend-quality-evidence/t0395-f8df6393-55100.json` with SHA-256 `75a92aace2b5a2f3f7688d29014d1b0a1db9c07af2a6982a2bb82eb6325f56da`. It passed 41 migrations, PostgreSQL BFF tests `14/14`, BFF/session/OIDC tests `82/82`, build and SSR checks, error-boundary tests `2/2`, CSP/SSR tests `6/6`, lint with zero errors and 16 pre-existing warnings, security scans, and browser tests `143/143` with zero skipped, flaky, or unexpected results. Cleanup reported zero project containers, networks, volumes, or retained runner containers, and the source fingerprint was unchanged.

`make live-oidc-smoke` run `b0008-live-oidc-f8df6393-55733` retained `.hexdns-airgap-work/live-oidc-evidence/b0008-live-oidc-f8df6393-55733.json` with SHA-256 `76415f1d355d2558a0dc264445e2f1bfed5bd93ae327621f47abec8fa84823f6`. It passed against Keycloak `26.7.0` with discovery/JWKS, confidential authorization code, PKCE, configured authentication assurance, one token refresh, logout cleanup, and rejection of the retained refresh token. The evidence records three Manager-authorized requests over validated TLS with required mTLS, one encrypted token row before logout and zero after, no browser bearer authorization headers, and zero `localStorage` or `sessionStorage` token entries.

`make test-security` passed the repository log-redaction, password/session/token/break-glass, audit-integrity, compliance, identity, and secret-scan suites.

The unchanged full stable regression was executed after `make lab-up` and before `make lab-down`. Scheduler run `t0370-f8df6393-1784321539-59794` retained `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-f8df6393-1784321539-59794.json` with SHA-256 `afc288b54c0a1a122eb609eee8daafbc79fba9cb1680e1b43374e6f0f203865a`. It passed `61/61`, all 41 migrations, Manager and Agent Go suites, API fixtures `18/18`, PowerDNS/Unbound/dnsdist UDP/TCP/refusal behavior, approval workflow, signed-agent, health/restart, and HA scenarios. Exact cleanup and unchanged-source checks passed.

## UAT, recovery, and remaining acceptance

The bounded UAT evidence covers the live browser login, one refresh inside the assurance window, authorized Manager overview, and logout. The deterministic unit contract requires a new provider authentication after the original assurance deadline. Recovery from a bad site selector is to correct the exact ACR/AMR policy, restart the BFF, and revoke sessions or require reauthentication. It must never restore browser bearer-token custody or mutate Manager, Agent, desired-state, certificate, or DNS serving state.

Still open before production acceptance:

- the site identity provider must demonstrably map the selected ACR/AMR values to the approved MFA ceremony;
- action-specific step-up and recent-authentication rules are not implemented;
- direct Manager API callers need their own authoritative assurance policy;
- production identity-provider HA, failover, revocation, clock-skew, and recovery drills need independent evidence;
- the initially empty ARM64 local-Unix-socket egress-denial target in `HDNS-T0398` remains Blocked until suitable hardware is available.

The current Docker evidence uses network-capable test infrastructure, including an AMD64-emulated Unbound image where applicable; it is not the missing ARM64 egress-denial proof.

## Current-head live OIDC/BFF custody refresh — `b59f997`

`make live-oidc-smoke` passed at source
`b59f9979ab3b830e86afae2098f987bbf77a8e28` as
`b0008-live-oidc-b59f9979-88881`. Retained evidence is
`.hexdns-airgap-work/live-oidc-evidence/b0008-live-oidc-b59f9979-88881.json`
with SHA-256
`8c4a8bceda3a6fba3f38e79ce5cc111c42bd9bdb1ab140bc0f0ab7bd658ff25e`.

The current isolated run passed Keycloak 26.7.0 confidential authorization
code/PKCE, discovery/JWKS, signed authentication assurance, refresh rotation,
stale action denial without forwarding, same-identity step-up and deliberate
retry, Manager authorization over required CA-validated mTLS, encrypted
server-side PostgreSQL session custody, logout/revocation, and retained-refresh
rejection. Browser bearer headers, localStorage, and sessionStorage were all
zero; the `__Host-hexdns_session` cookie was HttpOnly, Secure, SameSite=Strict,
and bounded to 121 seconds. Exact cleanup passed.

This is current same-daemon ARM64 laboratory evidence. Production identity
provider ceremony/MFA, multi-replica/failover/clock-skew acceptance, production
secret and certificate lifecycle, independent broad UAT, `HDNS-T0398`, and
release/GA acceptance remain open.

Evidence:

- `hexdns-console/server/oidc-client.mjs`: configuration parsing, authorization parameters, and signed assurance validation
- `hexdns-console/server/bff-session.mjs`: immutable assurance deadline, cookie cap, refresh, and logout cleanup
- `hexdns-console/server/oidc-client.test.mjs`: exact ACR/AMR and `auth_time` positive and negative coverage
- `hexdns-console/server/bff-session.test.mjs`: session cap and refresh non-extension regression
- `hexdns-console/e2e/live-oidc/lifecycle.mjs`: live login, refresh, Manager authorization, browser custody, and logout evidence
- `scripts/dev/live-oidc-smoke.sh`: isolated live fixture and retained evidence orchestration
- `.hexdns-airgap-work/frontend-quality-evidence/t0395-f8df6393-55100.json`: exact aggregate QA result
- `.hexdns-airgap-work/live-oidc-evidence/b0008-live-oidc-f8df6393-55733.json`: exact live OIDC result
- `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-f8df6393-1784321539-59794.json`: unchanged full stable-regression result
