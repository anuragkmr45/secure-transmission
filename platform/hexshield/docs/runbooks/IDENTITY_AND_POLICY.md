# Identity And Policy Runbook

This runbook records the current CP4 identity and policy implementation state. It does not claim live Keycloak, live OPA, independent QA, UAT, or production readiness.

## CP4A BFF Sessions

HexShield supports an optional server-side BFF session gate for the control-plane API.

Default mode:

```text
HEXSHIELD_AUTH_MODE=disabled
HEXSHIELD_AUTH_REQUIRED=false
```

This preserves existing development and CP3 smoke workflows unless authentication is explicitly enabled.

Fixture mode for automated tests:

```text
HEXSHIELD_AUTH_MODE=fixture
HEXSHIELD_AUTH_REQUIRED=true
HEXSHIELD_AUTH_FIXTURE_LAB=true
HEXSHIELD_DEPLOYMENT_PROFILE=lab
HEXSHIELD_API_BIND_HOST=127.0.0.1
```

Fixture mode exposes `POST /api/v1/auth/fixture-login` for local automated verification only. API startup fails closed unless fixture mode has an explicit fixture-lab opt-in, a local lab deployment profile, and a loopback API bind host. It creates a server-side session row, returns secure cookies, and returns a CSRF value for test clients. It is not live Keycloak evidence.

Implemented routes:

```text
GET  /api/v1/auth/config
POST /api/v1/auth/fixture-login
GET  /api/v1/auth/session
POST /api/v1/auth/logout
```

Security behavior:

- Session identifiers are stored in `HttpOnly`, `Secure`, `SameSite=Lax` `__Host-` cookies.
- Unsafe HTTP methods require a matching `x-csrf-token` header and CSRF cookie when auth is required.
- Sessions expire and revoked sessions fail closed.
- Server responses return public session metadata only.
- Raw client secret values are rejected by OIDC configuration validation.
- Keycloak client secrets must be supplied by reference, such as a Docker secret reference.
- OIDC issuers require HTTPS except explicit loopback lab mode.

Public verification:

```text
npm run cp4:auth-smoke
```

The smoke covers secure cookies, CSRF rejection, session expiry, revocation, role and MFA policy checks, Keycloak endpoint normalization, PKCE authorization URL construction, realm-key rotation validation, client-secret rotation reference validation, fixture login, protected API access, logout, and the disabled-by-default path.

## External Gates

The following remain pending and must not be claimed from CP4A fixture evidence:

- Live Keycloak Authorization Code callback and token exchange against a running realm.
- Keycloak realm-key rotation against a running realm.
- Client-secret rotation against a real secret provider.
- OPA signed bundle runtime enforcement.
- Device inventory and revocation runtime enforcement.
- Independent QA/UAT signoff.

## CP4H OIDC Callback And Token Validation

HexShield now exposes a Keycloak-compatible OIDC Authorization Code flow:

```text
GET /api/v1/auth/oidc/login
GET /api/v1/auth/callback?state=...&code=...
```

Configuration is environment-driven:

```text
HEXSHIELD_AUTH_MODE=oidc
HEXSHIELD_AUTH_REQUIRED=true
HEXSHIELD_OIDC_ISSUER=https://sso.example.test/realms/hexshield
HEXSHIELD_OIDC_CLIENT_ID=hexshield
HEXSHIELD_OIDC_CLIENT_SECRET_REF=docker-secret:keycloak-client
HEXSHIELD_OIDC_REDIRECT_URI=https://hexshield.example.test/api/v1/auth/callback
```

Loopback HTTP is accepted only for explicit local lab fixtures:

```text
HEXSHIELD_OIDC_ALLOW_HTTP_FOR_LAB=true
```

The callback path exchanges the code with PKCE, resolves the client secret from a reference, fetches JWKS, verifies the RS256 ID token signature, checks issuer, audience, nonce, expiry, and subject, then creates the normal server-side BFF session. Responses return safe token metadata only: issuer, subject, audience, key ID, and expiry. They do not return ID tokens, access tokens, client secret values, Authorization headers, or private-key material.

Public verification:

```text
npm run cp4:auth-smoke
```

The OIDC smoke uses a local fixture issuer with a generated RSA realm key and signed ID token. This is local OIDC contract evidence, not live Keycloak realm evidence, not live realm-key rotation evidence, and not independent QA/UAT.

## CP4B Local Signed Policy Bundles

HexShield has a local signed policy bundle verifier for CP4 policy enforcement tests.

Implemented behavior:

- Ed25519 signed policy bundle envelope verification.
- Trusted signing-key lookup by key ID.
- Signing-key rotation validation with active, next, and retired key IDs.
- Bundle `issued_at` and `expires_at` freshness checks.
- Staleness fail-closed checks.
- Last-known-good retention when a candidate bundle is rejected.
- Deny-by-default authorization checks for role, MFA, managed device, revoked device, and quarantined device state.
- Safe decision evidence containing bundle version and digest only.

Public verification:

```text
npm run cp4:policy-smoke
```

The smoke covers valid signed bundle acceptance, role/MFA/device authorization, tampered bundle rejection, last-known-good retention, stale and expired bundle denial, signing-key rotation, untrusted retired key rejection, and safe decision evidence.

This is not a live OPA sidecar or OPA server proof. Later CP4 work must wire this policy state into runtime request enforcement and dashboard/browser workflows, then run public-interface tests against a running control-plane profile.

## CP4C Runtime Policy Gate

HexShield can enforce the signed policy decision path against API requests in fixture mode:

```text
HEXSHIELD_AUTH_MODE=fixture
HEXSHIELD_AUTH_REQUIRED=true
HEXSHIELD_AUTH_FIXTURE_LAB=true
HEXSHIELD_DEPLOYMENT_PROFILE=lab
HEXSHIELD_API_BIND_HOST=127.0.0.1
HEXSHIELD_POLICY_MODE=fixture
HEXSHIELD_POLICY_REQUIRED=true
```

Fixture runtime policy creates a locally signed test bundle at API startup. The bundle requires:

- `operator` role
- MFA level `mfa` or `step_up`
- managed device state

Public verification:

```text
npm run cp4:runtime-policy-smoke
```

The smoke starts the API in auth-plus-policy fixture mode and verifies:

- no session is denied by the auth gate;
- an operator session with MFA can read protected API state;
- a viewer session is denied with `ROLE_MISSING`;
- an operator session without MFA is denied with `MFA_REQUIRED`;
- an unmanaged device is denied with `MANAGED_DEVICE_REQUIRED`;
- a revoked device is denied with `DEVICE_REVOKED`;
- policy status exposes only safe bundle version and digest metadata;
- policy enforcement cannot be required when auth is disabled.

This is runtime API enforcement evidence for local fixture mode. It is still not live Keycloak, live OPA sidecar, independent QA, UAT, or production readiness evidence.

## CP4D Device Runtime State

BFF sessions now carry safe device state used by runtime policy enforcement:

```text
device_id
device_managed
device_revoked
```

The API does not expose device private material, certificates, or key references in the session response. Device state is used only as an access-control input. Live device certificate issuance, production device inventory synchronization, and independent QA remain pending.

## CP4E API-Backed Dashboard State

The authenticated API exposes safe identity and policy runtime status:

```text
GET /api/v1/identity/summary
```

The dashboard renders the same persisted state in:

- Access Policies
- Users and Devices

Displayed values are limited to auth mode, policy mode, signed bundle version, policy digest, live OPA evidence status, and session/device counts. The API and dashboard do not expose signing keys, client secrets, device private material, Authorization headers, or raw credentials.

## CP4F Browser Dashboard Smoke

Fixture browser workflow evidence is available with:

```text
npm run cp4:identity-dashboard-smoke
```

For interactive browser inspection during development:

```text
npm run cp4:identity-dashboard-smoke -- --serve
```

Then log in through:

```text
POST /api/v1/auth/fixture-login
```

The smoke verifies that fixture-authenticated operators can see Access policy runtime and User and device runtime state on `/dashboard`, that signed policy version and managed-device counts are visible, and that obvious secret markers are absent. Playwright verification for CP4F covered desktop and mobile viewports, keyboard focus, responsive wrapping for long policy metadata, and table containment.

CP4F evidence is fixture browser evidence only. It is not live Keycloak evidence, live OPA evidence, independent QA, UAT, or production readiness.

## CP4G Policy Persistence And Audit

The runtime policy gate persists safe policy metadata and decision audit rows when fixture policy enforcement is enabled:

```text
GET /api/v1/policies/audit
```

Persisted bundle metadata includes:

- bundle version
- signing key ID
- policy digest
- accepted/rejected status
- issued and expiry timestamps
- source mode
- explicit live OPA evidence flag

Persisted decision metadata includes:

- allow/deny result
- denial reason
- bundle version
- policy digest
- session and user identifiers
- safe request context such as method, path, MFA level, role count, and device managed/revoked booleans

The audit path does not persist bundle bodies, signing keys, raw credentials, Authorization headers, device private material, HexDNS secrets, DNS-01 values, or OPA live runtime proof. Fixture audit evidence remains local development evidence until live Keycloak/OPA and independent QA/UAT are executed.

## CP4I Local OPA Runtime

HexShield includes a local OPA runtime smoke for the access-policy decision contract:

```text
npm run cp4:opa-runtime-smoke
```

The smoke starts a project-scoped `hexshield-cp4-opa-smoke` container using the official `openpolicyagent/opa` Docker image, loads `policies/opa/hexshield.rego`, queries allow and deny decisions through OPA's HTTP API, and stops the container before exiting.

The local OPA policy verifies:

- operator role is required
- MFA or step-up is required
- managed device state is required
- revoked devices are denied

This is local OPA runtime evidence. It is not production OPA deployment evidence, not independent QA/UAT, and not a replacement for signed bundle distribution and operational rollout evidence in a real environment.

## CP4L OPA Signed Bundle Rollout

```text
npm run cp4:opa-bundle-rollout-smoke
```

The rollout smoke creates a HexShield-signed policy envelope in memory, verifies it with the trusted signing key, exports only the verified OPA Rego bundle artifact, starts a project-scoped `hexshield-cp4-opa-bundle-smoke` container from that bundle, queries OPA's HTTP API for allow and deny decisions, and removes the container and temporary bundle files.

This is local signed-bundle rollout evidence only. It is not production OPA deployment evidence, not independent QA/UAT, and not production readiness.

## CP4J Local Keycloak Runtime

HexShield includes a local Keycloak runtime smoke for the OIDC Authorization Code flow:

```text
npm run cp4:keycloak-runtime-smoke
```

The smoke starts a project-scoped `hexshield-cp4-keycloak-smoke` container using the official Keycloak container image, imports a temporary lab realm, drives the OIDC Authorization Code flow through Keycloak's login page, exchanges the code through HexShield's callback, verifies the resulting BFF session, and then removes the container and temporary realm material.

This is local Keycloak runtime evidence. It is not production Keycloak evidence, not independent QA/UAT, and not production readiness. The generated realm, user password, client secret, and bootstrap administrator password are temporary lab material and are not printed in evidence.

## CP4K Client Secret References And Rotation

```text
npm run cp4:secret-rotation-smoke
```

HexShield resolves OIDC client secrets through explicit references only:

- `env:NAME`
- `development-protected-filesystem:/absolute/path`
- `file:/absolute/path`
- `docker-secret:name`

Filesystem-backed secret files must be regular files with no group or world permissions. Rotation planning resolves the current and next references, verifies that both are available, requires the next reference and value to differ, and returns only provider names plus short fingerprints. It does not return raw client secret values.

Hardware and external providers such as `pkcs11:`, `tpm:`, `hsm:`, and `external-secret-store:` fail closed until a site-approved provider implementation is configured. HexShield does not fall back from those profiles to filesystem secrets.
