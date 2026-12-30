# Identity Integration

HexDNS supports local authentication by default and a bounded, opt-in Keycloak/OIDC authorization-code flow. Commits `653d53d` and `a35377d` implement BFF token custody and explicit durable issuer/subject binding. Commits `399c511`/`70d8fa2` add bounded abuse controls, commit `930be0d` adds per-response executable CSP nonces, commit `1fabb2d` moves production session/OIDC-transaction custody into encrypted shared PostgreSQL state, commits `3219c2d`/`9e27b4e` make the login/API budgets shared through PostgreSQL, commit `ee01eac` preserves one logical budget across a bounded active/retained HMAC-key bridge, commit `0826f44` adds an independent account-derived budget for local login, commit `5f8d0be` adds a bounded opt-in trusted last-hop proxy identity contract, commit `bae932a` adds issuer-origin-validated standard access/refresh-token revocation, commit `ad0edb1` adds conservative exact-`invalid_grant` same-identity session containment, and commit `1ad6743` adds its redacted operational signal. Commit `b7481ed` adds a bounded exact-digest Keycloak 26.7.0 lab lifecycle for authorization code/PKCE, refresh, logout/revocation and browser token isolation. Commits `5a6f1c5`, `0eb02d0`, and `c3de3b3` add one bounded site-test-CA BFF-to-Manager mTLS path. Commits `6814b92` and `f8df639` add provider-signed session-establishment assurance and prove that refresh cannot extend the original assurance deadline. Commit `05b005e` adds the corresponding authoritative Manager access-token assurance check before identity binding and RBAC. Commits `b1574a9` through `ed86e21` add bounded action-freshness denial and same-session/same-subject OIDC reauthentication for non-safe browser requests, with deliberate retry and no browser token exposure or automatic mutation replay. Commit `01d6a78` adds the equivalent local-browser same-user password recovery, and commit `e9b77fd` adds the authoritative direct-Manager human-action gate after authentication and RBAC. No production Keycloak/Manager/PostgreSQL/HA or certificate-lifecycle acceptance, provider MFA-ceremony acceptance, independent broad UAT, or production qualification is claimed. LDAP and a HexDNS-owned MFA ceremony remain foundations only.

For the separate workload, Agent-identity, and Manager/BFF transport certificate
lifecycles, use [`CERTIFICATE_LIFECYCLE.md`](CERTIFICATE_LIFECYCLE.md). In
particular, an application certificate is rotated by the approved site PKI or
SecureCommKit/HexShield; the DNS-01 endpoints only publish the temporary TXT
proof and never receive the application private key.

## Defaults

- `HEXDNS_IDENTITY_PROVIDER=local`
- `HEXDNS_LDAP_ENABLED=false`
- `HEXDNS_OIDC_ENABLED=false`
- `HEXDNS_BFF_AUTH_MODE=local`
- production TLS console: `HEXDNS_BFF_SESSION_STORE=postgres`

Local administrative recovery remains available. Enabling OIDC does not enable LDAP, MFA, automatic user creation, or Keycloak role mapping.

## Human User Provisioning

HexDNS V1 exposes human user provisioning under the existing security namespace:

- `GET /api/v1/security/users` and `GET /api/v1/security/users/{id}` require `security:read`.
- `POST /api/v1/security/users`, `PATCH /api/v1/security/users/{id}`, `PUT /api/v1/security/users/{id}/roles`, `POST /api/v1/security/users/{id}/enable`, and `POST /api/v1/security/users/{id}/disable` require `security:write`, a human principal, and `Idempotency-Key`.
- `GET /api/v1/security/roles` requires `security:read` and returns the canonical role catalog accepted by provisioning requests.

Accepted role names are exactly `Platform Admin`, `DNS Admin`, `DNS Operator`, `Auditor`, and `App Owner`. Unknown roles, duplicate role values, non-canonical role strings, unauthorized Platform Admin assignment, self-escalation, self-disable, and removing or disabling the final active Platform Admin are rejected.

The default provisioning provider is local. Local create may accept a temporary password as write-only input; the response never returns the password or hash. User responses do not include password hashes, provider administrative credentials, raw upstream errors, OAuth tokens, refresh tokens, API-token secrets, or service-account secrets.

Keycloak admin provisioning is not default lab behavior. It must remain disabled unless a deployment explicitly selects a Keycloak provisioning provider and supplies reviewed service-account secret-file custody, realm/base URL, TLS CA, timeouts, and a logical role mapping. Even then, HexDNS database roles remain authoritative and `oidc_identity_bindings` remain the durable issuer/subject linkage.

## Provider Configuration APIs

- `GET /api/v1/security/identity/providers` requires `security:read` and returns provider metadata only.
- `POST /api/v1/security/identity/providers` requires `security:write` and a human user principal before provider configuration changes.
- `POST /api/v1/security/identity/providers/{id}/test` requires `security:write` and a human user principal before provider-test audit/result side effects.

API tokens with `security:write` are denied from provider create/test operations with a generic audited `403`; metadata-only provider inventory remains available to scoped machine principals with `security:read`.

## Runtime flow

1. The browser reads only `{mode}` from `GET /api/v1/auth/config` and starts login at `GET /api/v1/auth/oidc/login`.
2. The BFF creates one-time state, nonce, and a PKCE S256 verifier. PostgreSQL stores the encrypted transaction under a SHA-256 hash of the random cookie value; the browser receives only an HttpOnly/Secure/SameSite=Lax transaction cookie.
3. Keycloak redirects to the exact BFF callback, `/api/v1/auth/oidc/callback` on the configured public origin.
4. One BFF replica atomically consumes the transaction. Any replica can exchange the code; validate the RS256 ID token, exact approved ACR/AMR policy, and signed `auth_time`; and replace the reservation with an encrypted session containing access, refresh, and ID tokens plus the original assurance deadline.
5. The browser receives only `__Host-hexdns_session`, which is HttpOnly, Secure, SameSite=Strict, short-lived, and capped at the verified provider-authentication deadline. No OAuth or Manager token is returned to browser JavaScript or stored in `localStorage`.
6. A replica hashes the cookie value, decrypts the session, and refreshes an expiring access token server-side. PostgreSQL row locking permits only one concurrent refresh-token rotation for a session. Refresh validates the subject and current configured assurance policy but cannot extend the original session-assurance deadline.
7. The BFF sends the access token to the Manager. The Manager validates signature, token claims, exact configured ACR/AMR, and signed `auth_time` before it can return a principal; only then does it resolve signed `iss` and `sub` through an explicit active `oidc_identity_bindings` row and apply RBAC.
8. HexDNS database roles remain authoritative. Provider roles, groups, and scopes are not trusted as grants.
9. Logout atomically removes the shared session and attempts both server-held tokens through the discovered standard revocation endpoint. If discovery does not advertise one, the bounded direct-logout refresh-token request is a compatibility fallback. An exact HTTP 400 `invalid_grant` refresh response atomically removes every BFF session for the same canonical issuer and exact subject; other refresh failures remove only the requesting session. After that deletion commits, the BFF emits one redacted `bff.oidc.invalid_grant_containment` process event with only the affected-session count, then performs bounded best-effort provider cleanup. The browser receives only `SESSION_REFRESH_FAILED`, and an upstream unauthorized response also removes the requesting session.

`invalid_grant` is an OAuth error category with several possible causes. HexDNS therefore treats the response as a conservative containment trigger, not as proof of refresh-token replay or reuse. The JSON process event allowlists only schema version, observation time, severity, event type, and affected-session count; it excludes issuer, subject, identity hash, cookies, provider response, and every token. It is not durable Manager audit evidence. Do not report the event as a confirmed compromise without independent provider evidence.

## Manager configuration

OIDC activates only when all required values are present:

```text
HEXDNS_IDENTITY_PROVIDER=oidc
HEXDNS_OIDC_ENABLED=true
HEXDNS_OIDC_ISSUER_URL=https://keycloak.example/realms/hexdns
HEXDNS_OIDC_AUDIENCE=hexdns-manager
HEXDNS_OIDC_AUTHORIZED_PARTY=hexdns-console
HEXDNS_OIDC_JWKS_URL=https://keycloak.example/realms/hexdns/protocol/openid-connect/certs
HEXDNS_OIDC_USERNAME_CLAIM=preferred_username
HEXDNS_OIDC_REQUIRED_ACR_VALUES=urn:example:assurance:mfa
HEXDNS_OIDC_REQUIRED_AMR_VALUES=pwd otp
HEXDNS_OIDC_MAX_AUTH_AGE_SECONDS=900
```

`HEXDNS_OIDC_CA_FILE` optionally names the trusted private-CA bundle. `HEXDNS_OIDC_ALLOW_INSECURE_HTTP` is development-only and the on-prem Compose profile fixes it to `false`. The verifier requires exact issuer, audience, and authorized-party values plus valid `exp`, `nbf`, and `iat` timing. Active OIDC also requires at least one exact ACR or AMR selector and a maximum authentication age from 1 through 86,400 seconds. Any configured ACR may match; every configured AMR must be present; all comparisons are case-sensitive; and signed `auth_time` must be integral, nonnegative, not future beyond skew, and within the maximum-age-plus-skew bound. A present malformed ACR or AMR claim fails closed even when the other selector type matches. The username claim is informational and never selects, creates, or authorizes the local user.

## BFF configuration

```text
HEXDNS_BFF_AUTH_MODE=oidc
HEXDNS_BFF_OIDC_ISSUER=https://keycloak.example/realms/hexdns
HEXDNS_BFF_OIDC_CLIENT_ID=hexdns-console
HEXDNS_BFF_OIDC_CLIENT_SECRET_FILE=/run/secrets/hexdns-bff-oidc-client-secret
HEXDNS_BFF_OIDC_REQUIRED_ACR_VALUES=urn:example:assurance:mfa
HEXDNS_BFF_OIDC_REQUIRED_AMR_VALUES=pwd otp
HEXDNS_BFF_OIDC_MAX_AUTH_AGE_SECONDS=900
HEXDNS_BFF_MANAGER_URL=https://hexdns-manager.example:8443
HEXDNS_BFF_MANAGER_CA_FILE=/tls/manager-ca.crt
HEXDNS_BFF_MANAGER_CLIENT_CERT_FILE=/tls/client.crt
HEXDNS_BFF_MANAGER_CLIENT_KEY_FILE=/tls/client.key
HEXDNS_BFF_SESSION_STORE=postgres
HEXDNS_BFF_DATABASE_URL_FILE=/run/secrets/hexdns-bff-database-url
HEXDNS_BFF_SESSION_KEYRING_FILE=/run/secrets/hexdns-bff-session-keyring
HEXDNS_BFF_RATE_LIMIT_HASH_KEY_FILE=/run/secrets/hexdns-bff-rate-limit-hash-key
HEXDNS_BFF_DATABASE_CA_FILE=/tls/database-ca.crt
HEXDNS_BFF_DATABASE_TLS_MODE=verify-full
HEXDNS_BFF_DATABASE_POOL_MAX=10
HEXDNS_BFF_DATABASE_CONNECT_TIMEOUT_MS=5000
HEXDNS_BFF_DATABASE_IDLE_TIMEOUT_MS=30000
HEXDNS_BFF_DATABASE_QUERY_TIMEOUT_MS=15000
HEXDNS_BFF_DATABASE_STATEMENT_TIMEOUT_MS=15000
HEXDNS_BFF_DATABASE_LOCK_TIMEOUT_MS=5000
HEXDNS_BFF_DATABASE_IDLE_TRANSACTION_TIMEOUT_MS=20000
HEXDNS_BFF_LOGIN_RATE_LIMIT_WINDOW_MS=60000
HEXDNS_BFF_LOGIN_RATE_LIMIT_MAX_ATTEMPTS=10
HEXDNS_BFF_LOGIN_ACCOUNT_RATE_LIMIT_WINDOW_MS=300000
HEXDNS_BFF_LOGIN_ACCOUNT_RATE_LIMIT_MAX_ATTEMPTS=10
HEXDNS_BFF_API_RATE_LIMIT_WINDOW_MS=60000
HEXDNS_BFF_API_RATE_LIMIT_MAX_REQUESTS=600
HEXDNS_BFF_RATE_LIMIT_MAX_KEYS_PER_LIMITER=20000
HEXDNS_BFF_TRUSTED_PROXY_ADDRESSES=
```

The production Compose profile mounts `/run/secrets` read-only. The database URL, session keyring, rate-limit HMAC key, and OIDC client secret must each be bounded regular non-symlink files with no group/other permissions; operator guidance uses root-owned mode `0600`. The database URL must contain one `postgresql://` value with a dedicated login, password, host, and database and no query options. TLS policy is configured separately so a secret URL cannot override certificate verification.

### OIDC client-secret rotation

The BFF validates `HEXDNS_BFF_OIDC_CLIENT_SECRET_FILE` at startup and reads the
same private file again for every OIDC token or revocation request. This allows
an approved operator to rotate a confidential-client secret without placing
the new value in the browser or restarting every BFF replica immediately:

1. Provision the new secret in Keycloak or the approved identity service and
   keep the old and new values accepted during an overlap window.
2. Write the new value to a separate root-owned mode-`0600` regular file.
3. Atomically rename that file over the configured secret path.
4. Verify a new login, refresh, and server-side logout/revocation on every BFF
   replica, then revoke and remove the old secret after the overlap window.
5. Roll back by atomically restoring the prior still-valid file if provider
   authentication fails.

The file reader is server-side and fail-closed: an unavailable or invalid file
prevents the token request before credentials are transmitted. Atomic file
replacement is required so a request sees one complete value. This is bounded
secret rotation evidence, not proof of provider-side issuance/revocation or
multi-replica production operations; see
`docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/BFF_OIDC_CLIENT_SECRET_ROTATION_IMPLEMENTATION.md`.

The keyring is JSON with one active key and one to eight canonical Base64-encoded 32-byte AES keys:

```json
{
  "activeKeyId": "2026-07-primary",
  "keys": {
    "2026-07-primary": "<canonical Base64 for a separately generated 32-byte key>",
    "2026-06-retained": "<canonical Base64 for the retained prior 32-byte key>"
  }
}
```

Do not generate or paste a real key into source, tracker, logs, or evidence. The current repository accepts software key files but does not qualify HSM/KMS custody.

The rate-limit key file contains either one independently generated canonical Base64-encoded 32-byte value or one single-line JSON bridge with one active key and up to three retained keys:

```json
{"activeKeyId":"2026-08","keys":{"2026-07":"<old canonical Base64 32-byte key>","2026-08":"<new canonical Base64 32-byte key>"}}
```

It is used only for domain-separated HMAC-SHA-256 identifiers and must not reuse a session-encryption key. Every BFF replica must receive the same complete bridge set during rotation. Missing active keys, malformed IDs, duplicate key material, weak/non-canonical values, empty rings, and rings larger than four fail startup.

Configure Keycloak with the exact callback URI, same-origin HTTPS authorization/token/JWKS/logout endpoints, RS256 token signing, access-token audience `hexdns-manager`, authorized party `hexdns-console`, stable immutable `sub`, and the configured informational username claim. Production TLS OIDC requires `HEXDNS_BFF_OIDC_MAX_AUTH_AGE_SECONDS` from 1 through 86,400 and at least one nonempty ACR or AMR selector. Values are visible-ASCII, exact, and case-sensitive: any configured ACR may match, while every configured AMR value must be present. Map them to the site-approved provider ceremony, because HexDNS validates the signed claims but does not perform the authenticator or MFA challenge. Never use a matching username as identity linkage.

Deploy the same site-approved assurance configuration to every BFF and Manager replica. A selector change does not retroactively strengthen an existing BFF session, and a refresh never advances its original assurance deadline. A mismatch between BFF and Manager fails access closed. Correct a bad selector through the reviewed configuration path, restart/canary the affected replicas, and revoke affected sessions or require reauthentication. Do not recover by removing the production selector, accepting stale claims, restoring browser bearer storage, or weakening Manager authorization.

## PostgreSQL provisioning

1. Apply Manager migrations through migration 041 with the migration identity. Migration 041 adds only a nullable, constrained, indexed domain-separated OIDC identity digest to `bff_session_state`; it adds no raw issuer, subject, or token column.
2. As a PostgreSQL administrator, run `deploy/onprem/postgres/provision-bff-session-role.sql`. It creates or hardens only the fixed `NOLOGIN` role `hexdns_bff_session_runtime`, refuses inherited roles or owned objects, revokes broad table/sequence/schema access, and grants only schema usage plus `SELECT`, `INSERT`, `UPDATE`, and `DELETE` on `bff_session_state` and `bff_rate_limit_state`.
3. Through the approved secret-management process, create a separate deployment `LOGIN` with `INHERIT`, no superuser/CREATEDB/CREATEROLE/replication/BYPASSRLS, and a generated password. Grant it only `hexdns_bff_session_runtime`.
4. Write the login URL to `hexdns-bff-database-url`; do not add Manager runtime, migration, backup, restore, or PowerDNS roles.
5. Install the database CA and require a certificate whose hostname matches the URL host. Startup performs a live least-privilege audit and refuses excess access.

The BFF tables are operational projections, not identity or authorization sources of truth. `bff_session_state` contains encrypted session/transaction payloads; `bff_rate_limit_state` contains only HMAC identifiers, counters, scopes, and windows. `users`, roles, OIDC bindings, and audit history remain Manager-owned. The BFF identity must be unable to read them.

## Binding lifecycle

Keep the BFF in local mode while provisioning initial bindings. Authenticate with an existing local actor with `security:write`. Obtain the user's immutable Keycloak `sub` through an independently trusted administrative channel; do not copy an access or refresh token into HexDNS or the browser.

- `GET /api/v1/security/identity/oidc-bindings` requires `security:read` and lists metadata only.
- `POST /api/v1/security/identity/oidc-bindings` requires `security:write`, a freshly authenticated human user principal, an `Idempotency-Key`, and `{"subject":"<immutable-sub>","userId":"<existing-active-user-id>"}`.
- `POST /api/v1/security/identity/oidc-bindings/{id}/revoke` requires `security:write`, a freshly authenticated human user principal, an `Idempotency-Key`, and an empty body.

The Manager selects the issuer. One issuer/subject and one issuer/local-user pair are permanently unique, including after revocation. If a binding is wrong, revoke it, disable OIDC, use audited local recovery, and follow an explicitly reviewed offline repair procedure. Do not edit it casually or fall back to username matching.

The accepted `HDNS-B0037` control requires the human principal after normal authentication/RBAC and before handler or store access. An otherwise authorized machine API token receives a generic non-cacheable denial and one redacted audit; denied create persists no binding, and denied revoke preserves the active binding. Metadata-only listing remains explicitly machine-readable. Exact fresh-PostgreSQL lifecycle, aggregate, pinned Keycloak, complete security, and stable regression evidence pass. This correction is not acceptance of the separate out-of-band subject-verification, linking, or recovery ceremony; identity, release, production, and GA therefore remain **NO-GO / UNVERIFIED**.

## Session, cookie, and capacity boundary

- Production session: `__Host-hexdns_session`; `Path=/`; HttpOnly; Secure; SameSite=Strict; no Domain; 15-minute absolute and 5-minute idle defaults.
- Login transaction: `__Host-hexdns_oidc`; HttpOnly; Secure; SameSite=Lax; five-minute default.
- `secureCookies=false` is accepted only with an explicit `http://` development origin. The BFF rejects that downgrade for any HTTPS public origin, so a production wiring mistake cannot issue a script-inaccessible-but-non-Secure session cookie.
- Browser storage: no access, refresh, ID, or Manager bearer tokens. The CSRF value is held only in JavaScript module memory.
- PostgreSQL storage: SHA-256 cookie/transaction key only; AES-256-GCM ciphertext plus key ID, nonce, tag, bounded revision/kind/auth-mode/expiry metadata. OIDC session rows also carry a domain-separated SHA-256 identity projection authenticated with the encrypted payload. Plaintext browser values, issuer, subject, OAuth tokens, Manager token, and CSRF value are not columns.
- Shared semantics: sessions survive BFF replacement/restart, logout revokes every replica, OIDC transactions are one-time across replicas, refresh rotation is serialized, exact `invalid_grant` containment is serialized per identity, and capacity/expiry reclamation is shared.
- Authentication assurance: production TLS OIDC sessions require an exact configured ACR or AMR policy and signed `auth_time`; the server row and cookie are capped at the original assurance deadline, refresh cannot extend it, and the Manager independently requires signed access-token assurance before binding/RBAC on every request.
- Login budget: shared through PostgreSQL, ten requests per sixty seconds by default, keyed by a domain-separated HMAC of the direct socket peer.
- Local-login account budget: independently shared through PostgreSQL, ten requests per five minutes by default, keyed by a domain-separated HMAC of a bounded account class. ASCII usernames are trimmed/lowercased; invalid input shares `invalid`; all non-ASCII input shares `non_ascii` until one versioned JavaScript/Go canonicalizer exists. It counts every attempt before authentication and does not replace Manager failed-password lockout.
- Authenticated API budget: shared through PostgreSQL, 600 requests per sixty seconds per opaque session by default; logout remains available.
- Window time: PostgreSQL `clock_timestamp()`, not individual BFF host clocks. Row locks, deterministic per-HMAC-alias advisory locks, and per-scope capacity locks serialize concurrent counting, alias consolidation, and bounded new-key admission.
- Failure behavior: rate-limit storage failure returns generic no-store `503` before credential or token forwarding; exhaustion returns no-store `429` with `Retry-After`.

## Trusted reverse-proxy identity

The default remains direct socket-peer identity: with an empty `HEXDNS_BFF_TRUSTED_PROXY_ADDRESSES`, all forwarding headers are ignored. A reverse-proxy deployment may set a comma-separated list of at most sixteen unique exact numeric IPv4/IPv6 addresses for the final proxy hop. Do not configure DNS names, CIDRs, client networks, broad load-balancer ranges, or addresses that are not the observed direct BFF socket peers.

Every configured proxy must delete any inbound forwarding value and overwrite `X-Forwarded-For` with exactly one validated numeric client address on every `/api/` request. A trusted peer with a missing, malformed, oversized, comma-separated, or chained value receives generic no-store `400 BFF_PROXY_IDENTITY_INVALID` before Manager credentials or tokens are forwarded. A non-matching peer cannot select its limiter identity through the header; the direct socket peer remains the identity. The BFF does not parse RFC 7239 `Forwarded` or multi-hop chains.

Secure and authenticate the proxy-to-BFF link, deny ordinary direct access to the BFF, and canary every proxy/BFF replica with the same reviewed address set. Verify that the proxy overwrite rule applies to all `/api/` paths, distinct clients receive distinct peer budgets, spoofed/chained values fail or are ignored at the documented boundary, and proxy failover does not change the accepted last-hop identity unexpectedly. The source-level parser and enforcement are tested; this live deployment boundary is not yet qualified.

Rollback by clearing `HEXDNS_BFF_TRUSTED_PROXY_ADDRESSES` and canary-restarting the BFF. Clients behind one proxy then share the proxy's peer budget. This does not alter encrypted token custody, sessions, Manager data, or DNS serving state.

## Rate-limit HMAC-key rotation

1. Upgrade every BFF replica to a build containing the keyring implementation while leaving the existing legacy single key unchanged.
2. Generate a new independent 32-byte key through the approved custody system. Deploy the same JSON bridge to every replica with the old key active and the new key retained. Do not advance until no old-only replica remains.
3. Deploy the same complete bridge set with the new key active and the old key retained. Mixed active order during this phase is supported: the store locks all known aliases, sums their unexpired counts up to the configured limit, retains the latest window, and writes one active counter row.
4. After every replica is new-active, wait at least the longest configured login/API rate-limit window. Then remove the old key everywhere and canary/restart replicas again.

Rollback during steps 2–3 restores the old key as active while retaining the complete two-key bridge. Do not jump directly from old-only to new-active, deploy different bridge sets, remove the retained key early, or run replicas with no common key; those configurations can split budgets. The process cannot attest another replica's key set, so deployment review must enforce this invariant. The bounded PostgreSQL concurrency tests cover old-only/old-active overlap and opposite active order, but live multi-replica and database-failover rotation remain unqualified.

## Session-encryption key rotation

1. Inventory `SELECT encryption_key_id, count(*) ... GROUP BY encryption_key_id` using an authorized administrative path; the BFF runtime identity must not receive aggregate access outside its table privileges.
2. Generate a new independent 32-byte key through the approved custody system. Add it to `keys` and make its ID `activeKeyId`; keep all old keys.
3. Atomically replace the private keyring on every BFF host. Canary/restart replicas and verify readiness before completing rollout. Mixed replicas are safe only while all of them retain every key needed by existing rows and agree on the active key for new writes.
4. Retain old keys for at least the longest session/OIDC transaction lifetime and until no row references the old key ID. The current implementation does not eagerly re-encrypt rows.
5. Remove an old key only after the observation above, then restart/canary all replicas again.

If an in-use key is lost or prematurely removed, decryption fails closed with no Manager request. Restore the authorized retained key if possible; otherwise remove affected session rows through an approved recovery procedure and require reauthentication. Never log ciphertext, key material, OAuth tokens, or raw cookie values.

## Certificate rotation decision and BFF-to-Manager rotation

Use this decision before changing any certificate:

| Certificate purpose | Rotation owner | HexDNS action |
| --- | --- | --- |
| Application/workload HTTPS, DoT, or DoH certificate | Approved site CA, SecureCommKit, or HexShield trust plane | HexDNS does not issue, install, renew, or revoke it. If ACME DNS-01 is used, HexDNS publishes only the temporary `_acme-challenge` TXT proof. |
| Browser-facing console/BFF server certificate | Site PKI/deployment operator | Replace the pair in `HEXDNS_CONSOLE_TLS_DIR`, then send `SIGHUP` to `admin-console`; the process keeps the last valid pair if replacement validation fails. |
| BFF client certificate used to call Manager | Site PKI/deployment operator | Replace the client bundle in `HEXDNS_CONSOLE_TLS_DIR`, then send `SIGHUP` to `admin-console`; the BFF validates the key pair, validity, client-auth usage, and custody before activation. |
| Manager server certificate or client-CA trust bundle | Site PKI/deployment operator | Replace files in `HEXDNS_MANAGER_TLS_DIR`, then send `SIGHUP` to `manager-api`; the listener keeps the previous valid certificate/trust pool on a failed reload. |
| Agent node identity certificate | Manager enrollment/renewal policy, backed by site PKI | Use the opt-in Agent renewal/key-rotation path documented below; this is node identity, not an application certificate. |

For the on-prem management Compose profile, the service names are `admin-console`
and `manager-api`. Reload the Manager trust/certificate first, verify a healthy
request, and then reload the BFF. The individual commands are:

```text
docker compose -f deploy/onprem/docker-compose.vm1-management.yml kill -s SIGHUP manager-api
docker compose -f deploy/onprem/docker-compose.vm1-management.yml kill -s SIGHUP admin-console
```

Run those commands only after the replacement files have been staged and checked
by the approved PKI procedure, and only continue to the second command after the
first reload is healthy. They reload the processes; they do not request a new
certificate from a CA. Do not place a workload certificate or private key in the
DNS record model, Manager database, browser storage, or ACME challenge value.

### BFF-to-Manager certificate ownership and rotation

HexDNS DNS records do not rotate application or workload certificates. HexDNS may publish an ACME DNS-01 TXT proof for an authorized automation principal, but the application/trust plane remains responsible for ordering, issuing, installing, renewing, revoking, and auditing the resulting certificate. In an integrated deployment that owner is the approved site CA or SecureCommKit/HexShield trust service; HexDNS only consumes the BFF client certificate/key and Manager CA bundle that it receives through the deployment boundary.

Production Compose keeps two private-key bundles separate: the Manager mounts its server certificate/key from `HEXDNS_MANAGER_TLS_DIR`, while the console/BFF mounts its browser-facing server certificate/key and its Manager client certificate/key from `HEXDNS_CONSOLE_TLS_DIR`. The BFF loads its Manager CA, client certificate, and client key at startup and can replace the complete outbound bundle on `SIGHUP` only after the replacement parses and validates; a failed replacement retains the last valid bundle. The browser-facing BFF server certificate/key now reloads on `SIGHUP` after a complete bounded pair is readable. The Manager server certificate/key, configured client-CA trust pool, and outbound PowerDNS HTTPS client bundle reload on `SIGHUP`, each retaining its last valid value when replacement parsing fails. The current Manager switch named `HEXDNS_TLS_REQUIRE_CLIENT_CERT_FOR_AGENT` applies to the complete TLS listener, so every caller of port 8443—including the BFF—must present a certificate accepted by that listener.

At startup and on each BFF transport reload, the BFF opens the configured client private key without following a final symbolic link. It requires a regular file, a size from 1 byte through 64 KiB, and no group/other permission bits; exposed mode, symbolic-link, empty, oversized, missing, unreadable, FIFO, and device paths fail closed with a generic path-free error. The guard reads through the verified descriptor and closes it on every path. It parses the X.509 leaf and private key, proves correspondence, checks the current validity interval, rejects a CA-marked leaf, and requires the explicit TLS `clientAuth` extended-key usage. Additional EKUs are not rejected. It does not replace deployment ownership checks, validate the complete chain locally, check revocation, establish production trusted time, or qualify production trust-plane rotation. The BFF reloads the bounded CA/client pair on `SIGHUP`; the separate browser-facing server certificate reload is bounded by `tls-reload.mjs` and `SIGHUP`.

Use this documented production rotation sequence only after the deployment's CA, identity profile, overlap interval, monitoring, and rollback authority are approved:

1. The trust-plane owner issues a replacement BFF client certificate for the same approved workload identity with client-auth usage. Keep the old certificate valid during overlap.
2. Confirm the Manager client-CA bundle trusts the replacement chain. For a CA rollover, deploy an old-plus-new overlap bundle and send `SIGHUP` to one Manager before presenting a new-chain BFF certificate.
3. Stage the replacement `client.crt` and matching `client.key` as a private, non-symlink pair outside the running read-only mount, verify ownership/mode and key-to-certificate match through the approved trust tooling, then atomically switch the mounted bundle.
4. Send `SIGHUP` to one BFF replica. Verify readiness and a real authenticated Manager request before continuing. The browser must still expose only the opaque session cookie and zero bearer storage.
5. Roll the remaining BFF replicas, verify Manager authentication/authorization and error rates, then retire or revoke the old client certificate only after no old replica remains.
6. After a CA-overlap interval, remove the retired CA from Manager client trust in a separately canaried `SIGHUP` reload. A server-certificate-only replacement, a BFF outbound bundle replacement, a Manager client-CA trust replacement, and a PowerDNS outbound HTTPS bundle replacement may use their respective validated `SIGHUP` reloads; production CA rollover acceptance remains a separate gate.

Rollback restores the prior still-valid non-CA `clientAuth` certificate/key pair and overlapping CA bundle, then sends `SIGHUP` to the affected BFF and Manager replicas. If Manager client trust was already contracted, restore the overlap bundle and reload/canary the Manager before retrying the BFF. Do not weaken verification, switch the Manager link to HTTP, reuse the Manager server private key as the BFF client key, or restore browser bearer storage. This repository proves one generated site-test-CA mTLS lifecycle, wrong-purpose startup rejection, no-client-certificate rejection, and bounded inbound/outbound/client-trust `SIGHUP` reload paths. It does not automate or qualify production issuance, revocation, complete-chain/revocation policy, trusted-time operations, CA rollover, or rolling-restart procedure.

Commit `f5d3595` provides the filesystem-custody correction: expected-red was 1/4, corrected custody cases are 4/4, and the full-layout BFF/OIDC unit set is 67/67. Exact reviewed source `8ebca251` passed frontend aggregate 143/143, live confidential Keycloak/Manager mTLS, complete security, and stable regression including scheduler 61/61. Production provisioning, rotation/revocation/CA-rollover execution, rolling restart acceptance, and broader independent identity QA/UAT remain pending.

## Rollback and limitations

Production TLS requires PostgreSQL unless `HEXDNS_BFF_ALLOW_PROCESS_LOCAL_SESSION_STORE=true` is explicitly paired with `HEXDNS_BFF_SESSION_STORE=memory`. This is a bounded rollback mode: it invalidates shared sessions, loses state on restart, and must never restore `localStorage` bearer storage. Database TLS can be disabled in a production-TLS console only with the separate explicit `HEXDNS_BFF_ALLOW_INSECURE_DATABASE=true` rollback override; that state is not production acceptable.

Deploy migration 041 before the `ad0edb1` BFF image. New code can contain legacy OIDC rows whose identity projection is `NULL`, but do not claim a rolling mixed-version deployment: older replicas do not participate in the new per-identity advisory-lock protocol. To roll back, deploy the prior BFF, remove or revoke affected sessions through an approved procedure, and require reauthentication. The nullable column and partial index may remain. Never restore browser bearer storage; DNS serving state is unaffected.

- Shared encrypted session, transaction, revocation, and capacity state is implemented. Database failover, pool saturation, load/soak, replica rolling upgrade, and session-encryption-key rotation/loss drills remain unqualified.
- The row lock spans the bounded provider refresh request to serialize token rotation. This uses one pool connection for at most the provider timeout and has not been load-qualified.
- Shared fixed-window peer/account/API limits, the bounded HMAC overlap keyring, and exact-address single-last-hop trusted-proxy enforcement are implemented. A live protected proxy-to-BFF link, mandatory overwrite rule, direct-access denial, proxy failover, and common replica configuration remain unqualified. Progressive delay, failed-attempt-only account lockout, adaptive abuse detection, correlation, cross-replica bridge-set attestation, a versioned cross-language Unicode canonicalizer, and a live qualified HMAC-key rotation/failover drill remain absent. Fixed windows permit boundary bursts; direct deployments and unconfigured proxies aggregate by socket peer; shared invalid/non-ASCII account buckets can cause cross-account denial; distributed unknown usernames can fill the bounded account-key capacity and fail new keys closed.
- Exact `invalid_grant` same-identity containment and one redacted process event are implemented, but external collection/retention, alert routing, provider refresh-token reuse evidence, and a confirmed-compromise response workflow are not. Signed provider ACR/AMR and authentication age are enforced independently at BFF session establishment and Manager access-token authentication. Bounded OIDC, local-browser, and direct-Manager human-action reauthentication are implemented, but no accepted provider-subject verification UI/ceremony, user auto-provisioning, group/role mapping, or HexDNS-owned MFA ceremony exists.
- A bounded live Keycloak 26.7.0 confidential-client login/refresh/logout journey exists with a random per-run secret delivered only through a private mode-`0400` BFF file, real Manager authorization through a durable issuer/subject binding, CA-validated dedicated BFF client-certificate authentication, and encrypted least-privilege PostgreSQL BFF custody. Accepted production OIDC-secret and client-certificate provisioning/rotation/revocation, CA rollover, provider outage, signing-key rotation, clock-skew, PostgreSQL-store restart/failover/load, protected proxy/link/HA, independent UAT, and production evidence do not exist.
- LDAP bind, TOTP enrollment, WebAuthn registration, HexDNS-owned MFA challenge enforcement, accepted high-risk API-token policy, and provider MFA ceremony remain future work. Local and direct-Manager action reauthentication delegate password or provider validation to the existing authenticator and do not create a new authenticator or MFA ceremony.

## Evidence

- `hexdns-console/server/bff-session.mjs`: cookie/session behavior, PKCE transaction, refresh, exact-`invalid_grant` containment decision, redacted event hook, local revocation ordering, bounded provider cleanup, CSRF, and abuse controls
- `hexdns-console/server/oidc-client.mjs`: exact ACR/AMR configuration, `acr_values`/`max_age` authorization request, and signed `acr`/`amr`/`auth_time` enforcement
- `hexdns-console/server/oidc-client.mjs`: issuer-origin-validated discovery, code exchange, refresh, exact HTTP 400 `invalid_grant` classification, access/refresh-token revocation, generic failure handling, and metadata-absent logout fallback
- `hexdns-console/server/bff-session-store.mjs`: encrypted memory/PostgreSQL store contract, OIDC identity projection, legacy-row compatibility, per-identity containment locks, encryption and HMAC keyrings, alias consolidation, transactions, capacity, and privilege audit
- `hexdns-console/server/bff-session-store.test.mjs`: encryption, AAD tamper, encryption/HMAC keyring validation, URL, role SQL, and production-wiring tests
- `hexdns-console/server/bff-session-postgres.test.mjs`: fresh PostgreSQL replica/restart, HMAC rotation/concurrency, revocation, one-time transaction, refresh serialization, same-identity containment, legacy rows, tamper, capacity, and privilege denial
- `services/manager-api/migrations/038_bff_encrypted_session_state.sql`: constrained encrypted-state projection and expiry indexes
- `deploy/onprem/postgres/provision-bff-session-role.sql`: fixed least-privilege capability role
- `deploy/onprem/images/console-server.mjs`: production store/TLS/file/timeout startup policy and allowlisted JSON containment-event logger
- `deploy/onprem/docker-compose.vm1-management.yml`: production defaults and read-only secret mount
- `services/manager-api/migrations/023_oidc_identity_bindings.sql`: durable identity-link uniqueness and foreign keys
- `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/BFF_SHARED_SESSION_CUSTODY_IMPLEMENTATION.md`: exact-source implementation and QA evidence
- `services/manager-api/migrations/039_bff_shared_rate_limits.sql`: shared fixed-window state and constraints
- `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/BFF_SHARED_RATE_LIMITING_IMPLEMENTATION.md`: exact-source implementation and QA evidence
- `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/BFF_RATE_LIMIT_KEY_ROTATION_IMPLEMENTATION.md`: active/retained HMAC rotation, senior-review race fix, exact QA, and remaining operational limits
- `services/manager-api/migrations/040_bff_account_rate_limits.sql`: transactional account-scope expansion
- `services/manager-api/migrations/041_bff_oidc_identity_containment.sql`: nullable constrained identity projection and partial lookup index
- `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/BFF_ACCOUNT_RATE_LIMITING_IMPLEMENTATION.md`: account-limiter semantics, exact-source verification, senior review, rollout and remaining tradeoffs
- `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/BFF_TRUSTED_PROXY_IDENTITY_IMPLEMENTATION.md`: exact-address proxy identity semantics, negative coverage, rollout boundary, exact-source verification and remaining live acceptance
- `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/BFF_TOKEN_REVOCATION_IMPLEMENTATION.md`: standard provider cleanup, local-deletion ordering, negative security coverage, exact aggregate, and remaining live lifecycle limits
- `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/BFF_OIDC_INVALID_GRANT_CONTAINMENT_IMPLEMENTATION.md`: conservative containment semantics, schema/concurrency boundary, rollout/rollback, exact-source QA, and remaining live limits
- `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/BFF_LOCAL_ACTION_REAUTHENTICATION_IMPLEMENTATION.md`: local freshness, same-user password reauthentication, encrypted token replacement, deliberate retry, exact QA, and remaining direct-Manager boundary
- `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/MANAGER_DIRECT_ACTION_REAUTHENTICATION_IMPLEMENTATION.md`: authoritative Manager freshness, local/OIDC timestamp provenance, API-token separation, stale password-change denial, exact QA, recovery, and remaining production boundary

At source `bae932a58cc7b6ab23303deb6e4534594ad1d610`, PostgreSQL BFF integration passed 12/12, focused BFF/OIDC passed 50/50, and the exact Docker aggregate passed all 40 migrations, build/security/lint/scans, and 143/143 browser contracts with zero flaky/skipped/unexpected results. Retained run `t0395-bae932a5-12082` has SHA-256 `f883735de208974ff9d101a51c102b14530b2c48ff73ce8dfdf06fa5f65989b3`. Manager/Agent unit, complete security, and stable regression gates also pass; the reviewed scheduler run passed 61/61 scenarios across all 40 migrations. This is same-daemon evidence, not live reverse-proxy/link qualification, live Keycloak, refresh-reuse detection, independent QA/UAT, or production acceptance.

At exact accepted source `8335c38d5dffc46e1791a430a0f7a7678d2aac44`, run `t0395-8335c38d-75378` passed all 41 migrations, PostgreSQL BFF 14/14, focused BFF/OIDC 62/62, builds, zero-error lint, scans, and 143/143 browser contracts with zero skipped, flaky, or unexpected outcomes. Retained evidence SHA-256 is `0c22ecd4340ce44637091ce8e9f282af41e08618257811516480039b7e96b426`. Complete security and the lab-backed stable regression passed; scheduler QA passed 61/61 across all 41 migrations. This remains same-daemon evidence, not live Keycloak/reuse detection or accepted event operations, mixed-version qualification, independent UAT, or production acceptance.

Historical pre-mTLS checkpoint: at exact source `bb52c1f92e1c1698b23be4dbc84827637e7c634d`, `make live-oidc-smoke` passed as `b0008-live-oidc-bb52c1f9-84030` against exact-digest Keycloak 26.7.0. It verified confidential-client authentication, authorization code with PKCE S256, discovery/JWKS, the exact bound Manager actor, one encrypted PostgreSQL session row before logout and zero afterward, BFF runtime-role denial from the Manager users relation, refresh, logout/provider cleanup, rejection of the retained refresh credential, a short-lived Secure/HttpOnly/SameSite=Strict cookie, and zero browser bearer/localStorage/sessionStorage exposure. The random per-run client secret was delivered only through a private mode-`0400` BFF file and is absent from retained evidence. Retained evidence SHA-256 is `e74437ae81fd46b12b8650bc2f77f0ad1a06dbc23b56a825a548459ef5bce05b`. The same source passed frontend aggregate `t0395-bb52c1f9-83188` and scheduler `t0370-bb52c1f9-1784294071-88055`. That historical fixture used fixture-only secret provisioning, an internal HTTP BFF-to-Manager link, single instances, and lab TLS trust bypass; the current mTLS checkpoint immediately below supersedes only the HTTP-link limitation.

At exact source `c3de3b31dfc5f5a3892fd8437706a6f667276111`, `make live-oidc-smoke` passed as `b0008-live-oidc-c3de3b31-14136` with schema-v4 evidence SHA-256 `89492e2220cd4f27f0913ba36b2664db1d036bfdab711bf836c78efb0ddc3974`. It additionally proves CA-validated BFF-to-Manager HTTPS, dedicated client-certificate presentation, Manager rejection without a client certificate, isolated Manager/BFF TLS volumes, and successful OIDC-authorized Manager calls. Exact aggregate `t0395-c3de3b31-22479` passed PostgreSQL BFF 14/14, BFF/OIDC 64/64, builds, zero-error lint, scans, and 143/143 browser contracts; evidence SHA-256 is `61139f11955cb4d7b6382b705a6ac15627f6a2b2e4a7935e6498a2ff30f5f309`. Complete security and lab-backed regression passed, including scheduler `t0370-c3de3b31-1784298939-18215` at 61/61. The generated site-test CA, `ignoreHTTPSErrors` browser boundary, single instances, fixture credentials, and unexecuted production rotation procedure keep this bounded lab evidence rather than production acceptance.

At exact source `fac09fa96cbe0d51d6a934fcfd62942eb63803c4`, the BFF additionally fails startup for a malformed certificate, mismatched private key, not-yet-valid certificate, or expired certificate and accepts the live mode-`0400` current pair. Aggregate `t0395-fac09fa9-25170` passes PostgreSQL BFF 14/14, BFF/OIDC 69/69, and 143/143 browser contracts; retained SHA-256 is `9916abcefff21c0637afd29820b0fbbb641734edb8f333d571bc530f047f2518`. Live run `b0008-live-oidc-fac09fa9-26148` passes with retained SHA-256 `fdad59b991ce7991c6d14f668ee4a58a6338b89db5b39a831dcc68dedf3b5d25`; complete security and scheduler regression `t0370-fac09fa9-1784316983-30404` at 61/61 also pass. Rotation still means the approved trust plane stages a valid pair and operators restart the BFF; HexDNS does not issue or rotate the application/transport certificate.

At exact source `f8df6393cb489691626feebbd548cc6fb1a8b582`, expected-red assurance coverage was 0/12, final targeted coverage is 13/13, and complete BFF/OIDC coverage is 82/82. Aggregate `t0395-f8df6393-55100` passed all 41 migrations, PostgreSQL BFF 14/14, and browser contracts 143/143; retained SHA-256 is `75a92aace2b5a2f3f7688d29014d1b0a1db9c07af2a6982a2bb82eb6325f56da`. Live Keycloak run `b0008-live-oidc-f8df6393-55733` passed login, one refresh, bounded authentication assurance, Manager authorization, logout cleanup, and zero browser token exposure; retained SHA-256 is `76415f1d355d2558a0dc264445e2f1bfed5bd93ae327621f47abec8fa84823f6`. Complete security and scheduler regression `t0370-f8df6393-1784321539-59794` at 61/61 also pass. This is bounded provider-signed session-establishment assurance; at that checkpoint production MFA and action-specific step-up acceptance were still open.

At exact source `a2818ef235573bc021e65278c448beb1e414b896`, Manager assurance began with a 0/4 configuration/constructor checkpoint and a 4/21 signed-claim checkpoint in which all 17 denial cases exposed the prior direct-call bypass. Final new focused coverage is 39/39; the complete Manager suite and vet pass. Aggregate `t0395-a2818ef2-81368` remains 143/143 with retained SHA-256 `6f83185ffe6a3bfbd874b335474ac0ffa77f16af71042f70cd64443cc21d98be`. Live Keycloak run `b0008-live-oidc-a2818ef2-81993` separately records provider and Manager assurance enforcement over validated mTLS with retained SHA-256 `fbb35b30719be28f56520d7d175ec7225d48f44c6622bd9df7cf7a3e7d5fcc06`. Complete security and scheduler regression `t0370-a2818ef2-1784325657-86057` at 61/61 pass. This is bounded signed access-token enforcement before binding/RBAC, not provider MFA-ceremony, step-up, or production identity acceptance.

At exact source `ed86e2152c5923ec1409cf68ab07d07668a70fb3`, action step-up began with 0/5 focused cases plus separate Strict-cookie callback and contradictory-present-cookie 0/1 checkpoints. A live post-step-up refresh failure then produced a 91/92 provider-grant expected-red checkpoint before correction. Aggregate `t0395-ed86e215-25252` passes all 41 migrations, PostgreSQL BFF 15/15, BFF/OIDC 92/92 and browser/API/mock 143/143; retained SHA-256 is `02437e3b4160a8aefe2e26a72b8960767cb254b08f767ccc44f62a58c2579c5c`. Live Keycloak run `b0008-live-oidc-ed86e215-25941` passes stale-write denial without Manager forwarding, same-identity provider reauthentication, deliberate retry, replacement refresh, logout-only revocation and zero browser token exposure; retained SHA-256 is `8c11f93b503698a06f6e5e2f26d338762a7a7031b1aa8d14b584c49563731dfa`. Complete security and scheduler regression `t0370-ed86e215-1784335357-30000` at 61/61 pass. This is bounded OIDC browser action freshness, not provider MFA-ceremony, local-auth/direct-Manager action assurance, broad UAT, or production identity acceptance.

At exact source `01d6a78211c4227e5d44da662a5c4ddad9f49a39`, the new local freshness and password recovery checkpoints began at 92/96 server and 7/13 focused client cases. Aggregate `t0395-01d6a782-57339` passes all 41 migrations, PostgreSQL BFF 16/16, BFF/session/OIDC 101/101, client/error 16/16, CSP/SSR 6/6 and browser/API/mock 144/144; retained SHA-256 is `49ce5288f3a95dcdabb7dc61db616b66cbd22a30f4045c11bde7e8105258027f`. Complete security and scheduler regression `t0370-01d6a782-1784341563-59237` at 61/61 pass. The bounded browser path proves a password-only request, renewed CSRF after wrong credentials, same-user return, deliberate retry, no automatic mutation replay, and no browser bearer. This is bounded local-browser action freshness, not direct-Manager assurance, broad independent UAT, or production identity acceptance.

At exact source `e9b77fdb4fbe8f668cda55c7fe7a6925a3073fc9`, direct-Manager expected-red coverage first proved a six-minute-old local session could invoke a protected mutation. Aggregate `t0395-e9b77fdb-80816` passes all 41 migrations and browser/API/mock 144/144. Focused fresh-PostgreSQL run `b0035-e9b77fdb-1784346297-81524` proves fresh mutation, stale mutation/password-change denial, safe reads, new-login deliberate retry, old-session denial, redacted audits, no replay, and no sensitive output exposure. Complete security and scheduler regression `t0370-e9b77fdb-1784346806-85676` at 61/61 pass. This is bounded direct-Manager human-action freshness, not accepted provider MFA ceremony, high-risk API-token policy, production trusted time/identity HA, broad independent UAT, or production acceptance.

At exact source `d7d0be605b27c4b06e49da9839d7db37c35777bb`, three generated wrong-purpose certificate cases were 0/3 against the prior implementation. Corrected focused Manager mTLS coverage is 9/9 and complete BFF/OIDC coverage is 85/85. Aggregate `t0395-d7d0be60-97603` passed 143/143 browser contracts with retained SHA-256 `c1fc858a5993309b1512c685127194004b3e20e2a24651063d85b3e1cc9d7f68`. Live run `b0008-live-oidc-d7d0be60-98281` accepted the generated non-CA `clientAuth` leaf over validated mTLS with retained SHA-256 `6c9d7a1e5c841439279eefdb453f7e2273fc0a241e7b6c1f2a94562b80191093`. Complete security and scheduler regression `t0370-d7d0be60-1784328271-3052` at 61/61 pass. This is bounded startup leaf-purpose validation, not complete local chain, revocation, hot-reload, trusted-time, production rotation, or CA-rollover acceptance.

At exact source `69107c81da060663c6b0a206b1c015fd91bbb8eb`, the credential-administration sub-policy passes fresh-PostgreSQL run `b0036-69107c81-1784350610-24006`, aggregate `t0395-69107c81-24255`, complete security, and scheduler `t0370-69107c81-1784351449-29615`. Credential create, rotate, and both revoke forms require a fresh human session after authentication/RBAC; API tokens remain scoped machine principals and cannot satisfy that ceremony; explicitly scoped prefix inventory remains readable. This changes neither the BFF cookie/server-token model nor provider tokens, subject binding, MFA ownership, certificate lifecycle, Agent, desired state, or DNS. Other high-risk machine-route decisions and production identity acceptance remain open.

At exact source `247e0acd66e0baad8df5332c11dfff643ca58e0a`, OIDC binding create/revoke also require a fresh human after authentication/RBAC. Fresh-PostgreSQL `b0037-247e0acd-1784354817-50273` proves machine create/revoke denial with exact state `1|1|2|2`; aggregate `t0395-247e0acd-50516` passes 144/144; pinned Keycloak `b0008-live-oidc-247e0acd-51389` proves the human-created binding, validated mTLS, encrypted session custody, refresh/logout, and zero browser bearer/Web Storage; complete security and scheduler `t0370-247e0acd-1784356479-58004` at 61/61 pass. Metadata-only machine reads remain scoped. Subject verification/linking/recovery, provider MFA ceremony, production provider/secret/certificate/HA/key-rotation operations, other high-risk machine-route decisions, and broad identity acceptance remain open.
