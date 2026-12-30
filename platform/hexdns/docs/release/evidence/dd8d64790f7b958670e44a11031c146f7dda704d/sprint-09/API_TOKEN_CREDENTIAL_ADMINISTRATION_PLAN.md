# API-token credential administration plan

## Verified defect

`HDNS-B0036` covers one bounded part of the remaining high-risk API-token policy beneath `HDNS-B0008`. The Manager already rejects API-token creation when the authenticated actor is itself an API token. The rotate and revoke handlers do not perform that principal-type check, however, and their routes rely only on `security:write`. A scoped API token owned by a sufficiently privileged user can therefore rotate any stored API token and receive its replacement raw value, or revoke any stored API token.

The credential remains subject to authentication, owner-role RBAC, and its explicit scope. Those controls establish permission but do not make a machine principal an acceptable administrator of other machine credentials. Rotation also creates replacement secret material before the store mutation, so this guard must run before the handler rather than after a failed write.

## Bounded target behavior

- Require a human user principal for API-token create, rotate, revoke, and delete routes after normal authentication and RBAC checks.
- Retain the existing action-freshness gate for the human mutation. A machine credential cannot satisfy or bypass that ceremony.
- Return the existing generic `403 FORBIDDEN` envelope for an otherwise authorized API token, append one redacted denial audit, and never invoke the credential handler.
- On denied rotation, generate and return no replacement raw token. On denied rotation or revocation, preserve the target token hash, expiry, revocation state, and usability.
- Keep read-only token listing and the prefix-only token report on their existing `security:read` path. Keep unrelated explicitly scoped machine operations, including the existing zone-write and ACME DNS-01 paths, unchanged.
- Add no database migration and expose no new browser credential or OAuth token. The BFF continues to hold browser-facing Keycloak tokens only on the server.
- Keep broader machine-principal policy for security-provider mutation, break-glass, workflow decision/execution, restore, DNS apply, topology, TSIG, and deployment routes as separate reviewed work; this slice must not claim complete high-risk API-token policy acceptance.

## Test-first and acceptance plan

Expected-red route tests will create a security-scoped machine token and prove that it can currently rotate and revoke another credential. Corrected coverage will require both operations to fail before handler effects, verify that no raw replacement value is returned, prove the original target token remains valid and unchanged, inspect the redacted denial audit, and retain authentication/RBAC precedence. Existing coverage must continue to prove that API tokens cannot create API tokens or use the human password-change route, that safe prefix-only inventory remains available when explicitly scoped, and that unrelated scoped machine operations are not reclassified as human sessions.

Developer verification will run the focused Manager tests and complete Dockerized Manager suite. Independent runtime QA will use a fresh PostgreSQL store to create human and machine credentials, deny machine rotation and revocation, prove continued target-token use, then complete the same operations with a fresh human session. Exact frontend aggregate, security, stable regression, documentation, tracker, traceability, formatting, secret scanning, and cleanup evidence are required before `HDNS-B0036` can be Done.

## Recovery

If legitimate credential administration is interrupted, use a newly authenticated authorized human session or the documented local recovery path. Reverting this guard reopens machine-to-machine credential administration and is not an acceptable production workaround. Recovery must not broaden token scope, disable RBAC or action freshness, expose a raw token outside the one-time human response, restore browser bearer custody, mutate DNS serving state, or change Agent, certificate, desired-state, or database schema.
