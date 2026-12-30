# OIDC identity-binding administration plan

## Verified defect

`HDNS-B0037` covers another bounded part of the remaining high-risk API-token policy beneath `HDNS-B0008`. OIDC binding create and revoke routes currently rely only on `security:write`. A scoped API token owned by a sufficiently privileged user can therefore persistently bind an external provider subject to an existing active HexDNS user. Manager authentication immediately treats that binding as authoritative and resolves the provider identity to the target user's local roles. The machine credential can also revoke an active binding and remove that provider access.

The credential is authenticated, constrained by its explicit scope, and authorized through the owner's local roles. Those controls establish permission but do not provide the human identity-linking ceremony required for a persistent authentication mapping. The guard must execute before the handlers so denied requests cannot disclose whether OIDC is configured, parse attacker-controlled binding data, look up a target user, or mutate the binding store.

## Bounded target behavior

- Require a fresh human user principal for OIDC identity-binding create and revoke routes after normal authentication and RBAC checks.
- Return the existing generic non-cacheable `403 FORBIDDEN` envelope for an otherwise authorized API token, append one redacted `authz.human_principal_required` audit event, and never invoke the binding handler.
- Denied create persists no issuer/subject/user binding and leaves the external identity unauthorized. Denied revoke preserves the active binding and leaves the already-bound external identity authorized as the same local user.
- Keep metadata-only binding listing on its existing explicit `security:read` path. Do not expose OAuth tokens or make unrelated scoped machine operations human-only in this slice.
- Retain immutable one-per-issuer subject and local-user uniqueness, server-selected issuer, active-user validation, and transactional mutation plus audit behavior for authorized human requests.
- Add no database migration and expose no new browser credential or OAuth token. The BFF continues to hold browser-facing Keycloak access, refresh and ID tokens only in encrypted server-side custody; the browser continues to hold only its hardened opaque cookie.
- Do not claim an accepted provider-subject verification, linking, recovery, MFA, production secret/certificate, HA, or broad UAT ceremony from this principal guard alone.

## Test-first and acceptance plan

Expected-red route tests will create a `security:read`/`security:write` machine credential and independently prove that it can currently create a binding that enables OIDC authentication as the selected local user and revoke a binding that disables that access. Corrected coverage will require generic denial before handler effects, no persisted create, unchanged active revoke target, matching OIDC authentication results, metadata-only machine listing, exactly one redacted denial event, and authentication/RBAC precedence. A fresh authorized human session must continue to create and revoke deliberately.

Developer verification will run focused OIDC binding tests, the complete Dockerized Manager suite, vet, strict route/OpenAPI/version/fixture checks, and impacted BFF contracts. Independent runtime QA will use fresh PostgreSQL state and a deterministic signed-provider stub to execute the local-human/machine/provider journey without exposing any bearer, subject, issuer, or target identity in retained output. Exact frontend aggregate, complete security, stable DNS/workflow regression, documentation, tracker, traceability, formatting, secret scanning, and cleanup evidence are required before `HDNS-B0037` can be Done.

Dockerized fail-first coverage based on planning commit `64facda` is 0/2 for the two mutation routes while authentication/RBAC precedence remains 2/2. Machine create returned `201`, persisted the binding, and changed the provider-authentication result from unauthorized to authorized. Machine revoke returned `200`, changed the binding from active to revoked, and changed provider authentication from authorized to unauthorized. The assertions report only status, count, and boolean state; no bearer, issuer, subject, user identifier, or stored hash is printed. This is developer defect evidence, not acceptance evidence, and no production code has changed yet.

The reviewed candidate composes the existing `requireHumanPrincipal` middleware after authentication/RBAC and the existing human action-freshness gate on only the create and revoke routes. Corrected machine create/revoke, authentication/RBAC precedence, stale-human create/revoke, and existing authorized-human lifecycle/validation coverage pass in the focused Dockerized Manager package. The complete Manager suite and Manager vet pass. Senior review added explicit OpenAPI `428` responses and route-specific stale-human state checks; metadata-only machine listing is unchanged. Aggregate, fresh-PostgreSQL QA, complete security, stable regression, and final acceptance remain pending.

The isolated `make lab-oidc-binding-administration-qa` candidate now codifies the fresh-PostgreSQL operator journey with private random bootstrap credentials, immutable current-source image IDs, internal-only networks, a non-root read-only QA client, no host-published Manager port, sanitized result/evidence, credential/subject audit and log checks, unchanged-source verification, and exact project cleanup. The Manager's OIDC configuration uses a deliberately non-contacted fixture URL only to enable the binding lifecycle; real provider-token authentication stays with the existing pinned Keycloak lifecycle. Syntax and static review pass; runtime evidence remains pending until the harness is committed and exact images are rebuilt.

## Recovery

If legitimate binding administration is interrupted, keep OIDC disabled where needed and use a newly authenticated authorized local human session or the documented audited local recovery plus reviewed offline binding-repair procedure. Reverting the guard reopens machine identity-link administration and is not an acceptable production workaround. Recovery must not fall back to username matching, reassign immutable history, broaden token scope, disable RBAC or action freshness, expose provider tokens, restore browser bearer custody, mutate DNS serving state, or change Agent, certificate, desired-state, or database schema.
