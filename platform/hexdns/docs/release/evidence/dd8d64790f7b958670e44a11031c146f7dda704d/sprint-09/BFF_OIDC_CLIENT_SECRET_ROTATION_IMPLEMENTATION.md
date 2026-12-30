---
title: BFF OIDC client-secret rotation implementation
status: bounded-implementation
scope: Server-side file-backed OIDC client-secret rotation for the HexDNS BFF
owner_role: Security Engineer
last_reviewed_sha: 4e19d26
last_reviewed_date: 2026-07-18
supersedes: []
related_requirements: [NFR-SEC-002, NFR-MAT-010, GA-MAT-010]
related_adrs: [ADR-0029]
---

# BFF OIDC client-secret rotation

## Outcome

Commit `4e19d26` adds a server-side `clientSecretProvider` to the OIDC client.
The on-premises BFF validates the mounted secret at startup and resolves the
same private regular file again for every token or revocation request. An
operator can therefore atomically replace the mode-`0600` secret file while
the provider accepts an overlap of the old and new confidential-client
secrets. No browser cookie, OAuth token, or secret is returned to browser
JavaScript or stored in browser Web Storage.

## Evidence

Evidence:

- `hexdns-console/server/oidc-client.mjs:29-42,190-213,358-376` — validates
  the optional provider callback and resolves the current secret immediately
  before token and revocation requests.
- `hexdns-console/server/oidc-client.test.mjs:498-557` — proves a secret
  rotation is observed by authorization-code exchange, refresh, and provider
  revocation; the failure case sends no token request when the provider cannot
  read the secret.
- `deploy/onprem/images/console-server.mjs:101-136,480-504` — validates the
  startup file and passes a server-only file reader to the OIDC client. The
  callback never crosses the BFF response or browser boundary.
- `hexdns-console/server/oidc-client.d.mts:24-46` — typed provider contract.

Focused Node coverage passes 30/30. The Dockerized frontend aggregate at the
same committed source also passes BFF/OIDC 104/104, PostgreSQL custody 16/16,
and browser/API/mock contracts 144/144 with zero skipped, flaky, or unexpected
tests; builds, lint, artifact/secret scans, and exact cleanup pass. Retained
evidence is
`.hexdns-airgap-work/frontend-quality-evidence/t0395-4e19d267-47531.json`
(SHA-256
`9816e3e22d9080c53f2572baee696a8dbf66283ebd48831927c316ed119c2e49`). The
run uses the approved same-daemon linux/arm64 lane with quality image
`sha256:b50026a33dc58da54aeeeb018845edd8fbe10ff0121f2d94d2c6d82b920d35cd`
and Manager image
`sha256:c2c2b3a391bfe5521d8070eef29e6023620226c8a00a7236dbaadd2c7f147ec3`.
It does not close clean-target ARM64 qualification. The provider callback is
synchronous and must return one bounded non-empty value or throw; file
replacement should be atomic so each request observes one complete old or new
secret.

## Operational rotation sequence

1. Ask the approved identity operator to provision the new confidential-client
   secret and configure the provider to accept both old and new values during
   the overlap window.
2. Write the new value to a separate root-owned mode-`0600` regular file on
   the BFF host or secret volume. Do not edit the mounted file in place.
3. Atomically rename the prepared file over
   `HEXDNS_BFF_OIDC_CLIENT_SECRET_FILE`.
4. Exercise a new login, one refresh, and server-side logout/revocation while
   monitoring generic authentication failures and provider audit events.
5. After all BFF replicas have observed the new file and the overlap window
   has elapsed, revoke the old provider secret and remove any old copy.
6. If the provider rejects the new value, atomically restore the prior still
   valid file during the overlap window, then investigate before retrying.

This is secret-file rotation, not certificate rotation. Application/workload
certificates remain owned by SecureCommKit/HexShield or the approved site CA;
DNS-01 only publishes the `_acme-challenge` TXT proof. BFF-to-Manager mTLS
certificate bundles remain startup-loaded and still require the documented
overlap plus rolling-restart procedure.

## Boundary and remaining qualification

The implementation does not claim provider-side secret issuance, old-secret
revocation, multi-replica/file-volume propagation, Keycloak outage handling,
or production identity acceptance. Those require an independently operated
provider and deployment environment. It does prove that the BFF does not
cache a stale secret forever and that a secret-read failure fails closed before
credentials are transmitted.
