---
title: Current-source frontend quality and BFF session-boundary evidence
status: active
scope: Verify the browser session boundary and frontend quality aggregate at the current source checkpoint
owner_role: QA Engineer
source_commit: ddc50bb
---

# Current-source frontend quality and BFF session-boundary evidence

## Implemented boundary verified

Production/API-mode browser requests use the same-origin session cookie and do
not construct a browser `Authorization` header. The BFF keeps the Keycloak
access, refresh, and ID tokens in the server-side session store. The session
cookie is opaque to browser JavaScript and is configured as `HttpOnly`,
`SameSite=Strict`, `Secure` when TLS is enabled, and bounded by a short
server-controlled lifetime. Legacy browser bearer-token keys are cleared;
mock-only role state remains isolated to the explicitly configured mock lane.

Evidence:

- `hexdns-console/server/bff-session.mjs`: session-cookie attributes,
  server-side OIDC token custody, encrypted session persistence, and bounded
  session lifetime.
- `hexdns-console/src/lib/api/client.ts`: same-origin credentials and absence
  of a browser bearer-token transport; legacy token-key cleanup.
- `hexdns-console/e2e/specs/bff-browser-session-contract.spec.ts`: browser
  session contract and bearer-token absence.
- `hexdns-console/e2e/specs/bff-keycloak-session-security.spec.ts`: Keycloak
  token custody and cookie security assertions.

## Current quality run

The authorized Docker-first commands were run at exact source SHA
`ddc50bbc0e4c7ce93a1f25abc826815704834ead`:

```text
make frontend-quality-image
make frontend-quality-all
```

The run passed on the available `linux/arm64` Docker host:

- fresh PostgreSQL BFF custody: `16/16`
- BFF/session/OIDC/TLS tests: `108/108`
- client/server build and artifact/browser-secret scans: pass
- lint: 196 files, 0 errors, 16 warnings
- Playwright API/mock contract aggregate: `144/144`, zero skipped/flaky/
  unexpected tests
- source stability and run-owned cleanup: pass; zero containers, networks, or
  volumes remained

Retained machine-readable evidence:

- `.hexdns-airgap-work/frontend-quality-evidence/t0395-ddc50bbc-81202.json`
- SHA-256:
  `0e1f6ba65b8a798a44528022b279f866e24beddf4b4c7eb5da1ac592b08951f8`
- source fingerprint:
  `8e426a063a9a05048ed43c41a2f4018d2422b8c9114ac77b89a92ebca067532e`
- frontend quality image:
  `sha256:653d9456d842fd15ffa81aeccfa8a8775d66ce9a75e1b671d9bafec7d661e646`

## Boundary and remaining qualification

This is current-source, same-daemon ARM64 evidence. It verifies the browser
token-custody design and the frontend contract suite; it does not clear
`HDNS-T0398`, which still requires an initially empty clean target and
independent egress-denial attestation. It also does not claim workload
certificate issuance, renewal, revocation, or CA rollover: those remain owned
by SecureCommKit/HexShield or the approved site PKI. HexDNS only manages its
configured transport material and publishes scoped ACME DNS-01 proof where
that integration is enabled.
