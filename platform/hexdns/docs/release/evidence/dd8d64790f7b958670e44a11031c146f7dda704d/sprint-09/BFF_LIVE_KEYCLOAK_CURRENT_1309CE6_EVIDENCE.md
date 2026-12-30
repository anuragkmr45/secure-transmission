---
title: Current live Keycloak BFF custody smoke at 1309ce6
status: current-source evidence
source_sha: 1309ce61324afd36f30f04680e768fee2c442530
scope: Live Keycloak/OIDC browser session, server-side token custody, Manager mTLS, and logout/revocation
owner_role: Security Engineer
last_reviewed_sha: 1309ce61324afd36f30f04680e768fee2c442530
last_reviewed_date: 2026-07-20
supersedes: docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/BFF_LIVE_KEYCLOAK_CURRENT_C4CE801_EVIDENCE.md
related_requirements: GA-IDENTITY-004;NFR-SEC-005
related_adrs: ADR-0029
---

# Current live Keycloak BFF custody smoke

## Result

`make live-oidc-smoke` passed at current committed source `1309ce6` as run
`b0008-live-oidc-1309ce61-25452`. The browser received only an opaque session
cookie; Keycloak and Manager bearer tokens remained server-side.

## Evidence

Evidence:

- Retained JSON:
  `.hexdns-airgap-work/live-oidc-evidence/b0008-live-oidc-1309ce61-25452.json`
- JSON SHA-256:
  `9795d6222b048b4682643ef8465fc8b069a01871028d89c62cf3964fa00bf328`
- Keycloak `26.7.0` confidential authorization-code client with PKCE-S256,
  discovery/JWKS, and authentication-assurance enforcement passed.
- Refresh rotation passed: two refresh calls, changed access token, retained
  refresh-token rejection, and same-identity action step-up with stale
  mutation denied before Manager forwarding, followed by deliberate retry.
- Manager authorization and assurance passed over CA-validated mutual TLS;
  the Manager relation was denied to the ordinary BFF database role.
- PostgreSQL session custody passed with one encrypted session row before
  logout and zero rows after logout.
- Browser observations: bearer request headers `0`, localStorage entries `0`,
  sessionStorage entries `0`, and cookie `__Host-hexdns_session` with
  `HttpOnly=true`, `Secure=true`, `SameSite=Strict`, and maximum age `121`
  seconds.
- Exact cleanup passed. Fixture IDs were quality
  `sha256:3b7da7a828eca4aaf5730a41a3d1bc7a22467ede0c7e379ff35fb046fe7e970d`,
  Manager
  `sha256:9917bd1688f56f97a5d604e6711c1bfcd8b93710af76c50470215ecdeee802b5`,
  PostgreSQL
  `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`,
  and pinned Keycloak
  `sha256:2eb3cd316835c990e69e26ade292ffa78f6fb0db7d5fc6377463c162e1979ac0`.

## Limits

This is same-daemon ARM64 fixture evidence. It does not prove production IdP
MFA or subject-linking/recovery ceremonies, multi-replica identity continuity,
provider outage/key-rotation operations, production certificate issuance or CA
rollover, trusted-time operations, independent role UAT, clean-target
`HDNS-T0398`, release provenance, or GA acceptance.
