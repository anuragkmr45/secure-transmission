# Frontend quality at `b181631`

Reviewed source: `b18163187acd63a77f09bd6854dafa148ac4a62e`  
Commands: `make frontend-quality-image`; `make frontend-quality-all`  
Run: `t0395-b1816318-59805`  
Result: **PASS**

## Verified results

- PostgreSQL BFF custody: `16/16`.
- BFF/OIDC/TLS, client/SSR build, CSP/error-page, artifact/browser-secret
  scans, and source-stability checks passed.
- Lint covered `196` files with `0` errors and `16` warnings.
- Browser/API/mock contracts passed `144/144` with zero skipped, flaky, or
  unexpected tests.
- Browser and BFF tests included the secure opaque-cookie contract, removal of
  legacy browser bearer keys, stripping browser `Authorization`, OIDC
  server-side custody, CSRF, refresh/revocation, and mock-mode isolation.
- Quality image: `sha256:3b7da7a828eca4aaf5730a41a3d1bc7a22467ede0c7e379ff35fb046fe7e970d`.
- Manager image: `sha256:9917bd1688f56f97a5d604e6711c1bfcd8b93710af76c50470215ecdeee802b5`.
- PostgreSQL image: `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`.
- Retained evidence is
  `.hexdns-airgap-work/frontend-quality-evidence/t0395-b1816318-59805.json`.
  Its SHA-256 is
  `aa846bcab50440c7d8711698f639ec08d146ea2c8b6952761d67d052465f249f`.
- Exact cleanup removed project containers, networks, volumes, and transient
  runner output; source stability remained true.

## Scope limits

This is same-daemon ARM64 contract evidence. It does not prove clean-target
`HDNS-T0398`, independent egress attestation, broad UAT, production identity or
certificate lifecycle, multi-replica failover, release provenance, or GA.
