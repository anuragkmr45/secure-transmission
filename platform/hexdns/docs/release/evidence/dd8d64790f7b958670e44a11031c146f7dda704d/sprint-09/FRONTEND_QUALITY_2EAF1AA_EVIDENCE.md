# Frontend quality evidence — `2eaf1aa`

Date: 2026-07-19  
Scope: exact committed source after bounded transport server-certificate reload

## Result

`make frontend-quality-image` and `make frontend-quality-all` passed at commit
`2eaf1aa0eddc8704c4dd50b219866a652532a88d`.

Evidence:

- `.hexdns-airgap-work/frontend-quality-evidence/t0395-2eaf1aa0-14676.json`
- retained evidence SHA-256: `71a831d8ce3914a89c9c07c7684eeefbddade90ce6415a5fbe7dcefe9f07f10b`
- source fingerprint: `2d67636e3465796169b32601720182c0a972bd97b07c60adc18e127386b46a2e`
- quality image: `sha256:a43277fd9aef1a9f1157c190927c0816f9ff32eca52efd3a90b83d61c6b91298`
- Manager image: `sha256:d76022e44c7f5f9ddec7abfb890b4e0f1b37bcec2e8ae0c87cf1b396e88b4a84`
- platform: `linux/arm64`

The aggregate recorded:

- PostgreSQL BFF custody: 16/16
- BFF/session/OIDC/TLS tests: 107/107
- client and SSR builds: pass
- browser artifact and secret scans: pass
- lint: 196 files, 0 errors, 16 warnings
- browser/API/mock contracts: 144/144, zero skipped/flaky/unexpected
- source stability and exact Docker cleanup: pass

## Interpretation

This is same-daemon local Docker evidence using the repository's ARM64-targeted
quality image. It validates the source-level server-certificate reload helpers,
the browser-side BFF custody contracts, and the frontend contract suite.

It does not prove:

- clean initially-empty ARM64-target qualification or independent egress
  attestation required by `HDNS-T0398`;
- production certificate issuance, renewal, revocation, or CA rollover;
- BFF outbound Manager client-certificate hot reload;
- multi-replica restart continuity, deployment fencing, UAT, or GA acceptance.
