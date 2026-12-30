# Frontend quality evidence — `51c6e73`

Date: 2026-07-19  
Run: `t0395-51c6e73e-27538`  
Source: `51c6e73eae8e7e85d405d35d9c8cd772c067fa26`

## Result

The authorized `make frontend-quality-image && make frontend-quality-all` run passed on the Docker `linux/arm64` daemon.

- PostgreSQL BFF custody: `16/16`
- BFF/session/OIDC/TLS: `108/108`
- Build: pass
- Lint: `196` files, `0` errors, `16` warnings
- Artifact and browser-secret scans: pass
- Browser/API/mock contracts: `144/144`, with `0` skipped, flaky, or unexpected tests
- Cleanup and source-stability checks: pass
- Docker server: `29.5.3`

## Pinned run inputs

- PostgreSQL: `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`
- Manager fixture: `sha256:d76022e44c7f5f9ddec7abfb890b4e0f1b37bcec2e8ae0c87cf1b396e88b4a84`
- Frontend quality image: `sha256:f12932a745d9409294e5be4472b8bae780f0ddcebdc7697146edb24443368b38`
- Bun image: `sha256:e90cdbaf9ccdb3d4bd693aa335c3310a6004286a880f62f79b18f9b1312a8ec3`
- Playwright image: `sha256:9bd26ad900bb5e0f4dee75839e957a89ae89c2b7ab1e76050e559790e946b948`
- Source fingerprint: `1152a952c7129da4c4608f574c76f56be0c2868e6320a739a986bf51b4131853`
- Retained evidence: `.hexdns-airgap-work/frontend-quality-evidence/t0395-51c6e73e-27538.json`
- Retained evidence SHA-256: `7abf3d5214946707ff18ae9e90710e7d350d2b65c5832f00ec573349178e4b9b`

## Interpretation

This is current-source, same-daemon ARM64-targeted evidence. It does not satisfy the initially-empty clean-target and independent egress attestation required by `HDNS-T0398`, and it does not prove production PKI issuance, certificate revocation or CA rollover, multi-replica continuity, independent UAT, or GA acceptance. The run confirms that the BFF session design remains bearer-free in the browser: Keycloak/Manager tokens stay server-side and the browser contracts use the hardened opaque session cookie.
