# API-mode browser storage cleanup

Date: 2026-07-19  
Scope: bounded T0443/B0008 browser credential-boundary correction

## Implemented behavior

- `hexdns-console/src/lib/api/client.ts` removes legacy bearer keys from both
  browser storage areas. It can also remove the non-sensitive
  `hexdns.demoRole` walkthrough value when the application is running in API
  mode.
- `hexdns-console/src/lib/api/auth.tsx` invokes that cleanup during initial
  authentication recovery and login/logout transitions. API mode therefore
  purges stale mock-role state; mock mode retains the role selector state
  needed by the local walkthrough.
- `hexdns-console/src/lib/api/client.test.ts` covers both behaviors. No
  Keycloak access or refresh token is written by this path.

## Evidence

- Focused `bun test src/lib/api/client.test.ts`: 16/16 passed, 0 failed.
- Dockerized Manager suite: passed.
- Dockerized Agent suite: passed.
- Committed-source frontend quality run `t0395-cb551968-20159`:
  - PostgreSQL BFF custody: 16/16.
  - BFF/OIDC/TLS: 108/108.
  - Browser/API/mock contracts: 144/144, with zero skipped, flaky, or
    unexpected results.
  - Lint: 196 files, 0 errors, 16 existing warnings.
  - Builds, artifact scans, source-stability check, and exact Docker cleanup:
    passed.
  - Retained JSON:
    `.hexdns-airgap-work/frontend-quality-evidence/t0395-cb551968-20159.json`
  - Evidence SHA-256:
    `386d3ec2e744202982568a367d9f6dd3264f11636bb9d876e7ff9868f417d401`
  - Source fingerprint:
    `a1be90bedb311ea86de258d972d85c3c339bb74519d5b30f10d303ccc4e84e0f`
  - Quality image:
    `sha256:8223dff4dbc53ffb2c2b61cf772a0eeb986bcffd5404d00987a8c253b4d309f3`

## Security boundary

The browser receives only an opaque BFF session cookie in API mode. The BFF
keeps Manager and Keycloak access/refresh tokens in encrypted server-side
PostgreSQL session state and forwards bearer credentials only on the trusted
server-to-Manager hop. The mock role is a non-sensitive walkthrough control,
not an authentication credential, and is now removed when entering API mode.

This is source and same-daemon Docker evidence. It does not claim production
Keycloak-provider MFA, multi-replica failover, independent UAT, or clean-target
ARM64 qualification (`HDNS-T0398` remains deferred/blocked).
