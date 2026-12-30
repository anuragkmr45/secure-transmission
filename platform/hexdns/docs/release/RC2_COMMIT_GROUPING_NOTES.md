# RC2 Commit Grouping Notes

Version: `0.22.0-rc2`

## Commit Order

1. `chore(repo): ignore Playwright and generated runtime artifacts`
   - `.gitignore` Playwright report/result/artifact patterns.
2. `fix(api): allow browser request id header for frontend API mode`
   - Manager CORS header allowlist change for `X-Request-ID`.
3. `fix(audit): serialize postgres audit hash-chain appends`
   - PostgreSQL audit append transaction/advisory-lock serialization.
4. `test(frontend): add Playwright pre-UAT E2E coverage`
   - Playwright config, E2E specs/helpers, Make targets, lab E2E runner, and minimal mock-role synchronization needed for deterministic E2E.
5. `docs(frontend): add Playwright E2E certification reports`
   - Playwright test plan, results, and user journey coverage matrix.
6. `chore(release): prepare 0.22.0-rc2 E2E-certified UAT release`
   - Version bump, OpenAPI/fixture version updates, release docs, changelog, contract test version consistency, and this grouping note.

## Shared Files

- `Makefile` is grouped with the Playwright E2E commit because its changes are E2E targets only.
- `hexdns-console/src/lib/role.tsx` and `hexdns-console/src/routes/login.tsx` are grouped with the Playwright E2E commit because the small changes only make mock-mode role selection observable and deterministic for browser tests.
- `docs/release/api-fixtures/*` are grouped with the RC2 release commit because they are deterministic frontend contract fixtures regenerated from `VERSION`.
- `services/manager-api/openapi/openapi.yaml` is grouped with the RC2 release commit because the only change is the contract version.
- `services/manager-api/internal/api/openapi_contract_test.go` is grouped with the RC2 release commit because it now reads the root `VERSION` instead of pinning the RC1 marker.

## Intentionally Uncommitted Generated Artifacts

- `.hexdns-airgap-bundles/`
- `.hexdns-airgap-work/`
- `.hexdns-rc-bundles/`
- `.hexdns-support/`
- `.hexdns-backups/`
- `.hexdns-lab/`
- `hexdns-console/node_modules/`
- `hexdns-console/dist/`
- `hexdns-console/playwright-report/`
- `hexdns-console/test-results/`
- Playwright traces, videos, and screenshots.

## Notes

No frontend redesign or backend behavior expansion is included in the RC2 grouping. The backend changes are limited to the browser header compatibility fix and the audit hash-chain race fix exposed by validation.
