# HexDNS Console Playwright E2E

These tests exercise the Admin Console in a real browser before acceptance testing.

## Modes

- API mode runs against the lab Manager at `E2E_API_BASE_URL`, default `http://127.0.0.1:18080`.
- Mock mode runs without a Manager API and verifies demo role switching plus mock badges.

## Common commands

```sh
make e2e-install
make e2e-mock
make lab-e2e-smoke
make e2e-api
make e2e-roles
make e2e-critical
make e2e-all
```

Generated Playwright output is ignored by Git:

- `playwright-report/`
- `test-results/`
- `.playwright/`
- `e2e/artifacts/`

## Credentials

API-mode tests require an explicit non-production username and password, supplied
through the supported environment variables or protected credential files. The
test helpers do not contain fallback credential values.

Do not use production credentials in local E2E runs or record credential values
in source, command lines, logs, reports, or browser artifacts.
