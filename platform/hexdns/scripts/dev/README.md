# Developer Scripts

This directory is reserved for developer helper scripts.

Current root-level commands live in `Makefile`:

- `make test`
- `make test-manager`
- `make test-agent`
- `make lint`
- `make run-manager`
- `make run-agent`
- `make lab-up`
- `make lab-down`
- `make lab-dns-smoke`
- `make lab-workflow-smoke`
- `make lab-rollback-smoke`
- `make lab-agent-smoke`
- `make lab-agent-secure-smoke`
- `make lab-dnssec-smoke`
- `make backup-smoke`
- `make restore-plan-smoke`
- `make support-bundle-smoke`
- `make airgap-bundle-smoke`
- `make frontend-build`
- `make frontend-lint`
- `make frontend-api-smoke`
- `make fullstack-smoke`

Frontend API mode is controlled by:

- `VITE_HEXDNS_API_MODE=mock|api`
- `VITE_HEXDNS_API_BASE_URL=/` (API mode uses the same-origin console BFF)
- `VITE_HEXDNS_USE_MOCKS=true|false`

Set the Manager target only on the server side with `HEXDNS_BFF_MANAGER_URL`; an
absolute Manager URL is rejected in browser API mode so login and refresh tokens
cannot cross into browser responses.

`frontend-api-smoke` expects a Manager API to already be reachable. `fullstack-smoke`
starts the lab Manager profile, bootstraps/logs in with the lab admin, checks the
core contract endpoints, and builds the console in API mode.
