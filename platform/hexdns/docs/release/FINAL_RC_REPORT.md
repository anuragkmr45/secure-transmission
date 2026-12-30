# Final Internal RC Report

Product: HexDNS Airgap
Version: `0.22.0-rc3`  
Audience: internal demo, UAT, release-candidate review

## Readiness Summary

HexDNS Airgap now includes the Manager API, node agent, integrated Admin Console API mode, DNS workflow controls, HA topology modeling, TSIG-secured AXFR lab validation, backup/support foundations, observability, security/compliance controls, offline bundle generation, and dry-run installer/runbook automation.

The RC is intended for controlled internal UAT and demos. It is not a final production installer or remote HA orchestrator.

## RC3 Addendum

`0.22.0-rc3` supersedes `0.22.0-rc2` for internal UAT. RC3 keeps the RC2 browser certification baseline and adds E2E stabilization so the full browser suite is lab-controlled and green:

- `make e2e-all` now starts, bootstraps, and cleans the lab before running all Playwright tests.
- `make e2e-all`, `make lab-e2e-smoke`, and `make lab-e2e-full-contract` pass.
- Repeated alert rows use stable unique keys, resolving the route-crawler duplicate-key console error.
- `make rc-validate` passes with the stabilized E2E and readiness evidence.

RC2 previously added automated Playwright browser certification for the Admin Console in API mode and mock mode, plus regression fixes found during runtime certification:

- Browser API login accepts `X-Request-ID` through Manager CORS.
- PostgreSQL audit hash-chain appends are serialized to avoid concurrent append races.
- E2E coverage validates login, route health, role visibility, DNS workflows, fleet, topology, security/audit, backup/DR, observability, release/UAT, DNSSEC, secure DNS foundations, mock mode, and rendered secret exposure.

The required pre-UAT browser gates are:

```bash
make e2e-all
make lab-e2e-smoke
make lab-e2e-full-contract
```

## Required RC Gate

```bash
make rc-validate
```

For offline/static environments where the lab runtime is intentionally unavailable:

```bash
HEXDNS_RC_VALIDATE_MODE=static make rc-validate
```

Static mode is useful for packaging checks, but full internal UAT sign-off requires the full lab-backed gate.

## RC Artifacts

- Root version: `VERSION`
- RC bundle: `.hexdns-rc-bundles/hexdns-airgap-0.22.0-rc3/`
- OpenAPI: `services/manager-api/openapi/openapi.yaml`
- Frontend fixtures: `docs/release/api-fixtures/`
- Release docs: `docs/release/`

Generate the bundle:

```bash
make rc-bundle
```

## Safety Defaults

- Direct DNS apply disabled by default.
- Workflow execution and rollback disabled by default.
- Restore execution disabled by default.
- Topology apply disabled by default.
- DNSSEC and secure DNS transports disabled by default.
- LDAP/OIDC/MFA integrations disabled by default.

## Demo/UAT Entry Point

```bash
make rc-demo-smoke
```

This validates the core demo path: lab DNS, workflow execution/rollback, observability, support bundle generation, and frontend API-mode build/fullstack data access.

## Sign-Off Evidence

Record final command output for:

- `make rc-validate`
- `make rc-bundle`
- `make rc-demo-smoke`
- `make lab-e2e-smoke`
- `make secret-scan`
- `make bundle-secret-scan`
- `make support-secret-scan`

Known limitations are tracked in `KNOWN_LIMITATIONS.md`.
