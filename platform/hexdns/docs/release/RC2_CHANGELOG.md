# HexDNS Airgap 0.22.0-rc2 Changelog

Version: `0.22.0-rc2`

## Purpose

`0.22.0-rc2` is the frontend E2E-certified internal UAT release candidate. It supersedes `0.22.0-rc1` for human UAT and demo use.

## Changes Since RC1

- Added Playwright pre-UAT browser testing for API mode and mock mode.
- Added browser coverage for login, protected routes, role visibility, DNS operations, workflows, fleet, topology, security/audit, backup/DR, observability, release/UAT, DNSSEC, secure DNS foundations, and rendered secret exposure.
- Added `make e2e-*` targets and `make lab-e2e-smoke`.
- Fixed Manager CORS to allow browser `X-Request-ID` headers used by the frontend API client.
- Serialized PostgreSQL audit hash-chain appends to avoid concurrent append races under runtime validation.
- Updated release version surfaces, OpenAPI contract version, and deterministic frontend API fixtures to `0.22.0-rc2`.

## Required RC2 Gates

Run:

```bash
make rc-validate
make lab-e2e-smoke
make rc-bundle
make rc-demo-smoke
make secret-scan
make bundle-secret-scan
```

## Known Limitations

- RC2 is approved for internal UAT/demo, not production GA.
- Remote HA orchestration, BGP/VRRP execution, DNSSEC production signing operations, DoT/DoH/DoQ production enablement, LDAP/OIDC/MFA live integrations, and final production installer hardening remain future work.
- Some frontend advanced admin panels remain foundation-oriented but are labeled honestly.
