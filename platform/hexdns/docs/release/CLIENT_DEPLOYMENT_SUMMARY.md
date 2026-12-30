# Client Deployment Summary

Version: `0.22.0-rc3`

## Scope

This RC is ready for internal demo and UAT of the integrated backend, agent, frontend API mode, lab DNS path, workflow governance, observability, security/compliance, backup/support, and HA planning foundations.

## Deployment Model

- Air-gapped and on-premises by design.
- No SaaS, public cloud runtime, public ACME, or external telemetry dependency.
- Offline bundle generation and verification are available.
- Installer scripts are dry-run first.

## Operational Safety

- Direct DNS apply disabled by default.
- Workflow execution and rollback disabled by default outside lab/dev.
- Restore execution disabled by default.
- Topology apply disabled by default.
- Secure DNS and DNSSEC optional and disabled by default.
- Secrets are redacted from support bundles, metrics, diagnostics, and fixtures.

## Validation

Use:

```bash
make rc-validate
make rc-bundle
```

Known limitations are documented in `KNOWN_LIMITATIONS.md`.
