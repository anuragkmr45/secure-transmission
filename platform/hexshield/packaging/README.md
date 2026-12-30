# HexShield Offline Packaging

This directory documents the S14 offline bundle layout.

Generate a local air-gap bundle:

```bash
node cmd/hexshield/hexshield.js package create --bundle-dir /tmp/hexshield-offline --json
```

Verify the bundle without internet access:

```bash
node cmd/hexshield/hexshield.js package verify --bundle-dir /tmp/hexshield-offline --json
```

Read safe metrics:

```bash
node cmd/hexshield/hexshield.js package metrics --bundle-dir /tmp/hexshield-offline --format prometheus
```

The bundle includes:

- repository source required by the dependency-free CLI bootstrap
- schemas and examples
- deploy and Kubernetes templates
- docs and runbooks
- tests and tracker evidence
- `manifest.hexshield.json`
- `SHA256SUMS`
- `SBOM.hexshield.json`
- `observability/offline-bundle.prom`

The package flow is local-file only. It must not call PowerDNS, HexDNS
PostgreSQL, zone files, public internet, public DNS, public CAs, HexDNS
Manager API, or step-ca.
