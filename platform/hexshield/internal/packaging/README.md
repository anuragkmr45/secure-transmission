# Packaging Module

The S14 packaging module creates and verifies local HexShield offline
bundles. It copies a fixed allowlist of repository artifacts, writes SHA-256
checksums, writes a minimal SBOM, rejects unmanifested members and symlinks
during verification, and emits Prometheus text metrics.

The module does not contact external networks, public DNS, public CAs, HexDNS,
PowerDNS, PostgreSQL, step-ca, or zone files. It does not include private-key
bytes, DNS-01 challenge material, or runtime credentials in CLI output.

Use the CLI wrapper:

```bash
node cmd/hexshield/hexshield.js package create --bundle-dir /tmp/hexshield-bundle --json
node cmd/hexshield/hexshield.js package verify --bundle-dir /tmp/hexshield-bundle --json
node cmd/hexshield/hexshield.js package verify-signed --bundle-dir /tmp/hexshield-bundle --public-key /path/to/release-public.pem --json
node cmd/hexshield/hexshield.js package metrics --bundle-dir /tmp/hexshield-bundle --format prometheus
```
