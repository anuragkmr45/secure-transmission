# HexShield Audit Command

S15 adds `hexshield audit` for local CI gates and security evidence.

```bash
node cmd/hexshield/hexshield.js audit --config examples/config/hexshield.prod-mtls.yaml --json
```

The command emits JSON evidence with:

- config validation status
- transport policy status
- generated file scan results
- runtime target policy or loopback TLS probe results
- entropy OS-HWRNG evidence status when configured
- PQC policy and runtime capability evidence when configured
- supply-chain script checks
- optional offline bundle verification
- optional audit event export checkpoint generation and verification
- CI gate status

## CI Gate

The default gate fails on `critical` findings.

```bash
node cmd/hexshield/hexshield.js audit \
  --config examples/config/hexshield.prod-mtls.yaml \
  --fail-on critical \
  --json
```

Use `--fail-on error`, `warning`, or `info` only when a stricter pipeline is
intended.

## Generated Files

```bash
node cmd/hexshield/hexshield.js audit \
  --config examples/config/hexshield.prod-mtls.yaml \
  --generated-file /tmp/envoy.yaml \
  --json
```

Generated file checks reject:

- private-key PEM blocks
- Authorization bearer tokens
- raw ACME DNS-01 values
- `insecureSkipVerify`
- `rejectUnauthorized=false`
- weak PostgreSQL `sslmode`
- legacy TLS versions
- plaintext production HTTP URLs
- raw QRNG seed or entropy material
- direct PowerDNS, HexDNS PostgreSQL, or zone-file write paths

## Entropy Evidence

```bash
node cmd/hexshield/hexshield.js audit \
  --config examples/config/hexshield.qrng-os-hwrng.yaml \
  --entropy-evidence-dir evidence/entropy \
  --json
```

Entropy audit is read-only. It never reads raw bytes from `/dev/hwrng`, never runs vendor commands by default, and never generates private/public keys. Stage and production configs fail when required QRNG/rngd/vendor/key-generation evidence is missing.

## Runtime Targets

Runtime target checks are static by default:

```bash
node cmd/hexshield/hexshield.js audit \
  --config examples/config/hexshield.prod-mtls.yaml \
  --runtime-url https://service.prod.infra.local:8443 \
  --json
```

Live TLS probing is opt-in and restricted to loopback unless explicitly allowed:

```bash
node cmd/hexshield/hexshield.js audit \
  --config examples/config/hexshield.prod-mtls.yaml \
  --runtime-url https://localhost:8443 \
  --runtime-ca-file /path/to/ca.pem \
  --runtime-server-name localhost \
  --live-runtime-probe \
  --json
```

Live probes collect protocol, cipher, authorization status, and certificate
metadata. Audit output redacts sensitive values and never prints private keys.

## Supply Chain And Offline Bundle

```bash
node cmd/hexshield/hexshield.js audit \
  --config examples/config/hexshield.prod-mtls.yaml \
  --bundle-dir /tmp/hexshield-offline \
  --json
```

The audit checks that package scripts exist for build, lint, tests, and secret
scan. When `--bundle-dir` is provided it verifies the S14 offline bundle
manifest and checksums.

## Audit Event Checkpoints

```bash
node cmd/hexshield/hexshield.js audit \
  --audit-events-file /path/to/audit-export.json \
  --audit-checkpoint-file /path/to/audit-checkpoint.json \
  --json
```

When `--audit-events-file` is provided, the command builds a redacted,
tamper-evident checkpoint over exported `audit_events` and
`bff_session_events`. The checkpoint records counts, source counts, event time
bounds, an optional previous digest, and chained digests. It does not print raw
event details.

`--audit-checkpoint-file` verifies the current export against a prior
checkpoint. Mutation, truncation, reorder, mismatched event type, invalid
format, and oversized export inputs fail closed. Use `--audit-max-events` to
lower the default bounded export limit for a stricter local gate.

## PQC Evidence

PQC audit reports configured mode, OpenSSL capability evidence when available, and negotiated-group evidence only when provided. `require-hybrid` policy fails or remains not verified when runtime capability or negotiated-group evidence is missing. HexShield does not implement ML-KEM, ML-DSA, SLH-DSA, or TLS algorithms.

## Security Boundary

The audit command must not call PowerDNS directly, write HexDNS PostgreSQL,
write zone files, require broad DNS permissions, print raw DNS-01 challenge
values, print QRNG bytes, print raw audit event details, accept raw seeds, or
generate production keys. HexDNS production integration remains Manager
API-only.
