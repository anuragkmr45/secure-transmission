# Offline Air-Gap Packaging Runbook

S14 adds the HexShield offline packaging foundation. It creates a local
bundle with deterministic checksums, a minimal SBOM, tracker evidence, docs,
tests, and safe Prometheus text metrics.

This slice implements local release attestation checks with lab keys. It does
not include production release-signing authority approval, container image
mirroring, live cluster installation, or live QA acceptance. Those remain QA or
release engineering tasks.

## Create A Bundle

```bash
node cmd/hexshield/hexshield.js package create --bundle-dir /tmp/hexshield-offline --json
```

The command writes:

- `manifest.hexshield.json`
- `SHA256SUMS`
- `SBOM.hexshield.json`
- `README.OFFLINE.md`
- `observability/offline-bundle.prom`

## Verify Offline

Copy the bundle into the isolated environment, then run:

```bash
node cmd/hexshield/hexshield.js package verify --bundle-dir /path/to/hexshield-offline --json
```

Verification reads local files only. It validates manifest shape, file sizes,
SHA-256 hashes, the checksum file, exact bundle membership, and rejects
symlinks. It does not require public internet, public DNS, public CAs, HexDNS,
PowerDNS, HexDNS PostgreSQL, step-ca, or zone-file writes.

## Verify A Signed Release Bundle

When a release attestation is present, use the signed verification path with
the approved release public key:

```bash
node cmd/hexshield/hexshield.js package verify-signed \
  --bundle-dir /path/to/hexshield-offline \
  --public-key /path/to/release-public.pem \
  --current-version 1.0.0 \
  --minimum-allowed-version 1.0.0 \
  --json
```

Signed verification validates the attestation signature, anti-rollback policy,
the attested manifest and checksum hashes, the attested artifact set digest,
and the complete offline bundle verification result. A post-attestation file,
symlink, missing file, checksum mismatch, or malformed manifest fails the signed
release gate.

## Observability

```bash
node cmd/hexshield/hexshield.js package metrics --bundle-dir /path/to/hexshield-offline --format prometheus
```

Metrics are safe for textfile collectors:

- `hexshield_offline_bundle_artifacts_total`
- `hexshield_offline_bundle_bytes_total`
- `hexshield_offline_bundle_external_network_required`
- `hexshield_offline_bundle_verify_ok`

Metrics and logs must not contain tokens, passwords, private keys, raw ACME
DNS-01 values, Authorization headers, or runtime credentials.

## Upgrade Procedure

1. Stage the new bundle beside the currently approved bundle.
2. Run package verification and signed package verification against the staged
   bundle.
3. Review the SBOM and checksum changes.
4. Run existing HexShield validation and render smoke commands against the
   staged bundle.
5. Switch the operator path or symlink only after verification passes.
6. Keep live certificate material, trust stores, HexDNS credentials, and
   step-ca operator material outside the release bundle.

## Rollback Procedure

1. Stop before mutating certificate, DNS, or trust-store state if bundle
   verification fails.
2. Restore the previous verified bundle path or symlink.
3. Re-run `package verify` and `package verify-signed` on the previous bundle
   when signed release metadata is present.
4. Re-run the service-specific HexShield validation or render command.
5. Do not clean up DNS-01 records, revoke certificates, rotate trust bundles,
   or change HexDNS scopes as part of a package rollback unless a separate
   incident runbook explicitly requires it.

Rollback is a package selection action. It must avoid broad certificate or DNS
state changes.
