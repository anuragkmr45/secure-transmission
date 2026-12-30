# Air-Gap Bundle Inventory Checksum Guard Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0007, HDNS-S005

Source commit: b305c2e3058510361ab5a6e0097ca13e07e148fd

Reviewed source file hashes:

- `scripts/airgap/validate-bundle-manifest.sh`: `694439aaf2f7a17ebb3fc642eed7d492ff5062f15ad548d0f364cbf95ee182a3`
- `scripts/quality/tests/test_validators.py`: `f8d2ba3df9c2357edf76e53bb1a263bead2b9448ec59e0aa8775a59e8c4298df`

## Summary

The lightweight air-gap bundle manifest validator now rejects bundle inventory
and checksum drift instead of only trusting manifest-declared artifact metadata.
Validation compares the actual bundle file set with the manifest artifact list
plus `manifest.json`, `manifest.sha256`, and `manifest.sig`; rejects missing or
extra files; rejects artifact symlinks; and verifies each artifact's byte size,
SHA-256 digest, and filesystem mode against the manifest.

The validator also parses `checksums.sha256` as a canonical lowercase SHA-256
inventory for non-checksum artifacts and verifies `manifest.sha256` exactly
matches the current `manifest.json` digest.

This is bounded release packaging source-test hardening only. It does not
provide complete approved package mirror archives, package checksum/signature
custody, legal-complete SBOM/license evidence, full transitive dependency
inventory, approved vulnerability scanning/triage, production signed bundle
custody, clean-target offline import, public-egress-denial execution, UAT,
release, or GA.

## Expected-Red Proof

Command:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_manifest_validator_rejects_inventory_checksum_drift
```

Result before implementation:

- The test failed for all eight malformed bundle cases because
  `validate-bundle-manifest.sh` accepted missing artifact files, extra files,
  stale artifact size/checksum/mode metadata, stale `checksums.sha256`
  inventory, stale checksum digest content, and stale `manifest.sha256`.

## Verification

Commands passed after implementation:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_manifest_validator_rejects_inventory_checksum_drift
bash -n scripts/airgap/validate-bundle-manifest.sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests
make airgap-bundle-smoke
make fmt-check
make secret-scan
git diff --check
python3 scripts/quality/validate_tracker.py
python3 scripts/quality/update_active_execution_index.py --validate-only
make contract-check-strict
python3 scripts/quality/check_hexshield_contract_candidate.py
```

`make airgap-bundle-smoke` generated
`/Users/anuragkumar/Desktop/hexdns/.hexdns-airgap-bundles/dev-20260729-010120`
and passed with `verify-artifact-manifest: PASS 1086 artifacts`; the generated
bundle/work directories were removed after the run.

Cleanup audit found no matching transient repo artifacts and no project-scoped
HexDNS/HexShield/lab containers, volumes, or networks to remove.
