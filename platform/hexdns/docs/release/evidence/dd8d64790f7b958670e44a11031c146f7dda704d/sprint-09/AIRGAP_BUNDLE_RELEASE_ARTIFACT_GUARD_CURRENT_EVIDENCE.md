# Air-Gap Bundle Release Artifact Guard Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0007, HDNS-S005

Source commit: eb7edd797da02c64827bcb5da6a28b189d6c920b

Reviewed source file hashes:

- `scripts/airgap/validate-bundle-manifest.sh`: `ac227e6411f5e4a5f1bbb2e00d4d6f0aaed9a7be36d1b61256d271fa5bf2110d`
- `scripts/quality/tests/test_validators.py`: `ad20eea5db6a3554beaeed7c0a6acb17c3fd9395a7bd0766138018206931108f`

## Summary

The lightweight air-gap bundle manifest validator now requires the core release
artifacts `VERSION`, `bin/hexdns-manager`, `bin/hexdns-agent`,
`images/images.txt` and `checksums.sha256` to be present in the manifest before
a bundle can pass. It also rejects bundled Manager or Agent binaries that are
not executable, even when the manifest mode metadata is self-consistent.

This aligns the lightweight manifest validator with the heavier artifact
verifier's required-release-artifact and executable-binary boundary.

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

- The new `missing release binary metadata` mutation failed because
  `validate-bundle-manifest.sh` accepted a self-consistent manifest and checksum
  inventory after `bin/hexdns-agent` was removed from both disk and manifest.
- The new `self-consistent non-executable binary` mutation failed because
  `validate-bundle-manifest.sh` accepted `bin/hexdns-agent` with mode `0o644`
  when the manifest mode metadata was updated to match.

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
```

`make airgap-bundle-smoke` generated
`/Users/anuragkumar/Desktop/hexdns/.hexdns-airgap-bundles/dev-20260729-013031`
and passed with `verify-artifact-manifest: PASS 1092 artifacts`; the generated
bundle/work directories were removed after the run.

Cleanup audit found no matching transient repo artifacts and no project-scoped
HexDNS/HexShield/lab containers, volumes, or networks to remove.
