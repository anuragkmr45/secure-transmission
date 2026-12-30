# Air-Gap Bundle Version File Guard Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0007, HDNS-S005

Source commit: 77701572c211930183a6521a2ce64674fa9a7a21

Reviewed source file hashes:

- `scripts/airgap/validate-bundle-manifest.sh`: `62661cbd054d869839e8f8fe5c4600ff681b896591e791f038cfad44801f5732`
- `scripts/quality/tests/test_validators.py`: `29d01570585b257b5a67b157f4597839e511d78f8724be0e2dbdd870d68cc136`

## Summary

The lightweight air-gap bundle manifest validator now binds the bundle
`VERSION` file to the manifest identity. `VERSION` must be an ASCII regular
non-symlink file containing exactly the manifest `productVersion` followed by a
single newline. Self-consistent artifact metadata can no longer hide stale,
malformed, or multi-line `VERSION` content while the manifest claims a different
bundle version.

This aligns the lightweight manifest validator with the heavier release
artifact verifier's one-version truth boundary.

This is bounded release packaging source-test hardening only. It does not
provide complete approved package mirror archives, package checksum/signature
custody, legal-complete SBOM/license evidence, full transitive dependency
inventory, approved vulnerability scanning/triage, production signed bundle
custody, clean-target offline import, public-egress-denial execution, UAT,
release, or GA.

## Expected-Red Proof

Command:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_manifest_validator_rejects_version_file_drift
```

Result before implementation:

- The test failed for stale, malformed, and multi-line `VERSION` content because
  `validate-bundle-manifest.sh` accepted bundles whose artifact metadata,
  `checksums.sha256`, and `manifest.sha256` were internally consistent while
  the bundle `VERSION` file contradicted manifest identity.

## Verification

Commands passed after implementation:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_manifest_validator_rejects_version_file_drift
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
`/Users/anuragkumar/Desktop/hexdns/.hexdns-airgap-bundles/dev-20260729-011550`
and passed with `verify-artifact-manifest: PASS 1089 artifacts`; the generated
bundle/work directories were removed after the run.

Cleanup audit found no matching transient repo artifacts and no project-scoped
HexDNS/HexShield/lab containers, volumes, or networks to remove.
