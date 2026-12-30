# Air-Gap Bundle Secret Scan Custody Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0007, HDNS-S005

Source commit: 2b18de04ac13085b01456e3eb16e3ac77563d0bb

Reviewed source file hashes:

- `scripts/airgap/scan-bundle-secrets.sh`: `9d16dbb7852fc71ae63812e99d2241277af021122c56d9b0c5d141c8297bfa97`
- `scripts/quality/tests/test_validators.py`: `87d960fa25cf4093a25b372b3d851f867b2db946d9d3bdf7d2b3b235d2c453ad`

## Summary

The air-gap bundle secret scanner now rejects unsafe scan custody before
walking or grepping bundle contents. `scan-bundle-secrets.sh` requires a real
non-symlink scan-root directory, rejects group/world-writable directories, and
rejects non-regular, symlinked, hardlinked, or group/world-writable files before
reporting a clean bundle secret scan.

This is bounded release packaging source-test hardening only. It does not
provide production signing-key custody or rotation, production signed bundle
custody, approved package mirror archives, legal-complete SBOM/license evidence,
full transitive dependency inventory, approved vulnerability scanning/triage,
clean-target offline import, public-egress-denial execution, UAT, release, or
GA.

## Expected-Red Proof

Command:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_bundle_secret_scan_rejects_symlinked_target scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_bundle_secret_scan_rejects_symlinked_artifact
```

Result before implementation:

- Both regressions failed. `scan-bundle-secrets.sh` returned success for a
  symlinked scan-root directory and for a bundle containing a symlinked artifact
  pointing outside the bundle.

## Verification

Commands passed after implementation:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_bundle_secret_scan_rejects_symlinked_target scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_bundle_secret_scan_rejects_symlinked_artifact
bash -n scripts/airgap/scan-bundle-secrets.sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_bundle_secret_scan_rejects_symlinked_target scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_bundle_secret_scan_rejects_symlinked_artifact scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_verify_packages_rejects_symlinked_package_list scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_verify_packages_rejects_symlinked_package_directory scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_validators_reject_symlinked_manifest_control_file
python3 -m py_compile scripts/quality/tests/test_validators.py
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests
make airgap-bundle-smoke
scripts/airgap/scan-bundle-secrets.sh .hexdns-airgap-bundles/dev-20260729-041330
make fmt-check
make secret-scan
git diff --check
python3 scripts/quality/validate_tracker.py
python3 scripts/quality/update_active_execution_index.py --validate-only
make contract-check-strict
python3 scripts/quality/check_hexshield_contract_candidate.py
```

`make airgap-bundle-smoke` generated
`/Users/anuragkumar/Desktop/hexdns/.hexdns-airgap-bundles/dev-20260729-041330`
and passed with `verify-artifact-manifest: PASS 1119 artifacts`. The standalone
bundle secret scan passed against that generated bundle, and the generated
bundle/work directories were removed after the run.

Cleanup audit found no matching project-scoped HexDNS/HexShield/lab containers,
volumes, or networks.
