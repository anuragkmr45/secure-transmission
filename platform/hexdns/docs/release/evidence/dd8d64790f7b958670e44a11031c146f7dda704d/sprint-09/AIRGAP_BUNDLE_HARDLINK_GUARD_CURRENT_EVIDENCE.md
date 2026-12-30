# Air-Gap Bundle Hardlink Guard Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0007, HDNS-S005

Source commit: aa780b70805220a583541d706f2ce42df9b8b898

Reviewed source file hashes:

- `scripts/airgap/validate-bundle-manifest.sh`: `079cc9904c067a1a7c739382eb91e1a84e605f2555df51cc4c01f1f95ca40384`
- `scripts/airgap/verify-artifact-versions.py`: `1465b4261d8264774bb3d3ec1da5c90a247af6cb1b3e1ff34cc4337fe04a0af0`
- `scripts/quality/tests/test_validators.py`: `c3b3da4eba08503b5fe48b1738e318c063e33da223002d72ffbc3056f15b86a0`

## Summary

Air-gap bundle metadata validation now rejects hardlinked bundle files. The
lightweight manifest validator rejects hardlinked `manifest.json`,
`manifest.sha256`, `manifest.sig`, and artifact files; the trusted
artifact-version verifier rejects any accepted bundle file whose link count is
not exactly one. This prevents a bundle from passing validation while another
filesystem path can mutate the same inode after validation.

This is bounded release packaging source-test hardening only. It does not
provide production signing-key custody or rotation, production signed bundle
custody, approved package mirror archives, legal-complete SBOM/license evidence,
full transitive dependency inventory, approved vulnerability scanning/triage,
clean-target offline import, public-egress-denial execution, UAT, release, or
GA.

## Expected-Red Proof

Command:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_validators_reject_hardlinked_bundle_files
```

Result before implementation:

- The new regression failed in eight subtests because both validators accepted
  hardlinked `manifest.json`, `manifest.sha256`, `manifest.sig`, and
  `licenses/LICENSES_SUMMARY.md`.

## Verification

Commands passed after implementation:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_validators_reject_hardlinked_bundle_files
bash -n scripts/airgap/validate-bundle-manifest.sh scripts/airgap/verify-bundle.sh scripts/airgap/sign-bundle.sh
python3 -m py_compile scripts/airgap/verify-artifact-versions.py scripts/quality/tests/test_validators.py
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_validators_reject_hardlinked_bundle_files scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_validators_reject_writable_bundle_subdirectories scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_validators_reject_unsafe_manifest_control_custody_directory scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_validators_reject_symlinked_manifest_control_file scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_validators_reject_writable_manifest_control_files scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_validators_reject_self_consistent_writable_artifact_modes scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_manifest_validator_rejects_inventory_checksum_drift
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
`/Users/anuragkumar/Desktop/hexdns/.hexdns-airgap-bundles/dev-20260729-023903`
and passed with `verify-artifact-manifest: PASS 1106 artifacts`; the generated
bundle/work directories were removed after the run.

Cleanup audit found no matching transient repo artifacts and no project-scoped
HexDNS/HexShield/lab containers, volumes, or networks to remove.
