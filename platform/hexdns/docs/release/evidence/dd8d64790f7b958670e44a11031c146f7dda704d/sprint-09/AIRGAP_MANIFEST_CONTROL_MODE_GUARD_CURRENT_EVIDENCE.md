# Air-Gap Manifest Control Mode Guard Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0007, HDNS-S005

Source commit: f6f3d906b9e89ec53d034e4b1729c23873802825

Reviewed source file hashes:

- `scripts/airgap/validate-bundle-manifest.sh`: `a55f3ac070036b3e400476620fbd68bfa5f03ba259d598393d9c7e7b1763429c`
- `scripts/airgap/verify-artifact-versions.py`: `e6dac15c1b752e41600935d33d7fe9dbaca195ef99294087c8db42a9c59ac2c1`
- `scripts/quality/tests/test_validators.py`: `0c04f3e9653dacc3e74322a82dcbae238f2a132aa95a87235b7b5327bbfe04a7`

## Summary

Air-gap bundle metadata validation now rejects group or world writable manifest
control files: `manifest.json`, `manifest.sha256`, and `manifest.sig`. These
files are outside the normal artifact inventory list, so the lightweight
manifest validator and trusted artifact-version verifier both enforce this
owner-controlled mode boundary before accepting bundle identity, checksum, or
signature metadata.

This is bounded release packaging source-test hardening only. It does not
provide production signing-key custody or rotation, production signed bundle
custody, approved package mirror archives, legal-complete SBOM/license evidence,
full transitive dependency inventory, approved vulnerability scanning/triage,
clean-target offline import, public-egress-denial execution, UAT, release, or
GA.

## Expected-Red Proof

Command:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_validators_reject_writable_manifest_control_files
```

Result before implementation:

- The new regression failed for `manifest.json`, `manifest.sha256`, and
  `manifest.sig` because both the lightweight validator and trusted verifier
  accepted group/world writable manifest control metadata.

## Verification

Commands passed after implementation:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_validators_reject_writable_manifest_control_files
bash -n scripts/airgap/validate-bundle-manifest.sh scripts/airgap/verify-bundle.sh scripts/airgap/sign-bundle.sh
python3 -m py_compile scripts/airgap/verify-artifact-versions.py scripts/quality/tests/test_validators.py
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_validators_reject_self_consistent_writable_artifact_modes scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_validators_reject_writable_manifest_control_files scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_manifest_validator_rejects_signature_file_contradictions scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_manifest_validator_rejects_inventory_checksum_drift scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_manifest_validator_rejects_artifact_metadata_drift scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_metadata_requires_one_canonical_identity_and_real_executables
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
`/Users/anuragkumar/Desktop/hexdns/.hexdns-airgap-bundles/dev-20260729-021343`
and passed with `verify-artifact-manifest: PASS 1102 artifacts`; the generated
bundle/work directories were removed after the run.

Cleanup audit found no matching transient repo artifacts and no project-scoped
HexDNS/HexShield/lab containers, volumes, or networks to remove.
