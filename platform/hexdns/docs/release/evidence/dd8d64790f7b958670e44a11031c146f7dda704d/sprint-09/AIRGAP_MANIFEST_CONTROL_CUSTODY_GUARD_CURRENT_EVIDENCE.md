# Air-Gap Manifest Control Custody Guard Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0007, HDNS-S005

Source commit: e6f12808d3737eb50b78e2f2e98499d399f1a0d7

Reviewed source file hashes:

- `scripts/airgap/validate-bundle-manifest.sh`: `07991c6122803ed08a345f502587ff71ee18a685504819c875008e7c2f5bafb7`
- `scripts/airgap/verify-artifact-versions.py`: `f44fc5118b2743185c2eee16e75fae18cbaa7d92001936b36a1a350afbf46930`
- `scripts/quality/tests/test_validators.py`: `5bbf4caa6d864e6324a6946153a0a28870a0b79d5bb217eafc049197f4a95ddc`

## Summary

Air-gap bundle metadata validation now rejects manifest control custody through
an unsafe bundle root. The lightweight manifest validator rejects a symlinked
manifest parent directory before path resolution and rejects a group or world
writable resolved bundle root. The trusted artifact-version verifier now also
rejects a group or world writable bundle root, while preserving its existing
symlinked-root rejection.

This is bounded release packaging source-test hardening only. It does not
provide production signing-key custody or rotation, production signed bundle
custody, approved package mirror archives, legal-complete SBOM/license evidence,
full transitive dependency inventory, approved vulnerability scanning/triage,
clean-target offline import, public-egress-denial execution, UAT, release, or
GA.

## Expected-Red Proof

Command:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_validators_reject_unsafe_manifest_control_custody_directory
```

Result before implementation:

- The new regression failed because `validate-bundle-manifest.sh` returned
  success for a bundle whose root directory was mode `0777`.

## Verification

Commands passed after implementation:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_validators_reject_unsafe_manifest_control_custody_directory
bash -n scripts/airgap/validate-bundle-manifest.sh scripts/airgap/verify-bundle.sh scripts/airgap/sign-bundle.sh
python3 -m py_compile scripts/airgap/verify-artifact-versions.py scripts/quality/tests/test_validators.py
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_validators_reject_unsafe_manifest_control_custody_directory scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_validators_reject_symlinked_manifest_control_file scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_validators_reject_writable_manifest_control_files scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_validators_reject_self_consistent_writable_artifact_modes scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_manifest_validator_rejects_signature_file_contradictions scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_manifest_validator_rejects_inventory_checksum_drift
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
`/Users/anuragkumar/Desktop/hexdns/.hexdns-airgap-bundles/dev-20260729-022640`
and passed with `verify-artifact-manifest: PASS 1104 artifacts`; the generated
bundle/work directories were removed after the run.

Cleanup audit found no matching transient repo artifacts and no project-scoped
HexDNS/HexShield/lab containers, volumes, or networks to remove.
