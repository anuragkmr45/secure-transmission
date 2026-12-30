# Air-Gap Writable Artifact Mode Guard Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0007, HDNS-S005

Source commit: f0f049e1cb3ee5ca1a55292f7382daa91880aaf2

Reviewed source file hashes:

- `scripts/airgap/validate-bundle-manifest.sh`: `690ca03cfbf90c4d3fe4169e7dda28133784353435e5548636e31f05545766dd`
- `scripts/airgap/verify-artifact-versions.py`: `57a077a1a4ee880cd919d611c1da24cb7bfda00bf691d10492cad0792097201b`
- `scripts/quality/tests/test_validators.py`: `41c77695ba8d0d41cc7abee38f1bffb0a51b7f9e1e8cd368f710cb56af277b44`

## Summary

Air-gap bundle metadata validation now rejects bundle artifacts whose actual
file mode is group or world writable, even when manifest metadata is
self-consistent with that unsafe mode. The lightweight manifest validator and
trusted artifact-version verifier both enforce this boundary before accepting
the bundle inventory.

This is bounded release packaging source-test hardening only. It does not
provide production signing-key custody or rotation, production signed bundle
custody, approved package mirror archives, legal-complete SBOM/license evidence,
full transitive dependency inventory, approved vulnerability scanning/triage,
clean-target offline import, public-egress-denial execution, UAT, release, or
GA.

## Expected-Red Proof

Command:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_validators_reject_self_consistent_writable_artifact_modes
```

Result before implementation:

- The new regression failed because `validate-bundle-manifest.sh` accepted a
  bundle artifact with actual mode `0666` when manifest metadata also recorded
  `0o666`.

## Verification

Commands passed after implementation:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_validators_reject_self_consistent_writable_artifact_modes
bash -n scripts/airgap/validate-bundle-manifest.sh scripts/airgap/verify-bundle.sh scripts/airgap/sign-bundle.sh
python3 -m py_compile scripts/airgap/verify-artifact-versions.py scripts/quality/tests/test_validators.py
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_manifest_validator_rejects_artifact_metadata_drift scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_manifest_validator_rejects_inventory_checksum_drift scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_metadata_requires_one_canonical_identity_and_real_executables scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_metadata_requires_compliance_placeholder_artifacts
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
`/Users/anuragkumar/Desktop/hexdns/.hexdns-airgap-bundles/dev-20260729-020731`
and passed with `verify-artifact-manifest: PASS 1101 artifacts`; the generated
bundle/work directories were removed after the run.

Cleanup audit found no matching transient repo artifacts and no project-scoped
HexDNS/HexShield/lab containers, volumes, or networks to remove.
