# Air-Gap Artifact Manifest Verifier Custody Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0007, HDNS-S005

Source commit: 7e9c82e8b5f012d55c8ad3725307d21929d6a26d

Reviewed source file hashes:

- `scripts/airgap/verify-artifact-manifest.sh`: `5178230afd90a0cdf12b26c880dc85bdb87d0644ed302614f2f831028b1eb179`
- `scripts/quality/tests/test_validators.py`: `9bb01e0feb5997b74091dac40b4b88eac6e6a8b1328a556e6e0feab6610f2a18`

## Summary

The air-gap artifact-manifest verifier now rejects unsafe manifest controls and
artifact files before hashing bundle contents. `verify-artifact-manifest.sh`
requires a non-symlink bundle root, a non-symlink single-link manifest control
file under that root, manifest artifact paths that stay inside the bundle, and
regular non-symlink single-link non-writable artifact files.

This is bounded release packaging source-test hardening only. It does not
provide production signing-key custody or rotation, production signed bundle
custody, approved package mirror archives, legal-complete SBOM/license evidence,
full transitive dependency inventory, approved vulnerability scanning/triage,
clean-target offline import, public-egress-denial execution, UAT, release, or
GA.

## Expected-Red Proof

Command:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_artifact_manifest_verifier_rejects_symlinked_artifact
```

Result before implementation:

- The new regression failed because `verify-artifact-manifest.sh` returned
  success for a manifest entry whose bundle artifact path was a symlink to
  another file with the expected checksum.

## Verification

Commands passed after implementation:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_artifact_manifest_verifier_rejects_symlinked_artifact
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_artifact_manifest_creator_rejects_symlinked_output_before_write scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_dev_offline_bundle_includes_compliance_placeholders
bash -n scripts/airgap/verify-artifact-manifest.sh scripts/airgap/create-artifact-manifest.sh scripts/airgap/create-dev-offline-bundle.sh
python3 -m py_compile scripts/quality/tests/test_validators.py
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
`/Users/anuragkumar/Desktop/hexdns/.hexdns-airgap-bundles/dev-20260729-033940`
and passed with `verify-artifact-manifest: PASS 1115 artifacts`; the generated
bundle/work directories were removed after the run.

Cleanup audit found no matching project-scoped HexDNS/HexShield/lab containers,
volumes, or networks.
