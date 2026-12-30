# Air-Gap Bundle Directory Mode Guard Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0007, HDNS-S005

Source commit: ffec88abc10d7c848515be6c48e47ce36d1a420c

Reviewed source file hashes:

- `scripts/airgap/validate-bundle-manifest.sh`: `5b55587c50b8c23a1158965a43bf5b9da4a4e94a8a06c910fa261cc593ac2159`
- `scripts/airgap/verify-artifact-versions.py`: `7999d34c5fa7e0c83a6d94d2f2882873f33311c02f06d5c9f02881f2a49aef78`
- `scripts/quality/tests/test_validators.py`: `f2526356855002d240202229b01629b7c94a3e0988083d61493b0d8ae957793a`

## Summary

Air-gap bundle metadata validation now rejects group or world writable
subdirectories inside a bundle. This prevents a bundle from passing validation
while a writable directory would still allow another local actor to replace
contained artifact or control material. The lightweight manifest validator and
trusted artifact-version verifier both enforce the directory-mode boundary
during bundle inventory validation.

This is bounded release packaging source-test hardening only. It does not
provide production signing-key custody or rotation, production signed bundle
custody, approved package mirror archives, legal-complete SBOM/license evidence,
full transitive dependency inventory, approved vulnerability scanning/triage,
clean-target offline import, public-egress-denial execution, UAT, release, or
GA.

## Expected-Red Proof

Command:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_validators_reject_writable_bundle_subdirectories
```

Result before implementation:

- The new regression failed because both validators accepted bundles with
  `licenses/` and `packages/` directories set to mode `0777`.

## Verification

Commands passed after implementation:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_validators_reject_writable_bundle_subdirectories
bash -n scripts/airgap/validate-bundle-manifest.sh scripts/airgap/verify-bundle.sh scripts/airgap/sign-bundle.sh
python3 -m py_compile scripts/airgap/verify-artifact-versions.py scripts/quality/tests/test_validators.py
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_validators_reject_writable_bundle_subdirectories scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_validators_reject_unsafe_manifest_control_custody_directory scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_validators_reject_symlinked_manifest_control_file scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_validators_reject_writable_manifest_control_files scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_validators_reject_self_consistent_writable_artifact_modes scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_manifest_validator_rejects_inventory_checksum_drift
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
`/Users/anuragkumar/Desktop/hexdns/.hexdns-airgap-bundles/dev-20260729-023205`
and passed with `verify-artifact-manifest: PASS 1105 artifacts`; the generated
bundle/work directories were removed after the run.

Cleanup audit found no matching transient repo artifacts and no project-scoped
HexDNS/HexShield/lab containers, volumes, or networks to remove.
