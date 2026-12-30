# Air-Gap Dev Signing Key Path Preflight Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0007, HDNS-S005

Source commit: 52fe083a276b1731d6ce13a600ca667ef5340b68

Reviewed source file hashes:

- `scripts/airgap/sign-bundle.sh`: `c716b8fd9c8918069f251fae0bd293fc677a7b41a0fa44fca6a89369fd067c32`
- `scripts/quality/tests/test_validators.py`: `8af8fa62f8eee94696a4816c9933810b5e1f35b902a24822720d27773ad4f8e3`

## Summary

Air-gap bundle signing now preflights dev auto-created signing private-key paths
against the candidate bundle before creating key material. A requested
inside-bundle dev key path fails closed without writing the private key or a
derived public key into the bundle.

This is bounded release packaging source-test hardening only. It does not
provide production signing-key custody or rotation, production signed bundle
custody, approved package mirror archives, legal-complete SBOM/license evidence,
full transitive dependency inventory, approved vulnerability scanning/triage,
clean-target offline import, public-egress-denial execution, UAT, release, or
GA.

## Expected-Red Proof

Command:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_dev_auto_create_rejects_inside_bundle_path_before_writing_key
```

Result before implementation:

- The new regression failed because `sign-bundle.sh` rejected the inside-bundle
  private-key path only after writing `keys/signing.key` into the candidate
  bundle.

## Verification

Commands passed after implementation:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_dev_auto_create_rejects_inside_bundle_path_before_writing_key
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_rejects_key_custody_files_inside_bundle scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_rejects_symlinked_key_custody_files scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_rejects_group_or_world_readable_private_key scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_rejects_writable_private_key_custody_directory
bash -n scripts/airgap/sign-bundle.sh scripts/airgap/verify-bundle.sh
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
`/Users/anuragkumar/Desktop/hexdns/.hexdns-airgap-bundles/dev-20260729-015421`
and passed with `verify-artifact-manifest: PASS 1097 artifacts`; the generated
bundle/work directories were removed after the run.

Cleanup audit found no matching transient repo artifacts and no project-scoped
HexDNS/HexShield/lab containers, volumes, or networks to remove.
