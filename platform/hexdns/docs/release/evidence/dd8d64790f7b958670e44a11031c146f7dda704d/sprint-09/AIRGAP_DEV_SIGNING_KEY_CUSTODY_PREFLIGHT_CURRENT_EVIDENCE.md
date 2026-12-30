# Air-Gap Dev Signing Key Custody Preflight Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0007, HDNS-S005

Source commit: 7031dd29ca06c18963c3be628ab53a0c348dc2b9

Reviewed source file hashes:

- `scripts/airgap/sign-bundle.sh`: `de1a5c8d2f6f0cd3e2bd61041e6b98bd6bf9a3044f82dc591b9dec9d29cdb523`
- `scripts/quality/tests/test_validators.py`: `f8652789a92d441123596b85d6db33cd19979e3476b7affce3cef95fb3b85dad`

## Summary

Air-gap bundle signing now preflights dev auto-created private-key custody
directories before writing key material. If
`HEXDNS_BUNDLE_DEV_AUTO_CREATE_SIGNING_KEY=true` points at an existing group or
world writable directory, `sign-bundle.sh` now rejects before invoking OpenSSL.
This prevents temporary or retained private key material from being created in
an unsafe local custody location.

This is bounded release packaging source-test hardening only. It does not
provide production signing-key custody or rotation, production signed bundle
custody, approved package mirror archives, legal-complete SBOM/license evidence,
full transitive dependency inventory, approved vulnerability scanning/triage,
clean-target offline import, public-egress-denial execution, UAT, release, or
GA.

## Expected-Red Proof

Command:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_dev_auto_create_rejects_writable_directory_before_writing_key
```

Result before implementation:

- The new regression failed because `sign-bundle.sh` rejected the unsafe
  custody directory only after creating `signing.key` in the writable
  directory.

## Verification

Commands passed after implementation:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_dev_auto_create_rejects_writable_directory_before_writing_key
bash -n scripts/airgap/sign-bundle.sh scripts/airgap/verify-bundle.sh scripts/airgap/validate-bundle-manifest.sh
python3 -m py_compile scripts/quality/tests/test_validators.py
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_dev_auto_create_rejects_writable_directory_before_writing_key scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_dev_auto_create_rejects_inside_bundle_path_before_writing_key scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_rejects_hardlinked_key_custody_files scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_rejects_symlinked_key_custody_files scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_rejects_key_custody_files_inside_bundle scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_rejects_group_or_world_readable_private_key scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_rejects_writable_private_key_custody_directory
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
`/Users/anuragkumar/Desktop/hexdns/.hexdns-airgap-bundles/dev-20260729-025026`
and passed with `verify-artifact-manifest: PASS 1107 artifacts`; the generated
bundle/work directories were removed after the run.

Cleanup audit found no matching transient repo artifacts and no project-scoped
HexDNS/HexShield/lab containers, volumes, or networks to remove.
