# Air-Gap Public Key Auto-Create Custody Preflight Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0007, HDNS-S005

Source commit: 0a9367bc9e7dc56cc7d8df45e752d10a3dae7679

Reviewed source file hashes:

- `scripts/airgap/sign-bundle.sh`: `8f3943b51b5d45daf4423b82032cef0f738009bd02da01ee248fa1f97f82fad5`
- `scripts/quality/tests/test_validators.py`: `f1b6fa79267b62874b89045a46f72021f209a2e45c67d0788ac18396fc06cb3e`

## Summary

Air-gap bundle signing now preflights missing public-key output custody before
deriving a public key from the supplied private key. `sign-bundle.sh` rejects
missing public-key targets that would resolve inside the bundle or whose
existing custody directory is group/world writable before invoking OpenSSL.

This is bounded release packaging source-test hardening only. It does not
provide production signing-key custody or rotation, production signed bundle
custody, approved package mirror archives, legal-complete SBOM/license evidence,
full transitive dependency inventory, approved vulnerability scanning/triage,
clean-target offline import, public-egress-denial execution, UAT, release, or
GA.

## Expected-Red Proof

Command:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_public_key_auto_create_preflights_custody
```

Result before implementation:

- The new regression failed because `sign-bundle.sh` wrote
  `keys/signing.key.pub` inside the candidate bundle before rejecting the
  generated public-key target.

## Verification

Commands passed after implementation:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_public_key_auto_create_preflights_custody
bash -n scripts/airgap/sign-bundle.sh scripts/airgap/verify-bundle.sh scripts/airgap/validate-bundle-manifest.sh
python3 -m py_compile scripts/quality/tests/test_validators.py
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_public_key_auto_create_preflights_custody scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_rejects_mismatched_public_key scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_verification_binds_signature_key_id_to_public_key scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_required_fails_closed_for_create_sign_and_verify scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_dev_auto_create_rejects_writable_directory_before_writing_key scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_rejects_hardlinked_key_custody_files scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_rejects_symlinked_key_custody_files scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_rejects_key_custody_files_inside_bundle scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_rejects_writable_public_key_custody scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_verification_rejects_writable_trust_anchor_directories scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_verification_rejects_writable_trust_anchor_files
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
`/Users/anuragkumar/Desktop/hexdns/.hexdns-airgap-bundles/dev-20260729-031300`
and passed with `verify-artifact-manifest: PASS 1111 artifacts`; the generated
bundle/work directories were removed after the run.

Cleanup audit found no matching project-scoped HexDNS/HexShield/lab containers,
volumes, or networks.
