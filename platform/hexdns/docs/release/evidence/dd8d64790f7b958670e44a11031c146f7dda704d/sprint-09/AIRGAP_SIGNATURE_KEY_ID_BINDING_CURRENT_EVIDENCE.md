# Air-Gap Signature Key ID Binding Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0007, HDNS-S005

Source commit: 1cfff1c6718659cf58b46b9bf8d6b1024ff59f23

Reviewed source file hashes:

- `scripts/airgap/verify-bundle.sh`: `a79b6c3ed39a780040e2f4ebfe568b7b34ad2c3d7b2ce8a6c8cd6c7a2a42e3c4`
- `scripts/quality/tests/test_validators.py`: `a0590ffa8189b03dd40dc7d9c32dd4bc4a272ae5cf3a78efc86e46e904bf0cbd`

## Summary

Signed bundle verification now binds the manifest-advertised signature `keyId`
to the supplied trusted public key. `verify-bundle.sh` computes the expected
key ID from the trusted public key bytes and fails closed before OpenSSL
signature verification when the manifest advertises a different key.

This is bounded release packaging source-test hardening only. It does not
provide production signing-key custody or rotation, production signed bundle
custody, approved package mirror archives, legal-complete SBOM/license evidence,
full transitive dependency inventory, approved vulnerability scanning/triage,
clean-target offline import, public-egress-denial execution, UAT, release, or
GA.

## Expected-Red Proof

Command:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_verification_binds_signature_key_id_to_public_key
```

Result before implementation:

- The new regression failed because `verify-bundle.sh` returned success for a
  bundle signed by the trusted private key while `manifest.json` advertised a
  different signature `keyId`.

## Verification

Commands passed after implementation:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_verification_binds_signature_key_id_to_public_key
bash -n scripts/airgap/sign-bundle.sh scripts/airgap/verify-bundle.sh scripts/airgap/validate-bundle-manifest.sh
python3 -m py_compile scripts/quality/tests/test_validators.py
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_verification_binds_signature_key_id_to_public_key scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_required_fails_closed_for_create_sign_and_verify scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_rejects_hardlinked_key_custody_files scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_rejects_symlinked_key_custody_files scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_rejects_key_custody_files_inside_bundle scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_rejects_writable_public_key_custody scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_verification_rejects_writable_trust_anchor_directories scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_verification_rejects_writable_trust_anchor_files scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_manifest_validator_rejects_signature_metadata_drift scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_manifest_validator_rejects_signature_file_contradictions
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
`/Users/anuragkumar/Desktop/hexdns/.hexdns-airgap-bundles/dev-20260729-030202`
and passed with `verify-artifact-manifest: PASS 1109 artifacts`; the generated
bundle/work directories were removed after the run.

Cleanup audit found no matching project-scoped HexDNS/HexShield/lab containers,
volumes, or networks.
