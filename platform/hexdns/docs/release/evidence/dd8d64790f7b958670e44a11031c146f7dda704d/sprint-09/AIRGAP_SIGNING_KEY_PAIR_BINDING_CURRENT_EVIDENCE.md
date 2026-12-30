# Air-Gap Signing Key Pair Binding Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0007, HDNS-S005

Source commit: dbc00d6099064864df5e0eb2abbd35278434ffe4

Reviewed source file hashes:

- `scripts/airgap/sign-bundle.sh`: `e033e2993601132ff3cf0c638ca1ee5dd91d5f7df70bc9d29909174609ff23f1`
- `scripts/quality/tests/test_validators.py`: `1a10004d0ef0d99601aa6b5eb9d48121f3027098a6ef40a11d4562def4338e0a`

## Summary

Air-gap bundle signing now rejects mismatched signing key pairs before mutating
signature metadata. `sign-bundle.sh` signs a bounded probe with the supplied
private key and verifies it with the supplied public key, failing closed when
the public key is not derived from the private key.

This is bounded release packaging source-test hardening only. It does not
provide production signing-key custody or rotation, production signed bundle
custody, approved package mirror archives, legal-complete SBOM/license evidence,
full transitive dependency inventory, approved vulnerability scanning/triage,
clean-target offline import, public-egress-denial execution, UAT, release, or
GA.

## Expected-Red Proof

Command:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_rejects_mismatched_public_key
```

Result before implementation:

- The new regression failed because `sign-bundle.sh` returned success when the
  caller supplied a private key and a public key from a different Ed25519 key
  pair.

## Verification

Commands passed after implementation:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_rejects_mismatched_public_key
bash -n scripts/airgap/sign-bundle.sh scripts/airgap/verify-bundle.sh scripts/airgap/validate-bundle-manifest.sh
python3 -m py_compile scripts/quality/tests/test_validators.py
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_rejects_mismatched_public_key scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_verification_binds_signature_key_id_to_public_key scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_required_fails_closed_for_create_sign_and_verify scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_rejects_hardlinked_key_custody_files scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_rejects_symlinked_key_custody_files scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_rejects_key_custody_files_inside_bundle scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_rejects_writable_public_key_custody scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_verification_rejects_writable_trust_anchor_directories scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_verification_rejects_writable_trust_anchor_files scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_manifest_validator_rejects_signature_metadata_drift scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_manifest_validator_rejects_signature_file_contradictions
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
`/Users/anuragkumar/Desktop/hexdns/.hexdns-airgap-bundles/dev-20260729-030813`
and passed with `verify-artifact-manifest: PASS 1110 artifacts`; the generated
bundle/work directories were removed after the run.

Cleanup audit found no matching project-scoped HexDNS/HexShield/lab containers,
volumes, or networks.
