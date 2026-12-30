# Air-Gap Verification Trust Anchor Custody Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0007, HDNS-S005

Source commit: 28b0980e02c1bd2b7469fd7c3a2de1ea08bcdc40

Reviewed source file hashes:

- `scripts/airgap/verify-bundle.sh`: `606dff86301bd442df0b324bacb0976a37c53af7f9b79c4e7dcee8129342c181`
- `scripts/quality/tests/test_validators.py`: `068b635238e3ddb36cefad3dbcde904255cc9c125a83f01beb3bc61e9f987d12`

## Summary

Air-gap bundle verification now rejects trusted verification helpers and
signature public keys whose immediate custody directory is group or world
writable. These files are verification trust anchors: accepting them from a
writable directory would allow local substitution of the helper or public key
before offline authenticity checks run.

This is bounded release packaging source-test hardening only. It does not
provide production signing-key custody or rotation, production signed bundle
custody, approved package mirror archives, legal-complete SBOM/license evidence,
full transitive dependency inventory, approved vulnerability scanning/triage,
clean-target offline import, public-egress-denial execution, UAT, release, or
GA.

## Expected-Red Proof

Command:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_verification_rejects_writable_trust_anchor_directories
```

Result before implementation:

- The new regression failed because `verify-bundle.sh` accepted a trusted
  artifact verifier from a `0777` custody directory and verification returned
  success.

## Verification

Commands passed after implementation:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_verification_rejects_writable_trust_anchor_directories
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_rejects_symlinked_key_custody_files scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_rejects_key_custody_files_inside_bundle scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_rejects_group_or_world_readable_private_key scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_rejects_writable_private_key_custody_directory scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_dev_auto_create_rejects_inside_bundle_path_before_writing_key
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
`/Users/anuragkumar/Desktop/hexdns/.hexdns-airgap-bundles/dev-20260729-015838`
and passed with `verify-artifact-manifest: PASS 1098 artifacts`; the generated
bundle/work directories were removed after the run.

Cleanup audit found no matching transient repo artifacts and no project-scoped
HexDNS/HexShield/lab containers, volumes, or networks to remove.
