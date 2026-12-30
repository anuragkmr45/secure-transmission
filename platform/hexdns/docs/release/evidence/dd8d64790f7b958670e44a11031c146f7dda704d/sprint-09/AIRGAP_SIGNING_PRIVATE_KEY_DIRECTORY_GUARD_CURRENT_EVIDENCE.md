# Air-Gap Signing Private Key Directory Guard Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0007, HDNS-S005

Source commit: 9c38ee640b35800cd1886078bd3aab4ed055f48f

Reviewed source file hashes:

- `scripts/airgap/sign-bundle.sh`: `988b97102ff1d81993c8f8e407deeb3db3619f930e00334ccbdf7eccaafe7a5e`
- `scripts/quality/tests/test_validators.py`: `e1efe71f6597711a5858c57fb1ca80c2786181cf5abde10c4cebb09db9738c26`

## Summary

Air-gap bundle signing now rejects supplied private signing keys whose immediate
custody directory is group or world writable. This closes a local substitution
window where the private-key file itself could be `0600` while the directory
that contains it allowed another local actor to replace or race the key path
before OpenSSL signing.

This is bounded release packaging source-test hardening only. It does not
provide production signing-key custody or rotation, production signed bundle
custody, approved package mirror archives, legal-complete SBOM/license evidence,
full transitive dependency inventory, approved vulnerability scanning/triage,
clean-target offline import, public-egress-denial execution, UAT, release, or
GA.

## Expected-Red Proof

Command:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_rejects_writable_private_key_custody_directory
```

Result before implementation:

- The new regression failed because `sign-bundle.sh` accepted a `0600` private
  signing key located in a `0777` custody directory and signed successfully.

## Verification

Commands passed after implementation:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_rejects_writable_private_key_custody_directory
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_rejects_group_or_world_readable_private_key scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_rejects_key_custody_files_inside_bundle scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_rejects_symlinked_key_custody_files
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
`/Users/anuragkumar/Desktop/hexdns/.hexdns-airgap-bundles/dev-20260729-014943`
and passed with `verify-artifact-manifest: PASS 1096 artifacts`; the generated
bundle/work directories were removed after the run.

Cleanup audit found no matching transient repo artifacts and no project-scoped
HexDNS/HexShield/lab containers, volumes, or networks to remove.
