# Air-Gap External Signing Key Boundary Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0007, HDNS-S005

Source commit: fc65542210ce00cfaa78e867158a4707947284ea

Reviewed source file hashes:

- `scripts/airgap/sign-bundle.sh`: `c10dfa0a1c8ab40d5db19e091a59cc8c15164074294499a427827a1a61e4331d`
- `scripts/airgap/verify-bundle.sh`: `d5af4f1c2bfbb45ac7dce4f92d8f74fd265151271d884e628b30f34d8321afb8`
- `scripts/quality/tests/test_validators.py`: `e5b77e2203f1e462e6f27ed39f5bd90ece5a8c288df3b41dde51c5a8f86bd766`

## Summary

Air-gap bundle signing and signed-bundle verification now require signing key
custody files to resolve outside the candidate bundle. `sign-bundle.sh`
canonicalizes private and public key paths after any dev key creation and
rejects keys inside the bundle. `verify-bundle.sh` canonicalizes the public
verification key and rejects it when it resolves inside the bundle.

This prevents a candidate signed bundle from supplying the trust key material
used to sign or verify itself.

This is bounded release packaging source-test hardening only. It does not
provide production signing-key custody or rotation, production signed bundle
custody, approved package mirror archives, legal-complete SBOM/license evidence,
full transitive dependency inventory, approved vulnerability scanning/triage,
clean-target offline import, public-egress-denial execution, UAT, release, or
GA.

## Expected-Red Proof

Command:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_rejects_key_custody_files_inside_bundle
```

Result before implementation:

- The new regression failed because `sign-bundle.sh` accepted a regular private
  signing key stored inside the candidate bundle and signed successfully.

## Verification

Commands passed after implementation:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_rejects_key_custody_files_inside_bundle
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_rejects_symlinked_key_custody_files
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
`/Users/anuragkumar/Desktop/hexdns/.hexdns-airgap-bundles/dev-20260729-013946`
and passed with `verify-artifact-manifest: PASS 1094 artifacts`; the generated
bundle/work directories were removed after the run.

Cleanup audit found no matching transient repo artifacts and no project-scoped
HexDNS/HexShield/lab containers, volumes, or networks to remove.
