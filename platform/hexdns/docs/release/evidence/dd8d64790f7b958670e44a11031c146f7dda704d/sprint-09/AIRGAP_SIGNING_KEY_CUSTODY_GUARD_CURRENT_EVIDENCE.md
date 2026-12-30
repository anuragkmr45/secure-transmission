# Air-Gap Signing Key Custody Guard Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0007, HDNS-S005

Source commit: bd146cacf50b0c2744b406514a54104a1f6afd4a

Reviewed source file hashes:

- `scripts/airgap/sign-bundle.sh`: `de45e0e16250a68ac9b301617bb0fc82b092905256eb2df2630d3a2b91aa35ff`
- `scripts/airgap/verify-bundle.sh`: `a502f2a3eab41519d9fa9ce4ecbe30d2b399805d2709d0edafb3294f31cfcb66`
- `scripts/quality/tests/test_validators.py`: `fd93935b1e5b6c9d3173c09a13b7a50e9bb530a672551074e92cfad498c558f5`

## Summary

Air-gap bundle signing and verification now reject symlinked signing key custody
files before invoking OpenSSL. `sign-bundle.sh` requires private and public
signing keys to be regular non-symlink files, and `verify-bundle.sh` requires a
regular non-symlink public key when signed-bundle verification is enabled.

This prevents a signed bundle operation from silently following a symlinked
private or public key outside the intended custody boundary.

This is bounded release packaging source-test hardening only. It does not
provide production signing-key custody or rotation, production signed bundle
custody, approved package mirror archives, legal-complete SBOM/license evidence,
full transitive dependency inventory, approved vulnerability scanning/triage,
clean-target offline import, public-egress-denial execution, UAT, release, or
GA.

## Expected-Red Proof

Command:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_rejects_symlinked_key_custody_files
```

Result before implementation:

- The new regression failed because `sign-bundle.sh` accepted a symlinked
  private key and signed the bundle successfully.

## Verification

Commands passed after implementation:

```sh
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
`/Users/anuragkumar/Desktop/hexdns/.hexdns-airgap-bundles/dev-20260729-013531`
and passed with `verify-artifact-manifest: PASS 1093 artifacts`; the generated
bundle/work directories were removed after the run.

Cleanup audit found no matching transient repo artifacts and no project-scoped
HexDNS/HexShield/lab containers, volumes, or networks to remove.
