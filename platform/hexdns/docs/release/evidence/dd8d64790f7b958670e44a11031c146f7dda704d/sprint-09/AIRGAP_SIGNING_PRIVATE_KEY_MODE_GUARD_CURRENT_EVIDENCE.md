# Air-Gap Signing Private Key Mode Guard Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0007, HDNS-S005

Source commit: f2d5437689364b093c563f7d11b026c5c988be24

Reviewed source file hashes:

- `scripts/airgap/sign-bundle.sh`: `b6bc730e2615c24b9953878f5fd21450c0f147e4cb42014cb7397f5cf934cc1d`
- `scripts/quality/tests/test_validators.py`: `b1ae9eba81f260457282c448ac15ca787b4d1506421c8c529a591413764bf177`

## Summary

Air-gap bundle signing now rejects supplied private signing keys that are group
or world accessible. `sign-bundle.sh` already creates dev keys as `0600`; this
guard applies the same custody boundary to externally supplied private keys
before invoking OpenSSL.

This is bounded release packaging source-test hardening only. It does not
provide production signing-key custody or rotation, production signed bundle
custody, approved package mirror archives, legal-complete SBOM/license evidence,
full transitive dependency inventory, approved vulnerability scanning/triage,
clean-target offline import, public-egress-denial execution, UAT, release, or
GA.

## Expected-Red Proof

Command:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_rejects_group_or_world_readable_private_key
```

Result before implementation:

- The new regression failed because `sign-bundle.sh` accepted a `0644` private
  signing key and signed successfully.

## Verification

Commands passed after implementation:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_rejects_group_or_world_readable_private_key
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_rejects_key_custody_files_inside_bundle scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_rejects_symlinked_key_custody_files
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
`/Users/anuragkumar/Desktop/hexdns/.hexdns-airgap-bundles/dev-20260729-014348`
and passed with `verify-artifact-manifest: PASS 1095 artifacts`; the generated
bundle/work directories were removed after the run.

Cleanup audit found no matching transient repo artifacts and no project-scoped
HexDNS/HexShield/lab containers, volumes, or networks to remove.
