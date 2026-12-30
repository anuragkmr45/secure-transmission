# Air-Gap Signing Control File Preflight Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0007, HDNS-S005

Source commit: c98bdea7492b3af3a9c5b60b7d091279860fe435

Reviewed source file hashes:

- `scripts/airgap/sign-bundle.sh`: `7dac7c586cbcbde906e2741720f188145636ba38f6e05dd67bbdf3cae6a29116`
- `scripts/quality/tests/test_validators.py`: `52cf895b1985286f920a5fc51d0d437114f8a0ce9cf2d2fb7d40e61907041bac`

## Summary

Air-gap bundle signing now preflights manifest control files before writing
signature metadata or disabled-signing placeholders. `sign-bundle.sh` rejects
unsafe `manifest.json`, `manifest.sha256`, and `manifest.sig` controls before
the enabled signing path mutates them, and rejects unsafe `manifest.sig` before
the disabled signing path writes `SIGNING_DISABLED`.

This is bounded release packaging source-test hardening only. It does not
provide production signing-key custody or rotation, production signed bundle
custody, approved package mirror archives, legal-complete SBOM/license evidence,
full transitive dependency inventory, approved vulnerability scanning/triage,
clean-target offline import, public-egress-denial execution, UAT, release, or
GA.

## Expected-Red Proof

Command:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_rejects_symlinked_manifest_signature_before_placeholder
```

Result before implementation:

- The new regression failed because `sign-bundle.sh` returned success and
  followed a symlinked `manifest.sig` to overwrite an outside canary file with
  the disabled-signing placeholder.

## Verification

Commands passed after implementation:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_rejects_symlinked_manifest_signature_before_placeholder
bash -n scripts/airgap/sign-bundle.sh scripts/airgap/verify-bundle.sh scripts/airgap/validate-bundle-manifest.sh
python3 -m py_compile scripts/quality/tests/test_validators.py
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_rejects_symlinked_manifest_signature_before_placeholder scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_public_key_auto_create_preflights_custody scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_rejects_mismatched_public_key scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_required_fails_closed_for_create_sign_and_verify scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_rejects_symlinked_key_custody_files scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_rejects_key_custody_files_inside_bundle scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_validators_reject_symlinked_manifest_control_file scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_validators_reject_writable_manifest_control_files scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_manifest_validator_rejects_signature_file_contradictions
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
`/Users/anuragkumar/Desktop/hexdns/.hexdns-airgap-bundles/dev-20260729-031823`
and passed with `verify-artifact-manifest: PASS 1112 artifacts`; the generated
bundle/work directories were removed after the run.

Cleanup audit found no matching project-scoped HexDNS/HexShield/lab containers,
volumes, or networks.
