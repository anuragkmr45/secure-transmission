# Air-Gap Manifest Control Symlink Guard Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0007, HDNS-S005

Source commit: 7ed5bd108aae8ba622209c9751b826c1ff5797ef

Reviewed source file hashes:

- `scripts/airgap/validate-bundle-manifest.sh`: `34fe5edaa1d4e194d169f87fd49d86d3cbe764fc4148f3b614050c87f1abfad1`
- `scripts/quality/tests/test_validators.py`: `1496ac013d924e458592b45d66b717df9820d7ab5d3d578f1acd52f05114937d`

## Summary

The lightweight air-gap manifest validator now rejects a symlinked
`manifest.json` argument before resolving the path. Previously, a caller could
pass a symlink that pointed at another valid bundle's manifest and the validator
would validate the resolved target bundle instead of failing closed on the
supplied control file. The trusted artifact-version verifier already rejected
symlinked manifest controls during bundle inventory validation; the regression
now pins both behaviors.

This is bounded release packaging source-test hardening only. It does not
provide production signing-key custody or rotation, production signed bundle
custody, approved package mirror archives, legal-complete SBOM/license evidence,
full transitive dependency inventory, approved vulnerability scanning/triage,
clean-target offline import, public-egress-denial execution, UAT, release, or
GA.

## Expected-Red Proof

Command:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_validators_reject_symlinked_manifest_control_file
```

Result before implementation:

- The new regression failed because `validate-bundle-manifest.sh` returned
  success for a symlinked `manifest.json` argument that resolved to another
  valid bundle's manifest.

## Verification

Commands passed after implementation:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_validators_reject_symlinked_manifest_control_file
bash -n scripts/airgap/validate-bundle-manifest.sh scripts/airgap/verify-bundle.sh scripts/airgap/sign-bundle.sh
python3 -m py_compile scripts/airgap/verify-artifact-versions.py scripts/quality/tests/test_validators.py
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_validators_reject_symlinked_manifest_control_file scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_validators_reject_writable_manifest_control_files scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_validators_reject_self_consistent_writable_artifact_modes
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
`/Users/anuragkumar/Desktop/hexdns/.hexdns-airgap-bundles/dev-20260729-022034`
and passed with `verify-artifact-manifest: PASS 1103 artifacts`; the generated
bundle/work directories were removed after the run.

Cleanup audit found no matching transient repo artifacts and no project-scoped
HexDNS/HexShield/lab containers, volumes, or networks to remove.
