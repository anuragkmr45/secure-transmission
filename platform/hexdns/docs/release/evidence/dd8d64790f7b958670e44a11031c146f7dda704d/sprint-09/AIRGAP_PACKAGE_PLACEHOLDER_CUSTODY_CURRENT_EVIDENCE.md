# Air-Gap Package Placeholder Custody Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0007, HDNS-S005

Source commit: 9cd98fcf0eb65b3fa216108f8923776a29110c3a

Reviewed source file hashes:

- `scripts/airgap/verify-packages.sh`: `7e3cfbeb44eb5be26fa0193edd5dd4f92c1deba49fc985e99c8e3692dd6c944b`
- `scripts/quality/tests/test_validators.py`: `0e314f4612dd337e416e339fb9757223263d62df5d99638215c3bd91853269ec`

## Summary

The air-gap package placeholder verifier now rejects unsafe package custody
before reading placeholder metadata. `verify-packages.sh` requires a real
non-symlink bundle directory, a real non-symlink packages directory, and regular
non-symlink single-link non-writable RPM/DEB package-list placeholder files.

This is bounded release packaging source-test hardening only. It does not
provide production signing-key custody or rotation, production signed bundle
custody, approved package mirror archives, legal-complete SBOM/license evidence,
full transitive dependency inventory, approved vulnerability scanning/triage,
clean-target offline import, public-egress-denial execution, UAT, release, or
GA.

## Expected-Red Proof

Command:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_verify_packages_rejects_symlinked_package_list scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_verify_packages_rejects_symlinked_package_directory
```

Result before implementation:

- Both regressions failed. `verify-packages.sh` returned success for a
  symlinked `package-list.rpm.txt` pointing outside the bundle and for a
  symlinked `packages` directory containing otherwise valid placeholder files.

## Verification

Commands passed after implementation:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_verify_packages_rejects_symlinked_package_list scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_verify_packages_rejects_symlinked_package_directory
bash -n scripts/airgap/verify-packages.sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_package_lists_cli_validates_placeholder_semantics scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_package_placeholder_cli_validates_placeholder_semantics scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_verify_packages_rejects_symlinked_package_list scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_verify_packages_rejects_symlinked_package_directory
python3 -m py_compile scripts/quality/tests/test_validators.py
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
`/Users/anuragkumar/Desktop/hexdns/.hexdns-airgap-bundles/dev-20260729-040252`
and passed with `verify-artifact-manifest: PASS 1118 artifacts`; the generated
bundle/work directories were removed after the run.

Cleanup audit found no matching project-scoped HexDNS/HexShield/lab containers,
volumes, or networks.
