# Air-Gap Installer Lifecycle Custody Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0007, HDNS-S005

Source commit: 263ac57057fbf490ff074dda509fe75bca40f66f

Reviewed source file hashes:

- `scripts/airgap/installer/upgrade.sh`: `81e39800b13f2a28b390dc71091a06d5023809e2dcdf07b8d65feb59a9808db3`
- `scripts/airgap/installer/rollback.sh`: `b7e559d2e1a5ed6a6bab4ee36f685d9caaf89d614961abf6242d699ecceac4c0`
- `scripts/airgap/installer/acceptance.sh`: `d435e81ee30a2361a321a2d2a62f7b4d215c7432f3f68343d3a1f5d3f43663b4`
- `scripts/quality/tests/test_validators.py`: `3af50ef36d62969624141748520c1b7e2c15563c0e6e1ddfa03928af85315dd0`

## Summary

The air-gap installer lifecycle scripts now fail closed before sensitive local
actions. `upgrade.sh` validates bundle, verifier, manifest, binary directory,
install directory, and backup directory custody before verifier execution or
copying upgraded artifacts. `rollback.sh` validates the rollback manifest before
dry-run or mutating copy and validates the install directory before restore.
`acceptance.sh` validates bundle controls and the output directory path before
creating output directories, writing acceptance JSON, or executing the bundled
verifier.

This is bounded release packaging source-test hardening only. It does not
provide production signing-key custody or rotation, production signed bundle
custody, approved package mirror archives, legal-complete SBOM/license evidence,
full transitive dependency inventory, approved vulnerability scanning/triage,
clean-target offline import, public-egress-denial execution, UAT, release, or
GA.

## Expected-Red Proof

Command:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_installer_upgrade_rejects_symlinked_bundle_before_verifier scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_installer_rollback_rejects_symlinked_manifest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_installer_acceptance_rejects_symlinked_output_dir_before_write
```

Result before implementation:

- All three regressions failed. `upgrade.sh` returned success after executing a
  verifier from a symlinked bundle, `rollback.sh` accepted a symlinked rollback
  manifest, and `acceptance.sh` wrote acceptance output through a symlinked
  output directory.

## Verification

Commands passed after implementation:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_installer_upgrade_rejects_symlinked_bundle_before_verifier scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_installer_rollback_rejects_symlinked_manifest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_installer_acceptance_rejects_symlinked_output_dir_before_write
bash -n scripts/airgap/installer/upgrade.sh scripts/airgap/installer/rollback.sh scripts/airgap/installer/acceptance.sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests
python3 -m py_compile scripts/quality/tests/test_validators.py
make airgap-bundle-smoke
HEXDNS_TRUSTED_ARTIFACT_VERSION_VERIFIER="$PWD/scripts/airgap/verify-artifact-versions.py" scripts/airgap/installer/upgrade.sh --bundle .hexdns-airgap-bundles/hexdns-airgap-0.22.0-rc3 --install-dir "${TMPDIR:-/tmp}/hexdns-install-smoke"
scripts/airgap/installer/rollback.sh --manifest .hexdns-airgap-bundles/hexdns-airgap-0.22.0-rc3/manifest.json --install-dir "${TMPDIR:-/tmp}/hexdns-install-smoke"
HEXDNS_TRUSTED_ARTIFACT_VERSION_VERIFIER="$PWD/scripts/airgap/verify-artifact-versions.py" scripts/airgap/installer/acceptance.sh --bundle .hexdns-airgap-bundles/hexdns-airgap-0.22.0-rc3 --output-dir .hexdns-airgap-work/acceptance-lifecycle
make fmt-check
make secret-scan
git diff --check
python3 scripts/quality/validate_tracker.py
python3 scripts/quality/update_active_execution_index.py --validate-only
make contract-check-strict
python3 scripts/quality/check_hexshield_contract_candidate.py
```

`make airgap-bundle-smoke` generated
`/Users/anuragkumar/Desktop/hexdns/.hexdns-airgap-bundles/dev-20260729-043210`
and passed with `verify-artifact-manifest: PASS 1121 artifacts`.

The `make offline-bundle` command was exercised and advanced through bundle
metadata, secret scan, signature placeholder, and self-consistency verification,
then remained environment-limited at the existing local release-image inspection
gate:
`verify-artifact-versions: ERROR: required local image could not be inspected`.
The generated production-style bundle was still usable for direct upgrade,
rollback, and acceptance dry-run checks.

Cleanup removed generated `.hexdns-airgap-bundles`, `.hexdns-airgap-work`, and
Python cache artifacts. Docker audit found no matching project-scoped
HexDNS/HexShield/lab containers, volumes, or networks.
