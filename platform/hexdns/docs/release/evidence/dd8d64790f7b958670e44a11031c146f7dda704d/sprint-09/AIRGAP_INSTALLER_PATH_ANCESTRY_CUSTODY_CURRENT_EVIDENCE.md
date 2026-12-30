# Air-Gap Installer Path Ancestry Custody Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0007, HDNS-S005

Source commit: 7770fb1fe1620989e7c0475499ba0b973e8de40f

Reviewed source file hashes:

- `scripts/airgap/installer/install.sh`: `ae9b37fa1c9612271b9059919c2013f7270061d44060a4a31943a5efe818492a`
- `scripts/airgap/installer/upgrade.sh`: `b8c86438c0f28c5f87ebe4105188c6e6dc2ab877821287574c3be104f84ddfd0`
- `scripts/airgap/installer/rollback.sh`: `08cc856102ae8177d32956262a5abe068ab0bb8a8bf10e6c60ab246b30ab2260`
- `scripts/quality/tests/test_validators.py`: `5440858e1fb3aac16b768a358d86421de40562e6a080a69a63f6a92bd68764ee`

## Summary

The mutating air-gap install, upgrade, and rollback paths now preflight install
directory ancestry before creating directories, creating backups, or copying
manifests. User-controlled symlinked path components and unsafe directory modes
are rejected before mutation, while root-owned non-writable system symlink
components remain compatible with normal macOS-style temporary paths.

This closes a local mutation gap where a symlinked install-directory parent
could redirect install, upgrade, or rollback writes outside the intended install
tree.

This is bounded release packaging source-test hardening only. It does not
provide production signing-key custody or rotation, production signed bundle
custody, approved package mirror archives, legal-complete SBOM/license evidence,
full transitive dependency inventory, approved vulnerability scanning/triage,
clean-target offline import, public-egress-denial execution, UAT, release, or
GA.

## Expected-Red Proof

Commands using the pre-change scripts from `HEAD` before source commit
`7770fb1f` reproduced the defect:

```sh
git show HEAD:scripts/airgap/installer/install.sh | bash -s -- --bundle "$bundle" --install-dir "$link/hexdns" --yes
git show HEAD:scripts/airgap/installer/upgrade.sh | bash -s -- --bundle "$bundle" --install-dir "$link/hexdns" --yes
git show HEAD:scripts/airgap/installer/rollback.sh | bash -s -- --manifest "$rollback_manifest" --install-dir "$link/hexdns" --yes
```

Results before implementation:

- `install.sh` returned success and wrote a new install tree through a symlinked
  parent.
- `upgrade.sh` returned success, created a backup, and replaced install metadata
  through a symlinked parent.
- `rollback.sh` returned success and replaced install metadata through a
  symlinked parent.

## Verification

Commands passed after implementation:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_installer_install_rejects_symlinked_install_parent_before_mkdir scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_installer_upgrade_rejects_symlinked_install_parent_before_backup scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_installer_rollback_rejects_symlinked_install_parent_before_copy scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_installer_upgrade_rejects_symlinked_install_manifest_destination scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_installer_rollback_rejects_symlinked_install_manifest_destination
bash -n scripts/airgap/installer/install.sh scripts/airgap/installer/upgrade.sh scripts/airgap/installer/rollback.sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests
python3 -m py_compile scripts/quality/tests/test_validators.py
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
`/Users/anuragkumar/Desktop/hexdns/.hexdns-airgap-bundles/dev-20260729-050919`
and passed with `verify-artifact-manifest: PASS 1126 artifacts`.

Cleanup removed generated `.hexdns-airgap-bundles`, `.hexdns-airgap-work`, and
Python cache artifacts. Docker audit found no matching project-scoped
HexDNS/HexShield/lab containers, volumes, or networks.
