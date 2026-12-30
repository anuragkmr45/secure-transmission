# Air-Gap Installer Copy Tree Custody Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0007, HDNS-S005

Source commit: 8c7ccedeb82a8dbab0c9f41f5f5beceab1f88184

Reviewed source file hashes:

- `scripts/airgap/installer/install.sh`: `597570090c589a0e33d7e3c048a45900955a4a682b6413e724a7b5b5ba438e55`
- `scripts/airgap/installer/upgrade.sh`: `856fd9e9c56b7e0cafc702f561e67f76ed1c7ede9ec2fcc25077e79237ff5fe8`
- `scripts/quality/tests/test_validators.py`: `7a2be85483c5ad7a3d04defcf1113b2a2f66f02dab1db1c0524ee95b1e35c027`

## Summary

The mutating air-gap installer and upgrade paths now preflight every entry in
the bundle trees they copy before invoking recursive copy. `install.sh` checks
the bundle `bin`, `deploy`, `scripts`, and `docs` trees; `upgrade.sh` checks the
bundle `scripts` and `bin` trees. Copied entries must be directories or regular
single-link, non-symlink, non-group/world-writable files.

This closes a local mutation gap where a bundle with a passing verifier could
cause installer copy operations to place a symlinked binary into the install
tree.

This is bounded release packaging source-test hardening only. It does not
provide production signing-key custody or rotation, production signed bundle
custody, approved package mirror archives, legal-complete SBOM/license evidence,
full transitive dependency inventory, approved vulnerability scanning/triage,
clean-target offline import, public-egress-denial execution, UAT, release, or
GA.

## Expected-Red Proof

Commands using the pre-change scripts from `HEAD` before source commit
`8c7ccede` reproduced the defect:

```sh
git show HEAD:scripts/airgap/installer/install.sh | bash -s -- --bundle "$bundle" --install-dir "$install_dir" --yes
git show HEAD:scripts/airgap/installer/upgrade.sh | bash -s -- --bundle "$bundle" --install-dir "$install_dir" --yes
```

Results before implementation:

- `install.sh` returned success and left a symlinked `bin/hexdns-manager` in the
  install tree.
- `upgrade.sh` returned success and left a symlinked `bin/hexdns-agent` in the
  install tree.

## Verification

Commands passed after implementation:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_installer_install_rejects_symlinked_bundle_binary_before_copy scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_installer_upgrade_rejects_symlinked_bundle_binary_before_copy
bash -n scripts/airgap/installer/install.sh scripts/airgap/installer/upgrade.sh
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
`/Users/anuragkumar/Desktop/hexdns/.hexdns-airgap-bundles/dev-20260729-045439`
and passed with `verify-artifact-manifest: PASS 1124 artifacts`.

Installer dry-runs against that dev smoke bundle were not counted as production
installer evidence because the dev bundle intentionally does not contain the
production installer root `manifest.json` and `scripts/verify-bundle.sh` layout.

Cleanup removed generated `.hexdns-airgap-bundles`, `.hexdns-airgap-work`, and
Python cache artifacts. Docker audit found no matching project-scoped
HexDNS/HexShield/lab containers, volumes, or networks.
