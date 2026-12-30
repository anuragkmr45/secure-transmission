# Air-Gap Installer Bundle Ancestry Custody Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0007, HDNS-S005

Source commit: 9942407677be55dd20e09bb3a38211d3965c8887

Reviewed source file hashes:

- `scripts/airgap/installer/preflight.sh`: `c8660d801bd3bcd9a4a4a0cf8777a09454b43e4905391963350c549a55b6a9d1`
- `scripts/airgap/installer/install.sh`: `f6b30c7fb36acf1fc0001c6e7da9259fa15b0756fb4611cecf94f39f6e6295aa`
- `scripts/airgap/installer/upgrade.sh`: `13e2a4e4f130d6fa1712e358c1ffde9cf2b97ff3eac17c54b5fe2b38678957aa`
- `scripts/airgap/installer/acceptance.sh`: `97a7c7627a122193fc6fdb8a7c91c4ffbc1b1a052eff39fb8029b71d1ea6409b`
- `scripts/quality/tests/test_validators.py`: `d7c1eeca2c9dbd21df7317b4a6cb9f9d865dca8db2ae8393d4869cf75b404c61`

## Summary

The air-gap installer entry points now preflight the complete bundle path
ancestry before Docker probing, bundle-controlled verifier execution, copied
tree validation, or acceptance output generation. User-controlled symlinked
bundle path components and unsafe directory modes are rejected before the
installer trusts files below that bundle path, while root-owned non-writable
system symlink components remain compatible with normal macOS-style temporary
paths.

This closes a local custody gap where `preflight.sh`, `install.sh`,
`upgrade.sh`, and `acceptance.sh` could be pointed through a symlinked bundle
parent and then run Docker checks or bundle-provided verifier scripts from that
redirected tree.

This is bounded release packaging source-test hardening only. It does not
provide production signing-key custody or rotation, production signed bundle
custody, approved package mirror archives, legal-complete SBOM/license evidence,
full transitive dependency inventory, approved vulnerability scanning/triage,
clean-target offline import, public-egress-denial execution, UAT, release, or
GA.

## Expected-Red Proof

Commands using the pre-change scripts from `HEAD` before source commit
`99424076` reproduced the defect:

```sh
git show HEAD:scripts/airgap/installer/preflight.sh | bash -s -- --bundle "$parent_link/bundle"
git show HEAD:scripts/airgap/installer/install.sh | bash -s -- --bundle "$parent_link/bundle" --install-dir "$install_dir"
git show HEAD:scripts/airgap/installer/upgrade.sh | bash -s -- --bundle "$parent_link/bundle" --install-dir "$install_dir"
git show HEAD:scripts/airgap/installer/acceptance.sh | bash -s -- --bundle "$parent_link/bundle" --output-dir "$output_dir"
```

Results before implementation:

- `preflight.sh` reached the fake Docker executable through a symlinked bundle
  parent.
- `install.sh` executed the fake bundle verifier through a symlinked bundle
  parent.
- `upgrade.sh` executed the fake bundle verifier through a symlinked bundle
  parent.
- `acceptance.sh` executed the fake bundle verifier through a symlinked bundle
  parent.

## Verification

Commands passed after implementation:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_installer_preflight_rejects_symlinked_bundle_parent_before_docker scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_installer_install_rejects_symlinked_bundle_parent_before_verifier scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_installer_upgrade_rejects_symlinked_bundle_parent_before_verifier scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_installer_acceptance_rejects_symlinked_bundle_parent_before_verifier
bash -n scripts/airgap/installer/preflight.sh scripts/airgap/installer/install.sh scripts/airgap/installer/upgrade.sh scripts/airgap/installer/acceptance.sh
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
`/Users/anuragkumar/Desktop/hexdns/.hexdns-airgap-bundles/dev-20260729-051941`
and passed with `verify-artifact-manifest: PASS 1127 artifacts`.

Cleanup removed generated `.hexdns-airgap-bundles`, `.hexdns-airgap-work`, and
Python cache artifacts. Docker audit found no matching project-scoped
HexDNS/HexShield/lab containers, volumes, or networks.
