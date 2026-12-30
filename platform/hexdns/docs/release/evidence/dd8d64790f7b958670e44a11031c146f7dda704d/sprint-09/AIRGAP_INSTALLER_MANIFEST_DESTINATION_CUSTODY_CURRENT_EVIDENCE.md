# Air-Gap Installer Manifest Destination Custody Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0007, HDNS-S005

Source commit: af9eeba92f6e9cb413192e546bfcef9f8e4a4995

Reviewed source file hashes:

- `scripts/airgap/installer/upgrade.sh`: `3c50fed1c8b92eb6fccf7f87ceb75c0cb0677c132cd5abe89fdd3fc5cc202843`
- `scripts/airgap/installer/rollback.sh`: `0611b803bea610bf76c9f226d0c0d68d15a142239f7ba94f88a3c1dd52b1fc17`
- `scripts/quality/tests/test_validators.py`: `6a5f8e636e2b938d24697b144901b89588c6fc15945fd59c39a7300ee4fc4ace`

## Summary

The mutating air-gap upgrade and rollback paths now preflight an existing
`install-manifest.json` destination before writing it. Existing destination
manifests must be regular, non-symlink, single-link, non-group/world-writable
files. Unsafe destination controls are rejected before the backup or rollback
copy operation can overwrite an outside target.

This is bounded release packaging source-test hardening only. It does not
provide production signing-key custody or rotation, production signed bundle
custody, approved package mirror archives, legal-complete SBOM/license evidence,
full transitive dependency inventory, approved vulnerability scanning/triage,
clean-target offline import, public-egress-denial execution, UAT, release, or
GA.

## Expected-Red Proof

Commands using the pre-change scripts from `HEAD` before source commit
`af9eeba9` reproduced the defect:

```sh
git show HEAD:scripts/airgap/installer/upgrade.sh | bash -s -- --bundle "$bundle" --install-dir "$install_dir" --yes
git show HEAD:scripts/airgap/installer/rollback.sh | bash -s -- --manifest "$rollback_manifest" --install-dir "$install_dir" --yes
```

Results before implementation:

- `upgrade.sh` returned success and overwrote an outside file through a
  symlinked `install-manifest.json` destination.
- `rollback.sh` returned success and overwrote an outside file through a
  symlinked `install-manifest.json` destination.

## Verification

Commands passed after implementation:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_installer_upgrade_rejects_symlinked_install_manifest_destination scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_installer_rollback_rejects_symlinked_install_manifest_destination
bash -n scripts/airgap/installer/upgrade.sh scripts/airgap/installer/rollback.sh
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
`/Users/anuragkumar/Desktop/hexdns/.hexdns-airgap-bundles/dev-20260729-050208`
and passed with `verify-artifact-manifest: PASS 1125 artifacts`.

Cleanup removed generated `.hexdns-airgap-bundles`, `.hexdns-airgap-work`, and
Python cache artifacts. Docker audit found no matching project-scoped
HexDNS/HexShield/lab containers, volumes, or networks.
