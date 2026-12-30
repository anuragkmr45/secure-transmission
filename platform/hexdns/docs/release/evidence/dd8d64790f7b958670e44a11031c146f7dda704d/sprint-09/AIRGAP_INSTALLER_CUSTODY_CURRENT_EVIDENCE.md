# Air-Gap Installer Custody Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0007, HDNS-S005

Source commit: 19777416ff56e39deccffdea4e2c82c07ac03879

Reviewed source file hashes:

- `scripts/airgap/create-offline-bundle.sh`: `960a78246e673c1b9f9b16cdb8a054d2c8c869cdd963330e33ba03a85350fb56`
- `scripts/airgap/installer/preflight.sh`: `116d1bd2ad4fdf22daeab9f59abcbb3d78e0691e74dd373ae9d4d487ac2869a5`
- `scripts/airgap/installer/install.sh`: `fc498e3f94b62fe31b7da8a7af0848b48d1e6ff59d451b5e3f9063deaa5e934a`
- `scripts/airgap/installer/verify-install.sh`: `0b836deeff4aeafe4a4a1236b5a62ad0f7b6c033d8201a02668424faf1c06b05`
- `scripts/quality/tests/test_validators.py`: `fb10fabe8d53bdd7c3966dd2ec059ec530d399acd3cc8623b0adee1dcb09a8d2`

## Summary

The air-gap installer path now fails closed on unsafe local custody before it
executes Docker, bundle-provided verifier scripts, or install verification
output. `preflight.sh` rejects symlinked, group/world-writable, hardlinked, or
non-regular bundle controls. `install.sh` validates the bundle and its verifier
entry points before invoking bundle-controlled scripts, and checks an existing
install target before mutating it. `verify-install.sh` validates installed
binaries and the install manifest as non-symlink, non-hardlinked, non-writable
files.

`create-offline-bundle.sh` also avoids expanding an empty evidence-label array
when no `HEXDNS_EVIDENCE_RUN_ID` is set, preserving macOS Bash 3.2
compatibility for the production bundle gate.

This is bounded release packaging source-test hardening only. It does not
provide production signing-key custody or rotation, production signed bundle
custody, approved package mirror archives, legal-complete SBOM/license evidence,
full transitive dependency inventory, approved vulnerability scanning/triage,
clean-target offline import, public-egress-denial execution, UAT, release, or
GA.

## Expected-Red Proof

Command:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_installer_preflight_rejects_symlinked_bundle_before_docker scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_installer_install_rejects_symlinked_bundle_before_verifier scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_installer_verify_install_rejects_symlinked_manifest
```

Result before implementation:

- All three regressions failed. `preflight.sh` returned success for a symlinked
  bundle and reached the fake Docker executable, `install.sh` executed the
  symlinked bundle verifier before rejecting anything, and `verify-install.sh`
  accepted a symlinked install manifest.

## Verification

Commands passed after implementation:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_installer_preflight_rejects_symlinked_bundle_before_docker scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_installer_install_rejects_symlinked_bundle_before_verifier scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_installer_verify_install_rejects_symlinked_manifest
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests
python3 -m py_compile scripts/quality/tests/test_validators.py
bash -n scripts/airgap/create-offline-bundle.sh scripts/airgap/installer/preflight.sh scripts/airgap/installer/install.sh scripts/airgap/installer/verify-install.sh
make fmt-check
make secret-scan
git diff --check
python3 scripts/quality/validate_tracker.py
python3 scripts/quality/update_active_execution_index.py --validate-only
make contract-check-strict
python3 scripts/quality/check_hexshield_contract_candidate.py
make airgap-bundle-smoke
scripts/airgap/installer/preflight.sh --bundle .hexdns-airgap-bundles/hexdns-airgap-0.22.0-rc3 --mode compose-lab --install-dir "${TMPDIR:-/tmp}/hexdns-install-smoke"
HEXDNS_TRUSTED_ARTIFACT_VERSION_VERIFIER="$PWD/scripts/airgap/verify-artifact-versions.py" scripts/airgap/installer/install.sh --bundle .hexdns-airgap-bundles/hexdns-airgap-0.22.0-rc3 --mode compose-lab --install-dir "${TMPDIR:-/tmp}/hexdns-install-smoke"
```

`make airgap-bundle-smoke` generated
`/Users/anuragkumar/Desktop/hexdns/.hexdns-airgap-bundles/dev-20260729-042500`
and passed with `verify-artifact-manifest: PASS 1120 artifacts`.

The production-style bundle path advanced past the fixed empty-array failure
and created `.hexdns-airgap-bundles/hexdns-airgap-0.22.0-rc3`, then remained
environment-limited at the existing local release-image inspection gate:
`verify-artifact-versions: ERROR: required local image could not be inspected`.
The installer preflight and dry-run install passed against that generated
production-style bundle with the trusted artifact verifier configured.

Cleanup removed generated `.hexdns-airgap-bundles`, `.hexdns-airgap-work`, and
Python cache artifacts. Docker audit found no matching project-scoped
HexDNS/HexShield/lab containers, volumes, or networks.
