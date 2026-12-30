# Air-Gap Installer Control Ancestry Custody Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0007, HDNS-S005

Source commit: a7e361b0de6639c489329a7a577c8ef1dce7259e

Reviewed source file hashes:

- `scripts/airgap/installer/verify-install.sh`: `9f15296599c3e6b29cfd43b17c898f619b5adddcf3af5e5211339b54488b9a36`
- `scripts/airgap/installer/rollback.sh`: `f4c7a5cff24a77aab88aefc8aed7d5698b84485d82353c573809ce044b838e1f`
- `scripts/airgap/installer/acceptance.sh`: `fbbb7bcd3f3943dafdd708fd488d1819e04aa0602e460bdd22b1891f354f4c7d`
- `scripts/airgap/installer/ha-preflight.sh`: `b36e629f3a4ee2b97005bcbdd6a845bf014e67a8460e44158153fd8f40b12748`
- `scripts/airgap/installer/ha-acceptance.sh`: `82a0e6831f1b352474a7cd51e1dd88a810010a98363d8fc42b5f15289d7197e1`
- `scripts/airgap/installer/ha-failover-drill.sh`: `63b9800cf7b866c6325ebd67c6f40c556f32fd05b45d6116049e7a3ce98ff4e4`
- `scripts/airgap/installer/ha-replication-drill.sh`: `f5828f5c19dc61f7a2e56372d2da5573c2f7524a944a932d81249efada96f167`
- `scripts/airgap/installer/ha-cutover-plan.sh`: `fbb7a9530ea65de059f542ee283bafb5d3b9fd591cc3a7fa8ff54418208e487a`
- `scripts/quality/tests/test_validators.py`: `eee7da64d9aaa9fe2458e49af4d1df2e3c3559f7a89070bb8bc53d24201c1ba9`

## Summary

The remaining air-gap installer control/output entry points now preflight full
path ancestry before accepting read, verification, dry-run, or write targets.
`verify-install.sh` rejects unsafe install-directory parents before printing
PASS, `rollback.sh` rejects unsafe rollback-manifest parent components before
dry-run or copy, `acceptance.sh` rejects unsafe output-directory ancestry before
writing acceptance JSON, and HA runbook scripts reject unsafe work-root ancestry
before creating runbook output.

This closes local custody gaps where a symlinked higher-level parent could
redirect otherwise regular-looking final paths outside the intended install,
rollback, acceptance, or HA work trees.

This is bounded release packaging source-test hardening only. It does not
provide production signing-key custody or rotation, production signed bundle
custody, approved package mirror archives, legal-complete SBOM/license evidence,
full transitive dependency inventory, approved vulnerability scanning/triage,
clean-target offline import, public-egress-denial execution, UAT, release, or
GA.

## Expected-Red Proof

The focused regressions failed before implementation because the current scripts
accepted redirected ancestry:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_installer_verify_install_rejects_symlinked_install_parent scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_installer_rollback_rejects_symlinked_manifest_parent scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_installer_acceptance_rejects_symlinked_output_parent_before_write scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_ha_runbooks_reject_symlinked_work_parent_before_write
```

Results before implementation:

- `verify-install.sh` returned success and printed PASS for an install tree
  reached through a symlinked parent.
- `rollback.sh` returned a dry-run success for a rollback manifest reached
  through a symlinked parent.
- `acceptance.sh` returned success and wrote acceptance output through a
  symlinked output parent.
- HA runbook scripts returned success and wrote under a work root reached
  through a symlinked parent.

## Verification

Commands passed after implementation:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_installer_verify_install_rejects_symlinked_install_parent scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_installer_rollback_rejects_symlinked_manifest_parent scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_installer_acceptance_rejects_symlinked_output_parent_before_write scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_ha_runbooks_reject_symlinked_work_parent_before_write
bash -n scripts/airgap/installer/verify-install.sh scripts/airgap/installer/rollback.sh scripts/airgap/installer/acceptance.sh scripts/airgap/installer/ha-preflight.sh scripts/airgap/installer/ha-acceptance.sh scripts/airgap/installer/ha-failover-drill.sh scripts/airgap/installer/ha-replication-drill.sh scripts/airgap/installer/ha-cutover-plan.sh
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
`/Users/anuragkumar/Desktop/hexdns/.hexdns-airgap-bundles/dev-20260729-052829`
and passed with `verify-artifact-manifest: PASS 1128 artifacts`.

Cleanup removed generated `.hexdns-airgap-bundles`, `.hexdns-airgap-work`, and
Python cache artifacts. Docker audit found no matching project-scoped
HexDNS/HexShield/lab containers, volumes, or networks.
