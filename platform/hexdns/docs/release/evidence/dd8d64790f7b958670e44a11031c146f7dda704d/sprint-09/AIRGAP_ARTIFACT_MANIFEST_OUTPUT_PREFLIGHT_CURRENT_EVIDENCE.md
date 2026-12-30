# Air-Gap Artifact Manifest Output Preflight Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0007, HDNS-S005

Source commit: 32ab7a381e7c9e050561ae6d512c57c96b980a07

Reviewed source file hashes:

- `scripts/airgap/create-artifact-manifest.sh`: `42c002fdf5eefa5955aa1a1f3de4101db974764e4f38562dd3d61205408d22cb`
- `scripts/quality/tests/test_validators.py`: `1fa860514cef8ba62524623a2329c9fe0b046de9a75e72eaeba8d6dd771ee584`

## Summary

The air-gap artifact-manifest generator now preflights its manifest output
control path before writing. `create-artifact-manifest.sh` rejects symlinked
bundle roots, manifest outputs outside the bundle root, symlink components on
the manifest output path, and unsafe existing manifest output files before
opening the output path.

This is bounded release packaging source-test hardening only. It does not
provide production signing-key custody or rotation, production signed bundle
custody, approved package mirror archives, legal-complete SBOM/license evidence,
full transitive dependency inventory, approved vulnerability scanning/triage,
clean-target offline import, public-egress-denial execution, UAT, release, or
GA.

## Expected-Red Proof

Command:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_artifact_manifest_creator_rejects_symlinked_output_before_write
```

Result before implementation:

- The new regression failed because `create-artifact-manifest.sh` exited 0 for
  a symlinked `artifact-manifest.json` output and followed the symlink to
  overwrite an outside canary file.

## Verification

Commands passed after implementation:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_artifact_manifest_creator_rejects_symlinked_output_before_write
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_dev_offline_bundle_includes_compliance_placeholders scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_scripts_reject_symlinked_output_before_docker
bash -n scripts/airgap/create-artifact-manifest.sh scripts/airgap/create-dev-offline-bundle.sh scripts/airgap/verify-artifact-manifest.sh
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
`/Users/anuragkumar/Desktop/hexdns/.hexdns-airgap-bundles/dev-20260729-033338`
and passed with `verify-artifact-manifest: PASS 1114 artifacts`; the generated
bundle/work directories were removed after the run.

Cleanup audit found no matching project-scoped HexDNS/HexShield/lab containers,
volumes, or networks.
