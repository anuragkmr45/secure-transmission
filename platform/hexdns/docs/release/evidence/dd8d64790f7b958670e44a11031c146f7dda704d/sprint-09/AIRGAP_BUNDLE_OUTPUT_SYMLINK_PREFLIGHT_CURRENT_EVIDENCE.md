# Air-Gap Bundle Output Symlink Preflight Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0007, HDNS-S005

Source commit: 1f3c473214fdad95b7f91b9f5df40af6581ad4b0

Reviewed source file hashes:

- `scripts/airgap/resolve-output-path.py`: `ff9cf305e9911a273b1770d6ddc1efb495015989c112181917521ec7622b11af`
- `scripts/quality/tests/test_validators.py`: `035c73c76f9a036239f71f652cf480f45e1e92a42997e5494f99e1adb1014e9f`

## Summary

Air-gap bundle creation now rejects symlinked output paths beneath approved
output roots before either bundle creator reaches Docker build/inspect work or
target deletion/mutation. The shared output resolver detects existing symlink
components on the original approved-root-relative path, while preserving the
strict descendant check after path resolution.

This is bounded release packaging source-test hardening only. It does not
provide production signing-key custody or rotation, production signed bundle
custody, approved package mirror archives, legal-complete SBOM/license evidence,
full transitive dependency inventory, approved vulnerability scanning/triage,
clean-target offline import, public-egress-denial execution, UAT, release, or
GA.

## Expected-Red Proof

Command:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_scripts_reject_symlinked_output_before_docker
```

Result before implementation:

- The new regression failed because `create-offline-bundle.sh` reached the Go
  builder image inspection path instead of rejecting the symlinked bundle
  output path.
- The same regression failed for `create-dev-offline-bundle.sh` because the dev
  bundle creator invoked the fake Docker command instead of rejecting the
  symlinked bundle output path.

## Verification

Commands passed after implementation:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_scripts_reject_symlinked_output_before_docker
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_scripts_reject_unsafe_paths_before_docker_or_deletion scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_output_path_resolver_rejects_root_repo_and_symlink_escape scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_offline_bundle_rejects_malformed_release_image_before_docker
python3 -m py_compile scripts/airgap/resolve-output-path.py scripts/quality/tests/test_validators.py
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
`/Users/anuragkumar/Desktop/hexdns/.hexdns-airgap-bundles/dev-20260729-032615`
and passed with `verify-artifact-manifest: PASS 1114 artifacts`; the generated
bundle/work directories were removed after the run.

Cleanup audit found no matching project-scoped HexDNS/HexShield/lab containers,
volumes, or networks.
