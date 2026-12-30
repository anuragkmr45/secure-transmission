# Air-Gap Image Archive Save And Verify Custody Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0007, HDNS-S005

Source commit: 6e932a4a5a8fc9c79cc6351b5b084ffbe3ca68fc

Reviewed source file hashes:

- `scripts/airgap/save-images.sh`: `74a489b29d150ecc434fce731c74064fff1ce4e47e349ad5b17e6a2c2d0ebdf8`
- `scripts/airgap/verify-images.sh`: `8f9e32e9c0baf7acbe13199f34e5639afdfe55b20e697fb96b61f4285a27dea6`
- `scripts/quality/tests/test_validators.py`: `0350a25ed1d69da675def24e81a6431c39640a20c012f7e0729478fd67e3e207`

## Summary

The air-gap image save and verify helpers now reject unsafe image archive
custody before write or verification paths proceed. `save-images.sh` validates
the image list, image directory, existing archive directory, and each existing
archive output before `docker image inspect` or `docker save` can run.
`verify-images.sh` validates the image list, image archive directory, and any
present `*.tar` archive files before accepting the image mirror foundation.

This is bounded release packaging source-test hardening only. It does not
provide production signing-key custody or rotation, production signed bundle
custody, approved package mirror archives, legal-complete SBOM/license evidence,
full transitive dependency inventory, approved vulnerability scanning/triage,
clean-target offline import, public-egress-denial execution, UAT, release, or
GA.

## Expected-Red Proof

Command:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_save_images_rejects_symlinked_archive_output_before_docker scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_verify_images_rejects_symlinked_archive_directory
```

Result before implementation:

- Both regressions failed. `save-images.sh` returned success and wrote through
  a symlinked archive output path. `verify-images.sh` returned success for a
  symlinked `images/image-archives` directory.

## Verification

Commands passed after implementation:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_save_images_rejects_symlinked_archive_output_before_docker scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_verify_images_rejects_symlinked_archive_directory
bash -n scripts/airgap/save-images.sh scripts/airgap/verify-images.sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_load_images_rejects_symlinked_archive_before_docker scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_save_images_rejects_symlinked_archive_output_before_docker scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_verify_images_rejects_symlinked_archive_directory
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
`/Users/anuragkumar/Desktop/hexdns/.hexdns-airgap-bundles/dev-20260729-035629`
and passed with `verify-artifact-manifest: PASS 1117 artifacts`; the generated
bundle/work directories were removed after the run.

Cleanup audit found no matching project-scoped HexDNS/HexShield/lab containers,
volumes, or networks.
