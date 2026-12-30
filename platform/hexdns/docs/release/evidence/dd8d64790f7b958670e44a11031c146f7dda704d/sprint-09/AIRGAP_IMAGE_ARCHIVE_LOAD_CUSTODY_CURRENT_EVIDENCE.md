# Air-Gap Image Archive Load Custody Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0007, HDNS-S005

Source commit: 81c982a4b9dd69a89b1517e799d67a3ad195fac4

Reviewed source file hashes:

- `scripts/airgap/load-images.sh`: `a461e8eff6f9790fa2710b5e1ddf00b5defd6451d7b928e52e5187464b8011a8`
- `scripts/quality/tests/test_validators.py`: `d4ef296868ff7dc0d820a024c2d587c69a0ab9d13488ef1c8118cab54ad6e5b2`

## Summary

The air-gap image loader now rejects unsafe image archive custody before Docker
import. `load-images.sh` requires the image archive directory to be a real
non-symlink directory that is not group/world writable, and each `*.tar` image
archive to be a regular non-symlink single-link file that is not group/world
writable before `docker load` can run.

This is bounded release packaging source-test hardening only. It does not
provide production signing-key custody or rotation, production signed bundle
custody, approved package mirror archives, legal-complete SBOM/license evidence,
full transitive dependency inventory, approved vulnerability scanning/triage,
clean-target offline import, public-egress-denial execution, UAT, release, or
GA.

## Expected-Red Proof

Command:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_load_images_rejects_symlinked_archive_before_docker
```

Result before implementation:

- The new regression failed because `load-images.sh` reached the fake Docker
  executable for a symlinked `images/image-archives/manager.tar` instead of
  rejecting the archive as an unsafe custody file before import.

## Verification

Commands passed after implementation:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_airgap_load_images_rejects_symlinked_archive_before_docker
bash -n scripts/airgap/load-images.sh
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
`/Users/anuragkumar/Desktop/hexdns/.hexdns-airgap-bundles/dev-20260729-034705`
and passed with `verify-artifact-manifest: PASS 1116 artifacts`; the generated
bundle/work directories were removed after the run.

Cleanup audit found no matching project-scoped HexDNS/HexShield/lab containers,
volumes, or networks.
