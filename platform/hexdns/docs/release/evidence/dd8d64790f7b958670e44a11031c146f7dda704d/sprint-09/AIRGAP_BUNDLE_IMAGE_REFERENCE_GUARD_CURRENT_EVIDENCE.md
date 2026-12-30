# Air-Gap Bundle Image Reference Guard Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0007, HDNS-S005

Source commit: c81a8f50ca225af13fb2159575c608ab8c790719

Reviewed source file hashes:

- `scripts/airgap/validate-bundle-manifest.sh`: `7544fd42cb6ddd58d281cc31e4c2affa1198248ffeeeed87c163fe498d1cbdfd`
- `scripts/quality/tests/test_validators.py`: `9c8407db1ea669e6364f1fbad5eb100b89d158b6ffb0c5bc94e7fbf14b96476d`

## Summary

The lightweight air-gap bundle manifest validator now rejects malformed
`releaseImages` metadata instead of only checking that the `manager` and
`console` keys exist. Both image references must be canonical tagged image
references with no whitespace, no digest form, and a tag exactly equal to the
manifest `productVersion`.

The validator rejects floating `latest` tags, missing tags, non-string
references, padded references, wrong product-version tags, digest references
and malformed repository names before a manifest can pass.

This is bounded release packaging metadata hardening only. It does not provide
complete approved package mirror archives, package checksum/signature custody,
legal-complete SBOM/license evidence, full transitive dependency inventory,
approved vulnerability scanning/triage, production signed bundle custody,
clean-target offline import, public-egress-denial execution, UAT, release, or
GA.

## Expected-Red Proof

Command:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_manifest_validator_rejects_release_image_metadata_drift
```

Result before implementation:

- The test failed for all six malformed manifests because
  `validate-bundle-manifest.sh` accepted floating manager tags, missing console
  tags, numeric manager references, padded console references, wrong
  product-version tags, and digest-form manager references.

## Verification

Commands passed after implementation:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_manifest_validator_rejects_release_image_metadata_drift
bash -n scripts/airgap/validate-bundle-manifest.sh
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
`/Users/anuragkumar/Desktop/hexdns/.hexdns-airgap-bundles/dev-20260729-003900`
and passed with `verify-artifact-manifest: PASS 1082 artifacts`; the generated
bundle/work directories were removed after the run.

Cleanup audit found no matching transient repo artifacts and no project-scoped
HexDNS/HexShield/lab ACME containers, volumes, networks, or images to remove.
