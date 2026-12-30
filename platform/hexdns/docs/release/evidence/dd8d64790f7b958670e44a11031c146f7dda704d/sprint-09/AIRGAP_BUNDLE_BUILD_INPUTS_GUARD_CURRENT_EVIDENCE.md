# Air-Gap Bundle Build Inputs Guard Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0007, HDNS-S005

Source commit: a053130898427f3564b14fcac386871a3d716d1f

Reviewed source file hashes:

- `scripts/airgap/validate-bundle-manifest.sh`: `70ab57f4fd660c98c86bdfd105e5c2a3edf6f750f8d9e102235022be68e54fa5`
- `scripts/quality/tests/test_validators.py`: `734dd5c39bab503aa71c1e1233a66eb6e605816064a0f707a13135587ae5dc2a`

## Summary

The lightweight air-gap bundle manifest validator now rejects malformed
`buildInputs` metadata instead of only requiring the top-level key. The
manifest must include exactly `goImageReference`, `goImageId`, and
`goImagePlatform`.

The validator rejects missing or extra builder fields, floating or untagged
builder image references, malformed or non-string image IDs, and non-Linux
platform strings. Accepted builder image references must be either a canonical
non-`latest` tag or a canonical `sha256` digest reference, and the builder
image ID must be an immutable lowercase `sha256:<64 hex>` value.

This is bounded release packaging metadata hardening only. It does not provide
complete approved package mirror archives, package checksum/signature custody,
legal-complete SBOM/license evidence, full transitive dependency inventory,
approved vulnerability scanning/triage, production signed bundle custody,
clean-target offline import, public-egress-denial execution, UAT, release, or
GA.

## Expected-Red Proof

Command:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_manifest_validator_rejects_build_input_metadata_drift
```

Result before implementation:

- The test failed for all seven malformed manifests because
  `validate-bundle-manifest.sh` accepted missing builder keys, extra builder
  keys, floating `golang:latest`, untagged `golang`, uppercase digest text,
  boolean image IDs, and non-Linux platform strings.

## Verification

Commands passed after implementation:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_manifest_validator_rejects_build_input_metadata_drift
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
`/Users/anuragkumar/Desktop/hexdns/.hexdns-airgap-bundles/dev-20260729-004434`
and passed with `verify-artifact-manifest: PASS 1083 artifacts`; the generated
bundle/work directories were removed after the run.

Cleanup audit found no matching transient repo artifacts and no project-scoped
HexDNS/HexShield/lab ACME containers, volumes, networks, or images to remove.
