# Air-Gap Bundle Identity Metadata Guard Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0007, HDNS-S005

Source commit: 1072f12bad0525db4828b87426a98d5c39d4fbcb

Reviewed source file hashes:

- `scripts/airgap/validate-bundle-manifest.sh`: `1feb1d34c14ec5602efa3b8ebf74d399feedac3da7acf5f136b40f9804c572ab`
- `scripts/quality/tests/test_validators.py`: `1055b478ed93d662eeb14b2cf4ff91133b742e5dbeb230f105cce5b01a97eb58`

## Summary

The lightweight air-gap bundle manifest validator now rejects malformed
top-level identity and provenance metadata instead of only checking that the
required keys exist. The manifest must have an exact top-level schema, product
identity `HexDNS Airgap`, canonical matching `productVersion` and
`bundleVersion`, a UTC `builtAt` timestamp, and exact Git provenance containing
a lowercase 7-40 character commit plus boolean dirty flag.

The validator rejects extra top-level fields, legacy or wrong product names,
malformed product versions, bundle-version drift, non-UTC build timestamps,
extra Git fields, uppercase Git commit IDs, and non-boolean dirty flags before
a manifest can pass.

This is bounded release packaging metadata hardening only. It does not provide
complete approved package mirror archives, package checksum/signature custody,
legal-complete SBOM/license evidence, full transitive dependency inventory,
approved vulnerability scanning/triage, production signed bundle custody,
clean-target offline import, public-egress-denial execution, UAT, release, or
GA.

## Expected-Red Proof

Command:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_manifest_validator_rejects_identity_provenance_drift
```

Result before implementation:

- The test failed for all eight malformed manifests because
  `validate-bundle-manifest.sh` accepted top-level schema drift, wrong product
  identity, malformed or drifting versions, invalid build timestamps, and
  malformed Git provenance.

## Verification

Commands passed after implementation:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_manifest_validator_rejects_identity_provenance_drift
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
`/Users/anuragkumar/Desktop/hexdns/.hexdns-airgap-bundles/dev-20260729-005412`
and passed with `verify-artifact-manifest: PASS 1085 artifacts`; the generated
bundle/work directories were removed after the run.

Cleanup audit found no matching transient repo artifacts and no project-scoped
HexDNS/HexShield/lab ACME containers, volumes, networks, or images to remove.
