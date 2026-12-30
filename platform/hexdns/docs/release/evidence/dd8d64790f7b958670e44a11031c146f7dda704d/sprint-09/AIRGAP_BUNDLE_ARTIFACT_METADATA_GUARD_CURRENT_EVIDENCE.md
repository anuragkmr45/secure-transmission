# Air-Gap Bundle Artifact Metadata Guard Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0007, HDNS-S005

Source commit: ce2f951dac8d490b3ba3e94784624dbac8c5b588

Reviewed source file hashes:

- `scripts/airgap/validate-bundle-manifest.sh`: `854897987eab1c75d451c57e03b740a68605684e1d19e29034ece280b71a0b47`
- `scripts/quality/tests/test_validators.py`: `6efcaa7030ca7d22fc227c287ed93a33f2c75094cc1e85c7f49be3905e4b4e56`

## Summary

The lightweight air-gap bundle manifest validator now rejects malformed artifact metadata instead of only checking that `path`, `sizeBytes`, and `sha256` are present. Every artifact entry must have exactly `path`, `component`, `sizeBytes`, `sha256`, and `mode`.

The validator now rejects duplicate artifact paths, non-canonical or escaping artifact paths, wrong component labels, boolean or negative sizes, malformed SHA-256 digests, and invalid mode strings before a manifest can pass.

This is bounded release packaging metadata hardening only. It does not provide complete approved package mirror archives, package checksum/signature custody, legal-complete SBOM/license evidence, full transitive dependency inventory, approved vulnerability scanning/triage, production signed bundle custody, clean-target offline import, public-egress-denial execution, UAT, release, or GA.

## Expected-Red Proof

Command:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_manifest_validator_rejects_artifact_metadata_drift
```

Result before implementation:

- The test failed for all seven malformed manifests because `validate-bundle-manifest.sh` accepted missing component metadata, duplicate artifact paths, path traversal, wrong component labels, invalid SHA-256 values, boolean sizes, and invalid mode strings.

## Verification

Commands passed after implementation:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_manifest_validator_rejects_artifact_metadata_drift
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
make docs-check
```

`make airgap-bundle-smoke` generated `/Users/anuragkumar/Desktop/hexdns/.hexdns-airgap-bundles/dev-20260729-003349` and passed with `verify-artifact-manifest: PASS 1081 artifacts`; the generated bundle/work directories were removed after the run.

Cleanup audit found no matching transient repo artifacts and no project-scoped HexDNS/HexShield/lab ACME containers, volumes, networks, or images to remove.
