# Air-Gap Bundle Symlink Entry Guard Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0007, HDNS-S005

Source commit: ea46861963f276b3504a24febe33f23caed64624

Reviewed source file hashes:

- `scripts/airgap/validate-bundle-manifest.sh`: `baf455087edbf89127f9b79a552809d2b81b1df302a5fc6b8f4d61f62c83fc59`
- `scripts/quality/tests/test_validators.py`: `e8036efffb597994e6d2e1f354128bd8204847603f6f8c1f0e43f61bc0193892`

## Summary

The lightweight air-gap bundle manifest validator now treats symlink entries as
observed bundle inventory entries before directory filtering. A symlinked
directory inside the bundle can no longer be skipped by the file walk and pass
as though it were absent; it changes the observed inventory and fails closed as
bundle inventory metadata drift.

This aligns the lightweight manifest validator with the heavier bundle verifier
boundary that forbids symlinked bundle content, while preserving valid generated
bundle behavior.

This is bounded release packaging source-test hardening only. It does not
provide complete approved package mirror archives, package checksum/signature
custody, legal-complete SBOM/license evidence, full transitive dependency
inventory, approved vulnerability scanning/triage, production signed bundle
custody, clean-target offline import, public-egress-denial execution, UAT,
release, or GA.

## Expected-Red Proof

Command:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_manifest_validator_rejects_inventory_checksum_drift
```

Result before implementation:

- The new `extra symlink directory` mutation failed because
  `validate-bundle-manifest.sh` skipped the symlinked directory during bundle
  inventory collection and returned success.

## Verification

Commands passed after implementation:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_manifest_validator_rejects_inventory_checksum_drift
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
`/Users/anuragkumar/Desktop/hexdns/.hexdns-airgap-bundles/dev-20260729-011131`
and passed with `verify-artifact-manifest: PASS 1088 artifacts`; the generated
bundle/work directories were removed after the run.

Cleanup audit found no matching transient repo artifacts and no project-scoped
HexDNS/HexShield/lab containers, volumes, or networks to remove.
