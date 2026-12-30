# Air-Gap Bundle Checksum Inventory Grammar Guard Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0007, HDNS-S005

Source commit: b2dd378095cab474ebc75cb0a085bad93180a281

Reviewed source file hashes:

- `scripts/airgap/validate-bundle-manifest.sh`: `47ee28989d5ba1d15db847e8fd86c610a3830836026ecf4f0ca13127b3cb2f96`
- `scripts/quality/tests/test_validators.py`: `6b629df5043187b2d95f5d8052b406d7cb76a8e2935136d0603829cce3845e7a`

## Summary

The lightweight air-gap bundle manifest validator now requires
`checksums.sha256` to end with a terminal newline before parsing its digest
inventory. A self-consistent checksum artifact whose manifest metadata and
digest match the on-disk file can no longer omit the canonical newline and pass
lightweight bundle validation.

This aligns the lightweight manifest validator with the heavier artifact
verifier's checksum inventory grammar.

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

- The new `checksums missing terminal newline` mutation failed because
  `validate-bundle-manifest.sh` accepted a self-consistent `checksums.sha256`
  artifact without a terminal newline.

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
`/Users/anuragkumar/Desktop/hexdns/.hexdns-airgap-bundles/dev-20260729-012422`
and passed with `verify-artifact-manifest: PASS 1091 artifacts`; the generated
bundle/work directories were removed after the run.

Cleanup audit found no matching transient repo artifacts and no project-scoped
HexDNS/HexShield/lab containers, volumes, or networks to remove.
