# Air-Gap Bundle Duplicate Manifest Key Guard Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0007, HDNS-S005

Source commit: 23e50ed115210e44a9a9a3bcf7ff0b3db30b07ec

Reviewed source file hashes:

- `scripts/airgap/validate-bundle-manifest.sh`: `18d99eb69ffe0738353aa689f95b8a620284571ada86dbd5de084d7e7179a279`
- `scripts/quality/tests/test_validators.py`: `9e0b33541c7b95cec38b41474526f2df718d993a6137ebf42831034052370a22`

## Summary

The lightweight air-gap bundle manifest validator now rejects duplicate JSON
keys anywhere in `manifest.json`. Manifest parsing no longer uses default
last-key-wins semantics that could hide a contradictory top-level identity or
nested provenance value behind a later valid key.

This aligns the lightweight manifest validator with the heavier artifact
verifier's duplicate-key-free JSON boundary for release metadata.

This is bounded release packaging source-test hardening only. It does not
provide complete approved package mirror archives, package checksum/signature
custody, legal-complete SBOM/license evidence, full transitive dependency
inventory, approved vulnerability scanning/triage, production signed bundle
custody, clean-target offline import, public-egress-denial execution, UAT,
release, or GA.

## Expected-Red Proof

Command:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_manifest_validator_rejects_duplicate_manifest_json_keys
```

Result before implementation:

- The test failed for duplicate top-level `product` and nested `git.commit`
  keys because `validate-bundle-manifest.sh` parsed `manifest.json` with
  default last-key-wins behavior and returned success.

## Verification

Commands passed after implementation:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_manifest_validator_rejects_duplicate_manifest_json_keys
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
`/Users/anuragkumar/Desktop/hexdns/.hexdns-airgap-bundles/dev-20260729-011944`
and passed with `verify-artifact-manifest: PASS 1090 artifacts`; the generated
bundle/work directories were removed after the run.

Cleanup audit found no matching transient repo artifacts and no project-scoped
HexDNS/HexShield/lab containers, volumes, or networks to remove.
