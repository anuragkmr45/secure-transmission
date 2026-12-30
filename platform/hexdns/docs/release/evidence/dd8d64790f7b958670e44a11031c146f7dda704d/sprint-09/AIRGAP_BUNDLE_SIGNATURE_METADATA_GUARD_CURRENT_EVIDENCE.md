# Air-Gap Bundle Signature Metadata Guard Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0007, HDNS-S005

Source commit: c2ec0f85ce4bdbf157efc241fecd198e32f7d182

Reviewed source file hashes:

- `scripts/airgap/validate-bundle-manifest.sh`: `eda77d601de1441d8bd4e2e3f9e1e6acc6d4661a8e1d866202f15bd99663a041`
- `scripts/quality/tests/test_validators.py`: `e518b924b4a0a458c46cfadc02f7e6fe321a7e1329cf09d1d8b30a304b068d2b`

## Summary

The lightweight air-gap bundle manifest validator now validates signature metadata instead of only requiring the top-level `signature` key. Disabled signing must carry the exact unsigned placeholder shape: `enabled=false`, `algorithm=none`, empty `keyId`, `signatureFile=manifest.sig`, and `publicKeyRequired=false`.

Enabled signing metadata must declare `enabled=true`, `algorithm=Ed25519`, `signatureFile=manifest.sig`, `publicKeyRequired=true`, and a lowercase 16-hex-character key ID. Extra fields, malformed key IDs, contradictory disabled metadata, and wrong enabled algorithms now fail closed before the manifest is accepted.

This is bounded release packaging metadata hardening only. It does not provide production signing-key custody, approved package mirrors, legal-complete SBOM/license evidence, full transitive dependency inventory, approved vulnerability scanning/triage, clean-target offline import, public-egress-denial execution, UAT, release, or GA.

## Expected-Red Proof

Command:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_manifest_validator_rejects_signature_metadata_drift
```

Result before implementation:

- The test failed for all four mutated manifests because `validate-bundle-manifest.sh` accepted extra disabled signature fields, disabled metadata requiring a public key, enabled metadata with `algorithm=none`, and enabled metadata with a malformed key ID.

## Verification

Commands passed after implementation:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_manifest_validator_rejects_signature_metadata_drift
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

`make airgap-bundle-smoke` generated `/Users/anuragkumar/Desktop/hexdns/.hexdns-airgap-bundles/dev-20260729-002948` and passed with `verify-artifact-manifest: PASS 1080 artifacts`; the generated bundle/work directories were removed after the run.

The first `make docs-check` after source edits failed only because `docs/planning/CODEX_EXECUTION_STATE.yaml` still contained pre-change reviewed hashes for `scripts/airgap/validate-bundle-manifest.sh` and `scripts/quality/tests/test_validators.py`; the reviewed hashes were updated during this evidence sync and `make docs-check` passed afterward.

Cleanup audit found no matching transient repo artifacts and no project-scoped HexDNS/HexShield/lab ACME containers, volumes, networks, or images to remove.
