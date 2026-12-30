# Air-Gap Bundle Signature File State Guard Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0007, HDNS-S005

Source commit: bfe115b36725d7106fd5a29f083106f8775cc2cd

Reviewed source file hashes:

- `scripts/airgap/validate-bundle-manifest.sh`: `7014eacd517226aae8625209830ff2983b2908939be430a331f9b902def19cbd`
- `scripts/quality/tests/test_validators.py`: `83b5b2e10a28ba5a5d298184e58bb60ebad35e1be15eaa02eceeccec7935f06a`

## Summary

The lightweight air-gap bundle manifest validator now rejects contradictory
`manifest.sig` file state instead of only checking signature metadata shape.
When bundle signing is disabled, `manifest.sig` must be the exact
`SIGNING_DISABLED` placeholder. When bundle signing is enabled, `manifest.sig`
must be a present regular non-empty file. Symlinked, missing, empty, or
contradictory signature files fail closed as invalid signature metadata.

This aligns the lightweight manifest validator with the established heavy
artifact verifier boundary while still not claiming production signing-key
custody or cryptographic signature verification by this lightweight check.

This is bounded release packaging source-test hardening only. It does not
provide complete approved package mirror archives, package checksum/signature
custody, legal-complete SBOM/license evidence, full transitive dependency
inventory, approved vulnerability scanning/triage, production signed bundle
custody, clean-target offline import, public-egress-denial execution, UAT,
release, or GA.

## Expected-Red Proof

Command:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_manifest_validator_rejects_signature_file_contradictions
```

Result before implementation:

- The test failed because `validate-bundle-manifest.sh` accepted a tampered
  disabled-signature placeholder and an enabled signature with an empty
  `manifest.sig`. A missing enabled signature failed only later as generic
  bundle inventory drift instead of at the signature metadata boundary.

## Verification

Commands passed after implementation:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_manifest_validator_rejects_signature_file_contradictions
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
`/Users/anuragkumar/Desktop/hexdns/.hexdns-airgap-bundles/dev-20260729-010731`
and passed with `verify-artifact-manifest: PASS 1087 artifacts`; the generated
bundle/work directories were removed after the run.

Cleanup audit found no matching transient repo artifacts and no project-scoped
HexDNS/HexShield/lab containers, volumes, or networks to remove.
