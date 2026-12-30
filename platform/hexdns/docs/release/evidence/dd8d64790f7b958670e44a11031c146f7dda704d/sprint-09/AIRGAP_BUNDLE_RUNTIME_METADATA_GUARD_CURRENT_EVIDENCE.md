# Air-Gap Bundle Runtime Metadata Guard Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0007, HDNS-S005

Source commit: d790517d25166d3d3c36b14ba74faed038e1a344

Reviewed source file hashes:

- `scripts/airgap/validate-bundle-manifest.sh`: `1d60ce9a92c8ea9500b21232408b43ec17c6e4944053f979a95c9361f20582e5`
- `scripts/quality/tests/test_validators.py`: `de558002db5a7772b1154e4c0713acd9e37271468048ae177c361ccf7d48633c`

## Summary

The lightweight air-gap bundle manifest validator now rejects malformed runtime
metadata instead of only requiring the top-level keys. It validates build-host
identity, supported install modes, required runtime tools, component labels,
warnings, required ports, and minimum resource claims.

The validator rejects extra or missing build-host fields, blank or
control-character build-host values, empty non-warning runtime lists, duplicate
list entries, non-string list entries, empty port lists, boolean ports,
out-of-range ports, duplicate ports, missing resource keys, boolean resource
values, and non-positive resource values.

This is bounded release packaging metadata hardening only. It does not provide
complete approved package mirror archives, package checksum/signature custody,
legal-complete SBOM/license evidence, full transitive dependency inventory,
approved vulnerability scanning/triage, production signed bundle custody,
clean-target offline import, public-egress-denial execution, UAT, release, or
GA.

## Expected-Red Proof

Command:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_manifest_validator_rejects_runtime_metadata_drift
```

Result before implementation:

- The test failed for all fourteen malformed manifests because
  `validate-bundle-manifest.sh` accepted build-host drift, invalid runtime
  lists, invalid required ports, and invalid minimum resource metadata.

## Verification

Commands passed after implementation:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_manifest_validator_rejects_runtime_metadata_drift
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
`/Users/anuragkumar/Desktop/hexdns/.hexdns-airgap-bundles/dev-20260729-004904`
and passed with `verify-artifact-manifest: PASS 1084 artifacts`; the generated
bundle/work directories were removed after the run.

Cleanup audit found no matching transient repo artifacts and no project-scoped
HexDNS/HexShield/lab ACME containers, volumes, networks, or images to remove.
