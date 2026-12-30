# Air-Gap Signing Anchor Hardlink Guard Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0007, HDNS-S005

Source commit: baf9557b35444be15ab753aa0360d560ce4af101

Reviewed source file hashes:

- `scripts/airgap/sign-bundle.sh`: `678460ef51d8f11bda3577cae53d5beded3e0ac314561b2770803e83171e5ad0`
- `scripts/airgap/verify-bundle.sh`: `ee415c664a49ff35eec7c970e92f39c34e6722013f78cce7001ed09f53e33023`
- `scripts/quality/tests/test_validators.py`: `bf336c29551256c2008bd75db7211479d0cd3e9e660d7e5711f8090336964d28`

## Summary

Air-gap bundle signing and verification now reject hardlinked signing custody
files. `sign-bundle.sh` rejects private and public signing key files whose link
count is not exactly one before invoking OpenSSL or mutating bundle signature
metadata. `verify-bundle.sh` rejects hardlinked trusted artifact verifiers and
signature public keys before executing the trusted verifier or validating a
signature. This prevents an accepted trust anchor from sharing an inode with an
outside path that can mutate after preflight.

This is bounded release packaging source-test hardening only. It does not
provide production signing-key custody or rotation, production signed bundle
custody, approved package mirror archives, legal-complete SBOM/license evidence,
full transitive dependency inventory, approved vulnerability scanning/triage,
clean-target offline import, public-egress-denial execution, UAT, release, or
GA.

## Expected-Red Proof

Command:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_rejects_hardlinked_key_custody_files
```

Result before implementation:

- The new regression failed because `sign-bundle.sh` accepted a hardlinked
  private signing key and signed successfully.

## Verification

Commands passed after implementation:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_rejects_hardlinked_key_custody_files
bash -n scripts/airgap/sign-bundle.sh scripts/airgap/verify-bundle.sh scripts/airgap/validate-bundle-manifest.sh
python3 -m py_compile scripts/quality/tests/test_validators.py
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_rejects_hardlinked_key_custody_files scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_rejects_symlinked_key_custody_files scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_rejects_key_custody_files_inside_bundle scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_rejects_group_or_world_readable_private_key scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_rejects_writable_private_key_custody_directory scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_verification_rejects_writable_trust_anchor_directories scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_verification_rejects_writable_trust_anchor_files scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_validators_reject_hardlinked_bundle_files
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
`/Users/anuragkumar/Desktop/hexdns/.hexdns-airgap-bundles/dev-20260729-024529`
and passed with `verify-artifact-manifest: PASS 1106 artifacts`; the generated
bundle/work directories were removed after the run.

Cleanup audit found no matching transient repo artifacts and no project-scoped
HexDNS/HexShield/lab containers, volumes, or networks to remove.
