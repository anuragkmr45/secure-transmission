# Air-Gap Signing Key Ancestry Custody Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0007, HDNS-S005

Source commit: 6e94f6ff8d0232da5881b51a47a8b3d4ba69da25

Reviewed source file hashes:

- `scripts/airgap/sign-bundle.sh`: `8de07f420a11af435a2506c93f6991c00aa93a5bf8e2f901a887194cc253fc0b`
- `scripts/airgap/verify-bundle.sh`: `870531eea2441bf841388178141bb6767144aa92cca1101ed7fb0d77430ef6f6`
- `scripts/quality/tests/test_validators.py`: `0467ae8643897ea152787de76990ec2195ea2d918c053b66111c8bc566dc763a`

## Summary

Air-gap bundle signing and verification now reject unsafe signing-key and
trust-anchor path ancestry before using those trusted inputs. `sign-bundle.sh`
rejects private-key paths, supplied public-key paths, and missing public-key
auto-create targets when any existing parent component is a symlink or has
unsafe custody. `verify-bundle.sh` rejects trusted artifact-version verifiers
and signature public keys whose parent ancestry is unsafe before executing the
trusted verifier or validating bundle signatures.

This closes local custody gaps where a final path could look acceptable while a
higher-level parent redirected key material, verifier execution, or public-key
creation outside the expected custody tree.

This is bounded release packaging source-test hardening only. It does not
provide production signing-key custody or rotation, production signed bundle
custody, approved package mirror archives, legal-complete SBOM/license evidence,
full transitive dependency inventory, approved vulnerability scanning/triage,
clean-target offline import, public-egress-denial execution, UAT, release, or
GA.

## Expected-Red Proof

Command:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_rejects_symlinked_key_custody_parents scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_verification_rejects_symlinked_trust_anchor_parents
```

Result before implementation:

- `sign-bundle.sh` accepted a private signing key reached through a symlinked
  parent and returned success.
- `sign-bundle.sh` accepted a missing public-key output path whose parent
  ancestry redirected outside the expected custody tree.
- `verify-bundle.sh` accepted a trusted artifact-version verifier reached
  through a symlinked parent and executed it.
- `verify-bundle.sh` accepted a signature public key reached through a
  symlinked parent.

## Verification

Commands passed after implementation:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_rejects_symlinked_key_custody_parents scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_verification_rejects_symlinked_trust_anchor_parents
bash -n scripts/airgap/sign-bundle.sh scripts/airgap/verify-bundle.sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests
python3 -m py_compile scripts/quality/tests/test_validators.py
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
`/Users/anuragkumar/Desktop/hexdns/.hexdns-airgap-bundles/dev-20260729-053625`
and passed with `verify-artifact-manifest: PASS 1129 artifacts`.

Cleanup removed generated `.hexdns-airgap-bundles`, `.hexdns-airgap-work`, and
Python cache artifacts. Docker audit found no project-scoped HexDNS/HexShield
or lab containers, volumes, or networks to remove; only shared/default Docker
networks remained.
