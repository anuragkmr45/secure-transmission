# Air-Gap Signing Boolean Guard Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0007, HDNS-S005

Source commit: aa43311a294ed501e39683644b95290d8a322fd5

Reviewed source file hashes:

- `scripts/airgap/create-offline-bundle.sh`: `1cd0285c4c223766164aeaab5dc7a63a5c09ac5afe482d2d13ba6cb28e00b7ef`
- `scripts/airgap/sign-bundle.sh`: `61663f8f55fc31bc708598e922552ef4d24aa3738250a9fb88138b384207e560`
- `scripts/airgap/verify-bundle.sh`: `55ee0e7a379215b4ffab3969dca4a4b0add4c75df7f0592fd903ca69e001854b`
- `scripts/quality/tests/test_validators.py`: `eada5675550413d1ba8adcd5c47332685867901717279319b57004bfd6391107`

## Summary

The air-gap bundle signing entry points now fail closed when signing boolean environment variables contain malformed values. `HEXDNS_BUNDLE_SIGNING_REQUIRED`, `HEXDNS_BUNDLE_SIGNING_ENABLED`, and the dev-only `HEXDNS_BUNDLE_DEV_AUTO_CREATE_SIGNING_KEY` flag must be exactly `true` or `false`.

Before this guard, values such as `maybe` or `yes` were treated the same as disabled signing in some paths. That could silently downgrade an intended signed or signing-required run to an unsigned placeholder signature path.

This is bounded release packaging hardening only. Complete approved package mirror archives, package checksum/signature custody, legal-complete SBOM/license evidence, full transitive dependency inventory, approved vulnerability scanning/triage, production signed bundle custody, clean-target offline import, public-egress-denial execution, UAT, release, and GA remain open.

## Expected-Red Proof

Command:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_required_fails_closed_for_create_sign_and_verify
```

Result before implementation:

- The new invalid-boolean assertion failed because `sign-bundle.sh` returned success and wrote the placeholder `manifest.sig` when `HEXDNS_BUNDLE_SIGNING_REQUIRED=maybe`.

## Verification

Commands passed after implementation:

```sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_signing_required_fails_closed_for_create_sign_and_verify
bash -n scripts/airgap/sign-bundle.sh scripts/airgap/create-offline-bundle.sh scripts/airgap/verify-bundle.sh
python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests
make airgap-bundle-smoke
make fmt-check
make secret-scan
git diff --check
python3 scripts/quality/validate_tracker.py
make docs-check
python3 scripts/quality/update_active_execution_index.py --validate-only
make contract-check-strict
python3 scripts/quality/check_hexshield_contract_candidate.py
```

`make airgap-bundle-smoke` generated `/Users/anuragkumar/Desktop/hexdns/.hexdns-airgap-bundles/dev-20260729-002452` and passed with `verify-artifact-manifest: PASS 1079 artifacts`; the generated bundle/work directories were removed after the run.

Cleanup audit found no matching transient repo artifacts and no project-scoped HexDNS/HexShield/lab ACME containers, volumes, networks, or images to remove.
