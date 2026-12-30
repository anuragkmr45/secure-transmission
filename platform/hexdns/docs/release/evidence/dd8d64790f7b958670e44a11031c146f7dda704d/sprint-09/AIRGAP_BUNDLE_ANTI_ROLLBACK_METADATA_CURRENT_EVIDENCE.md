---
title: Airgap bundle anti-rollback metadata evidence
status: current-worktree evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0020]
---

# Airgap Bundle Anti-Rollback Metadata Evidence

Scope: M4 air-gap maturity increment for release-bundle metadata. This adds
explicit anti-rollback metadata to the offline bundle manifest and makes both
manifest validators reject missing or contradictory values.

## Current Behavior

- `scripts/airgap/create-offline-bundle.sh` writes an `antiRollback` manifest
  object with:
  - `enabled=true`
  - `policyVersion=1`
  - `minimumAcceptedBundleVersion` equal to the bundle version
  - `sourceCommit` equal to manifest Git provenance
  - `rejectOlderBundleVersion=true`
  - `rejectUnknownInstalledVersion=true`
- `scripts/airgap/verify-artifact-versions.py bundle-metadata` now treats
  `antiRollback` as an exact top-level manifest member and rejects stale
  version bindings, stale source commit bindings, missing flags, or disabled
  rollback protection.
- `scripts/airgap/validate-bundle-manifest.sh` performs the same lightweight
  anti-rollback checks for direct manifest validation.
- Validator self-tests mutate the anti-rollback object to prove the trusted
  bundle metadata verifier fails closed.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `scripts/airgap/create-offline-bundle.sh` | `ded2b58d9c907429eb3f925101f089c958cac37e5a82f6561931035f55b6b7b7` |
| `scripts/airgap/validate-bundle-manifest.sh` | `cac0495aeb25fccd34d1e452b1d2c8ad1a6b727d131d1de4ad3ab90f2f1987d1` |
| `scripts/airgap/verify-artifact-versions.py` | `d90e652b6770629ee364270aedb13f3eb42c8fe726452a533782e6b8ffd3f1d9` |
| `scripts/quality/tests/test_validators.py` | `7e831fdb62e6a3aa24c3fe8f12df66d7b8fdc5e0318ac558d6aeab6115c830d7` |

## Verification

Passed:

- Focused validator self-tests:
  - `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py VersionAndArtifactIdentityTests.test_bundle_metadata_requires_one_canonical_identity_and_real_executables VersionAndArtifactIdentityTests.test_offline_bundle_build_and_verification_are_narrow_and_semantic -v`
- Full air-gap/version artifact validator class:
  - `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py VersionAndArtifactIdentityTests -v`
- Script and Python syntax checks:
  - `bash -n scripts/airgap/create-offline-bundle.sh scripts/airgap/validate-bundle-manifest.sh`
  - `python3 -m py_compile scripts/airgap/verify-artifact-versions.py scripts/quality/tests/test_validators.py`
- Formatting, tracker, docs, secret, diff, and active-index gates:
  - `make fmt-check`
  - `python3 scripts/quality/validate_tracker.py`
  - `make docs-check`
  - `make secret-scan`
  - `git diff --check`
  - `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/update_active_execution_index.py`
  - `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/update_active_execution_index.py --validate-only`

## Remaining Limits

- This is manifest metadata and static verification only.
- No production signed release bundle is created in this slice.
- No clean-target offline import or public-egress-denial execution is performed.
- No legal-complete SBOM/license/vulnerability approval is claimed.
- No customer upgrade or rollback drill is completed.

HDNS-B0020 remains In Progress.
