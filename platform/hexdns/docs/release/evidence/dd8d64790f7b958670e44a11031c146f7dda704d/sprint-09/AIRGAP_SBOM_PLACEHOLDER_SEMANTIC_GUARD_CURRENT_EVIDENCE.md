# Air-Gap SBOM Placeholder Semantic Guard Current Evidence

Scope: M4 air-gap/release maturity increment for SBOM placeholder validation.
This makes offline bundle metadata verification validate the placeholder SBOM
artifact semantics and exposes the same check through the
`verify-artifact-versions.py` CLI. It is not legal-complete SBOM generation,
full transitive dependency inventory, approved vulnerability scanning,
production signing, clean-target offline import, or release approval.

## Current Behavior

- `scripts/airgap/create-offline-bundle.sh` now writes
  `sbom/sbom-placeholder.json` as source-bound placeholder JSON during bundle
  creation.
- `scripts/airgap/verify-artifact-versions.py` validates the placeholder SBOM
  schema, product identity, bundle version, source commit, timestamp,
  placeholder policy, network-fetch denial, empty claimed component inventory,
  and non-empty limitations.
- Bundle metadata verification now rejects stale SBOM source metadata and SBOM
  placeholders that claim completion.
- `scripts/airgap/verify-artifact-versions.py sbom-placeholder` exposes the
  same semantic validation as a standalone release-validator command.

## Verification

Expected-red before implementation:

- `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_metadata_requires_one_canonical_identity_and_real_executables`
  - Failed because stale and overclaiming SBOM placeholder content was accepted.

Passed after implementation:

- Focused SBOM semantic regression:
  - `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_metadata_requires_one_canonical_identity_and_real_executables`
- Focused SBOM CLI regression:
  - `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_sbom_placeholder_cli_validates_placeholder_semantics`
- Adjacent air-gap static regressions:
  - `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_offline_bundle_build_and_verification_are_narrow_and_semantic scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_metadata_requires_compliance_placeholder_artifacts`
- Syntax checks:
  - `python3 -m py_compile scripts/airgap/verify-artifact-versions.py scripts/quality/tests/test_validators.py`
  - `bash -n scripts/airgap/create-offline-bundle.sh`

## Reviewed Source

- Baseline source before this slice: `8e2778c3d98e3cb0489646b6b5ea47d34823d5b9`
- Pending slice files:
  - `scripts/airgap/create-offline-bundle.sh`
    - SHA-256: `ded2b58d9c907429eb3f925101f089c958cac37e5a82f6561931035f55b6b7b7`
  - `scripts/airgap/verify-artifact-versions.py`
    - SHA-256: `d90e652b6770629ee364270aedb13f3eb42c8fe726452a533782e6b8ffd3f1d9`
  - `scripts/quality/tests/test_validators.py`
    - SHA-256: `7e831fdb62e6a3aa24c3fe8f12df66d7b8fdc5e0318ac558d6aeab6115c830d7`

## Remaining Limits

- No legal-complete SBOM or full transitive dependency inventory is claimed.
- No approved OSS notice set, source-offer package, or legal signoff is
  claimed.
- No real vulnerability scanner output, vulnerability database freshness proof,
  or exception approval workflow is claimed.
- No production signed bundle creation, signature ceremony, clean-target
  offline import, public-egress-denial execution, customer upgrade/rollback
  drill, UAT, release, or GA evidence is claimed.

HDNS-B0007 remains In Progress.
