# Air-Gap Package List Placeholder Semantic Guard Current Evidence

Scope: M4 air-gap/release maturity increment for RPM/DEB package-list
placeholder validation. This makes offline bundle metadata verification require
and validate the package-list placeholder artifacts and bundled package verifier.
It is not a complete package mirror, signed package archive set, clean-target
offline import, or production release approval.

## Current Behavior

- `scripts/airgap/verify-artifact-versions.py` now requires
  `packages/package-list.rpm.txt`, `packages/package-list.deb.txt`, and
  `scripts/verify-packages.sh` in bundle metadata.
- `scripts/airgap/verify-artifact-versions.py` validates RPM/DEB package-list
  placeholders for bundle version, source commit, network-fetch denial,
  bounded-placeholder status, absence of package archives, and required baseline
  package names.
- `scripts/airgap/verify-artifact-versions.py package-lists` exposes the same
  package-list placeholder check as a standalone release-validator command.
- `scripts/airgap/validate-bundle-manifest.sh` now fails closed when package
  list artifacts or `scripts/verify-packages.sh` are omitted from the manifest.
- `scripts/airgap/verify-packages.sh` now rejects package-list placeholders that
  omit offline metadata or claim package archive/list completeness.
- `scripts/airgap/create-offline-bundle.sh` and
  `scripts/airgap/create-dev-offline-bundle.sh` now emit source-bound RPM/DEB
  package-list placeholders.

## Verification

Passed after implementation:

- Focused bundle metadata regression:
  - `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_metadata_requires_one_canonical_identity_and_real_executables`
- Focused required-artifact regression:
  - `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_metadata_requires_compliance_placeholder_artifacts`
- Focused package-list CLI regression:
  - `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_package_lists_cli_validates_placeholder_semantics`
- Adjacent static release-bundle regressions:
  - `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_offline_bundle_build_and_verification_are_narrow_and_semantic scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_dev_offline_bundle_includes_compliance_placeholders`
- Adjacent air-gap release-validator regression:
  - `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests`
- Syntax checks:
  - `python3 -m py_compile scripts/airgap/verify-artifact-versions.py scripts/quality/tests/test_validators.py`
  - `bash -n scripts/airgap/create-offline-bundle.sh scripts/airgap/create-dev-offline-bundle.sh scripts/airgap/validate-bundle-manifest.sh scripts/airgap/verify-packages.sh`
- Dev bundle smoke:
  - `make airgap-bundle-smoke`
  - `verify-artifact-manifest: PASS 1037 artifacts`
- Bundled package verifier:
  - `./.hexdns-airgap-bundles/dev-20260728-172947/scripts/verify-packages.sh ./.hexdns-airgap-bundles/dev-20260728-172947`

## Remaining External Gates

- Complete approved package mirror with RPM/DEB archives.
- Package checksum and signature custody evidence.
- Legal-complete SBOM/license evidence.
- Full transitive dependency inventory.
- Approved vulnerability scanning and triage.
- Production signed release bundle.
- Clean-target offline import.
- Public-egress-denial execution.
- Independent UAT, release, and GA approval.
