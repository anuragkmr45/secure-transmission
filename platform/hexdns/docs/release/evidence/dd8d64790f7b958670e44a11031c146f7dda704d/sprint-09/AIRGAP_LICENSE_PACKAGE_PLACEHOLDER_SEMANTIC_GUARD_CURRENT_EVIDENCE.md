# Air-Gap License And Package Placeholder Semantic Guard Current Evidence

Scope: M4 air-gap/release maturity increment for license, OSS notice, and
package mirror placeholder validation. This makes offline bundle metadata
verification validate the remaining compliance placeholder artifacts
semantically and exposes the same checks through the
`verify-artifact-versions.py` CLI. It is not legal-complete license evidence,
complete OSS notices, full package mirror inventory, approved vulnerability
scanning, production signing, clean-target offline import, or release approval.

## Current Behavior

- `scripts/airgap/create-offline-bundle.sh` now writes source-bound
  `licenses/LICENSES_SUMMARY.md`, `licenses/OSS_NOTICES.md`, and
  `packages/README.md` placeholders during bundle creation.
- `scripts/airgap/create-dev-offline-bundle.sh` now emits the same
  bundle-version/source-commit metadata for the developer smoke bundle path.
- `scripts/airgap/verify-artifact-versions.py` validates that the license
  summary, OSS notices, and package mirror placeholders bind to the bundle
  version and source commit, deny network-fetch expectations, and explicitly
  avoid claiming legal, notice, source-offer, or package mirror completeness.
- Bundle metadata verification now rejects stale placeholder source metadata
  and placeholders that claim completion.
- `scripts/airgap/verify-artifact-versions.py license-placeholders` and
  `scripts/airgap/verify-artifact-versions.py package-placeholder` expose the
  same semantic checks as standalone release-validator commands.

## Verification

Passed after implementation:

- Focused bundle metadata regression:
  - `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_metadata_requires_one_canonical_identity_and_real_executables`
- Focused license placeholder CLI regression:
  - `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_license_placeholder_cli_validates_placeholder_semantics`
- Focused package placeholder CLI regression:
  - `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_package_placeholder_cli_validates_placeholder_semantics`
- Adjacent air-gap release-validator regression:
  - `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests`
- Syntax checks:
  - `python3 -m py_compile scripts/airgap/verify-artifact-versions.py scripts/quality/tests/test_validators.py`
  - `bash -n scripts/airgap/create-offline-bundle.sh scripts/airgap/create-dev-offline-bundle.sh`
- Dev bundle smoke:
  - `make airgap-bundle-smoke`
  - `verify-artifact-manifest: PASS 1034 artifacts`
- Standard gates:
  - `make fmt-check`
  - `python3 scripts/quality/validate_tracker.py`
  - `make docs-check`
  - `make secret-scan`
  - `git diff --check`
  - `python3 scripts/quality/update_active_execution_index.py --validate-only`

## Remaining External Gates

- Legal-complete SBOM/license evidence.
- Full transitive dependency inventory.
- Approved vulnerability scanning and triage.
- Production signed release bundle.
- Clean-target offline import.
- Public-egress-denial execution.
- Independent UAT, release, and GA approval.
