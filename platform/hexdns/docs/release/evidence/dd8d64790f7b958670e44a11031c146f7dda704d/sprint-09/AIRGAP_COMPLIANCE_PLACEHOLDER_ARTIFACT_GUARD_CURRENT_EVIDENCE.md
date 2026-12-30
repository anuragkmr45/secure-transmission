# Air-Gap Compliance Placeholder Artifact Guard Current Evidence

Scope: M4 air-gap/release maturity increment for offline bundle validation.
This hardens generated bundle and verifier behavior so placeholder compliance
artifacts for licenses, SBOM, package mirroring, advisories, and vulnerability
reporting are treated as required release artifacts. It is not legal-complete
SBOM generation, full OSS notice approval, production vulnerability scanning,
signed GA bundle evidence, clean-target offline import, or release approval.

## Current Behavior

- `scripts/airgap/create-offline-bundle.sh` now emits
  `security/vulnerability-report-placeholder.json` alongside the existing
  offline advisory manifest.
- The vulnerability report placeholder is bound to the bundle version and
  source commit, declares offline-only placeholder scanner metadata, carries no
  claimed vulnerability findings, and records that approved offline scanning
  plus human triage remains required before production release.
- `scripts/airgap/verify-artifact-versions.py` now requires these compliance
  placeholder artifacts in the bundle manifest:
  - `licenses/LICENSES_SUMMARY.md`
  - `licenses/OSS_NOTICES.md`
  - `packages/README.md`
  - `sbom/sbom-placeholder.json`
  - `security/advisories.json`
  - `security/vulnerability-report-placeholder.json`
- The semantic verifier validates the vulnerability report schema, product
  identity, bundle version, source commit, timestamp, offline scanner policy,
  empty placeholder findings, and limitations.
- `scripts/airgap/validate-bundle-manifest.sh` also rejects manifests that omit
  the compliance placeholder artifact paths.

## Verification

Expected-red before implementation:

- `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_metadata_requires_compliance_placeholder_artifacts`
  - Failed because the current verifier accepted bundles without the required
    license, SBOM, vulnerability-report, and package placeholder artifacts.

Passed after implementation:

- Focused compliance artifact guard regression:
  - `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_metadata_requires_compliance_placeholder_artifacts`
- Focused bundle metadata regression:
  - `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_bundle_metadata_requires_one_canonical_identity_and_real_executables`
- Focused offline bundle static contract regression:
  - `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_offline_bundle_build_and_verification_are_narrow_and_semantic`
- Full version/artifact validator class:
  - `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests`
- Full validator self-test:
  - `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py`
- Syntax checks:
  - `python3 -m py_compile scripts/airgap/verify-artifact-versions.py scripts/quality/tests/test_validators.py`
  - `bash -n scripts/airgap/create-offline-bundle.sh scripts/airgap/validate-bundle-manifest.sh scripts/airgap/verify-bundle.sh`
- Static and hygiene gates:
  - `make fmt-check`
  - `python3 scripts/quality/validate_tracker.py`
  - `make docs-check`
  - `make secret-scan`
  - `git diff --check`
  - `python3 scripts/quality/update_active_execution_index.py --validate-only`

## Reviewed Source

- Baseline source before this slice: `e1db7636f10ab13b049c2973273faa1c11a9ccd9`
- Pending slice files:
  - `scripts/airgap/verify-artifact-versions.py`
    - SHA-256: `d90e652b6770629ee364270aedb13f3eb42c8fe726452a533782e6b8ffd3f1d9`
  - `scripts/airgap/create-offline-bundle.sh`
    - SHA-256: `ded2b58d9c907429eb3f925101f089c958cac37e5a82f6561931035f55b6b7b7`
  - `scripts/airgap/validate-bundle-manifest.sh`
    - SHA-256: `cac0495aeb25fccd34d1e452b1d2c8ad1a6b727d131d1de4ad3ab90f2f1987d1`
  - `scripts/quality/tests/test_validators.py`
    - SHA-256: `7e831fdb62e6a3aa24c3fe8f12df66d7b8fdc5e0318ac558d6aeab6115c830d7`

## Remaining Limits

- No legal-complete SBOM or full transitive dependency inventory is claimed.
- No approved OSS notice set, source-offer package, or legal signoff is
  claimed.
- No real vulnerability scanner output, vulnerability database freshness proof,
  or exception approval workflow is claimed.
- No production signed bundle creation, signature ceremony, or public-key
  distribution approval is claimed.
- No clean-target offline import, public-egress-denial execution, customer
  upgrade/rollback drill, UAT, release, or GA evidence is claimed.

HDNS-B0007 remains In Progress.
