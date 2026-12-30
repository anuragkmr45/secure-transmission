# Air-Gap Dev Bundle Compliance Placeholders Current Evidence

Scope: M4 air-gap/release maturity increment for the developer offline bundle
smoke path. This aligns `make airgap-bundle-smoke` with the canonical
compliance placeholder artifact layout already required by offline bundle
verification. It is not legal-complete SBOM generation, full OSS notice
approval, production vulnerability scanning, signed GA bundle evidence,
clean-target offline import, or release approval.

## Current Behavior

- `scripts/airgap/create-dev-offline-bundle.sh` now writes these canonical
  placeholder compliance artifacts into the generated dev bundle before
  creating and verifying the artifact manifest:
  - `licenses/LICENSES_SUMMARY.md`
  - `licenses/OSS_NOTICES.md`
  - `packages/README.md`
  - `sbom/sbom-placeholder.json`
  - `security/advisories.json`
  - `security/vulnerability-report-placeholder.json`
- The dev SBOM, advisory, and vulnerability placeholder JSON artifacts are
  bound to the product version, source commit, and generation timestamp.
- The vulnerability report remains explicit placeholder metadata with no
  claimed findings and with approved offline scanning plus human triage still
  required before production release.
- The older dev-only text placeholder outputs were removed from the generated
  bundle path so smoke evidence exercises the same canonical artifact names as
  release verification.

## Verification

Expected-red before implementation:

- `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_dev_offline_bundle_includes_compliance_placeholders`
  - Failed because `create-dev-offline-bundle.sh` did not write the canonical
    license summary, OSS notice, package placeholder, SBOM placeholder,
    advisory manifest, or vulnerability-report placeholder paths.

Passed after implementation:

- Focused dev bundle compliance placeholder regression:
  - `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_dev_offline_bundle_includes_compliance_placeholders`
- Shell syntax:
  - `bash -n scripts/airgap/create-dev-offline-bundle.sh`
- Full version/artifact validator class:
  - `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests`
- Runtime dev bundle smoke:
  - `make airgap-bundle-smoke`
  - Passed with `verify-artifact-manifest: PASS 1029 artifacts`.

## Reviewed Source

- Baseline source before this slice: `972669c27a6fcff5338b7810766c98f765468200`
- Pending slice files:
  - `scripts/airgap/create-dev-offline-bundle.sh`
    - SHA-256: `272c4418fd98e62d8d69386016da088b400fa81db9a349a819f620b475a29056`
  - `scripts/airgap/README.md`
    - SHA-256: `1534072ac307edfc16de4f775a7b591faa27735c63ef7d80c3bff51eca3335fe`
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
