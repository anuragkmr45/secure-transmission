# Offline bundle signing-required policy — 90fde7a

## Scope

Commit `90fde7a` adds an explicit fail-closed release policy for offline
bundle authenticity. Developer and lab workflows retain their checksum-only
default, but setting `HEXDNS_BUNDLE_SIGNING_REQUIRED=true` now rejects an
unsigned bundle during creation, signing, or verification. The policy still
requires the operator to enable signing and supply the approved external
Ed25519 private/public key files; keys are never copied into the bundle.

This closes only the missing enforcement switch. It does not provide key
custody, a signing service, SBOM/license completeness, dependency mirroring,
multi-architecture provenance, or production release approval.

## Implementation evidence

Evidence:

- `scripts/airgap/create-offline-bundle.sh:31-34` fails before Docker/build work
  when signing is required but signing is not enabled.
- `scripts/airgap/sign-bundle.sh:10-20` rejects the same contradictory policy
  before writing the `SIGNING_DISABLED` placeholder.
- `scripts/airgap/verify-bundle.sh:119-127` rejects an unsigned manifest when
  required, while preserving the explicit developer warning when the policy is
  not enabled.
- `scripts/quality/tests/test_validators.py:1252-1301` exercises both the
  signing-script guard and the external-verifier verification guard.
- `scripts/airgap/README.md:10-34` documents the operator contract and keeps
  production key custody outside the candidate bundle.

## Verification

Evidence:

- `bash -n scripts/airgap/sign-bundle.sh scripts/airgap/create-offline-bundle.sh scripts/airgap/verify-bundle.sh` passed.
- Focused validator tests passed:
  `VersionAndArtifactIdentityTests.test_offline_bundle_build_and_verification_are_narrow_and_semantic` and
  `VersionAndArtifactIdentityTests.test_bundle_signing_required_fails_closed_for_create_sign_and_verify`.
- The full validator suite, Dockerized Manager/Agent gates, documentation,
  tracker, and strict contract checks remain required before release evidence
  is accepted; no production or GA claim is made here.

## Remaining release boundary

Unsigned developer bundles remain intentionally possible when the required
policy is not set. Production operators must set the required policy in both
creation and verification environments, provision external key custody, and
qualify signed SBOMs, mirrored dependencies/images, clean-target provenance,
and release approval before treating a bundle as production-ready.
