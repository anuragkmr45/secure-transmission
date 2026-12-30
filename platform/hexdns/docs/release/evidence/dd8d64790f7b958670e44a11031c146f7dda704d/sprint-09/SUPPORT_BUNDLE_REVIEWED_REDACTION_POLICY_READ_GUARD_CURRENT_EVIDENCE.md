# Support Bundle Reviewed Redaction Policy Read Guard Current Evidence

Source commit: `3cece170e3a65fc32533b6900797bdd3c8e711cf`

HexShield candidate manifest SHA-256 after repin: `9b06409377c8550126cdfcd52ae40b5e94d0bb2ab66a9e7490973b01e3ba43e2`

## Behavior

Manager support-bundle read surfaces now treat retained support manifests whose `redactionPolicy` differs from the reviewed sanitizer policy as unavailable artifact material before API disclosure.

Support bundle creation uses the reviewed policy string `redact secret-like keys and known token/password/private-key markers`. Retained support manifests must carry that exact policy before list/detail metadata can include local storage paths, manifest paths, checksums, or inline manifests, and before manifest/download routes can disclose manifest bodies, local Manager archive paths, or checksums.

When retained support manifests carry unreviewed or contradictory redaction-policy metadata, support bundle list/detail metadata omit artifact paths, manifest paths, checksums and inline manifests. Support-bundle manifest/download reads return `409 SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE` before manifest body, local Manager path, checksum, or redaction-policy disclosure.

## Verification

- Expected-red focused regression before implementation: Dockerized `go test ./internal/api -run '^TestSupportBundleArtifactReadsRejectUnreviewedRedactionPolicyBeforeDisclosure$' -count=1 -v` failed because support list/detail leaked retained local paths, checksum and unreviewed redaction-policy metadata, while support manifest/download reads returned `200`.
- Focused regression after implementation: Dockerized `go test ./internal/api -run '^TestSupportBundleArtifactReadsRejectUnreviewedRedactionPolicyBeforeDisclosure$' -count=1 -v` passed.
- Adjacent API subset: Dockerized `go test ./internal/api -run 'Test(Backup|Restore|SupportBundle)' -count=1 -v` passed.
- Manager gate: `make test-manager` passed.
- Source gates before evidence sync: `make fmt-check`, `git diff --check`, active-index validation and `make secret-scan` passed; `make contract-check-strict` failed only on stale HexShield candidate material after the Manager OpenAPI source change and before this evidence repin.
- HexShield candidate checker passed after repin to `3cece170e3a65fc32533b6900797bdd3c8e711cf`.
- Post-sync gates passed: `make docs-check`, `make fmt-check`, `git diff --check`, active-index validation, `make secret-scan`, `make contract-check-strict` and `make tracker-check`.

## Non-Claims

This is bounded HDNS-CODEX-M4 Manager support-bundle artifact-read hardening only. Real archive streaming, PostgreSQL/WAL PITR restore, destructive isolated restore, recovery reconciliation, production backup custody, clean-target HDNS-T0398, external acceptance, UAT, release and GA remain open.
