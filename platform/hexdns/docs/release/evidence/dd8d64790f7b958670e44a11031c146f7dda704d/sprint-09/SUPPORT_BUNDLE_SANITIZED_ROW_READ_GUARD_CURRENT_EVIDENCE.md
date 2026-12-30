# Support Bundle Sanitized Row Read Guard Current Evidence

Source commit: `ed4f90de57e812875304f107e2e4c1f6f1c6b337`

HexShield candidate manifest SHA-256 after repin: `e4d9fd51ce34b65e2150ede753fc8038912fac2dee7c58c12be30cea29af9bf5`

## Behavior

Manager support-bundle read surfaces now require the retained support bundle row itself to be sanitized before artifact material can be disclosed.

Support bundle creation still writes sanitized rows and sanitized manifests. Retained support rows whose `sanitized` value is false are now treated as unavailable artifact material even if their inline manifest agrees with the row. Support list/detail metadata omit local storage paths, manifest paths, checksums and inline manifests for those rows, and support manifest/download reads return `409 SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE` before manifest body, local Manager path or checksum disclosure.

## Verification

- Expected-red focused regression before implementation: Dockerized `go test ./internal/api -run '^TestSupportBundleArtifactReadsRejectUnsanitizedRowsBeforeDisclosure$' -count=1 -v` failed because support list/detail leaked retained local paths, checksum and inline manifest data from an unsanitized support row, while support manifest/download reads returned `200`.
- Focused regression after implementation: Dockerized `go test ./internal/api -run '^TestSupportBundleArtifactReadsRejectUnsanitizedRowsBeforeDisclosure$' -count=1 -v` passed.
- Adjacent API subset: Dockerized `go test ./internal/api -run 'Test(Backup|Restore|SupportBundle)' -count=1 -v` passed.
- Manager gate: `make test-manager` passed.
- Source gates before evidence sync: `make fmt-check`, `git diff --check`, active-index validation and `make secret-scan` passed; `make contract-check-strict` failed only on stale HexShield candidate material after the Manager OpenAPI source change and before this evidence repin.
- HexShield candidate checker passed after repin to `ed4f90de57e812875304f107e2e4c1f6f1c6b337`.
- Post-sync gates passed: `make docs-check`, `make fmt-check`, `git diff --check`, active-index validation, `make secret-scan`, `make contract-check-strict` and `make tracker-check`.

## Non-Claims

This is bounded HDNS-CODEX-M4 Manager support-bundle artifact-read hardening only. Real archive streaming, PostgreSQL/WAL PITR restore, destructive isolated restore, recovery reconciliation, production backup custody, clean-target HDNS-T0398, external acceptance, UAT, release and GA remain open.
