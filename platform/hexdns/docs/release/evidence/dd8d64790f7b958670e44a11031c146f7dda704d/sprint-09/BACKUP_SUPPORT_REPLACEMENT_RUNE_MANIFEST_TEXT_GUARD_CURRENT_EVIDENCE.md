# Backup Support Replacement Rune Manifest Text Guard Evidence

Date: 2026-07-31T22:26:35+05:30

Source state: same macro-slice commit as this evidence document.

## Scope

Manager backup and support-bundle artifact reads now treat retained inline manifest text containing the Unicode replacement rune as unreadable before API disclosure.

The shared retained-manifest text validator already rejected empty required values, whitespace padding, invalid UTF-8 and control characters. It now also rejects `utf8.RuneError` when the replacement rune is present as valid text. That keeps corrupted or ambiguously decoded manifest text from being treated as reviewed backup/support metadata.

Unreadable retained backup/support manifests now continue to use the existing artifact-read behavior:

- backup/support list and detail metadata redact local storage paths, manifest paths, checksums and inline manifests for the unreadable row
- backup manifest/download reads return `409 BACKUP_ARTIFACT_UNAVAILABLE`
- support-bundle manifest/download reads return `409 SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE`
- artifact error responses do not disclose local Manager paths, checksums, replacement-rune warning text or support redaction-policy fields

## Regression

Expected-red focused Dockerized Manager API regression before the validator change:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run TestBackupSupportArtifactReadsRejectReplacementRuneManifestTextBeforeDisclosure -count=1 -v
```

Result before implementation: failed. Backup/support list and detail metadata leaked retained local artifact material and replacement-rune warning text; backup/support manifest and download reads returned 200.

Focused Dockerized Manager API regression after the validator change:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run TestBackupSupportArtifactReadsRejectReplacementRuneManifestTextBeforeDisclosure -count=1 -v
```

Result: passed. The regression covers backup list/detail/manifest/download and support-bundle list/detail/manifest/download.

Adjacent Dockerized artifact-read guard subset:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestBackupSupportArtifactReadsReject(ReplacementRuneManifestTextBeforeDisclosure|MalformedManifestIdentityBeforeDisclosure|MalformedManifestArtifactIdentityBeforeDisclosure)' -count=1 -v
```

Result: passed.

Manager package gate:

```sh
make test-manager
```

Result: passed.

## Source Hashes

```text
572cad9b3afcd3871be62808cc5fcf753a22db863ec6976dc742bb11ec3810d8  services/manager-api/internal/api/backup.go
e2a541ad14d9143a67a96de8373583178d5e423da7067d93a8ee2f188079ff33  services/manager-api/internal/api/backup_test.go
```

## Non-Claims

This is bounded HDNS-CODEX-M4 Manager backup/support artifact-read hardening only. It does not implement real archive streaming, PostgreSQL/WAL PITR restore, destructive isolated restore, recovery reconciliation, production backup custody, clean-target HDNS-T0398, external acceptance, UAT, release, production, or GA readiness.
