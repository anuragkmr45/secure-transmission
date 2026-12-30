# Backup/Support Archive Streaming Current Evidence

Date: 2026-08-01

Source: `d8dc4f5e854ce7aae9a3a50fb1769288ef6eb8ee`

Scope: bounded HDNS-CODEX-M4 Manager API readiness. Backup and support bundle download routes now stream retained `application/gzip` archive bytes after validating that the retained file is regular, the file size matches the row metadata, and the SHA-256 checksum matches before any bytes are sent. Corrupt, missing, non-regular, stale, or metadata-invalid artifacts continue to return `BACKUP_ARTIFACT_UNAVAILABLE` or `SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE` without local path disclosure.

Verification:

- `docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestBackupRestoreSupportDownload(Stream|Rejects)|TestBackupSupportArtifactReadsRejectMissingManifestBeforeDisclosure|TestBackupRestoreSupportReadRoutesRejectUnsupportedQueryBeforeDisclosure'`
- `make test-manager`
- `make contract-check-strict`
- `git diff --check`
- `make fmt-check`
- `make secret-scan`

Material SHA-256:

- `services/manager-api/internal/api/backup.go` SHA-256 `f303ca8c3a7dbfe9475b986643a16c5258d4d6c2deed9c3421e96f8786736486`
- `services/manager-api/internal/api/backup_test.go` SHA-256 `7fe181b59fe296f813d3f44f68fd27036b87b6d63f1c56bea33ab8f7fd9762f4`
- `services/manager-api/internal/models/backup.go` SHA-256 `687235a515c980c5240479d01fa49058a5f09c45cedbba316367bb5ba1c173a0`
- `services/manager-api/openapi/openapi.yaml` SHA-256 `2800d8c2d63c9164f34ad62b61369029c0e0da22cb49d4ef65dbbe061b1bed39`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` SHA-256 `69ed327813946b5e88c0ab9baad34e17d25c8a6621b7e391b7c5905facae5f0a`

Remaining external gates: PostgreSQL/WAL PITR restore, destructive isolated restore, recovery reconciliation, production backup custody, clean-target HDNS-T0398, external acceptance, UAT, release and GA.
