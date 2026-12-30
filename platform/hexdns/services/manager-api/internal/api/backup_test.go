package api

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/auth"
	backupops "hexdns.local/manager-api/internal/backup"
	"hexdns.local/manager-api/internal/dns"
	"hexdns.local/manager-api/internal/models"
	"hexdns.local/manager-api/internal/rbac"
	"hexdns.local/manager-api/internal/secrets"
	"hexdns.local/manager-api/internal/security"
	"hexdns.local/manager-api/internal/signing"
	"hexdns.local/manager-api/internal/store"
)

func TestBackupCreateVerifyAndRestoreDisabledByDefault(t *testing.T) {
	srv, token, st := newBackupTestServerWithStore(t)
	tsigMaterial := strings.Repeat("k", 32)
	if _, err := st.CreateTSIGKey(context.Background(), store.TSIGKeyCreate{
		Name:   "backup-tsig",
		Secret: tsigMaterial,
		Status: "active",
	}, audit.Event{Action: "topology.tsig.create", Result: "success"}); err != nil {
		t.Fatalf("seed TSIG key for backup metadata: %v", err)
	}
	rawAuditPassword := "audit-backup-raw-password"
	seededAudit, err := st.AppendAudit(context.Background(), audit.Event{
		Action:      "backup.audit_integrity.seed",
		ObjectType:  "user",
		ObjectID:    "audit-integrity-user",
		Result:      "success",
		BeforeValue: map[string]any{"password": rawAuditPassword},
	})
	if err != nil {
		t.Fatalf("seed audit event for backup metadata: %v", err)
	}

	create := httptest.NewRequest(http.MethodPost, "/api/v1/backups", bytes.NewBufferString(`{"kind":"full"}`))
	create.Header.Set("Idempotency-Key", "test-backup-create-1")
	authorize(create, token)
	createRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createRec, create)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("unexpected backup create status: %d body=%s", createRec.Code, createRec.Body.String())
	}
	var createEnvelope struct {
		Data models.BackupJob `json:"data"`
	}
	if err := json.Unmarshal(createRec.Body.Bytes(), &createEnvelope); err != nil {
		t.Fatalf("decode backup create: %v", err)
	}
	job := createEnvelope.Data
	if job.ChecksumSHA256 == "" || job.Manifest == nil || job.Manifest.ArchiveChecksumSHA256 == "" {
		t.Fatalf("backup response missing checksum/manifest: %#v", job)
	}
	if !backupManifestHasArtifact(job.Manifest, "manager/zone-desired-states.json") ||
		!backupManifestHasArtifact(job.Manifest, "manager/node-desired-states.json") {
		t.Fatalf("backup manifest missing restore replay-safety artifacts: %#v", job.Manifest.Artifacts)
	}
	for _, path := range []string{
		"manager/audit-events.json",
		"manager/tsig-keys.json",
		"manager/dnssec-status.json",
		"manager/dnssec-keys.json",
		"manager/dnssec-trust-anchors.json",
		"manager/secure-transmission-projection.json",
		"metadata/signing-key-metadata.json",
		"metadata/secure-transmission-snapshot-signing.json",
		"metadata/agent-journal-backup-policy.json",
		"metadata/post-restore-reconciliation-policy.json",
	} {
		if !backupManifestHasArtifact(job.Manifest, path) {
			t.Fatalf("backup manifest missing %s: %#v", path, job.Manifest.Artifacts)
		}
	}
	secureTransmissionBody := readBackupArchiveEntry(t, job.StoragePath, "manager/secure-transmission-projection.json")
	if !strings.Contains(string(secureTransmissionBody), `"source": "hexdns"`) ||
		!strings.Contains(string(secureTransmissionBody), `"sourceGeneration"`) ||
		strings.Contains(strings.ToLower(string(secureTransmissionBody)), "privatekey") {
		t.Fatalf("Secure Transmission backup projection is incomplete or unsafe: %s", string(secureTransmissionBody))
	}
	secureTransmissionSigningBody := readBackupArchiveEntry(t, job.StoragePath, "metadata/secure-transmission-snapshot-signing.json")
	if !strings.Contains(string(secureTransmissionSigningBody), `"status"`) ||
		strings.Contains(strings.ToLower(string(secureTransmissionSigningBody)), "privatekey") {
		t.Fatalf("Secure Transmission signing backup metadata is incomplete or unsafe: %s", string(secureTransmissionSigningBody))
	}
	postRestorePolicyBody := readBackupArchiveEntry(t, job.StoragePath, "metadata/post-restore-reconciliation-policy.json")
	if !strings.Contains(string(postRestorePolicyBody), `"secureTransmissionGenerationMustNotRewind": true`) {
		t.Fatalf("post-restore policy does not preserve the Secure Transmission generation floor: %s", string(postRestorePolicyBody))
	}
	restoreExecutionDefault, ok := job.Manifest.Metadata["restoreExecutionDefault"].(string)
	if !ok || restoreExecutionDefault != "disabled" {
		t.Fatalf("expected restoreExecutionDefault=disabled by default, got %#v", job.Manifest.Metadata["restoreExecutionDefault"])
	}
	tsigBody := readBackupArchiveEntry(t, job.StoragePath, "manager/tsig-keys.json")
	if strings.Contains(string(tsigBody), tsigMaterial) || !strings.Contains(string(tsigBody), `"secretPreview": "[REDACTED]"`) {
		t.Fatalf("TSIG backup metadata was not redacted correctly: %s", string(tsigBody))
	}
	auditBody := readBackupArchiveEntry(t, job.StoragePath, "manager/audit-events.json")
	auditText := string(auditBody)
	if !strings.Contains(auditText, seededAudit.EventHash) || !strings.Contains(auditText, seededAudit.HashAlgorithm) {
		t.Fatalf("audit backup metadata did not preserve integrity fields eventHash/hashAlgorithm: %s", auditText)
	}
	if strings.Contains(auditText, rawAuditPassword) || !strings.Contains(auditText, `"password": "[REDACTED]"`) {
		t.Fatalf("audit backup metadata did not redact sensitive nested audit payload: %s", auditText)
	}

	verify := httptest.NewRequest(http.MethodPost, "/api/v1/backups/"+job.ID+"/verify", nil)
	verify.Header.Set("Idempotency-Key", "test-backup-verify-1")
	authorize(verify, token)
	verifyRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(verifyRec, verify)
	if verifyRec.Code != http.StatusOK {
		t.Fatalf("unexpected backup verify status: %d body=%s", verifyRec.Code, verifyRec.Body.String())
	}
	var verifyEnvelope struct {
		Data models.BackupJob `json:"data"`
	}
	if err := json.Unmarshal(verifyRec.Body.Bytes(), &verifyEnvelope); err != nil {
		t.Fatalf("decode backup verify: %v", err)
	}
	if verifyEnvelope.Data.Status != models.BackupStatusVerified || verifyEnvelope.Data.Verification == nil || !verifyEnvelope.Data.Verification.ChecksumValid {
		t.Fatalf("expected verified backup, got %#v", verifyEnvelope.Data)
	}
	foundVerifyAudit := false
	for _, event := range st.AuditEvents() {
		if event.Action == "backup.verified" {
			foundVerifyAudit = true
			if event.Result != "success" {
				t.Fatalf("backup verify audit result should be success, got %q", event.Result)
			}
		}
	}
	if !foundVerifyAudit {
		t.Fatalf("expected backup.verified audit event, got %#v", st.AuditEvents())
	}

	plan := httptest.NewRequest(http.MethodPost, "/api/v1/restores/plan", bytes.NewBufferString(`{"backupId":"`+job.ID+`"}`))
	authorize(plan, token)
	planRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(planRec, plan)
	if planRec.Code != http.StatusOK {
		t.Fatalf("unexpected restore plan status: %d body=%s", planRec.Code, planRec.Body.String())
	}
	var planEnvelope struct {
		Data models.RestorePlan `json:"data"`
	}
	if err := json.Unmarshal(planRec.Body.Bytes(), &planEnvelope); err != nil {
		t.Fatalf("decode restore plan: %v", err)
	}
	if planEnvelope.Data.ExecutionEnabled || planEnvelope.Data.CanExecute {
		t.Fatalf("restore plan should be dry-run only by default: %#v", planEnvelope.Data)
	}
	if restorePlanStepStatus(planEnvelope.Data, "pre-restore-backup") != "blocked" {
		t.Fatalf("restore plan should block pre-restore-backup while execution is disabled: %#v", planEnvelope.Data.Steps)
	}
	if restorePlanStepStatus(planEnvelope.Data, "restore-control-plane-state") != "blocked" {
		t.Fatalf("restore plan should keep destructive restore blocked by default: %#v", planEnvelope.Data.Steps)
	}
	if !strings.Contains(strings.Join(planEnvelope.Data.Warnings, "\n"), "restore execution is disabled") {
		t.Fatalf("restore plan should expose execution-disabled warning: %#v", planEnvelope.Data.Warnings)
	}
	if restorePlanStepStatus(planEnvelope.Data, "verify-recovery-metadata-artifacts") != "planned" {
		t.Fatalf("restore plan should verify recovery metadata artifacts for current backups: %#v", planEnvelope.Data.Steps)
	}
	if restorePlanStepStatus(planEnvelope.Data, "forward-recovery-generation") != "blocked" {
		t.Fatalf("restore plan should keep forward recovery generation blocked until destructive restore exists: %#v", planEnvelope.Data.Steps)
	}
	for _, warning := range planEnvelope.Data.Warnings {
		if strings.Contains(warning, "missing restore recovery metadata") {
			t.Fatalf("current backup should not warn about missing recovery metadata: %#v", planEnvelope.Data.Warnings)
		}
	}

	restore := httptest.NewRequest(http.MethodPost, "/api/v1/restores", bytes.NewBufferString(`{"backupId":"`+job.ID+`","confirmation":"RESTORE"}`))
	restore.Header.Set("Idempotency-Key", "test-restore-disabled-1")
	authorize(restore, token)
	restoreRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(restoreRec, restore)
	if restoreRec.Code != http.StatusConflict {
		t.Fatalf("restore execution should be disabled by default, got %d body=%s", restoreRec.Code, restoreRec.Body.String())
	}
}

func TestBackupVerifyRejectsNonVerifiableBackupBeforeMutation(t *testing.T) {
	srv, token, st := newBackupTestServerWithStore(t)
	source := createBackupJobForTest(t, srv, token, "test-backup-verify-nonverifiable-source")
	expired, err := st.CreateBackupJob(context.Background(), store.BackupJobCreate{
		BackupNumber:     "BKP-EXPIRED-VERIFY-GUARD",
		Kind:             models.BackupKindFull,
		Status:           models.BackupStatusExpired,
		RequestedBy:      source.RequestedBy,
		StoragePath:      source.StoragePath,
		ManifestPath:     source.ManifestPath,
		SizeBytes:        source.SizeBytes,
		ChecksumSHA256:   source.ChecksumSHA256,
		EncryptionStatus: source.EncryptionStatus,
		Manifest:         *source.Manifest,
		Artifacts:        source.Manifest.Artifacts,
		StartedAt:        source.StartedAt,
		CompletedAt:      source.CompletedAt,
		ExpiresAt:        source.ExpiresAt,
	}, audit.Event{Action: "backup.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateBackupJob expired verification guard: %v", err)
	}
	auditsBefore := len(st.AuditEvents())

	verify := httptest.NewRequest(http.MethodPost, "/api/v1/backups/"+expired.ID+"/verify", nil)
	verify.Header.Set("Idempotency-Key", "test-backup-verify-nonverifiable")
	authorize(verify, token)
	verifyRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(verifyRec, verify)
	if verifyRec.Code != http.StatusConflict || responseErrorCode(t, verifyRec) != "BACKUP_NOT_VERIFIABLE" {
		t.Fatalf("expired backup verify status/code = %d/%s body=%s, want 409 BACKUP_NOT_VERIFIABLE", verifyRec.Code, responseErrorCode(t, verifyRec), verifyRec.Body.String())
	}
	after, err := st.GetBackupJob(context.Background(), expired.ID)
	if err != nil {
		t.Fatalf("GetBackupJob after denied verification: %v", err)
	}
	if after.Status != models.BackupStatusExpired || after.Verification != nil {
		t.Fatalf("denied verification mutated expired backup: %#v", after)
	}
	if !hasAuditEventWithCode(st.AuditEvents()[auditsBefore:], "backup.verify_denied", "denied", "BACKUP_NOT_VERIFIABLE") {
		t.Fatalf("expected backup.verify_denied audit, got %#v", st.AuditEvents()[auditsBefore:])
	}
}

func TestBackupVerifyRejectsExpiredSucceededBackupBeforeMutation(t *testing.T) {
	srv, token, st := newBackupTestServerWithStore(t)
	source := createBackupJobForTest(t, srv, token, "test-backup-verify-expired-succeeded-source")
	expired, err := st.CreateBackupJob(context.Background(), store.BackupJobCreate{
		BackupNumber:     "BKP-EXPIRED-SUCCEEDED-VERIFY-GUARD",
		Kind:             models.BackupKindFull,
		Status:           models.BackupStatusSucceeded,
		RequestedBy:      source.RequestedBy,
		StoragePath:      source.StoragePath,
		ManifestPath:     source.ManifestPath,
		SizeBytes:        source.SizeBytes,
		ChecksumSHA256:   source.ChecksumSHA256,
		EncryptionStatus: source.EncryptionStatus,
		Manifest:         *source.Manifest,
		Artifacts:        source.Manifest.Artifacts,
		StartedAt:        source.StartedAt,
		CompletedAt:      source.CompletedAt,
		ExpiresAt:        time.Now().UTC().Add(-time.Hour).Format(time.RFC3339Nano),
	}, audit.Event{Action: "backup.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateBackupJob expired succeeded verification guard: %v", err)
	}
	auditsBefore := len(st.AuditEvents())

	verify := httptest.NewRequest(http.MethodPost, "/api/v1/backups/"+expired.ID+"/verify", nil)
	verify.Header.Set("Idempotency-Key", "test-backup-verify-expired-succeeded")
	authorize(verify, token)
	verifyRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(verifyRec, verify)
	if verifyRec.Code != http.StatusConflict || responseErrorCode(t, verifyRec) != "BACKUP_NOT_VERIFIABLE" {
		t.Fatalf("expired succeeded backup verify status/code = %d/%s body=%s, want 409 BACKUP_NOT_VERIFIABLE", verifyRec.Code, responseErrorCode(t, verifyRec), verifyRec.Body.String())
	}
	after, err := st.GetBackupJob(context.Background(), expired.ID)
	if err != nil {
		t.Fatalf("GetBackupJob after denied expired verification: %v", err)
	}
	if after.Status != models.BackupStatusSucceeded || after.Verification != nil {
		t.Fatalf("denied verification mutated expired succeeded backup: %#v", after)
	}
	if !hasAuditEventWithCode(st.AuditEvents()[auditsBefore:], "backup.verify_denied", "denied", "BACKUP_NOT_VERIFIABLE") {
		t.Fatalf("expected backup.verify_denied audit, got %#v", st.AuditEvents()[auditsBefore:])
	}
	if strings.Contains(verifyRec.Body.String(), expired.StoragePath) || strings.Contains(verifyRec.Body.String(), expired.ChecksumSHA256) {
		t.Fatalf("expired verification response leaked archive details: %s", verifyRec.Body.String())
	}
}

func TestBackupVerifyRejectsMissingArchiveMaterialBeforeMutation(t *testing.T) {
	srv, token, st := newBackupTestServerWithStore(t)
	source := createBackupJobForTest(t, srv, token, "test-backup-verify-missing-archive-source")
	job, err := st.CreateBackupJob(context.Background(), store.BackupJobCreate{
		BackupNumber:     "BKP-MISSING-ARCHIVE-VERIFY-GUARD",
		Kind:             models.BackupKindFull,
		Status:           models.BackupStatusSucceeded,
		RequestedBy:      source.RequestedBy,
		StoragePath:      "/sensitive/missing-archive-verify.tar.gz",
		ManifestPath:     source.ManifestPath,
		SizeBytes:        source.SizeBytes,
		ChecksumSHA256:   "not-a-sha256",
		EncryptionStatus: source.EncryptionStatus,
		Manifest:         *source.Manifest,
		Artifacts:        source.Manifest.Artifacts,
		StartedAt:        source.StartedAt,
		CompletedAt:      source.CompletedAt,
		ExpiresAt:        time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano),
	}, audit.Event{Action: "backup.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateBackupJob missing archive verification guard: %v", err)
	}
	auditsBefore := len(st.AuditEvents())

	verify := httptest.NewRequest(http.MethodPost, "/api/v1/backups/"+job.ID+"/verify", nil)
	verify.Header.Set("Idempotency-Key", "test-backup-verify-missing-archive")
	authorize(verify, token)
	verifyRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(verifyRec, verify)
	if verifyRec.Code != http.StatusConflict || responseErrorCode(t, verifyRec) != "BACKUP_NOT_VERIFIABLE" {
		t.Fatalf("missing archive backup verify status/code = %d/%s body=%s, want 409 BACKUP_NOT_VERIFIABLE", verifyRec.Code, responseErrorCode(t, verifyRec), verifyRec.Body.String())
	}
	after, err := st.GetBackupJob(context.Background(), job.ID)
	if err != nil {
		t.Fatalf("GetBackupJob after denied missing archive verification: %v", err)
	}
	if after.Status != models.BackupStatusSucceeded || after.Verification != nil {
		t.Fatalf("denied missing archive verification mutated backup: %#v", after)
	}
	if !hasAuditEventWithCode(st.AuditEvents()[auditsBefore:], "backup.verify_denied", "denied", "BACKUP_NOT_VERIFIABLE") {
		t.Fatalf("expected backup.verify_denied audit, got %#v", st.AuditEvents()[auditsBefore:])
	}
	for _, marker := range []string{job.StoragePath, job.ManifestPath, job.ChecksumSHA256, "open /sensitive"} {
		if marker != "" && strings.Contains(verifyRec.Body.String(), marker) {
			t.Fatalf("missing archive verification response leaked marker %q: %s", marker, verifyRec.Body.String())
		}
	}
}

func TestBackupVerifyRejectsMissingManifestMaterialBeforeMutation(t *testing.T) {
	srv, token, st := newBackupTestServerWithStore(t)
	source := createBackupJobForTest(t, srv, token, "test-backup-verify-missing-manifest-source")
	job, err := st.CreateBackupJob(context.Background(), store.BackupJobCreate{
		BackupNumber:     "BKP-MISSING-MANIFEST-VERIFY-GUARD",
		Kind:             models.BackupKindFull,
		Status:           models.BackupStatusSucceeded,
		RequestedBy:      source.RequestedBy,
		StoragePath:      source.StoragePath,
		ManifestPath:     "/sensitive/missing-manifest-verify.json",
		SizeBytes:        source.SizeBytes,
		ChecksumSHA256:   source.ChecksumSHA256,
		EncryptionStatus: source.EncryptionStatus,
		Manifest:         models.BackupManifest{},
		Artifacts:        source.Manifest.Artifacts,
		StartedAt:        source.StartedAt,
		CompletedAt:      source.CompletedAt,
		ExpiresAt:        time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano),
	}, audit.Event{Action: "backup.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateBackupJob missing manifest verification guard: %v", err)
	}
	auditsBefore := len(st.AuditEvents())

	verify := httptest.NewRequest(http.MethodPost, "/api/v1/backups/"+job.ID+"/verify", nil)
	verify.Header.Set("Idempotency-Key", "test-backup-verify-missing-manifest")
	authorize(verify, token)
	verifyRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(verifyRec, verify)
	if verifyRec.Code != http.StatusConflict || responseErrorCode(t, verifyRec) != "BACKUP_NOT_VERIFIABLE" {
		t.Fatalf("missing manifest backup verify status/code = %d/%s body=%s, want 409 BACKUP_NOT_VERIFIABLE", verifyRec.Code, responseErrorCode(t, verifyRec), verifyRec.Body.String())
	}
	after, err := st.GetBackupJob(context.Background(), job.ID)
	if err != nil {
		t.Fatalf("GetBackupJob after denied missing manifest verification: %v", err)
	}
	if after.Status != models.BackupStatusSucceeded || after.Verification != nil {
		t.Fatalf("denied missing manifest verification mutated backup: %#v", after)
	}
	if !hasAuditEventWithCode(st.AuditEvents()[auditsBefore:], "backup.verify_denied", "denied", "BACKUP_NOT_VERIFIABLE") {
		t.Fatalf("expected backup.verify_denied audit, got %#v", st.AuditEvents()[auditsBefore:])
	}
	for _, marker := range []string{job.StoragePath, job.ManifestPath, job.ChecksumSHA256, "manifestVersion", "BACKUP_MANIFEST"} {
		if marker != "" && strings.Contains(verifyRec.Body.String(), marker) {
			t.Fatalf("missing manifest verification response leaked marker %q: %s", marker, verifyRec.Body.String())
		}
	}
}

func TestBackupVerifyAndRestoreRejectManifestArchiveChecksumMismatchBeforeMutation(t *testing.T) {
	srv, token, st := newBackupTestServerWithStoreConfig(t, ServerConfig{EnableRestore: true, RestoreRequireConfirmation: true})
	source := createBackupJobForTest(t, srv, token, "test-backup-manifest-archive-checksum-mismatch-source")
	manifest := *source.Manifest
	manifest.ArchiveChecksumSHA256 = strings.Repeat("f", 64)
	if strings.EqualFold(manifest.ArchiveChecksumSHA256, source.ChecksumSHA256) {
		t.Fatalf("test setup produced matching checksums")
	}
	job, err := st.CreateBackupJob(context.Background(), store.BackupJobCreate{
		BackupNumber:     "BKP-MANIFEST-ARCHIVE-CHECKSUM-MISMATCH",
		Kind:             models.BackupKindFull,
		Status:           models.BackupStatusSucceeded,
		RequestedBy:      source.RequestedBy,
		StoragePath:      source.StoragePath,
		ManifestPath:     "/sensitive/mismatched-manifest-archive-checksum.json",
		SizeBytes:        source.SizeBytes,
		ChecksumSHA256:   source.ChecksumSHA256,
		EncryptionStatus: source.EncryptionStatus,
		Manifest:         manifest,
		Artifacts:        manifest.Artifacts,
		StartedAt:        source.StartedAt,
		CompletedAt:      source.CompletedAt,
		ExpiresAt:        time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano),
	}, audit.Event{Action: "backup.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateBackupJob manifest archive checksum mismatch guard: %v", err)
	}
	auditsBefore := len(st.AuditEvents())

	verify := httptest.NewRequest(http.MethodPost, "/api/v1/backups/"+job.ID+"/verify", nil)
	verify.Header.Set("Idempotency-Key", "test-backup-verify-manifest-archive-checksum-mismatch")
	authorize(verify, token)
	verifyRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(verifyRec, verify)
	if verifyRec.Code != http.StatusConflict || responseErrorCode(t, verifyRec) != "BACKUP_NOT_VERIFIABLE" {
		t.Fatalf("mismatched manifest archive checksum verify status/code=%d/%s body=%s, want 409 BACKUP_NOT_VERIFIABLE", verifyRec.Code, responseErrorCode(t, verifyRec), verifyRec.Body.String())
	}
	afterVerify, err := st.GetBackupJob(context.Background(), job.ID)
	if err != nil {
		t.Fatalf("GetBackupJob after denied checksum mismatch verification: %v", err)
	}
	if afterVerify.Status != models.BackupStatusSucceeded || afterVerify.Verification != nil {
		t.Fatalf("denied checksum mismatch verification mutated backup: %#v", afterVerify)
	}
	if !hasAuditEventWithCode(st.AuditEvents()[auditsBefore:], "backup.verify_denied", "denied", "BACKUP_NOT_VERIFIABLE") {
		t.Fatalf("expected backup.verify_denied with BACKUP_NOT_VERIFIABLE, got %#v", st.AuditEvents()[auditsBefore:])
	}
	for _, marker := range []string{job.StoragePath, job.ManifestPath, job.ChecksumSHA256, manifest.ArchiveChecksumSHA256, "archiveChecksumSha256", "open /sensitive"} {
		if marker != "" && strings.Contains(verifyRec.Body.String(), marker) {
			t.Fatalf("mismatched manifest archive checksum verify response leaked marker %q: %s", marker, verifyRec.Body.String())
		}
	}

	planAuditsBefore := len(st.AuditEvents())
	plan := httptest.NewRequest(http.MethodPost, "/api/v1/restores/plan", bytes.NewBufferString(`{"backupId":"`+job.ID+`"}`))
	authorize(plan, token)
	planRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(planRec, plan)
	if planRec.Code != http.StatusConflict || responseErrorCode(t, planRec) != "BACKUP_NOT_RESTORABLE" {
		t.Fatalf("mismatched manifest archive checksum restore plan status/code=%d/%s body=%s, want 409 BACKUP_NOT_RESTORABLE", planRec.Code, responseErrorCode(t, planRec), planRec.Body.String())
	}
	if len(st.AuditEvents()) != planAuditsBefore {
		t.Fatalf("checksum mismatch restore plan appended audit events: before=%d after=%d events=%#v", planAuditsBefore, len(st.AuditEvents()), st.AuditEvents()[planAuditsBefore:])
	}
	for _, marker := range []string{job.StoragePath, job.ManifestPath, job.ChecksumSHA256, manifest.ArchiveChecksumSHA256, "archiveChecksumSha256", "verify-archive-checksum"} {
		if marker != "" && strings.Contains(planRec.Body.String(), marker) {
			t.Fatalf("mismatched manifest archive checksum plan response leaked marker %q: %s", marker, planRec.Body.String())
		}
	}

	restoreAuditsBefore := len(st.AuditEvents())
	restore := httptest.NewRequest(http.MethodPost, "/api/v1/restores", bytes.NewBufferString(`{"backupId":"`+job.ID+`","confirmation":"RESTORE"}`))
	restore.Header.Set("Idempotency-Key", "test-restore-manifest-archive-checksum-mismatch")
	authorize(restore, token)
	restoreRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(restoreRec, restore)
	if restoreRec.Code != http.StatusConflict || responseErrorCode(t, restoreRec) != "BACKUP_NOT_RESTORABLE" {
		t.Fatalf("mismatched manifest archive checksum restore status/code=%d/%s body=%s, want 409 BACKUP_NOT_RESTORABLE", restoreRec.Code, responseErrorCode(t, restoreRec), restoreRec.Body.String())
	}
	if restores := listRestoreJobsForTest(t, st); len(restores) != 0 {
		t.Fatalf("mismatched manifest archive checksum created restore jobs: %#v", restores)
	}
	if !hasAuditEventWithCode(st.AuditEvents()[restoreAuditsBefore:], "restore.denied", "denied", "BACKUP_NOT_RESTORABLE") {
		t.Fatalf("expected restore.denied with BACKUP_NOT_RESTORABLE, got %#v", st.AuditEvents()[restoreAuditsBefore:])
	}
	for _, marker := range []string{job.StoragePath, job.ManifestPath, job.ChecksumSHA256, manifest.ArchiveChecksumSHA256, "archiveChecksumSha256", "verify-archive-checksum"} {
		if marker != "" && strings.Contains(restoreRec.Body.String(), marker) {
			t.Fatalf("mismatched manifest archive checksum restore response leaked marker %q: %s", marker, restoreRec.Body.String())
		}
	}
}

func TestBackupSigningKeyMetadataExcludesKeyCustodyMaterial(t *testing.T) {
	dir := t.TempDir()
	privateFile := filepath.Join(dir, "desired-state.key")
	publicFile := filepath.Join(dir, "desired-state.pub")
	signer, err := signing.New(signing.Config{
		Enabled:        true,
		PrivateKeyFile: privateFile,
		PublicKeyFile:  publicFile,
		DevAutoCreate:  true,
	})
	if err != nil {
		t.Fatalf("create desired-state signer: %v", err)
	}
	srv, token, _ := newBackupTestServerWithStoreConfig(t, ServerConfig{DesiredStateSigner: signer})
	job := createBackupJobForTest(t, srv, token, "test-backup-signing-custody")

	body := readBackupArchiveEntry(t, job.StoragePath, "metadata/signing-key-metadata.json")
	text := string(body)
	for _, forbidden := range []string{
		privateFile,
		publicFile,
		"PrivateKeyFile",
		"PublicKeyFile",
		"privateKeyFile",
		"publicKeyFile",
		"privateKey",
		"keyMaterial",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("signing metadata backup exposed key custody marker %q: %s", forbidden, text)
		}
	}
	for _, want := range []string{
		`"enabled": true`,
		`"status": "active"`,
		`"activeKeyId": "ed25519-`,
		`"trustedPublicKeyCount": 1`,
		`"overlapKeyCount": 0`,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("signing metadata backup missing public custody field %q: %s", want, text)
		}
	}
}

func TestRestoreCreateWhenEnabledRunsArchiveRehearsal(t *testing.T) {
	srv, token, st := newBackupTestServerWithStoreConfig(t, ServerConfig{EnableRestore: true, RestoreRequireConfirmation: true})
	job := createBackupJobForTest(t, srv, token, "test-restore-rehearsal-backup")
	restoreExecutionDefault, ok := job.Manifest.Metadata["restoreExecutionDefault"].(string)
	if !ok || restoreExecutionDefault != "rehearsal-only" {
		t.Fatalf("expected restoreExecutionDefault=rehearsal-only when restore is enabled, got %#v", job.Manifest.Metadata["restoreExecutionDefault"])
	}

	restore := httptest.NewRequest(http.MethodPost, "/api/v1/restores", bytes.NewBufferString(`{"backupId":"`+job.ID+`","confirmation":"RESTORE"}`))
	restore.Header.Set("Idempotency-Key", "test-restore-rehearsal")
	authorize(restore, token)
	restoreRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(restoreRec, restore)
	if restoreRec.Code != http.StatusAccepted {
		t.Fatalf("unexpected restore rehearsal status: %d body=%s", restoreRec.Code, restoreRec.Body.String())
	}
	var restoreEnvelope struct {
		Data models.RestoreJob `json:"data"`
	}
	if err := json.Unmarshal(restoreRec.Body.Bytes(), &restoreEnvelope); err != nil {
		t.Fatalf("decode restore rehearsal: %v", err)
	}
	restoreJob := restoreEnvelope.Data
	if restoreJob.Status != models.RestoreStatusSucceeded || !restoreJob.DryRun || !restoreJob.Result.Rehearsal || !restoreJob.Result.ArchiveChecksumValid {
		t.Fatalf("restore rehearsal should complete as a verified dry run, got %#v", restoreJob)
	}
	startedAt, err := time.Parse(time.RFC3339Nano, restoreJob.StartedAt)
	if err != nil {
		t.Fatalf("restore rehearsal startedAt is not RFC3339Nano: %q", restoreJob.StartedAt)
	}
	completedAt, err := time.Parse(time.RFC3339Nano, restoreJob.CompletedAt)
	if err != nil {
		t.Fatalf("restore rehearsal completedAt is not RFC3339Nano: %q", restoreJob.CompletedAt)
	}
	if completedAt.Before(startedAt) {
		t.Fatalf("restore rehearsal completed before it started: startedAt=%s completedAt=%s", restoreJob.StartedAt, restoreJob.CompletedAt)
	}
	if restoreJob.Plan.ExecutionEnabled != true {
		t.Fatalf("restore plan should reflect execution enabled for this config: %#v", restoreJob.Plan)
	}
	if restoreJob.Plan.CanExecute {
		t.Fatalf("restore plan should remain plan-only during rehearsal path: %#v", restoreJob.Plan)
	}
	if restoreJob.Plan.DryRun != true {
		t.Fatalf("restore plan should remain dry-run-oriented: %#v", restoreJob.Plan)
	}
	if restoreJob.Plan.LatestRehearsalStatus != "verified" ||
		restoreJob.Plan.LatestRehearsalJobID != restoreJob.ID ||
		restoreJob.Plan.LatestRehearsalCompletedAt == "" {
		t.Fatalf("restore response plan should reflect the just-completed rehearsal: %#v", restoreJob.Plan)
	}
	if restoreJob.Plan.DestructiveExecutionAvailable ||
		!restoreJob.Plan.PreRestoreBackupRequired ||
		!restoreJob.Plan.RecoveryEpochAssignmentRequired ||
		!restoreJob.Plan.PostRestoreReconciliationRequired ||
		!restoreJob.Plan.StaleWriterRejectionRequired ||
		!restoreJob.Plan.ForwardRecoveryGenerationRequired {
		t.Fatalf("restore rehearsal plan should expose mandatory destructive-restore safeguards while execution is unavailable: %#v", restoreJob.Plan)
	}
	if restorePlanStepStatus(restoreJob.Plan, "pre-restore-backup") != "planned" {
		t.Fatalf("restore plan should keep pre-restore-backup planned while execution remains dry-run only: %#v", restoreJob.Plan.Steps)
	}
	if restoreJob.Result.VerifiedArtifacts == 0 || restoreJob.Result.VerifiedArtifacts != restoreJob.Result.ArtifactCount {
		t.Fatalf("restore rehearsal did not verify every artifact: %#v", restoreJob.Result)
	}
	if restoreJob.Result.ReplaySafetyPreflight == nil || restoreJob.Result.ReplaySafetyPreflight.Status == "" {
		t.Fatalf("restore rehearsal should include replay-safety preflight evidence: %#v", restoreJob.Result)
	}
	recoveryPreflight := restoreJob.Result.RecoveryMetadataPreflight
	if recoveryPreflight == nil || recoveryPreflight.Status != "passed" || !recoveryPreflight.RequiredMetadataPresent ||
		!recoveryPreflight.RequiredPostRestoreControlsVerified ||
		!recoveryPreflight.DestructiveRestoreBlockersVerified ||
		!recoveryPreflight.RequiredDestructiveRestoreProofsVerified {
		t.Fatalf("restore rehearsal should include passed recovery metadata preflight evidence: %#v", restoreJob.Result)
	}
	if !strings.Contains(restoreJob.Result.Message, "database replacement remains blocked") {
		t.Fatalf("restore rehearsal message should preserve destructive restore boundary: %#v", restoreJob.Result)
	}
	foundRehearsalAudit := false
	for _, event := range st.AuditEvents() {
		if event.Action == "restore.rehearsed" {
			foundRehearsalAudit = true
			if event.Result != "success" {
				t.Fatalf("restore rehearsal audit result should be success, got %q", event.Result)
			}
		}
	}
	if !foundRehearsalAudit {
		t.Fatalf("expected restore.rehearsed audit event, got %#v", st.AuditEvents())
	}

	get := httptest.NewRequest(http.MethodGet, "/api/v1/restores/"+restoreJob.ID, nil)
	authorize(get, token)
	getRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(getRec, get)
	if getRec.Code != http.StatusOK {
		t.Fatalf("unexpected restore get status: %d body=%s", getRec.Code, getRec.Body.String())
	}
	var getEnvelope struct {
		Data models.RestoreJob `json:"data"`
	}
	if err := json.Unmarshal(getRec.Body.Bytes(), &getEnvelope); err != nil {
		t.Fatalf("decode restore get: %v", err)
	}
	if getEnvelope.Data.Plan.LatestRehearsalStatus != "verified" ||
		getEnvelope.Data.Plan.LatestRehearsalJobID != restoreJob.ID ||
		getEnvelope.Data.Plan.LatestRehearsalCompletedAt == "" {
		t.Fatalf("restore get should enrich stale stored plan with latest rehearsal status: %#v", getEnvelope.Data.Plan)
	}

	list := httptest.NewRequest(http.MethodGet, "/api/v1/restores", nil)
	authorize(list, token)
	listRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(listRec, list)
	if listRec.Code != http.StatusOK {
		t.Fatalf("unexpected restore list status: %d body=%s", listRec.Code, listRec.Body.String())
	}
	var listEnvelope struct {
		Data []models.RestoreJob `json:"data"`
	}
	if err := json.Unmarshal(listRec.Body.Bytes(), &listEnvelope); err != nil {
		t.Fatalf("decode restore list: %v", err)
	}
	foundListed := false
	for _, listed := range listEnvelope.Data {
		if listed.ID != restoreJob.ID {
			continue
		}
		foundListed = true
		if listed.Plan.LatestRehearsalStatus != "verified" ||
			listed.Plan.LatestRehearsalJobID != restoreJob.ID ||
			listed.Plan.LatestRehearsalCompletedAt == "" {
			t.Fatalf("restore list should enrich stale stored plan with latest rehearsal status: %#v", listed.Plan)
		}
	}
	if !foundListed {
		t.Fatalf("restore list did not include %s: %#v", restoreJob.ID, listEnvelope.Data)
	}

	auditsBeforeCancel := len(st.AuditEvents())
	cancel := httptest.NewRequest(http.MethodPost, "/api/v1/restores/"+restoreJob.ID+"/cancel", nil)
	cancel.Header.Set("Idempotency-Key", "test-restore-rehearsal-terminal-cancel")
	authorize(cancel, token)
	cancelRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(cancelRec, cancel)
	if cancelRec.Code != http.StatusConflict || responseErrorCode(t, cancelRec) != "RESTORE_NOT_CANCELLABLE" {
		t.Fatalf("terminal restore cancel status/code = %d/%s body=%s, want 409 RESTORE_NOT_CANCELLABLE", cancelRec.Code, responseErrorCode(t, cancelRec), cancelRec.Body.String())
	}
	afterCancel, err := st.GetRestoreJob(context.Background(), restoreJob.ID)
	if err != nil {
		t.Fatalf("GetRestoreJob after terminal cancel denial: %v", err)
	}
	if afterCancel.Status != models.RestoreStatusSucceeded || afterCancel.Result.Status != "succeeded" || !afterCancel.Result.Rehearsal {
		t.Fatalf("terminal cancel denial mutated restore evidence: %#v", afterCancel)
	}
	if !hasAuditEventWithCode(st.AuditEvents()[auditsBeforeCancel:], "restore.cancel_denied", "denied", "RESTORE_NOT_CANCELLABLE") {
		t.Fatalf("expected terminal cancel denial audit, got %#v", st.AuditEvents()[auditsBeforeCancel:])
	}
}

func TestRestorePlanExposesDestructiveRecoveryObligations(t *testing.T) {
	srv, token, _ := newBackupTestServerWithStoreConfig(t, ServerConfig{EnableRestore: true, RestoreRequireConfirmation: true})
	job := createBackupJobForTest(t, srv, token, "test-restore-plan-obligations")

	plan := httptest.NewRequest(http.MethodPost, "/api/v1/restores/plan", bytes.NewBufferString(`{"backupId":"`+job.ID+`"}`))
	authorize(plan, token)
	planRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(planRec, plan)
	if planRec.Code != http.StatusOK {
		t.Fatalf("unexpected restore plan status: %d body=%s", planRec.Code, planRec.Body.String())
	}

	var envelope struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(planRec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode restore plan: %v", err)
	}
	requiredTrue := []string{
		"physicalRestoreRequired",
		"postgresqlPitrRequired",
		"isolatedRestoreTargetRequired",
		"preRestoreBackupRequired",
		"recoveryEpochAssignmentRequired",
		"postRestoreReconciliationRequired",
		"staleWriterRejectionRequired",
		"forwardRecoveryGenerationRequired",
		"restoreRehearsalRequired",
	}
	for _, field := range requiredTrue {
		if envelope.Data[field] != true {
			t.Fatalf("restore plan should expose %s=true while destructive restore remains unavailable: %#v", field, envelope.Data)
		}
	}
	if envelope.Data["destructiveExecutionAvailable"] != false {
		t.Fatalf("restore plan should expose destructiveExecutionAvailable=false during rehearsal-only operation: %#v", envelope.Data)
	}
	if envelope.Data["databaseRestoreMode"] != "portable-json-rehearsal-only" {
		t.Fatalf("restore plan should expose current databaseRestoreMode during rehearsal-only operation: %#v", envelope.Data)
	}
	wantBlockers := []string{
		"physical-database-restore",
		"postgresql-wal-pitr",
		"isolated-restore-target",
		"destructive-database-replacement",
		"controlled-service-restart",
	}
	if got := stringSliceFromResponseForTest(envelope.Data["destructiveRestoreBlockers"]); !reflect.DeepEqual(got, wantBlockers) {
		t.Fatalf("restore plan destructiveRestoreBlockers mismatch: got %#v want %#v data=%#v", got, wantBlockers, envelope.Data)
	}
	wantProofs := []string{
		"successful-restore-rehearsal",
		"verified-pre-restore-backup",
		"assigned-recovery-epoch",
		"post-restore-manager-powerdns-reconciliation",
		"independent-authoritative-observation",
		"stale-writer-rejection",
		"forward-recovery-generation",
	}
	if got := stringSliceFromResponseForTest(envelope.Data["requiredDestructiveRestoreProofs"]); !reflect.DeepEqual(got, wantProofs) {
		t.Fatalf("restore plan requiredDestructiveRestoreProofs mismatch: got %#v want %#v data=%#v", got, wantProofs, envelope.Data)
	}
	if got := stringSliceFromResponseForTest(envelope.Data["satisfiedDestructiveRestoreProofs"]); len(got) != 0 {
		t.Fatalf("restore plan should not satisfy destructive restore proofs before rehearsal: got %#v data=%#v", got, envelope.Data)
	}
	if got := stringSliceFromResponseForTest(envelope.Data["missingDestructiveRestoreProofs"]); !reflect.DeepEqual(got, wantProofs) {
		t.Fatalf("restore plan missingDestructiveRestoreProofs mismatch before rehearsal: got %#v want %#v data=%#v", got, wantProofs, envelope.Data)
	}
	wantControls := []string{
		"assign recovery epoch",
		"reconcile Manager database with PowerDNS state",
		"verify independent authoritative observations",
		"reject stale writers",
		"advance forward recovery generation",
	}
	if got := stringSliceFromResponseForTest(envelope.Data["requiredPostRestoreControls"]); !reflect.DeepEqual(got, wantControls) {
		t.Fatalf("restore plan requiredPostRestoreControls mismatch: got %#v want %#v data=%#v", got, wantControls, envelope.Data)
	}
	if envelope.Data["latestRehearsalStatus"] != "not_rehearsed" {
		t.Fatalf("restore plan should not imply backup restore proof before rehearsal: %#v", envelope.Data)
	}
}

func TestRestorePlanReportsBackupSpecificRehearsalStatus(t *testing.T) {
	srv, token, _ := newBackupTestServerWithStoreConfig(t, ServerConfig{EnableRestore: true, RestoreRequireConfirmation: true})
	rehearsedBackup := createBackupJobForTest(t, srv, token, "test-restore-plan-rehearsed-backup")
	unrehearsedBackup := createBackupJobForTest(t, srv, token, "test-restore-plan-unrehearsed-backup")

	beforePlan := requestRestorePlanForTest(t, srv, token, rehearsedBackup.ID)
	if !beforePlan.RestoreRehearsalRequired || beforePlan.LatestRehearsalStatus != "not_rehearsed" || beforePlan.LatestRehearsalJobID != "" || beforePlan.LatestRehearsalCompletedAt != "" {
		t.Fatalf("fresh backup should not present restore proof before rehearsal: %#v", beforePlan)
	}
	if len(beforePlan.SatisfiedDestructiveRestoreProofs) != 0 || !reflect.DeepEqual(beforePlan.MissingDestructiveRestoreProofs, beforePlan.RequiredDestructiveRestoreProofs) {
		t.Fatalf("fresh backup should report every destructive restore proof as missing before rehearsal: %#v", beforePlan)
	}

	restore := httptest.NewRequest(http.MethodPost, "/api/v1/restores", bytes.NewBufferString(`{"backupId":"`+rehearsedBackup.ID+`","confirmation":"RESTORE"}`))
	restore.Header.Set("Idempotency-Key", "test-restore-plan-rehearsal-status")
	authorize(restore, token)
	restoreRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(restoreRec, restore)
	if restoreRec.Code != http.StatusAccepted {
		t.Fatalf("unexpected restore rehearsal status: %d body=%s", restoreRec.Code, restoreRec.Body.String())
	}
	var restoreEnvelope struct {
		Data models.RestoreJob `json:"data"`
	}
	if err := json.Unmarshal(restoreRec.Body.Bytes(), &restoreEnvelope); err != nil {
		t.Fatalf("decode restore rehearsal: %v", err)
	}
	if restoreEnvelope.Data.Status != models.RestoreStatusSucceeded || restoreEnvelope.Data.Result.Status != "succeeded" {
		t.Fatalf("restore rehearsal should succeed for current backup: %#v", restoreEnvelope.Data)
	}

	afterPlan := requestRestorePlanForTest(t, srv, token, rehearsedBackup.ID)
	if afterPlan.LatestRehearsalStatus != "verified" ||
		afterPlan.LatestRehearsalJobID != restoreEnvelope.Data.ID ||
		afterPlan.LatestRehearsalCompletedAt == "" {
		t.Fatalf("rehearsed backup plan should expose backup-specific restore proof: plan=%#v restore=%#v", afterPlan, restoreEnvelope.Data)
	}
	if !reflect.DeepEqual(afterPlan.SatisfiedDestructiveRestoreProofs, []string{"successful-restore-rehearsal"}) {
		t.Fatalf("rehearsed backup should satisfy only the restore rehearsal proof: %#v", afterPlan)
	}
	wantMissingAfterRehearsal := []string{
		"verified-pre-restore-backup",
		"assigned-recovery-epoch",
		"post-restore-manager-powerdns-reconciliation",
		"independent-authoritative-observation",
		"stale-writer-rejection",
		"forward-recovery-generation",
	}
	if !reflect.DeepEqual(afterPlan.MissingDestructiveRestoreProofs, wantMissingAfterRehearsal) {
		t.Fatalf("rehearsed backup should keep destructive/prod restore proofs missing: got %#v want %#v plan=%#v", afterPlan.MissingDestructiveRestoreProofs, wantMissingAfterRehearsal, afterPlan)
	}

	otherPlan := requestRestorePlanForTest(t, srv, token, unrehearsedBackup.ID)
	if otherPlan.LatestRehearsalStatus != "not_rehearsed" || otherPlan.LatestRehearsalJobID != "" || otherPlan.LatestRehearsalCompletedAt != "" {
		t.Fatalf("unrehearsed backup should not inherit another backup's restore proof: %#v", otherPlan)
	}
	if len(otherPlan.SatisfiedDestructiveRestoreProofs) != 0 || !reflect.DeepEqual(otherPlan.MissingDestructiveRestoreProofs, otherPlan.RequiredDestructiveRestoreProofs) {
		t.Fatalf("unrehearsed backup should keep every destructive restore proof missing: %#v", otherPlan)
	}
}

func TestRestoreCreateRejectsBlockedRecoveryMetadataPlanBeforeRehearsal(t *testing.T) {
	srv, token, st := newBackupTestServerWithStoreConfig(t, ServerConfig{EnableRestore: true, RestoreRequireConfirmation: true})
	actor, err := st.GetUserByUsername(context.Background(), "backup-admin")
	if err != nil {
		t.Fatalf("GetUserByUsername: %v", err)
	}
	job, err := st.CreateBackupJob(context.Background(), store.BackupJobCreate{
		BackupNumber:     "BKP-LEGACY-MISSING-METADATA",
		Kind:             models.BackupKindFull,
		Status:           models.BackupStatusSucceeded,
		RequestedBy:      actor.ID,
		StoragePath:      filepath.Join(t.TempDir(), "missing-legacy-backup.tar.gz"),
		ChecksumSHA256:   strings.Repeat("0", 64),
		EncryptionStatus: "not_encrypted",
		Manifest: models.BackupManifest{
			ManifestVersion:  backupops.ManifestVersion,
			Product:          "HexDNS Airgap",
			ProductVersion:   "test",
			BackupNumber:     "BKP-LEGACY-MISSING-METADATA",
			Kind:             models.BackupKindFull,
			CreatedAt:        time.Now().UTC().Format(time.RFC3339Nano),
			EncryptionStatus: "not_encrypted",
			Artifacts: []models.BackupArtifact{{
				Name:           "manager/zones.json",
				Path:           "manager/zones.json",
				Kind:           "manager-state",
				SizeBytes:      2,
				ChecksumSHA256: strings.Repeat("1", 64),
			}},
			Sections: []string{"manager-state"},
		},
		StartedAt:   time.Now().UTC().Format(time.RFC3339Nano),
		CompletedAt: time.Now().UTC().Format(time.RFC3339Nano),
		ExpiresAt:   time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339Nano),
	}, audit.Event{Action: "backup.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateBackupJob legacy backup: %v", err)
	}
	auditsBefore := len(st.AuditEvents())

	restore := httptest.NewRequest(http.MethodPost, "/api/v1/restores", bytes.NewBufferString(`{"backupId":"`+job.ID+`","confirmation":"RESTORE"}`))
	restore.Header.Set("Idempotency-Key", "test-restore-blocked-metadata-plan")
	authorize(restore, token)
	restoreRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(restoreRec, restore)

	if restoreRec.Code != http.StatusConflict || responseErrorCode(t, restoreRec) != "RESTORE_PLAN_BLOCKED" {
		t.Fatalf("legacy metadata restore should be blocked before rehearsal, got %d/%s body=%s", restoreRec.Code, responseErrorCode(t, restoreRec), restoreRec.Body.String())
	}
	restores := listRestoreJobsForTest(t, st)
	if len(restores) != 0 {
		t.Fatalf("blocked metadata plan created restore jobs: %#v", restores)
	}
	if !hasAuditEventWithCode(st.AuditEvents()[auditsBefore:], "restore.denied", "denied", "RESTORE_PLAN_BLOCKED") {
		t.Fatalf("expected restore.denied with RESTORE_PLAN_BLOCKED, got %#v", st.AuditEvents())
	}
	if strings.Contains(restoreRec.Body.String(), job.StoragePath) || strings.Contains(restoreRec.Body.String(), job.ChecksumSHA256) {
		t.Fatalf("blocked restore response leaked archive details: %s", restoreRec.Body.String())
	}
}

func TestRestoreCreateRejectsUnsupportedManifestVersionBeforeRehearsal(t *testing.T) {
	srv, token, st := newBackupTestServerWithStoreConfig(t, ServerConfig{EnableRestore: true, RestoreRequireConfirmation: true})
	actor, err := st.GetUserByUsername(context.Background(), "backup-admin")
	if err != nil {
		t.Fatalf("GetUserByUsername: %v", err)
	}
	job, err := st.CreateBackupJob(context.Background(), store.BackupJobCreate{
		BackupNumber:     "BKP-UNSUPPORTED-MANIFEST",
		Kind:             models.BackupKindFull,
		Status:           models.BackupStatusSucceeded,
		RequestedBy:      actor.ID,
		StoragePath:      filepath.Join(t.TempDir(), "unsupported-manifest.tar.gz"),
		ChecksumSHA256:   strings.Repeat("0", 64),
		EncryptionStatus: "not_encrypted",
		Manifest: models.BackupManifest{
			ManifestVersion:  "hexdns.backup/v0",
			Product:          "HexDNS Airgap",
			ProductVersion:   "test",
			BackupNumber:     "BKP-UNSUPPORTED-MANIFEST",
			Kind:             models.BackupKindFull,
			CreatedAt:        time.Now().UTC().Format(time.RFC3339Nano),
			EncryptionStatus: "not_encrypted",
			Artifacts: []models.BackupArtifact{
				{Path: "manager/zone-desired-states.json"},
				{Path: "manager/node-desired-states.json"},
				{Path: "manager/audit-events.json"},
				{Path: "manager/tsig-keys.json"},
				{Path: "manager/dnssec-status.json"},
				{Path: "manager/dnssec-keys.json"},
				{Path: "manager/dnssec-trust-anchors.json"},
				{Path: "metadata/signing-key-metadata.json"},
				{Path: "metadata/agent-journal-backup-policy.json"},
				{Path: "metadata/post-restore-reconciliation-policy.json"},
			},
			Sections: backupRecoverySectionsForAPITest(),
		},
		StartedAt:   time.Now().UTC().Format(time.RFC3339Nano),
		CompletedAt: time.Now().UTC().Format(time.RFC3339Nano),
		ExpiresAt:   time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339Nano),
	}, audit.Event{Action: "backup.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateBackupJob unsupported manifest backup: %v", err)
	}
	auditsBefore := len(st.AuditEvents())

	plan := httptest.NewRequest(http.MethodPost, "/api/v1/restores/plan", bytes.NewBufferString(`{"backupId":"`+job.ID+`"}`))
	authorize(plan, token)
	planRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(planRec, plan)
	if planRec.Code != http.StatusOK {
		t.Fatalf("unsupported manifest restore plan failed: %d body=%s", planRec.Code, planRec.Body.String())
	}
	var planEnvelope struct {
		Data models.RestorePlan `json:"data"`
	}
	if err := json.Unmarshal(planRec.Body.Bytes(), &planEnvelope); err != nil {
		t.Fatalf("decode unsupported manifest restore plan: %v", err)
	}
	if restorePlanStepStatus(planEnvelope.Data, "verify-manifest") != "blocked" {
		t.Fatalf("unsupported manifest plan should block verify-manifest, got %#v", planEnvelope.Data.Steps)
	}

	restore := httptest.NewRequest(http.MethodPost, "/api/v1/restores", bytes.NewBufferString(`{"backupId":"`+job.ID+`","confirmation":"RESTORE"}`))
	restore.Header.Set("Idempotency-Key", "test-restore-unsupported-manifest")
	authorize(restore, token)
	restoreRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(restoreRec, restore)
	if restoreRec.Code != http.StatusConflict || responseErrorCode(t, restoreRec) != "RESTORE_PLAN_BLOCKED" {
		t.Fatalf("unsupported manifest restore should be blocked before rehearsal, got %d/%s body=%s", restoreRec.Code, responseErrorCode(t, restoreRec), restoreRec.Body.String())
	}
	if restores := listRestoreJobsForTest(t, st); len(restores) != 0 {
		t.Fatalf("unsupported manifest restore created restore jobs: %#v", restores)
	}
	if !hasAuditEventWithCode(st.AuditEvents()[auditsBefore:], "restore.denied", "denied", "RESTORE_PLAN_BLOCKED") {
		t.Fatalf("expected restore.denied with RESTORE_PLAN_BLOCKED, got %#v", st.AuditEvents())
	}
}

func TestRestoreCreateRejectsInvalidManifestArtifactMetadataBeforeRehearsal(t *testing.T) {
	srv, token, st := newBackupTestServerWithStoreConfig(t, ServerConfig{EnableRestore: true, RestoreRequireConfirmation: true})
	actor, err := st.GetUserByUsername(context.Background(), "backup-admin")
	if err != nil {
		t.Fatalf("GetUserByUsername: %v", err)
	}
	job, err := st.CreateBackupJob(context.Background(), store.BackupJobCreate{
		BackupNumber:     "BKP-DUPLICATE-ARTIFACT",
		Kind:             models.BackupKindFull,
		Status:           models.BackupStatusSucceeded,
		RequestedBy:      actor.ID,
		StoragePath:      filepath.Join(t.TempDir(), "duplicate-artifact.tar.gz"),
		ChecksumSHA256:   strings.Repeat("0", 64),
		EncryptionStatus: "not_encrypted",
		Manifest: models.BackupManifest{
			ManifestVersion:  backupops.ManifestVersion,
			Product:          "HexDNS Airgap",
			ProductVersion:   "test",
			BackupNumber:     "BKP-DUPLICATE-ARTIFACT",
			Kind:             models.BackupKindFull,
			CreatedAt:        time.Now().UTC().Format(time.RFC3339Nano),
			EncryptionStatus: "not_encrypted",
			Artifacts: []models.BackupArtifact{
				{Path: "manager/zone-desired-states.json", ChecksumSHA256: strings.Repeat("1", 64)},
				{Path: "manager/zone-desired-states.json", ChecksumSHA256: strings.Repeat("2", 64)},
				{Path: "manager/node-desired-states.json", ChecksumSHA256: strings.Repeat("3", 64)},
				{Path: "manager/audit-events.json", ChecksumSHA256: strings.Repeat("4", 64)},
				{Path: "manager/tsig-keys.json", ChecksumSHA256: strings.Repeat("5", 64)},
				{Path: "manager/dnssec-status.json", ChecksumSHA256: strings.Repeat("6", 64)},
				{Path: "manager/dnssec-keys.json", ChecksumSHA256: strings.Repeat("7", 64)},
				{Path: "manager/dnssec-trust-anchors.json", ChecksumSHA256: strings.Repeat("8", 64)},
				{Path: "metadata/signing-key-metadata.json", ChecksumSHA256: strings.Repeat("9", 64)},
				{Path: "metadata/agent-journal-backup-policy.json", ChecksumSHA256: strings.Repeat("a", 64)},
				{Path: "metadata/post-restore-reconciliation-policy.json", ChecksumSHA256: strings.Repeat("b", 64)},
			},
			Sections: backupRecoverySectionsForAPITest(),
		},
		StartedAt:   time.Now().UTC().Format(time.RFC3339Nano),
		CompletedAt: time.Now().UTC().Format(time.RFC3339Nano),
		ExpiresAt:   time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339Nano),
	}, audit.Event{Action: "backup.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateBackupJob invalid artifact metadata backup: %v", err)
	}
	auditsBefore := len(st.AuditEvents())

	plan := httptest.NewRequest(http.MethodPost, "/api/v1/restores/plan", bytes.NewBufferString(`{"backupId":"`+job.ID+`"}`))
	authorize(plan, token)
	planRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(planRec, plan)
	if planRec.Code != http.StatusOK {
		t.Fatalf("invalid artifact metadata restore plan failed: %d body=%s", planRec.Code, planRec.Body.String())
	}
	var planEnvelope struct {
		Data models.RestorePlan `json:"data"`
	}
	if err := json.Unmarshal(planRec.Body.Bytes(), &planEnvelope); err != nil {
		t.Fatalf("decode invalid artifact metadata restore plan: %v", err)
	}
	if restorePlanStepStatus(planEnvelope.Data, "verify-manifest") != "blocked" {
		t.Fatalf("invalid artifact metadata plan should block verify-manifest, got %#v", planEnvelope.Data.Steps)
	}

	restore := httptest.NewRequest(http.MethodPost, "/api/v1/restores", bytes.NewBufferString(`{"backupId":"`+job.ID+`","confirmation":"RESTORE"}`))
	restore.Header.Set("Idempotency-Key", "test-restore-invalid-artifact-metadata")
	authorize(restore, token)
	restoreRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(restoreRec, restore)
	if restoreRec.Code != http.StatusConflict || responseErrorCode(t, restoreRec) != "RESTORE_PLAN_BLOCKED" {
		t.Fatalf("invalid artifact metadata restore should be blocked before rehearsal, got %d/%s body=%s", restoreRec.Code, responseErrorCode(t, restoreRec), restoreRec.Body.String())
	}
	if restores := listRestoreJobsForTest(t, st); len(restores) != 0 {
		t.Fatalf("invalid artifact metadata restore created restore jobs: %#v", restores)
	}
	if !hasAuditEventWithCode(st.AuditEvents()[auditsBefore:], "restore.denied", "denied", "RESTORE_PLAN_BLOCKED") {
		t.Fatalf("expected restore.denied with RESTORE_PLAN_BLOCKED, got %#v", st.AuditEvents())
	}
}

func TestRestoreCreateRejectsMalformedManifestArtifactChecksumBeforeRehearsal(t *testing.T) {
	for _, tc := range []struct {
		name     string
		checksum string
	}{
		{name: "non_hex", checksum: strings.Repeat("z", 64)},
		{name: "padded", checksum: " " + strings.Repeat("9", 64)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, token, st := newBackupTestServerWithStoreConfig(t, ServerConfig{EnableRestore: true, RestoreRequireConfirmation: true})
			actor, err := st.GetUserByUsername(context.Background(), "backup-admin")
			if err != nil {
				t.Fatalf("GetUserByUsername: %v", err)
			}
			artifacts := []models.BackupArtifact{
				{Path: "manager/zone-desired-states.json", ChecksumSHA256: strings.Repeat("1", 64)},
				{Path: "manager/node-desired-states.json", ChecksumSHA256: strings.Repeat("2", 64)},
				{Path: "manager/audit-events.json", ChecksumSHA256: strings.Repeat("3", 64)},
				{Path: "manager/tsig-keys.json", ChecksumSHA256: strings.Repeat("4", 64)},
				{Path: "manager/dnssec-status.json", ChecksumSHA256: strings.Repeat("5", 64)},
				{Path: "manager/dnssec-keys.json", ChecksumSHA256: strings.Repeat("6", 64)},
				{Path: "manager/dnssec-trust-anchors.json", ChecksumSHA256: strings.Repeat("7", 64)},
				{Path: "metadata/signing-key-metadata.json", ChecksumSHA256: strings.Repeat("8", 64)},
				{Path: "metadata/agent-journal-backup-policy.json", ChecksumSHA256: tc.checksum},
				{Path: "metadata/post-restore-reconciliation-policy.json", ChecksumSHA256: strings.Repeat("9", 64)},
			}
			job, err := st.CreateBackupJob(context.Background(), store.BackupJobCreate{
				BackupNumber:     "BKP-MALFORMED-ARTIFACT-CHECKSUM-" + strings.ToUpper(tc.name),
				Kind:             models.BackupKindFull,
				Status:           models.BackupStatusSucceeded,
				RequestedBy:      actor.ID,
				StoragePath:      filepath.Join(t.TempDir(), "malformed-artifact-checksum.tar.gz"),
				ChecksumSHA256:   strings.Repeat("0", 64),
				EncryptionStatus: "not_encrypted",
				Manifest: models.BackupManifest{
					ManifestVersion:  backupops.ManifestVersion,
					Product:          "HexDNS Airgap",
					ProductVersion:   "test",
					BackupNumber:     "BKP-MALFORMED-ARTIFACT-CHECKSUM-" + strings.ToUpper(tc.name),
					Kind:             models.BackupKindFull,
					CreatedAt:        time.Now().UTC().Format(time.RFC3339Nano),
					EncryptionStatus: "not_encrypted",
					Artifacts:        artifacts,
					Sections:         backupRecoverySectionsForAPITest(),
				},
				StartedAt:   time.Now().UTC().Format(time.RFC3339Nano),
				CompletedAt: time.Now().UTC().Format(time.RFC3339Nano),
				ExpiresAt:   time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339Nano),
			}, audit.Event{Action: "backup.created", Result: "success"})
			if err != nil {
				t.Fatalf("CreateBackupJob malformed artifact checksum backup: %v", err)
			}

			restore := httptest.NewRequest(http.MethodPost, "/api/v1/restores", bytes.NewBufferString(`{"backupId":"`+job.ID+`","confirmation":"RESTORE"}`))
			restore.Header.Set("Idempotency-Key", "test-restore-malformed-artifact-checksum-"+tc.name)
			authorize(restore, token)
			restoreRec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(restoreRec, restore)
			if restoreRec.Code != http.StatusConflict || responseErrorCode(t, restoreRec) != "RESTORE_PLAN_BLOCKED" {
				t.Fatalf("malformed artifact checksum restore should be blocked before rehearsal, got %d/%s body=%s", restoreRec.Code, responseErrorCode(t, restoreRec), restoreRec.Body.String())
			}
			if restores := listRestoreJobsForTest(t, st); len(restores) != 0 {
				t.Fatalf("malformed artifact checksum restore created restore jobs: %#v", restores)
			}
		})
	}
}

func TestRestoreCreateRejectsMalformedManifestArchiveChecksumBeforeRehearsal(t *testing.T) {
	srv, token, st := newBackupTestServerWithStoreConfig(t, ServerConfig{EnableRestore: true, RestoreRequireConfirmation: true})
	actor, err := st.GetUserByUsername(context.Background(), "backup-admin")
	if err != nil {
		t.Fatalf("GetUserByUsername: %v", err)
	}
	artifacts := []models.BackupArtifact{
		{Path: "manager/zone-desired-states.json", ChecksumSHA256: strings.Repeat("1", 64)},
		{Path: "manager/node-desired-states.json", ChecksumSHA256: strings.Repeat("2", 64)},
		{Path: "manager/audit-events.json", ChecksumSHA256: strings.Repeat("3", 64)},
		{Path: "manager/tsig-keys.json", ChecksumSHA256: strings.Repeat("4", 64)},
		{Path: "manager/dnssec-status.json", ChecksumSHA256: strings.Repeat("5", 64)},
		{Path: "manager/dnssec-keys.json", ChecksumSHA256: strings.Repeat("6", 64)},
		{Path: "manager/dnssec-trust-anchors.json", ChecksumSHA256: strings.Repeat("7", 64)},
		{Path: "metadata/signing-key-metadata.json", ChecksumSHA256: strings.Repeat("8", 64)},
		{Path: "metadata/agent-journal-backup-policy.json", ChecksumSHA256: strings.Repeat("9", 64)},
		{Path: "metadata/post-restore-reconciliation-policy.json", ChecksumSHA256: strings.Repeat("a", 64)},
	}
	job, err := st.CreateBackupJob(context.Background(), store.BackupJobCreate{
		BackupNumber:     "BKP-MALFORMED-ARCHIVE-CHECKSUM",
		Kind:             models.BackupKindFull,
		Status:           models.BackupStatusSucceeded,
		RequestedBy:      actor.ID,
		StoragePath:      filepath.Join(t.TempDir(), "malformed-archive-checksum.tar.gz"),
		ChecksumSHA256:   strings.Repeat("0", 64),
		EncryptionStatus: "not_encrypted",
		Manifest: models.BackupManifest{
			ManifestVersion:       backupops.ManifestVersion,
			Product:               "HexDNS Airgap",
			ProductVersion:        "test",
			BackupNumber:          "BKP-MALFORMED-ARCHIVE-CHECKSUM",
			Kind:                  models.BackupKindFull,
			CreatedAt:             time.Now().UTC().Format(time.RFC3339Nano),
			EncryptionStatus:      "not_encrypted",
			ArchiveChecksumSHA256: strings.Repeat("z", 64),
			Artifacts:             artifacts,
			Sections:              backupRecoverySectionsForAPITest(),
		},
		StartedAt:   time.Now().UTC().Format(time.RFC3339Nano),
		CompletedAt: time.Now().UTC().Format(time.RFC3339Nano),
		ExpiresAt:   time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339Nano),
	}, audit.Event{Action: "backup.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateBackupJob malformed archive checksum backup: %v", err)
	}

	plan := httptest.NewRequest(http.MethodPost, "/api/v1/restores/plan", bytes.NewBufferString(`{"backupId":"`+job.ID+`"}`))
	authorize(plan, token)
	planRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(planRec, plan)
	if planRec.Code != http.StatusOK {
		t.Fatalf("malformed archive checksum restore plan failed: %d body=%s", planRec.Code, planRec.Body.String())
	}
	var planEnvelope struct {
		Data models.RestorePlan `json:"data"`
	}
	if err := json.Unmarshal(planRec.Body.Bytes(), &planEnvelope); err != nil {
		t.Fatalf("decode malformed archive checksum restore plan: %v", err)
	}
	if restorePlanStepStatus(planEnvelope.Data, "verify-manifest") != "blocked" {
		t.Fatalf("malformed archive checksum plan should block verify-manifest, got %#v", planEnvelope.Data.Steps)
	}

	restore := httptest.NewRequest(http.MethodPost, "/api/v1/restores", bytes.NewBufferString(`{"backupId":"`+job.ID+`","confirmation":"RESTORE"}`))
	restore.Header.Set("Idempotency-Key", "test-restore-malformed-archive-checksum")
	authorize(restore, token)
	restoreRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(restoreRec, restore)
	if restoreRec.Code != http.StatusConflict || responseErrorCode(t, restoreRec) != "RESTORE_PLAN_BLOCKED" {
		t.Fatalf("malformed archive checksum restore should be blocked before rehearsal, got %d/%s body=%s", restoreRec.Code, responseErrorCode(t, restoreRec), restoreRec.Body.String())
	}
	if restores := listRestoreJobsForTest(t, st); len(restores) != 0 {
		t.Fatalf("malformed archive checksum restore created restore jobs: %#v", restores)
	}
}

func TestRestoreCreateRejectsInvalidBackupJobChecksumBeforeRehearsal(t *testing.T) {
	for _, tc := range []struct {
		name     string
		checksum string
	}{
		{name: "missing", checksum: ""},
		{name: "non_hex", checksum: strings.Repeat("z", 64)},
		{name: "padded", checksum: " " + strings.Repeat("0", 64)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, token, st := newBackupTestServerWithStoreConfig(t, ServerConfig{EnableRestore: true, RestoreRequireConfirmation: true})
			actor, err := st.GetUserByUsername(context.Background(), "backup-admin")
			if err != nil {
				t.Fatalf("GetUserByUsername: %v", err)
			}
			artifacts := []models.BackupArtifact{
				{Path: "manager/zone-desired-states.json", ChecksumSHA256: strings.Repeat("1", 64)},
				{Path: "manager/node-desired-states.json", ChecksumSHA256: strings.Repeat("2", 64)},
				{Path: "manager/audit-events.json", ChecksumSHA256: strings.Repeat("3", 64)},
				{Path: "manager/tsig-keys.json", ChecksumSHA256: strings.Repeat("4", 64)},
				{Path: "manager/dnssec-status.json", ChecksumSHA256: strings.Repeat("5", 64)},
				{Path: "manager/dnssec-keys.json", ChecksumSHA256: strings.Repeat("6", 64)},
				{Path: "manager/dnssec-trust-anchors.json", ChecksumSHA256: strings.Repeat("7", 64)},
				{Path: "metadata/signing-key-metadata.json", ChecksumSHA256: strings.Repeat("8", 64)},
				{Path: "metadata/agent-journal-backup-policy.json", ChecksumSHA256: strings.Repeat("9", 64)},
				{Path: "metadata/post-restore-reconciliation-policy.json", ChecksumSHA256: strings.Repeat("a", 64)},
			}
			job, err := st.CreateBackupJob(context.Background(), store.BackupJobCreate{
				BackupNumber:     "BKP-INVALID-JOB-CHECKSUM-" + strings.ToUpper(tc.name),
				Kind:             models.BackupKindFull,
				Status:           models.BackupStatusSucceeded,
				RequestedBy:      actor.ID,
				StoragePath:      filepath.Join(t.TempDir(), "invalid-job-checksum.tar.gz"),
				ChecksumSHA256:   tc.checksum,
				EncryptionStatus: "not_encrypted",
				Manifest: models.BackupManifest{
					ManifestVersion:       backupops.ManifestVersion,
					Product:               "HexDNS Airgap",
					ProductVersion:        "test",
					BackupNumber:          "BKP-INVALID-JOB-CHECKSUM-" + strings.ToUpper(tc.name),
					Kind:                  models.BackupKindFull,
					CreatedAt:             time.Now().UTC().Format(time.RFC3339Nano),
					EncryptionStatus:      "not_encrypted",
					ArchiveChecksumSHA256: strings.Repeat("0", 64),
					Artifacts:             artifacts,
					Sections:              backupRecoverySectionsForAPITest(),
				},
				StartedAt:   time.Now().UTC().Format(time.RFC3339Nano),
				CompletedAt: time.Now().UTC().Format(time.RFC3339Nano),
				ExpiresAt:   time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339Nano),
			}, audit.Event{Action: "backup.created", Result: "success"})
			if err != nil {
				t.Fatalf("CreateBackupJob invalid job checksum backup: %v", err)
			}
			auditsBefore := len(st.AuditEvents())

			plan := httptest.NewRequest(http.MethodPost, "/api/v1/restores/plan", bytes.NewBufferString(`{"backupId":"`+job.ID+`"}`))
			authorize(plan, token)
			planRec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(planRec, plan)
			if planRec.Code != http.StatusConflict || responseErrorCode(t, planRec) != "BACKUP_NOT_RESTORABLE" {
				t.Fatalf("invalid job checksum restore plan should reject before manifest validation, got %d/%s body=%s", planRec.Code, responseErrorCode(t, planRec), planRec.Body.String())
			}
			for _, marker := range []string{job.StoragePath, tc.checksum, "archiveChecksumSha256", "verify-archive-checksum"} {
				if marker != "" && strings.Contains(planRec.Body.String(), marker) {
					t.Fatalf("invalid job checksum plan response leaked marker %q: %s", marker, planRec.Body.String())
				}
			}
			if len(st.AuditEvents()) != auditsBefore {
				t.Fatalf("non-mutating restore plan appended audit events: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents())
			}

			restore := httptest.NewRequest(http.MethodPost, "/api/v1/restores", bytes.NewBufferString(`{"backupId":"`+job.ID+`","confirmation":"RESTORE"}`))
			restore.Header.Set("Idempotency-Key", "test-restore-invalid-job-checksum-"+tc.name)
			authorize(restore, token)
			restoreRec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(restoreRec, restore)
			if restoreRec.Code != http.StatusConflict || responseErrorCode(t, restoreRec) != "BACKUP_NOT_RESTORABLE" {
				t.Fatalf("invalid job checksum restore should be blocked before rehearsal, got %d/%s body=%s", restoreRec.Code, responseErrorCode(t, restoreRec), restoreRec.Body.String())
			}
			if restores := listRestoreJobsForTest(t, st); len(restores) != 0 {
				t.Fatalf("invalid job checksum restore created restore jobs: %#v", restores)
			}
			if !hasAuditEventWithCode(st.AuditEvents()[auditsBefore:], "restore.denied", "denied", "BACKUP_NOT_RESTORABLE") {
				t.Fatalf("expected restore.denied with BACKUP_NOT_RESTORABLE, got %#v", st.AuditEvents())
			}
			for _, marker := range []string{job.StoragePath, tc.checksum, "archiveChecksumSha256", "verify-archive-checksum"} {
				if marker != "" && strings.Contains(restoreRec.Body.String(), marker) {
					t.Fatalf("invalid job checksum restore response leaked marker %q: %s", marker, restoreRec.Body.String())
				}
			}
		})
	}
}

func TestRestoreCreateFailsBlockedReplaySafetyPreflight(t *testing.T) {
	srv, token, st := newBackupTestServerWithStoreConfig(t, ServerConfig{EnableRestore: true, RestoreRequireConfirmation: true})
	actor, err := st.GetUserByUsername(context.Background(), "backup-admin")
	if err != nil {
		t.Fatalf("GetUserByUsername: %v", err)
	}
	manifest := models.BackupManifest{
		ManifestVersion:  backupops.ManifestVersion,
		Product:          "HexDNS Airgap",
		ProductVersion:   "test",
		BackupNumber:     "BKP-MALFORMED-REPLAY-SAFETY",
		Kind:             models.BackupKindFull,
		CreatedAt:        time.Now().UTC().Format(time.RFC3339Nano),
		EncryptionStatus: "not_encrypted",
		Sections:         backupRecoverySectionsForAPITest(),
	}
	result, err := backupops.WriteArchive(t.TempDir(), "malformed-replay-safety-backup", []backupops.Entry{
		{Name: "manager/zone-desired-states.json", Body: []byte(`{`), Kind: "restore-safety-state"},
		{Name: "manager/node-desired-states.json", Body: []byte(`[]`), Kind: "restore-safety-state"},
		{Name: "manager/audit-events.json", Body: []byte(`[]`), Kind: "audit-state"},
		{Name: "manager/tsig-keys.json", Body: []byte(`[]`), Kind: "tsig-state"},
		{Name: "manager/dnssec-status.json", Body: []byte(`[]`), Kind: "dnssec-state"},
		{Name: "manager/dnssec-keys.json", Body: []byte(`[]`), Kind: "dnssec-state"},
		{Name: "manager/dnssec-trust-anchors.json", Body: []byte(`[]`), Kind: "dnssec-state"},
		{Name: "metadata/signing-key-metadata.json", Body: []byte(`{}`), Kind: "signing-key-metadata"},
		{Name: "metadata/agent-journal-backup-policy.json", Body: []byte(`{}`), Kind: "agent-journal-policy"},
		backupPostRestorePolicyEntryForAPITest(),
	}, manifest)
	if err != nil {
		t.Fatalf("WriteArchive malformed replay-safety backup: %v", err)
	}
	manifest.ArchiveChecksumSHA256 = result.ChecksumSHA256
	manifest.Artifacts = result.Artifacts
	job, err := st.CreateBackupJob(context.Background(), store.BackupJobCreate{
		BackupNumber:     manifest.BackupNumber,
		Kind:             models.BackupKindFull,
		Status:           models.BackupStatusSucceeded,
		RequestedBy:      actor.ID,
		StoragePath:      result.ArchivePath,
		ChecksumSHA256:   result.ChecksumSHA256,
		EncryptionStatus: "not_encrypted",
		Manifest:         manifest,
		StartedAt:        time.Now().UTC().Format(time.RFC3339Nano),
		CompletedAt:      time.Now().UTC().Format(time.RFC3339Nano),
		ExpiresAt:        time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339Nano),
	}, audit.Event{Action: "backup.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateBackupJob malformed replay-safety backup: %v", err)
	}

	restore := httptest.NewRequest(http.MethodPost, "/api/v1/restores", bytes.NewBufferString(`{"backupId":"`+job.ID+`","confirmation":"RESTORE"}`))
	restore.Header.Set("Idempotency-Key", "test-restore-blocked-replay-safety-preflight")
	authorize(restore, token)
	restoreRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(restoreRec, restore)
	if restoreRec.Code != http.StatusAccepted {
		t.Fatalf("unexpected blocked replay-safety restore status: %d body=%s", restoreRec.Code, restoreRec.Body.String())
	}
	var restoreEnvelope struct {
		Data models.RestoreJob `json:"data"`
	}
	if err := json.Unmarshal(restoreRec.Body.Bytes(), &restoreEnvelope); err != nil {
		t.Fatalf("decode blocked replay-safety restore: %v", err)
	}
	restoreJob := restoreEnvelope.Data
	if restoreJob.Status != models.RestoreStatusFailed || restoreJob.Result.Status != "failed" {
		t.Fatalf("blocked replay-safety restore should create failed dry-run job, got %#v", restoreJob)
	}
	preflight := restoreJob.Result.ReplaySafetyPreflight
	if preflight == nil || !preflight.CurrentStateChecked || preflight.Status != "blocked" || preflight.RequiredMetadataPresent {
		t.Fatalf("blocked replay-safety preflight not preserved on restore job: %#v", preflight)
	}
	if !strings.Contains(restoreJob.Result.Message, "replay-safety metadata") || !strings.Contains(restoreJob.Result.Message, "database replacement remains blocked") {
		t.Fatalf("blocked replay-safety result should preserve destructive boundary: %#v", restoreJob.Result)
	}
	if !hasAuditEvent(st.AuditEvents(), "restore.rehearsed", "failure") {
		t.Fatalf("missing failed restore rehearsal audit: %#v", st.AuditEvents())
	}
}

func TestRestoreCreateFailsInvalidRecoveryMetadataPreflight(t *testing.T) {
	dir := t.TempDir()
	signer, err := signing.New(signing.Config{
		Enabled: true, PrivateKeyFile: filepath.Join(dir, "desired-state.key"),
		PublicKeyFile: filepath.Join(dir, "desired-state.pub"), DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create desired-state signer: %v", err)
	}
	st := store.NewSeedStore()
	token := addAuthenticatedUser(t, st, "restore-recovery-admin", []string{rbac.RolePlatformAdmin})
	makeAPISeedZoneManagedForDeliveryFence(t, st, "z2")
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{
		Version:                        "test",
		BackupDir:                      t.TempDir(),
		SupportBundleDir:               t.TempDir(),
		BackupRetentionDays:            30,
		EnableRestore:                  true,
		RestoreRequireConfirmation:     true,
		DesiredStateSigner:             signer,
		DesiredStateExpiryEnforced:     true,
		DesiredStateMaxAge:             5 * time.Minute,
		EnableAgentZoneRecordSets:      true,
		RequireAgentZoneDeliveryFences: true,
	})
	desired := setZoneDeliveryFenceDesiredState(t, srv, token, "node-dc1-auth1", "restore-invalid-recovery-v1", "restore-invalid-recovery-v1", `{
		"configVersion":"restore-invalid-recovery-v1",
		"roles":["auth-primary"],
		"internalZones":["prod.corp.internal."],
		"zoneIds":["z2"],
		"strictAirgap":true
	}`)
	if len(desired.ZoneDeliveryFences) != 1 || desired.Generation <= 0 {
		t.Fatalf("invalid recovery metadata setup did not create fenced desired state: %#v", desired)
	}
	actor, err := st.GetUserByUsername(context.Background(), "restore-recovery-admin")
	if err != nil {
		t.Fatalf("GetUserByUsername: %v", err)
	}
	entries, sections, _, err := srv.backupEntries(httptest.NewRequest(http.MethodPost, "/api/v1/backups", nil), models.BackupKindFull)
	if err != nil {
		t.Fatalf("backupEntries invalid recovery metadata backup: %v", err)
	}
	manifest := models.BackupManifest{
		ManifestVersion:  backupops.ManifestVersion,
		Product:          "HexDNS Airgap",
		ProductVersion:   "test",
		BackupNumber:     "BKP-INVALID-RECOVERY-METADATA",
		Kind:             models.BackupKindFull,
		CreatedAt:        time.Now().UTC().Format(time.RFC3339Nano),
		EncryptionStatus: "not_encrypted",
		Sections:         sections,
	}
	privateKeyMarker := "-----BEGIN PRIVATE" + " KEY-----"
	result, err := backupops.WriteArchive(t.TempDir(), "invalid-recovery-metadata-backup", overrideBackupEntriesForAPITest(entries, []backupops.Entry{
		{Name: "manager/tsig-keys.json", Body: []byte(`[{"id":"tsig-1","name":"bad","secret":"raw-tsig-secret","secretPreview":"raw-preview","secretRedacted":false}]`), Kind: "tsig-state"},
		{Name: "metadata/signing-key-metadata.json", Body: []byte(`{
			"enabled": true,
			"status": "active",
			"activeKeyId": "ed25519-bad",
			"trustedPublicKeyCount": 1,
			"overlapKeyCount": 0,
			"privateKeyFile": "/run/secrets/desired-state.key",
			"trustedPublicKeys": [{"keyId": "ed25519-bad", "publicKey": "` + privateKeyMarker + `"}]
		}`), Kind: "signing-key-metadata"},
	}), manifest)
	if err != nil {
		t.Fatalf("WriteArchive invalid recovery metadata backup: %v", err)
	}
	manifest.ArchiveChecksumSHA256 = result.ChecksumSHA256
	manifest.Artifacts = result.Artifacts
	job, err := st.CreateBackupJob(context.Background(), store.BackupJobCreate{
		BackupNumber:     manifest.BackupNumber,
		Kind:             models.BackupKindFull,
		Status:           models.BackupStatusSucceeded,
		RequestedBy:      actor.ID,
		StoragePath:      result.ArchivePath,
		ChecksumSHA256:   result.ChecksumSHA256,
		EncryptionStatus: "not_encrypted",
		Manifest:         manifest,
		StartedAt:        time.Now().UTC().Format(time.RFC3339Nano),
		CompletedAt:      time.Now().UTC().Format(time.RFC3339Nano),
		ExpiresAt:        time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339Nano),
	}, audit.Event{Action: "backup.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateBackupJob invalid recovery metadata backup: %v", err)
	}
	auditsBeforePlan := len(st.AuditEvents())

	plan := httptest.NewRequest(http.MethodPost, "/api/v1/restores/plan", bytes.NewBufferString(`{"backupId":"`+job.ID+`"}`))
	authorize(plan, token)
	planRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(planRec, plan)
	if planRec.Code != http.StatusOK {
		t.Fatalf("unexpected invalid recovery metadata restore plan status: %d body=%s", planRec.Code, planRec.Body.String())
	}
	var planEnvelope struct {
		Data models.RestorePlan `json:"data"`
	}
	if err := json.Unmarshal(planRec.Body.Bytes(), &planEnvelope); err != nil {
		t.Fatalf("decode invalid recovery metadata restore plan: %v", err)
	}
	if restorePlanStepStatus(planEnvelope.Data, "verify-replay-safety-metadata") != "planned" ||
		restorePlanStepStatus(planEnvelope.Data, "verify-recovery-metadata-artifacts") != "planned" {
		t.Fatalf("restore plan should allow rehearsal to inspect recovery metadata content, got %#v", planEnvelope.Data.Steps)
	}
	if len(st.AuditEvents()) != auditsBeforePlan {
		t.Fatalf("non-mutating restore plan appended audit events: before=%d after=%d events=%#v", auditsBeforePlan, len(st.AuditEvents()), st.AuditEvents())
	}

	restore := httptest.NewRequest(http.MethodPost, "/api/v1/restores", bytes.NewBufferString(`{"backupId":"`+job.ID+`","confirmation":"RESTORE"}`))
	restore.Header.Set("Idempotency-Key", "test-restore-invalid-recovery-metadata-preflight")
	authorize(restore, token)
	restoreRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(restoreRec, restore)
	if restoreRec.Code != http.StatusAccepted {
		t.Fatalf("unexpected invalid recovery metadata restore status: %d body=%s", restoreRec.Code, restoreRec.Body.String())
	}
	if strings.Contains(restoreRec.Body.String(), "raw-tsig-secret") ||
		strings.Contains(restoreRec.Body.String(), "raw-preview") ||
		strings.Contains(restoreRec.Body.String(), privateKeyMarker) {
		t.Fatalf("invalid recovery metadata restore response leaked sensitive material: %s", restoreRec.Body.String())
	}
	var restoreEnvelope struct {
		Data models.RestoreJob `json:"data"`
	}
	if err := json.Unmarshal(restoreRec.Body.Bytes(), &restoreEnvelope); err != nil {
		t.Fatalf("decode invalid recovery metadata restore: %v", err)
	}
	restoreJob := restoreEnvelope.Data
	if restoreJob.Status != models.RestoreStatusFailed || restoreJob.Result.Status != "failed" {
		t.Fatalf("invalid recovery metadata restore should create failed dry-run job, got %#v", restoreJob)
	}
	if restoreJob.Plan.LatestRehearsalStatus != "failed" ||
		restoreJob.Plan.LatestRehearsalJobID != restoreJob.ID ||
		restoreJob.Plan.LatestRehearsalCompletedAt == "" {
		t.Fatalf("failed restore response plan should expose failed rehearsal evidence: %#v", restoreJob.Plan)
	}
	preflight := restoreJob.Result.ReplaySafetyPreflight
	if preflight == nil || !preflight.CurrentStateChecked || preflight.Status != "passed" || !preflight.RequiredMetadataPresent {
		t.Fatalf("invalid recovery metadata restore should pass replay-safety before failing recovery metadata, got %#v", preflight)
	}
	recoveryPreflight := restoreJob.Result.RecoveryMetadataPreflight
	if recoveryPreflight == nil || recoveryPreflight.Status != "blocked" || recoveryPreflight.RequiredMetadataPresent {
		t.Fatalf("invalid recovery metadata restore should expose blocked recovery metadata preflight, got %#v", recoveryPreflight)
	}
	warnings := strings.Join(restoreJob.Result.Warnings, "\n")
	if !strings.Contains(warnings, "restore recovery metadata preflight") ||
		!strings.Contains(warnings, "manager/tsig-keys.json entry 0 contains unredacted secret") ||
		!strings.Contains(warnings, "metadata/signing-key-metadata.json contains local/private signing metadata field privateKeyFile") ||
		!strings.Contains(warnings, "metadata/signing-key-metadata.json contains private signing metadata value at trustedPublicKeys[0].publicKey") {
		t.Fatalf("invalid recovery metadata warnings should identify redaction failure without leaking material, got %#v", restoreJob.Result.Warnings)
	}
	if !strings.Contains(restoreJob.Result.Message, "recovery metadata") || !strings.Contains(restoreJob.Result.Message, "database replacement remains blocked") {
		t.Fatalf("invalid recovery metadata result should preserve destructive boundary: %#v", restoreJob.Result)
	}
	if !hasAuditEvent(st.AuditEvents(), "restore.rehearsed", "failure") {
		t.Fatalf("missing failed restore rehearsal audit: %#v", st.AuditEvents())
	}

	afterPlan := httptest.NewRequest(http.MethodPost, "/api/v1/restores/plan", bytes.NewBufferString(`{"backupId":"`+job.ID+`"}`))
	authorize(afterPlan, token)
	afterPlanRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(afterPlanRec, afterPlan)
	if afterPlanRec.Code != http.StatusOK {
		t.Fatalf("unexpected post-failure restore plan status: %d body=%s", afterPlanRec.Code, afterPlanRec.Body.String())
	}
	var afterPlanEnvelope struct {
		Data models.RestorePlan `json:"data"`
	}
	if err := json.Unmarshal(afterPlanRec.Body.Bytes(), &afterPlanEnvelope); err != nil {
		t.Fatalf("decode post-failure restore plan: %v", err)
	}
	if afterPlanEnvelope.Data.LatestRehearsalStatus != "failed" ||
		afterPlanEnvelope.Data.LatestRehearsalJobID != restoreJob.ID ||
		afterPlanEnvelope.Data.LatestRehearsalCompletedAt == "" {
		t.Fatalf("post-failure restore plan should expose failed rehearsal evidence: %#v", afterPlanEnvelope.Data)
	}

	get := httptest.NewRequest(http.MethodGet, "/api/v1/restores/"+restoreJob.ID, nil)
	authorize(get, token)
	getRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(getRec, get)
	if getRec.Code != http.StatusOK {
		t.Fatalf("unexpected failed restore get status: %d body=%s", getRec.Code, getRec.Body.String())
	}
	var getEnvelope struct {
		Data models.RestoreJob `json:"data"`
	}
	if err := json.Unmarshal(getRec.Body.Bytes(), &getEnvelope); err != nil {
		t.Fatalf("decode failed restore get: %v", err)
	}
	if getEnvelope.Data.Plan.LatestRehearsalStatus != "failed" ||
		getEnvelope.Data.Plan.LatestRehearsalJobID != restoreJob.ID ||
		getEnvelope.Data.Plan.LatestRehearsalCompletedAt == "" {
		t.Fatalf("failed restore get should expose failed rehearsal evidence: %#v", getEnvelope.Data.Plan)
	}
}

func TestRestoreCreateFailsIncompleteReplaySafetyPreflight(t *testing.T) {
	srv, token, st := newBackupTestServerWithStoreConfig(t, ServerConfig{EnableRestore: true, RestoreRequireConfirmation: true})
	actor, err := st.GetUserByUsername(context.Background(), "backup-admin")
	if err != nil {
		t.Fatalf("GetUserByUsername: %v", err)
	}
	manifest := models.BackupManifest{
		ManifestVersion:  backupops.ManifestVersion,
		Product:          "HexDNS Airgap",
		ProductVersion:   "test",
		BackupNumber:     "BKP-INCOMPLETE-REPLAY-SAFETY",
		Kind:             models.BackupKindFull,
		CreatedAt:        time.Now().UTC().Format(time.RFC3339Nano),
		EncryptionStatus: "not_encrypted",
		Sections:         backupRecoverySectionsForAPITest(),
	}
	result, err := backupops.WriteArchive(t.TempDir(), "incomplete-replay-safety-backup", []backupops.Entry{
		backupops.PlainJSONEntry("manager/zone-desired-states.json", []backupops.RestoreSafetyZoneSnapshot{{
			ZoneID:   "zone-1",
			ZoneName: "corp.internal.",
			Managed:  true,
		}}, "restore-safety-state"),
		backupops.PlainJSONEntry("manager/node-desired-states.json", []backupops.RestoreSafetyNodeSnapshot{{
			NodeID:     "node-1",
			Generation: 1,
		}}, "restore-safety-state"),
		{Name: "manager/audit-events.json", Body: []byte(`[]`), Kind: "audit-state"},
		{Name: "manager/tsig-keys.json", Body: []byte(`[]`), Kind: "tsig-state"},
		{Name: "manager/dnssec-status.json", Body: []byte(`[]`), Kind: "dnssec-state"},
		{Name: "manager/dnssec-keys.json", Body: []byte(`[]`), Kind: "dnssec-state"},
		{Name: "manager/dnssec-trust-anchors.json", Body: []byte(`[]`), Kind: "dnssec-state"},
		{Name: "metadata/signing-key-metadata.json", Body: []byte(`{}`), Kind: "signing-key-metadata"},
		{Name: "metadata/agent-journal-backup-policy.json", Body: []byte(`{}`), Kind: "agent-journal-policy"},
		backupPostRestorePolicyEntryForAPITest(),
	}, manifest)
	if err != nil {
		t.Fatalf("WriteArchive incomplete replay-safety backup: %v", err)
	}
	manifest.ArchiveChecksumSHA256 = result.ChecksumSHA256
	manifest.Artifacts = result.Artifacts
	job, err := st.CreateBackupJob(context.Background(), store.BackupJobCreate{
		BackupNumber:     manifest.BackupNumber,
		Kind:             models.BackupKindFull,
		Status:           models.BackupStatusSucceeded,
		RequestedBy:      actor.ID,
		StoragePath:      result.ArchivePath,
		ChecksumSHA256:   result.ChecksumSHA256,
		EncryptionStatus: "not_encrypted",
		Manifest:         manifest,
		StartedAt:        time.Now().UTC().Format(time.RFC3339Nano),
		CompletedAt:      time.Now().UTC().Format(time.RFC3339Nano),
		ExpiresAt:        time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339Nano),
	}, audit.Event{Action: "backup.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateBackupJob incomplete replay-safety backup: %v", err)
	}

	restore := httptest.NewRequest(http.MethodPost, "/api/v1/restores", bytes.NewBufferString(`{"backupId":"`+job.ID+`","confirmation":"RESTORE"}`))
	restore.Header.Set("Idempotency-Key", "test-restore-incomplete-replay-safety-preflight")
	authorize(restore, token)
	restoreRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(restoreRec, restore)
	if restoreRec.Code != http.StatusAccepted {
		t.Fatalf("unexpected incomplete replay-safety restore status: %d body=%s", restoreRec.Code, restoreRec.Body.String())
	}
	var restoreEnvelope struct {
		Data models.RestoreJob `json:"data"`
	}
	if err := json.Unmarshal(restoreRec.Body.Bytes(), &restoreEnvelope); err != nil {
		t.Fatalf("decode incomplete replay-safety restore: %v", err)
	}
	restoreJob := restoreEnvelope.Data
	if restoreJob.Status != models.RestoreStatusFailed || restoreJob.Result.Status != "failed" {
		t.Fatalf("incomplete replay-safety restore should create failed dry-run job, got %#v", restoreJob)
	}
	preflight := restoreJob.Result.ReplaySafetyPreflight
	if preflight == nil || !preflight.CurrentStateChecked || preflight.Status != "blocked" || preflight.RequiredMetadataPresent {
		t.Fatalf("incomplete replay-safety preflight not preserved on restore job: %#v", preflight)
	}
	if !strings.Contains(strings.Join(restoreJob.Result.Warnings, "\n"), "zone delivery fence epoch and token metadata is incomplete") {
		t.Fatalf("incomplete replay-safety warnings should expose missing epoch/token metadata: %#v", restoreJob.Result.Warnings)
	}
	if !strings.Contains(restoreJob.Result.Message, "replay-safety metadata") || !strings.Contains(restoreJob.Result.Message, "database replacement remains blocked") {
		t.Fatalf("incomplete replay-safety result should preserve destructive boundary: %#v", restoreJob.Result)
	}
	if !hasAuditEvent(st.AuditEvents(), "restore.rehearsed", "failure") {
		t.Fatalf("missing failed restore rehearsal audit: %#v", st.AuditEvents())
	}
}

func TestRestorePlanAndCreateRejectNonRestorableBackupStatus(t *testing.T) {
	for _, status := range []models.BackupStatus{
		models.BackupStatusPending,
		models.BackupStatusRunning,
		models.BackupStatusFailed,
		models.BackupStatusExpired,
	} {
		t.Run(string(status), func(t *testing.T) {
			srv, token, st := newBackupTestServerWithStoreConfig(t, ServerConfig{EnableRestore: true, RestoreRequireConfirmation: true})
			actor, err := st.GetUserByUsername(context.Background(), "backup-admin")
			if err != nil {
				t.Fatalf("GetUserByUsername: %v", err)
			}
			job, err := st.CreateBackupJob(context.Background(), store.BackupJobCreate{
				BackupNumber:     "BKP-NON-RESTORABLE-" + strings.ToUpper(string(status)),
				Kind:             models.BackupKindFull,
				Status:           status,
				RequestedBy:      actor.ID,
				StoragePath:      filepath.Join(t.TempDir(), "non-restorable.tar.gz"),
				ChecksumSHA256:   strings.Repeat("2", 64),
				EncryptionStatus: "not_encrypted",
				Manifest: models.BackupManifest{
					ManifestVersion:  backupops.ManifestVersion,
					Product:          "HexDNS Airgap",
					ProductVersion:   "test",
					BackupNumber:     "BKP-NON-RESTORABLE-" + strings.ToUpper(string(status)),
					Kind:             models.BackupKindFull,
					CreatedAt:        time.Now().UTC().Format(time.RFC3339Nano),
					EncryptionStatus: "not_encrypted",
					Artifacts:        []models.BackupArtifact{},
					Sections:         []string{"manager-state"},
				},
				StartedAt:   time.Now().UTC().Format(time.RFC3339Nano),
				CompletedAt: time.Now().UTC().Format(time.RFC3339Nano),
				ExpiresAt:   time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339Nano),
			}, audit.Event{Action: "backup.created", Result: "success"})
			if err != nil {
				t.Fatalf("CreateBackupJob %s backup: %v", status, err)
			}
			auditsBefore := len(st.AuditEvents())

			plan := httptest.NewRequest(http.MethodPost, "/api/v1/restores/plan", bytes.NewBufferString(`{"backupId":"`+job.ID+`"}`))
			authorize(plan, token)
			planRec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(planRec, plan)
			if planRec.Code != http.StatusConflict || responseErrorCode(t, planRec) != "BACKUP_NOT_RESTORABLE" {
				t.Fatalf("restore plan should reject %s backup, got %d/%s body=%s", status, planRec.Code, responseErrorCode(t, planRec), planRec.Body.String())
			}
			if strings.Contains(planRec.Body.String(), job.StoragePath) || strings.Contains(planRec.Body.String(), job.ChecksumSHA256) {
				t.Fatalf("non-restorable plan response leaked archive details: %s", planRec.Body.String())
			}
			if len(st.AuditEvents()) != auditsBefore {
				t.Fatalf("non-mutating restore plan appended audit events: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents())
			}

			restore := httptest.NewRequest(http.MethodPost, "/api/v1/restores", bytes.NewBufferString(`{"backupId":"`+job.ID+`","confirmation":"RESTORE"}`))
			restore.Header.Set("Idempotency-Key", "test-restore-non-restorable-"+string(status))
			authorize(restore, token)
			restoreRec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(restoreRec, restore)
			if restoreRec.Code != http.StatusConflict || responseErrorCode(t, restoreRec) != "BACKUP_NOT_RESTORABLE" {
				t.Fatalf("restore create should reject %s backup, got %d/%s body=%s", status, restoreRec.Code, responseErrorCode(t, restoreRec), restoreRec.Body.String())
			}
			if restores := listRestoreJobsForTest(t, st); len(restores) != 0 {
				t.Fatalf("non-restorable backup created restore jobs: %#v", restores)
			}
			if !hasAuditEventWithCode(st.AuditEvents()[auditsBefore:], "restore.denied", "denied", "BACKUP_NOT_RESTORABLE") {
				t.Fatalf("expected restore.denied with BACKUP_NOT_RESTORABLE, got %#v", st.AuditEvents())
			}
			if strings.Contains(restoreRec.Body.String(), job.StoragePath) || strings.Contains(restoreRec.Body.String(), job.ChecksumSHA256) {
				t.Fatalf("non-restorable restore response leaked archive details: %s", restoreRec.Body.String())
			}
		})
	}
}

func TestRestorePlanAndCreateRejectExpiredSucceededBackup(t *testing.T) {
	srv, token, st := newBackupTestServerWithStoreConfig(t, ServerConfig{EnableRestore: true, RestoreRequireConfirmation: true})
	source := createBackupJobForTest(t, srv, token, "test-restore-expired-succeeded-source")
	expired, err := st.CreateBackupJob(context.Background(), store.BackupJobCreate{
		BackupNumber:     "BKP-EXPIRED-SUCCEEDED-RESTORE-GUARD",
		Kind:             models.BackupKindFull,
		Status:           models.BackupStatusSucceeded,
		RequestedBy:      source.RequestedBy,
		StoragePath:      source.StoragePath,
		ManifestPath:     source.ManifestPath,
		SizeBytes:        source.SizeBytes,
		ChecksumSHA256:   source.ChecksumSHA256,
		EncryptionStatus: source.EncryptionStatus,
		Manifest:         *source.Manifest,
		Artifacts:        source.Manifest.Artifacts,
		StartedAt:        source.StartedAt,
		CompletedAt:      source.CompletedAt,
		ExpiresAt:        time.Now().UTC().Add(-time.Hour).Format(time.RFC3339Nano),
	}, audit.Event{Action: "backup.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateBackupJob expired succeeded restore guard: %v", err)
	}
	auditsBefore := len(st.AuditEvents())

	plan := httptest.NewRequest(http.MethodPost, "/api/v1/restores/plan", bytes.NewBufferString(`{"backupId":"`+expired.ID+`"}`))
	authorize(plan, token)
	planRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(planRec, plan)
	if planRec.Code != http.StatusConflict || responseErrorCode(t, planRec) != "BACKUP_NOT_RESTORABLE" {
		t.Fatalf("restore plan should reject expired succeeded backup, got %d/%s body=%s", planRec.Code, responseErrorCode(t, planRec), planRec.Body.String())
	}
	if strings.Contains(planRec.Body.String(), expired.StoragePath) || strings.Contains(planRec.Body.String(), expired.ChecksumSHA256) {
		t.Fatalf("expired restore plan response leaked archive details: %s", planRec.Body.String())
	}
	if len(st.AuditEvents()) != auditsBefore {
		t.Fatalf("expired restore plan appended audit events: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents())
	}

	restore := httptest.NewRequest(http.MethodPost, "/api/v1/restores", bytes.NewBufferString(`{"backupId":"`+expired.ID+`","confirmation":"RESTORE"}`))
	restore.Header.Set("Idempotency-Key", "test-restore-expired-succeeded")
	authorize(restore, token)
	restoreRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(restoreRec, restore)
	if restoreRec.Code != http.StatusConflict || responseErrorCode(t, restoreRec) != "BACKUP_NOT_RESTORABLE" {
		t.Fatalf("restore create should reject expired succeeded backup, got %d/%s body=%s", restoreRec.Code, responseErrorCode(t, restoreRec), restoreRec.Body.String())
	}
	if restores := listRestoreJobsForTest(t, st); len(restores) != 0 {
		t.Fatalf("expired succeeded backup created restore jobs: %#v", restores)
	}
	if !hasAuditEventWithCode(st.AuditEvents()[auditsBefore:], "restore.denied", "denied", "BACKUP_NOT_RESTORABLE") {
		t.Fatalf("expected restore.denied with BACKUP_NOT_RESTORABLE, got %#v", st.AuditEvents()[auditsBefore:])
	}
	if strings.Contains(restoreRec.Body.String(), expired.StoragePath) || strings.Contains(restoreRec.Body.String(), expired.ChecksumSHA256) {
		t.Fatalf("expired restore response leaked archive details: %s", restoreRec.Body.String())
	}
}

func TestRestorePlanAndCreateRejectMissingArchiveMaterial(t *testing.T) {
	srv, token, st := newBackupTestServerWithStoreConfig(t, ServerConfig{EnableRestore: true, RestoreRequireConfirmation: true})
	source := createBackupJobForTest(t, srv, token, "test-restore-missing-archive-source")
	job, err := st.CreateBackupJob(context.Background(), store.BackupJobCreate{
		BackupNumber:     "BKP-MISSING-ARCHIVE-RESTORE-GUARD",
		Kind:             models.BackupKindFull,
		Status:           models.BackupStatusSucceeded,
		RequestedBy:      source.RequestedBy,
		StoragePath:      "/sensitive/missing-archive-restore.tar.gz",
		ManifestPath:     source.ManifestPath,
		SizeBytes:        source.SizeBytes,
		ChecksumSHA256:   "not-a-sha256",
		EncryptionStatus: source.EncryptionStatus,
		Manifest:         *source.Manifest,
		Artifacts:        source.Manifest.Artifacts,
		StartedAt:        source.StartedAt,
		CompletedAt:      source.CompletedAt,
		ExpiresAt:        time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano),
	}, audit.Event{Action: "backup.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateBackupJob missing archive restore guard: %v", err)
	}
	auditsBefore := len(st.AuditEvents())

	plan := httptest.NewRequest(http.MethodPost, "/api/v1/restores/plan", bytes.NewBufferString(`{"backupId":"`+job.ID+`"}`))
	authorize(plan, token)
	planRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(planRec, plan)
	if planRec.Code != http.StatusConflict || responseErrorCode(t, planRec) != "BACKUP_NOT_RESTORABLE" {
		t.Fatalf("restore plan should reject missing archive material, got %d/%s body=%s", planRec.Code, responseErrorCode(t, planRec), planRec.Body.String())
	}
	for _, marker := range []string{job.StoragePath, job.ManifestPath, job.ChecksumSHA256, "archiveChecksumSha256", "missing-archive-restore"} {
		if marker != "" && strings.Contains(planRec.Body.String(), marker) {
			t.Fatalf("missing archive restore plan response leaked marker %q: %s", marker, planRec.Body.String())
		}
	}
	if len(st.AuditEvents()) != auditsBefore {
		t.Fatalf("missing archive restore plan appended audit events: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents())
	}

	restore := httptest.NewRequest(http.MethodPost, "/api/v1/restores", bytes.NewBufferString(`{"backupId":"`+job.ID+`","confirmation":"RESTORE"}`))
	restore.Header.Set("Idempotency-Key", "test-restore-missing-archive")
	authorize(restore, token)
	restoreRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(restoreRec, restore)
	if restoreRec.Code != http.StatusConflict || responseErrorCode(t, restoreRec) != "BACKUP_NOT_RESTORABLE" {
		t.Fatalf("restore create should reject missing archive material, got %d/%s body=%s", restoreRec.Code, responseErrorCode(t, restoreRec), restoreRec.Body.String())
	}
	if restores := listRestoreJobsForTest(t, st); len(restores) != 0 {
		t.Fatalf("missing archive material created restore jobs: %#v", restores)
	}
	if !hasAuditEventWithCode(st.AuditEvents()[auditsBefore:], "restore.denied", "denied", "BACKUP_NOT_RESTORABLE") {
		t.Fatalf("expected restore.denied with BACKUP_NOT_RESTORABLE, got %#v", st.AuditEvents()[auditsBefore:])
	}
	for _, marker := range []string{job.StoragePath, job.ManifestPath, job.ChecksumSHA256, "archiveChecksumSha256", "missing-archive-restore"} {
		if marker != "" && strings.Contains(restoreRec.Body.String(), marker) {
			t.Fatalf("missing archive restore response leaked marker %q: %s", marker, restoreRec.Body.String())
		}
	}
}

func TestRestorePlanAndCreateRejectMissingManifestMaterial(t *testing.T) {
	srv, token, st := newBackupTestServerWithStoreConfig(t, ServerConfig{EnableRestore: true, RestoreRequireConfirmation: true})
	source := createBackupJobForTest(t, srv, token, "test-restore-missing-manifest-source")
	job, err := st.CreateBackupJob(context.Background(), store.BackupJobCreate{
		BackupNumber:     "BKP-MISSING-MANIFEST-RESTORE-GUARD",
		Kind:             models.BackupKindFull,
		Status:           models.BackupStatusSucceeded,
		RequestedBy:      source.RequestedBy,
		StoragePath:      source.StoragePath,
		ManifestPath:     "/sensitive/missing-manifest-restore.json",
		SizeBytes:        source.SizeBytes,
		ChecksumSHA256:   source.ChecksumSHA256,
		EncryptionStatus: source.EncryptionStatus,
		Manifest:         models.BackupManifest{},
		Artifacts:        source.Manifest.Artifacts,
		StartedAt:        source.StartedAt,
		CompletedAt:      source.CompletedAt,
		ExpiresAt:        time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano),
	}, audit.Event{Action: "backup.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateBackupJob missing manifest restore guard: %v", err)
	}
	auditsBefore := len(st.AuditEvents())

	plan := httptest.NewRequest(http.MethodPost, "/api/v1/restores/plan", bytes.NewBufferString(`{"backupId":"`+job.ID+`"}`))
	authorize(plan, token)
	planRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(planRec, plan)
	if planRec.Code != http.StatusConflict || responseErrorCode(t, planRec) != "BACKUP_NOT_RESTORABLE" {
		t.Fatalf("restore plan should reject missing manifest material, got %d/%s body=%s", planRec.Code, responseErrorCode(t, planRec), planRec.Body.String())
	}
	for _, marker := range []string{job.StoragePath, job.ManifestPath, job.ChecksumSHA256, "manifestVersion", "BACKUP_MANIFEST_MISSING"} {
		if marker != "" && strings.Contains(planRec.Body.String(), marker) {
			t.Fatalf("missing manifest restore plan response leaked marker %q: %s", marker, planRec.Body.String())
		}
	}
	if len(st.AuditEvents()) != auditsBefore {
		t.Fatalf("missing manifest restore plan appended audit events: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents())
	}

	restore := httptest.NewRequest(http.MethodPost, "/api/v1/restores", bytes.NewBufferString(`{"backupId":"`+job.ID+`","confirmation":"RESTORE"}`))
	restore.Header.Set("Idempotency-Key", "test-restore-missing-manifest")
	authorize(restore, token)
	restoreRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(restoreRec, restore)
	if restoreRec.Code != http.StatusConflict || responseErrorCode(t, restoreRec) != "BACKUP_NOT_RESTORABLE" {
		t.Fatalf("restore create should reject missing manifest material, got %d/%s body=%s", restoreRec.Code, responseErrorCode(t, restoreRec), restoreRec.Body.String())
	}
	if restores := listRestoreJobsForTest(t, st); len(restores) != 0 {
		t.Fatalf("missing manifest material created restore jobs: %#v", restores)
	}
	if !hasAuditEventWithCode(st.AuditEvents()[auditsBefore:], "restore.denied", "denied", "BACKUP_NOT_RESTORABLE") {
		t.Fatalf("expected restore.denied with BACKUP_NOT_RESTORABLE, got %#v", st.AuditEvents()[auditsBefore:])
	}
	for _, marker := range []string{job.StoragePath, job.ManifestPath, job.ChecksumSHA256, "manifestVersion", "BACKUP_MANIFEST_MISSING"} {
		if marker != "" && strings.Contains(restoreRec.Body.String(), marker) {
			t.Fatalf("missing manifest restore response leaked marker %q: %s", marker, restoreRec.Body.String())
		}
	}
}

func TestRestoreCreateWhenEnabledRejectsDryRunFalse(t *testing.T) {
	srv, token, st := newBackupTestServerWithStoreConfig(t, ServerConfig{EnableRestore: true, RestoreRequireConfirmation: true})
	job := createBackupJobForTest(t, srv, token, "test-restore-dryrun-false")

	restore := httptest.NewRequest(http.MethodPost, "/api/v1/restores", bytes.NewBufferString(`{"backupId":"`+job.ID+`","dryRun":false,"confirmation":"RESTORE"}`))
	restore.Header.Set("Idempotency-Key", "test-restore-dryrun-false")
	authorize(restore, token)
	restoreRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(restoreRec, restore)
	if restoreRec.Code != http.StatusConflict || responseErrorCode(t, restoreRec) != "RESTORE_EXECUTION_NOT_AVAILABLE" {
		t.Fatalf("dry-run false should be rejected while execution is not available, got %d/%s body=%s", restoreRec.Code, responseErrorCode(t, restoreRec), restoreRec.Body.String())
	}
	if !hasAuditEventWithCode(st.AuditEvents(), "restore.denied", "denied", "RESTORE_EXECUTION_NOT_AVAILABLE") {
		t.Fatalf("expected restore.denied with RESTORE_EXECUTION_NOT_AVAILABLE, got %#v", st.AuditEvents())
	}
}

func TestRestorePlanRejectsDryRunFalse(t *testing.T) {
	srv, token, st := newBackupTestServerWithStoreConfig(t, ServerConfig{EnableRestore: true, RestoreRequireConfirmation: true})
	job := createBackupJobForTest(t, srv, token, "test-restore-plan-dryrun-false")

	plan := httptest.NewRequest(http.MethodPost, "/api/v1/restores/plan", bytes.NewBufferString(`{"backupId":"`+job.ID+`","dryRun":false}`))
	authorize(plan, token)
	planRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(planRec, plan)
	if planRec.Code != http.StatusConflict || responseErrorCode(t, planRec) != "RESTORE_EXECUTION_NOT_AVAILABLE" {
		t.Fatalf("restore plan dry-run false should be rejected while execution is not available, got %d/%s body=%s", planRec.Code, responseErrorCode(t, planRec), planRec.Body.String())
	}
	restores, err := st.ListRestoreJobs(context.Background())
	if err != nil {
		t.Fatalf("ListRestoreJobs: %v", err)
	}
	if len(restores) != 0 {
		t.Fatalf("restore plan dry-run false created restore jobs: %#v", restores)
	}
}

func TestRestoreCreateWhenDisabledRejectsDryRunFalse(t *testing.T) {
	srv, token, st := newBackupTestServerWithStoreConfig(t, ServerConfig{EnableRestore: false, RestoreRequireConfirmation: true})
	job := createBackupJobForTest(t, srv, token, "test-restore-dryrun-disabled")

	restore := httptest.NewRequest(http.MethodPost, "/api/v1/restores", bytes.NewBufferString(`{"backupId":"`+job.ID+`","dryRun":false,"confirmation":"RESTORE"}`))
	restore.Header.Set("Idempotency-Key", "test-restore-disabled-dryrun-false")
	authorize(restore, token)
	restoreRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(restoreRec, restore)
	if restoreRec.Code != http.StatusConflict || responseErrorCode(t, restoreRec) != "RESTORE_DISABLED" {
		t.Fatalf("restore-disabled should return RESTORE_DISABLED even with dryRun false, got %d/%s body=%s", restoreRec.Code, responseErrorCode(t, restoreRec), restoreRec.Body.String())
	}
	if !hasAuditEventWithCode(st.AuditEvents(), "restore.denied", "denied", "RESTORE_DISABLED") {
		t.Fatalf("expected restore.denied with RESTORE_DISABLED, got %#v", st.AuditEvents())
	}
}

func TestRestoreCreateWhenEnabledRehearsesEncryptedArchiveWithConfiguredKey(t *testing.T) {
	keyFile := filepath.Join(t.TempDir(), "backup.key")
	manager := newBackupAPITestSecretsManager(t, keyFile, "restore-key")
	srv, token, _ := newBackupTestServerWithStoreConfig(t, ServerConfig{
		EnableRestore:              true,
		RestoreRequireConfirmation: true,
		BackupEncryptionMode:       secrets.ModeFileKey,
		BackupRequireEncryption:    true,
		BackupEncryptionKeyFile:    keyFile,
		BackupEncryptionManager:    manager,
	})
	job := createBackupJobForTest(t, srv, token, "test-restore-encrypted-rehearsal-backup")
	if job.EncryptionStatus != "encrypted" || !strings.HasSuffix(job.StoragePath, ".enc") {
		t.Fatalf("backup should be encrypted before restore rehearsal: %#v", job)
	}

	restore := httptest.NewRequest(http.MethodPost, "/api/v1/restores", bytes.NewBufferString(`{"backupId":"`+job.ID+`","confirmation":"RESTORE"}`))
	restore.Header.Set("Idempotency-Key", "test-restore-encrypted-rehearsal")
	authorize(restore, token)
	restoreRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(restoreRec, restore)
	if restoreRec.Code != http.StatusAccepted {
		t.Fatalf("unexpected encrypted restore rehearsal status: %d body=%s", restoreRec.Code, restoreRec.Body.String())
	}
	var restoreEnvelope struct {
		Data models.RestoreJob `json:"data"`
	}
	if err := json.Unmarshal(restoreRec.Body.Bytes(), &restoreEnvelope); err != nil {
		t.Fatalf("decode encrypted restore rehearsal: %v", err)
	}
	restoreJob := restoreEnvelope.Data
	if restoreJob.Status != models.RestoreStatusSucceeded || !restoreJob.Result.ArchiveChecksumValid || !restoreJob.Result.DecryptedArchiveValid {
		t.Fatalf("encrypted restore rehearsal should verify checksum and decrypted archive, got %#v", restoreJob)
	}
	if restoreJob.Result.VerifiedArtifacts == 0 || restoreJob.Result.VerifiedArtifacts != restoreJob.Result.ArtifactCount {
		t.Fatalf("encrypted restore rehearsal did not verify every artifact: %#v", restoreJob.Result)
	}
	if restoreJob.Result.ReplaySafetyPreflight == nil || restoreJob.Result.ReplaySafetyPreflight.Status == "" {
		t.Fatalf("encrypted restore rehearsal should include replay-safety preflight evidence: %#v", restoreJob.Result)
	}
	if !strings.Contains(restoreJob.Result.Message, "decrypted archive") || !strings.Contains(restoreJob.Result.Message, "database replacement remains blocked") {
		t.Fatalf("encrypted restore rehearsal message should preserve decryption evidence and destructive boundary: %#v", restoreJob.Result)
	}
}

func TestRestoreCreateBlocksStaleBackupReplayAgainstCurrentDesiredState(t *testing.T) {
	dir := t.TempDir()
	signer, err := signing.New(signing.Config{
		Enabled: true, PrivateKeyFile: filepath.Join(dir, "desired-state.key"),
		PublicKeyFile: filepath.Join(dir, "desired-state.pub"), DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("create desired-state signer: %v", err)
	}
	st := store.NewSeedStore()
	adminToken := addAuthenticatedUser(t, st, "restore-stale-admin", []string{rbac.RolePlatformAdmin})
	managed := makeAPISeedZoneManagedForDeliveryFence(t, st, "z2")
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{
		Version:                        "test",
		BackupDir:                      t.TempDir(),
		SupportBundleDir:               t.TempDir(),
		BackupRetentionDays:            30,
		EnableRestore:                  true,
		RestoreRequireConfirmation:     true,
		DesiredStateSigner:             signer,
		DesiredStateExpiryEnforced:     true,
		DesiredStateMaxAge:             5 * time.Minute,
		EnableAgentZoneRecordSets:      true,
		RequireAgentZoneDeliveryFences: true,
	})

	initialDesired := setZoneDeliveryFenceDesiredState(t, srv, adminToken, "node-dc1-auth1", "restore-stale-v1", "restore-stale-v1", `{
		"configVersion":"restore-stale-v1",
		"roles":["auth-primary"],
		"internalZones":["prod.corp.internal."],
		"zoneIds":["z2"],
		"strictAirgap":true
	}`)
	if len(initialDesired.ZoneDeliveryFences) != 1 || initialDesired.Generation <= 0 {
		t.Fatalf("restore-stale setup did not create fenced desired state: %#v", initialDesired)
	}
	job := createBackupJobForTest(t, srv, adminToken, "test-restore-stale-backup")

	advanced, err := st.ApplyZoneChangeSet(context.Background(), "z2", store.ZoneChangeSetApply{
		SchemaVersion:           models.ZoneChangeSetSchemaVersion,
		CanonicalizerVersion:    dns.CanonicalizerVersion,
		ExpectedZoneGeneration:  managed.ZoneGeneration,
		ExpectedDesiredZoneHash: managed.DesiredZoneHash,
		Operations: []models.ZoneChangeSetOperation{{
			Action: models.ZoneChangeSetReplace,
			Name:   "_restore-stale",
			Type:   models.RecordTypeTXT,
			TTL:    60,
			Values: []string{"advanced-after-backup"},
		}},
		IdempotencyKey: "restore-stale-advance-zone",
		RequestHash:    strings.Repeat("b", 64),
	}, audit.Event{ActorID: "restore-stale-admin", ActorType: "user", Action: "zone.change_set.apply", Result: "success"})
	if err != nil {
		t.Fatalf("advance zone desired state after backup: %v", err)
	}
	if advanced.ZoneGeneration <= managed.ZoneGeneration {
		t.Fatalf("zone generation did not advance: before=%#v after=%#v", managed, advanced.ZoneDesiredState)
	}

	restore := httptest.NewRequest(http.MethodPost, "/api/v1/restores", bytes.NewBufferString(`{"backupId":"`+job.ID+`","confirmation":"RESTORE"}`))
	restore.Header.Set("Idempotency-Key", "test-restore-stale-replay")
	authorize(restore, adminToken)
	restoreRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(restoreRec, restore)
	if restoreRec.Code != http.StatusAccepted {
		t.Fatalf("unexpected stale restore rehearsal status: %d body=%s", restoreRec.Code, restoreRec.Body.String())
	}
	var restoreEnvelope struct {
		Data models.RestoreJob `json:"data"`
	}
	if err := json.Unmarshal(restoreRec.Body.Bytes(), &restoreEnvelope); err != nil {
		t.Fatalf("decode stale restore rehearsal: %v", err)
	}
	restoreJob := restoreEnvelope.Data
	if restoreJob.Status != models.RestoreStatusFailed || restoreJob.Result.Status != "failed" {
		t.Fatalf("stale backup restore should be a failed dry-run job, got %#v", restoreJob)
	}
	preflight := restoreJob.Result.ReplaySafetyPreflight
	if preflight == nil || !preflight.CurrentStateChecked || !preflight.StaleRestoreBlocked || preflight.Status != "blocked" {
		t.Fatalf("stale backup preflight did not block replay: %#v", preflight)
	}
	if preflight.CurrentMaxZoneGeneration <= preflight.MaxZoneGeneration {
		t.Fatalf("preflight did not expose newer current zone generation: %#v", preflight)
	}
	if !strings.Contains(restoreJob.Result.Message, "stale backup") || !strings.Contains(restoreJob.Result.Message, "database replacement remains blocked") {
		t.Fatalf("stale restore message should preserve destructive boundary: %#v", restoreJob.Result)
	}
	if !hasAuditEvent(st.AuditEvents(), "restore.rehearsed", "failure") {
		t.Fatalf("missing failed restore rehearsal audit: %#v", st.AuditEvents())
	}
}

func TestSupportBundleCreateReturnsSanitizedManifest(t *testing.T) {
	srv, token := newBackupTestServer(t)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/support-bundles", nil)
	req.Header.Set("Idempotency-Key", "test-support-bundle-1")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("unexpected support bundle status: %d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data models.SupportBundle `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode support bundle: %v", err)
	}
	if !envelope.Data.Sanitized || envelope.Data.Manifest == nil || !envelope.Data.Manifest.Sanitized {
		t.Fatalf("support bundle should be sanitized with a manifest: %#v", envelope.Data)
	}
}

func TestSupportBundleRedactionReportNamesPolicyAndCoveredEntries(t *testing.T) {
	srv, token := newBackupTestServer(t)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/support-bundles", nil)
	req.Header.Set("Idempotency-Key", "test-support-bundle-redaction-report")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("support bundle create failed: %d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data models.SupportBundle `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode support bundle: %v", err)
	}

	body := string(readBackupArchiveEntry(t, envelope.Data.StoragePath, "observability/redaction-report.json"))
	for _, marker := range []string{
		`"enabled": true`,
		`"sanitized": true`,
		`"redactionPolicy": "redact secret-like keys and known token/password/private-key markers"`,
		`"coveredEntryCount":`,
		`"coveredEntryNames":`,
		`"coveredKindCounts":`,
		`"observability/metrics.prom"`,
		`"observability/metrics-summary.json"`,
		`"security/compliance-summary.json"`,
		`"summary/topology.json"`,
	} {
		if !strings.Contains(body, marker) {
			t.Fatalf("support bundle redaction report missing marker %q: %s", marker, body)
		}
	}
	for _, marker := range []string{
		"observability/redaction-report.json",
		"hexdns_tok_",
		"password=",
		"BEGIN PRIVATE KEY",
	} {
		if strings.Contains(body, marker) {
			t.Fatalf("support bundle redaction report leaked marker %q: %s", marker, body)
		}
	}
}

func TestSupportBundleSummaryRedactsUnreadableArtifactMetadata(t *testing.T) {
	srv, token, st := newBackupTestServerWithStore(t)
	sourceBackup := createBackupJobForTest(t, srv, token, "test-support-summary-redaction-backup-source")
	unexpiredAt := time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano)
	const excessiveArchiveSize int64 = 1 << 60
	sizeMarker := "1152921504606846976"

	backupManifest := *sourceBackup.Manifest
	backupManifest.BackupNumber = "BKP-SUPPORT-SUMMARY-REDACTION"
	backupManifest.ArchiveChecksumSHA256 = strings.Repeat("e", 64)
	backup, err := st.CreateBackupJob(context.Background(), store.BackupJobCreate{
		BackupNumber:     backupManifest.BackupNumber,
		Kind:             sourceBackup.Kind,
		Status:           models.BackupStatusSucceeded,
		RequestedBy:      sourceBackup.RequestedBy,
		StoragePath:      "/sensitive/support-summary-backup.tar.gz",
		ManifestPath:     "/sensitive/support-summary-backup.json",
		SizeBytes:        excessiveArchiveSize,
		ChecksumSHA256:   backupManifest.ArchiveChecksumSHA256,
		EncryptionStatus: sourceBackup.EncryptionStatus,
		Manifest:         backupManifest,
		Artifacts:        backupManifest.Artifacts,
		StartedAt:        sourceBackup.StartedAt,
		CompletedAt:      sourceBackup.CompletedAt,
		ExpiresAt:        unexpiredAt,
	}, audit.Event{Action: "backup.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateBackupJob support summary redaction guard: %v", err)
	}

	createSupport := httptest.NewRequest(http.MethodPost, "/api/v1/support-bundles", nil)
	createSupport.Header.Set("Idempotency-Key", "test-support-summary-redaction-support-source")
	authorize(createSupport, token)
	createSupportRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createSupportRec, createSupport)
	if createSupportRec.Code != http.StatusCreated {
		t.Fatalf("support bundle create setup failed: %d body=%s", createSupportRec.Code, createSupportRec.Body.String())
	}
	var sourceSupportEnvelope struct {
		Data models.SupportBundle `json:"data"`
	}
	if err := json.Unmarshal(createSupportRec.Body.Bytes(), &sourceSupportEnvelope); err != nil {
		t.Fatalf("decode support bundle create setup: %v", err)
	}
	sourceSupport := sourceSupportEnvelope.Data
	supportManifest := *sourceSupport.Manifest
	supportManifest.BundleNumber = "SUP-SUPPORT-SUMMARY-REDACTION"
	supportManifest.ArchiveChecksumSHA256 = strings.Repeat("f", 64)
	support, err := st.CreateSupportBundle(context.Background(), store.SupportBundleCreate{
		BundleNumber:   supportManifest.BundleNumber,
		Status:         models.SupportBundleStatusSucceeded,
		RequestedBy:    sourceSupport.RequestedBy,
		StoragePath:    "/sensitive/support-summary-support.tar.gz",
		ManifestPath:   "/sensitive/support-summary-support.json",
		Sanitized:      sourceSupport.Sanitized,
		SizeBytes:      excessiveArchiveSize,
		ChecksumSHA256: supportManifest.ArchiveChecksumSHA256,
		Manifest:       supportManifest,
		ExpiresAt:      unexpiredAt,
	}, audit.Event{Action: "support_bundle.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateSupportBundle support summary redaction guard: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/support-bundles", nil)
	req.Header.Set("Idempotency-Key", "test-support-summary-redaction")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("support bundle create failed: %d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data models.SupportBundle `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode support bundle: %v", err)
	}

	summaryCases := []struct {
		name      string
		entryName string
		forbidden []string
	}{
		{
			name:      "backup summary",
			entryName: "summary/backups.json",
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, sizeMarker, "support-summary-backup"},
		},
		{
			name:      "support summary",
			entryName: "summary/support-bundles.json",
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, sizeMarker, "support-summary-support"},
		},
	}
	for _, tc := range summaryCases {
		t.Run(tc.name, func(t *testing.T) {
			body := string(readBackupArchiveEntry(t, envelope.Data.StoragePath, tc.entryName))
			for _, marker := range tc.forbidden {
				if marker != "" && strings.Contains(body, marker) {
					t.Fatalf("support bundle %s leaked marker %q: %s", tc.entryName, marker, body)
				}
			}
		})
	}
}

func TestSupportBundleRestoreSummaryDropsFreeformPlanAndResultText(t *testing.T) {
	srv, token, st := newBackupTestServerWithStore(t)
	sourceBackup := createBackupJobForTest(t, srv, token, "test-support-restore-summary-source")
	now := time.Now().UTC()
	startedAt := now.Add(-time.Minute).Format(time.RFC3339Nano)
	const secretMarker = "hexdns_tok_restore_summary_secret"
	restoreJob, err := st.CreateRestoreJob(context.Background(), store.RestoreJobCreate{
		RestoreNumber: "RST-SUPPORT-SUMMARY-REDACTION",
		BackupID:      sourceBackup.ID,
		Status:        models.RestoreStatusRunning,
		DryRun:        true,
		RequestedBy:   sourceBackup.RequestedBy,
		Plan: models.RestorePlan{
			BackupNumber:                  sourceBackup.BackupNumber,
			DryRun:                        true,
			ExecutionEnabled:              true,
			PhysicalRestoreRequired:       true,
			PostgreSQLPITRRequired:        true,
			IsolatedRestoreTargetRequired: true,
			RequiredPostRestoreControls: append(backupops.RequiredPostRestoreControls(),
				"restore summary untrusted control "+secretMarker,
			),
			RestoreRehearsalRequired: true,
			DatabaseRestoreMode:      "portable-json-rehearsal-only " + secretMarker,
			Compatibility:            "blocked by " + secretMarker,
			Warnings:                 []string{"restore plan warning " + secretMarker},
			Steps: []models.RestoreStep{
				{Name: "verify-manifest", Status: "planned", Description: "safe description must still be dropped " + secretMarker},
				{Name: "restore-summary-step-" + secretMarker, Status: "planned", Description: "untrusted retained step"},
			},
		},
		Result: models.RestoreResult{
			Status:   "running",
			Message:  "restore result message " + secretMarker,
			Warnings: []string{"restore result warning " + secretMarker},
		},
		StartedAt: startedAt,
	}, audit.Event{Action: "restore.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateRestoreJob restore summary redaction guard: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/support-bundles", nil)
	req.Header.Set("Idempotency-Key", "test-support-restore-summary-redaction")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("support bundle create failed: %d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data models.SupportBundle `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode support bundle: %v", err)
	}

	body := string(readBackupArchiveEntry(t, envelope.Data.StoragePath, "summary/restores.json"))
	for _, marker := range []string{
		secretMarker,
		"databaseRestoreMode",
		"compatibility",
		"warnings",
		"message",
		"safe description must still be dropped",
		"restore-summary-step-",
	} {
		if strings.Contains(body, marker) {
			t.Fatalf("support bundle restore summary leaked marker %q: %s", marker, body)
		}
	}
	for _, marker := range []string{
		restoreJob.ID,
		restoreJob.RestoreNumber,
		`"status": "running"`,
		`"latestRehearsalStatus": "pending"`,
		`"satisfiedDestructiveRestoreProofs": []`,
		`"missingDestructiveRestoreProofs": [`,
		`"requiredPostRestoreControls": [`,
		`"assign recovery epoch"`,
		`"reconcile Manager database with PowerDNS state"`,
		`"advance forward recovery generation"`,
		`"successful-restore-rehearsal"`,
		`"verified-pre-restore-backup"`,
		`"verify-manifest:planned"`,
	} {
		if !strings.Contains(body, marker) {
			t.Fatalf("support bundle restore summary missing retained operational marker %q: %s", marker, body)
		}
	}
}

func TestSupportBundleSecureDNSSummaryDropsLocalPathsAndFreeformText(t *testing.T) {
	srv, token, st := newBackupTestServerWithStore(t)
	policy, err := st.SaveSecureDNSPolicy(context.Background(), store.SecureDNSPolicySet{
		Name:              "secure-summary-policy",
		Enabled:           true,
		Mode:              "planning",
		Site:              "dc1",
		Protocols:         []string{"dot", "doh"},
		CAMode:            "external-ca",
		MinTLSVersion:     "1.3",
		RequireClientAuth: true,
		Status:            "planned",
		Warnings:          []string{"secure-summary-policy-warning"},
	}, audit.Event{Action: "secure_dns.policy.created", Result: "success"})
	if err != nil {
		t.Fatalf("SaveSecureDNSPolicy secure summary guard: %v", err)
	}
	cert, err := st.SaveSecureDNSCertificate(context.Background(), store.SecureDNSCertificateSet{
		Name:        "secure-summary-cert",
		CommonName:  "dns.example.internal",
		SANs:        []string{"dns.example.internal"},
		Issuer:      "external-ca",
		CAMode:      "external-ca",
		CertFile:    "/var/lib/hexdns/secure-summary-listener.crt",
		KeyFile:     "/var/lib/hexdns/secure-summary-listener.key",
		CAFile:      "/var/lib/hexdns/secure-summary-listener-ca.pem",
		Fingerprint: strings.Repeat("a", 64),
		NotAfter:    time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano),
		Status:      "planned",
	}, audit.Event{Action: "secure_dns.certificate.created", Result: "success"})
	if err != nil {
		t.Fatalf("SaveSecureDNSCertificate secure summary guard: %v", err)
	}
	listener, err := st.SaveSecureDNSListener(context.Background(), store.SecureDNSListenerSet{
		PolicyID: policy.ID,
		Name:     "secure-summary-listener",
		NodeID:   "node-secure-summary",
		Site:     "dc1",
		Service:  "dnsdist",
		Protocol: "doh",
		Address:  "192.0.2.53",
		Port:     443,
		CertID:   cert.ID,
		CertFile: "/var/lib/hexdns/secure-summary-listener.crt",
		KeyFile:  "/var/lib/hexdns/secure-summary-listener.key",
		CAFile:   "/var/lib/hexdns/secure-summary-listener-ca.pem",
		Path:     "/internal-secure-summary-route",
		Enabled:  true,
		Status:   "planned",
		Warnings: []string{"secure-summary-listener-warning"},
	}, audit.Event{Action: "secure_dns.listener.created", Result: "success"})
	if err != nil {
		t.Fatalf("SaveSecureDNSListener secure summary guard: %v", err)
	}
	probe, err := st.RecordSecureDNSProbeResult(context.Background(), store.SecureDNSProbeResultSet{
		ListenerID: listener.ID,
		Protocol:   listener.Protocol,
		Status:     "failed",
		Supported:  true,
		Message:    "secure-summary-probe-message /var/lib/hexdns/secure-summary-listener.crt",
		LatencyMs:  42,
	}, audit.Event{Action: "secure_dns.listener.validated", Result: "success"})
	if err != nil {
		t.Fatalf("RecordSecureDNSProbeResult secure summary guard: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/support-bundles", nil)
	req.Header.Set("Idempotency-Key", "test-support-secure-dns-summary-redaction")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("support bundle create failed: %d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data models.SupportBundle `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode support bundle: %v", err)
	}

	body := string(readBackupArchiveEntry(t, envelope.Data.StoragePath, "summary/secure-dns.json"))
	for _, marker := range []string{
		"certFile",
		"keyFile",
		"caFile",
		`"path"`,
		"warnings",
		"message",
		"secure-summary-listener.crt",
		"secure-summary-listener.key",
		"secure-summary-listener-ca.pem",
		"/internal-secure-summary-route",
		"secure-summary-policy-warning",
		"secure-summary-listener-warning",
		"secure-summary-probe-message",
	} {
		if strings.Contains(body, marker) {
			t.Fatalf("support bundle secure DNS summary leaked marker %q: %s", marker, body)
		}
	}
	for _, marker := range []string{policy.ID, listener.ID, cert.ID, probe.ID, `"latencyMs": 42`, `"status": "failed"`, `"supported": true`} {
		if !strings.Contains(body, marker) {
			t.Fatalf("support bundle secure DNS summary missing retained operational marker %q: %s", marker, body)
		}
	}
}

func TestSupportBundleDNSSECStatusSummaryDropsFreeformStatusText(t *testing.T) {
	srv, token, st := newBackupTestServerWithStore(t)
	zones, err := st.ListZones(context.Background())
	if err != nil {
		t.Fatalf("ListZones DNSSEC summary guard: %v", err)
	}
	if len(zones) == 0 {
		t.Fatal("seed store has no zones for DNSSEC summary guard")
	}
	zone := zones[0]
	const freeformMarker = "hexdns_tok_dnssec_status_retained_text"
	status, err := st.SaveDNSSECZoneStatus(context.Background(), models.DNSSECZoneStatus{
		ZoneID:               zone.ID,
		ZoneName:             "dnssec-zone-" + freeformMarker,
		Enabled:              true,
		Signed:               true,
		ProviderSupported:    true,
		ProviderStatus:       "provider-status-" + freeformMarker,
		TrustAnchorPublished: true,
		KeyCount:             2,
		ValidationStatus:     "validation-status-" + freeformMarker,
		LastValidatedAt:      "2026-07-30T12:00:00Z",
		Warnings: []string{
			"dnssec retained warning " + freeformMarker,
			"dnssec retained provider message " + freeformMarker,
		},
	}, audit.Event{Action: "dnssec.status.updated", Result: "success"})
	if err != nil {
		t.Fatalf("SaveDNSSECZoneStatus DNSSEC summary guard: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/support-bundles", nil)
	req.Header.Set("Idempotency-Key", "test-support-dnssec-status-summary-redaction")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("support bundle create failed: %d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data models.SupportBundle `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode support bundle: %v", err)
	}

	body := string(readBackupArchiveEntry(t, envelope.Data.StoragePath, "summary/dnssec-status.json"))
	for _, marker := range []string{
		freeformMarker,
		`"zoneName"`,
		`"warnings"`,
		"provider-status-" + freeformMarker,
		"validation-status-" + freeformMarker,
	} {
		if strings.Contains(body, marker) {
			t.Fatalf("support bundle DNSSEC status summary leaked marker %q: %s", marker, body)
		}
	}
	for _, marker := range []string{
		status.ZoneID,
		`"enabled": true`,
		`"signed": true`,
		`"providerSupported": true`,
		`"providerStatus": "unknown"`,
		`"trustAnchorPublished": true`,
		`"keyCount": 2`,
		`"validationStatus": "unknown"`,
		`"lastValidatedAt": "2026-07-30T12:00:00Z"`,
		`"warningCount": 2`,
	} {
		if !strings.Contains(body, marker) {
			t.Fatalf("support bundle DNSSEC status summary missing retained operational marker %q: %s", marker, body)
		}
	}
}

func TestSupportBundleAcceptanceRunSummaryDropsFreeformRunText(t *testing.T) {
	srv, token, st := newBackupTestServerWithStore(t)
	const freeformMarker = "hexdns_tok_acceptance_run_retained_text"
	run, err := st.CreateAcceptanceRun(context.Background(), store.AcceptanceRunCreate{
		RunNumber:   "ACC-support-summary",
		Status:      models.AcceptanceStatusFailed,
		StartedBy:   "actor-acceptance-summary",
		StartedAt:   "2026-07-30T12:00:00Z",
		CompletedAt: "2026-07-30T12:03:00Z",
		Summary: map[string]any{
			"operatorNote": freeformMarker,
			"nested":       map[string]any{"detail": "summary detail " + freeformMarker},
		},
		Checks: []models.AcceptanceCheck{
			{
				Name:      "acceptance check " + freeformMarker,
				Status:    "fail",
				Message:   "acceptance failure message " + freeformMarker,
				Metadata:  map[string]any{"operatorNote": freeformMarker},
				StartedAt: "2026-07-30T12:01:00Z",
				EndedAt:   "2026-07-30T12:02:00Z",
			},
			{
				Name:    "acceptance warning " + freeformMarker,
				Status:  "warn",
				Message: "acceptance warning message " + freeformMarker,
			},
			{
				Name:    "acceptance unknown " + freeformMarker,
				Status:  "operator-status-" + freeformMarker,
				Message: "acceptance unknown message " + freeformMarker,
			},
		},
		ArtifactPath: "/var/lib/hexdns/acceptance-" + freeformMarker + ".json",
	}, audit.Event{Action: "ops.acceptance.run", Result: "failure"})
	if err != nil {
		t.Fatalf("CreateAcceptanceRun acceptance summary guard: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/support-bundles", nil)
	req.Header.Set("Idempotency-Key", "test-support-acceptance-run-summary-redaction")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("support bundle create failed: %d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data models.SupportBundle `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode support bundle: %v", err)
	}

	body := string(readBackupArchiveEntry(t, envelope.Data.StoragePath, "observability/acceptance-runs.json"))
	for _, marker := range []string{
		freeformMarker,
		`"summary"`,
		`"checks"`,
		`"artifactPath"`,
		`"name"`,
		`"message"`,
		`"metadata"`,
		"operatorNote",
		"operator-status-",
	} {
		if strings.Contains(body, marker) {
			t.Fatalf("support bundle acceptance run summary leaked marker %q: %s", marker, body)
		}
	}
	for _, marker := range []string{
		run.ID,
		`"runNumber": "ACC-support-summary"`,
		`"status": "failed"`,
		`"startedBy": "actor-acceptance-summary"`,
		`"startedAt": "2026-07-30T12:00:00Z"`,
		`"completedAt": "2026-07-30T12:03:00Z"`,
		`"summaryKeyCount": 2`,
		`"checkCount": 3`,
		`"fail": 1`,
		`"warn": 1`,
		`"unknown": 1`,
	} {
		if !strings.Contains(body, marker) {
			t.Fatalf("support bundle acceptance run summary missing retained operational marker %q: %s", marker, body)
		}
	}
}

func TestSupportBundleTopologySummaryDropsFreeformTopologyText(t *testing.T) {
	srv, token, st := newBackupTestServerWithStore(t)
	sites, err := st.ListTopologySites(context.Background())
	if err != nil {
		t.Fatalf("ListTopologySites topology summary guard: %v", err)
	}
	if len(sites) == 0 {
		t.Fatal("seed store has no topology sites for topology summary guard")
	}
	nodes, err := st.ListNodes(context.Background())
	if err != nil {
		t.Fatalf("ListNodes topology summary guard: %v", err)
	}
	if len(nodes) == 0 {
		t.Fatal("seed store has no nodes for topology summary guard")
	}

	const freeformMarker = "hexdns_tok_topology_retained_text"
	siteName := "Topology " + freeformMarker
	location := "Location " + freeformMarker
	networkCIDRs := []string{"198.51.100.0/24"}
	siteStatus := models.SiteStatusCritical
	production := true
	if _, err := st.UpdateTopologySite(context.Background(), sites[0].ID, store.TopologySiteUpdate{
		Name:         &siteName,
		Location:     &location,
		NetworkCIDRs: &networkCIDRs,
		Status:       &siteStatus,
		Production:   &production,
	}, audit.Event{Action: "topology.site.update", Result: "success"}); err != nil {
		t.Fatalf("UpdateTopologySite topology summary guard: %v", err)
	}

	hostname := "topology-node-" + freeformMarker
	nodeSite := "topology-site-" + freeformMarker
	managementIP := "198.51.100.53"
	roles := []models.NodeRole{models.NodeRoleEdge}
	nodeStatus := models.NodeStatusCritical
	if _, err := st.UpdateNode(context.Background(), nodes[0].ID, store.NodeUpdate{
		Hostname:     &hostname,
		Site:         &nodeSite,
		ManagementIP: &managementIP,
		Roles:        &roles,
		Status:       &nodeStatus,
	}, audit.Event{Action: "node.updated", Result: "success"}); err != nil {
		t.Fatalf("UpdateNode topology summary guard: %v", err)
	}

	topology, err := st.GetTopology(context.Background())
	if err != nil {
		t.Fatalf("GetTopology topology summary guard: %v", err)
	}
	networkCIDRCount := 0
	productionSiteCount := 0
	for _, site := range topology.Sites {
		networkCIDRCount += len(site.NetworkCIDRs)
		if site.Production {
			productionSiteCount++
		}
	}
	clientFacingNodeCount := 0
	for _, node := range topology.Nodes {
		if node.ClientFacing {
			clientFacingNodeCount++
		}
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/support-bundles", nil)
	req.Header.Set("Idempotency-Key", "test-support-topology-summary-redaction")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("support bundle create failed: %d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data models.SupportBundle `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode support bundle: %v", err)
	}

	body := string(readBackupArchiveEntry(t, envelope.Data.StoragePath, "summary/topology.json"))
	for _, marker := range []string{
		freeformMarker,
		`"sites"`,
		`"nodes"`,
		`"name"`,
		`"location"`,
		`"networkCidrs"`,
		`"hostname"`,
		`"managementIp"`,
		`"zoneNames"`,
		`"members"`,
		`"address"`,
		`"authServers"`,
		`"trustedCidrs"`,
		`"backends"`,
		`"tsigKeys"`,
		`"failoverEvents"`,
		`"health"`,
	} {
		if strings.Contains(body, marker) {
			t.Fatalf("support bundle topology summary leaked marker %q: %s", marker, body)
		}
	}
	for _, marker := range []string{
		`"siteCount": ` + strconv.Itoa(len(topology.Sites)),
		`"nodeCount": ` + strconv.Itoa(len(topology.Nodes)),
		`"networkCidrCount": ` + strconv.Itoa(networkCIDRCount),
		`"productionSiteCount": ` + strconv.Itoa(productionSiteCount),
		`"clientFacingNodeCount": ` + strconv.Itoa(clientFacingNodeCount),
		`"critical"`,
		`"edge"`,
	} {
		if !strings.Contains(body, marker) {
			t.Fatalf("support bundle topology summary missing retained operational marker %q: %s", marker, body)
		}
	}
}

func TestSupportBundleOpsSummaryDropsRawAlertAndMetricLabels(t *testing.T) {
	srv, token, st := newBackupTestServerWithStore(t)
	nodes, err := st.ListNodes(context.Background())
	if err != nil {
		t.Fatalf("ListNodes ops summary guard: %v", err)
	}
	if len(nodes) == 0 {
		t.Fatal("seed store has no nodes for ops summary guard")
	}

	const freeformMarker = "hexdns_tok_ops_retained_label"
	nodeSite := "ops-site-" + freeformMarker
	if _, err := st.UpdateNode(context.Background(), nodes[0].ID, store.NodeUpdate{
		Site: &nodeSite,
	}, audit.Event{Action: "node.updated", Result: "success"}); err != nil {
		t.Fatalf("UpdateNode ops summary guard: %v", err)
	}
	if _, err := st.CreateResolverPool(context.Background(), store.ResolverPoolCreate{
		Name:         "resolver-" + freeformMarker,
		Site:         "resolver-site-" + freeformMarker,
		Members:      []models.ResolverPoolMember{{NodeID: nodes[0].ID, Status: "failed"}},
		AuthServers:  []string{"192.0.2.53"},
		TrustedCIDRs: []string{"198.51.100.0/24"},
		StrictAirgap: true,
		Status:       "degraded",
	}, audit.Event{Action: "topology.resolver_pool.create", Result: "success"}); err != nil {
		t.Fatalf("CreateResolverPool ops summary guard: %v", err)
	}
	srv.metrics.ObserveHTTP(http.MethodGet, "/api/v1/metrics/"+freeformMarker, http.StatusTeapot, time.Millisecond)
	srv.metrics.IncRBACDenied("ops:" + freeformMarker)
	srv.metrics.IncDNSOperation("apply-"+freeformMarker, "failed")
	now := time.Now().UTC()
	if _, err := st.CreateRestoreJob(context.Background(), store.RestoreJobCreate{
		RestoreNumber: "RST-SUPPORT-RECOVERY-METADATA-BLOCKED",
		Status:        models.RestoreStatusFailed,
		DryRun:        true,
		RequestedBy:   "support-ops-summary",
		Result: models.RestoreResult{
			Status:               "failed",
			Message:              "restore rehearsal blocked recovery metadata",
			Warnings:             []string{"metadata/post-restore-reconciliation-policy.json must list requiredPostRestoreControls"},
			Rehearsal:            true,
			ArchiveChecksumValid: true,
			ArtifactCount:        8,
			VerifiedArtifacts:    8,
			RecoveryMetadataPreflight: &models.RestoreRecoveryMetadataPreflight{
				Status:                                 "blocked",
				AuditArtifactPresent:                   true,
				TSIGKeysArtifactPresent:                true,
				DNSSECStatusArtifactPresent:            true,
				DNSSECKeysArtifactPresent:              true,
				DNSSECTrustAnchorsArtifactPresent:      true,
				SigningKeyMetadataArtifactPresent:      true,
				AgentJournalPolicyArtifactPresent:      true,
				PostRestoreReconciliationPolicyPresent: true,
				VerifiedRecoveryMetadataArtifactCount:  7,
				RequiredRecoveryMetadataArtifactCount:  8,
				Warnings:                               []string{"metadata/post-restore-reconciliation-policy.json must list requiredPostRestoreControls"},
			},
		},
		StartedAt:   now.Add(-time.Second).Format(time.RFC3339Nano),
		CompletedAt: now.Format(time.RFC3339Nano),
	}, audit.Event{Action: "restore.rehearsed", Result: "failure"}); err != nil {
		t.Fatalf("CreateRestoreJob support ops summary guard: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/support-bundles", nil)
	req.Header.Set("Idempotency-Key", "test-support-ops-summary-redaction")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("support bundle create failed: %d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data models.SupportBundle `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode support bundle: %v", err)
	}

	for _, entryName := range []string{
		"observability/ops-status.json",
		"observability/diagnostics.json",
		"observability/active-alerts.json",
	} {
		body := string(readBackupArchiveEntry(t, envelope.Data.StoragePath, entryName))
		for _, marker := range []string{
			freeformMarker,
			`"labels"`,
			`"annotations"`,
			`"message"`,
			`"warnings"`,
			`"nodes"`,
			`"workflows"`,
			`"dnsProvider"`,
			`"activeAlerts"`,
		} {
			if strings.Contains(body, marker) {
				t.Fatalf("support bundle ops summary %s leaked marker %q: %s", entryName, marker, body)
			}
		}
		for _, marker := range []string{
			`"ResolverPoolDegraded"`,
			`"RestoreRecoveryMetadataBlocked"`,
			`"warning"`,
		} {
			if !strings.Contains(body, marker) {
				t.Fatalf("support bundle ops summary %s missing retained operational marker %q: %s", entryName, marker, body)
			}
		}
		if entryName != "observability/active-alerts.json" && !strings.Contains(body, `"alertSummary"`) {
			t.Fatalf("support bundle ops summary %s missing retained alert aggregate: %s", entryName, body)
		}
		if entryName == "observability/ops-status.json" && !strings.Contains(body, `"restoreRecoveryMetadataBlocked": 1`) {
			t.Fatalf("support bundle ops status missing restore recovery metadata block count: %s", body)
		}
	}

	metricsBody := string(readBackupArchiveEntry(t, envelope.Data.StoragePath, "observability/metrics-summary.json"))
	for _, marker := range []string{
		freeformMarker,
		`"labels"`,
		`method=`,
		`permission=`,
		`operation=`,
		`path=`,
		`status=`,
	} {
		if strings.Contains(metricsBody, marker) {
			t.Fatalf("support bundle metrics summary leaked marker %q: %s", marker, metricsBody)
		}
	}
	for _, marker := range []string{
		`"httpRequests": 1`,
		`"rbacDenials": 1`,
		`"dnsOperations": 1`,
		`"labelSeriesCount": 3`,
	} {
		if !strings.Contains(metricsBody, marker) {
			t.Fatalf("support bundle metrics summary missing retained operational marker %q: %s", marker, metricsBody)
		}
	}

	metricsProm := string(readBackupArchiveEntry(t, envelope.Data.StoragePath, "observability/metrics.prom"))
	for _, marker := range []string{
		freeformMarker,
		`method=`,
		`permission=`,
		`operation=`,
		`path=`,
		`status=`,
	} {
		if strings.Contains(metricsProm, marker) {
			t.Fatalf("support bundle metrics prometheus export leaked marker %q: %s", marker, metricsProm)
		}
	}
	for _, marker := range []string{
		"hexdns_support_metrics_http_requests_total 1",
		"hexdns_support_metrics_rbac_denials_total 1",
		"hexdns_support_metrics_dns_operations_total 1",
		"hexdns_support_metrics_label_series_count 3",
	} {
		if !strings.Contains(metricsProm, marker) {
			t.Fatalf("support bundle metrics prometheus export missing retained aggregate marker %q: %s", marker, metricsProm)
		}
	}
}

func TestSupportBundleSecuritySummaryDropsProviderAndBreakGlassText(t *testing.T) {
	srv, token, _ := newBackupTestServerWithStoreConfig(t, ServerConfig{BreakGlassEnabled: true})
	const freeformMarker = "hexdns_tok_security_retained_text"
	srv.identityProvider = "oidc"
	srv.ldapEnabled = true
	srv.oidcEnabled = true
	srv.identityProviders = []security.IdentityProvider{
		{
			ID:        "oidc-" + freeformMarker,
			Type:      "oidc",
			Name:      "OIDC " + freeformMarker,
			Enabled:   true,
			IssuerURL: "https://issuer." + freeformMarker + ".example/realms/hexdns",
			Status:    "active",
			Warning:   "provider warning " + freeformMarker,
			GroupMappings: []security.GroupMapping{{
				ExternalGroup: "external-group-" + freeformMarker,
				Role:          "platform-admin",
			}},
		},
		{
			ID:      "ldap-" + freeformMarker,
			Type:    "ldap",
			Name:    "LDAP " + freeformMarker,
			Enabled: true,
			LDAPURL: "ldaps://ldap." + freeformMarker + ".example",
			BaseDN:  "dc=" + freeformMarker + ",dc=example",
			BindDN:  "cn=bind-" + freeformMarker + ",dc=example",
			Status:  "configured",
			Warning: "ldap warning " + freeformMarker,
		},
	}
	now := time.Now().UTC()
	srv.breakGlassActive = true
	srv.breakGlassActivatedBy = "operator-" + freeformMarker
	srv.breakGlassActivatedAt = now
	srv.breakGlassExpiresAt = now.Add(time.Hour)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/support-bundles", nil)
	req.Header.Set("Idempotency-Key", "test-support-security-summary-redaction")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("support bundle create failed: %d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data models.SupportBundle `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode support bundle: %v", err)
	}

	for _, entryName := range []string{
		"security/compliance-summary.json",
		"security/audit-integrity.json",
		"security/break-glass.json",
	} {
		body := string(readBackupArchiveEntry(t, envelope.Data.StoragePath, entryName))
		for _, marker := range []string{
			freeformMarker,
			`"providers"`,
			`"issuerUrl"`,
			`"ldapUrl"`,
			`"baseDn"`,
			`"bindDn"`,
			`"groupMappings"`,
			`"externalGroup"`,
			`"activatedBy"`,
			`"warning":`,
			`"message":`,
			`"lastVerifiableHash"`,
			`"brokenAtEventId"`,
		} {
			if strings.Contains(body, marker) {
				t.Fatalf("support bundle security summary %s leaked marker %q: %s", entryName, marker, body)
			}
		}
	}

	complianceBody := string(readBackupArchiveEntry(t, envelope.Data.StoragePath, "security/compliance-summary.json"))
	for _, marker := range []string{
		`"providerCount": 2`,
		`"enabledProviderCount": 2`,
		`"groupMappingCount": 1`,
		`"warningCount": 2`,
		`"breakGlass"`,
		`"activated": true`,
		`"auditIntegrity"`,
		`"messagePresent"`,
	} {
		if !strings.Contains(complianceBody, marker) {
			t.Fatalf("support bundle compliance summary missing retained operational marker %q: %s", marker, complianceBody)
		}
	}
	breakGlassBody := string(readBackupArchiveEntry(t, envelope.Data.StoragePath, "security/break-glass.json"))
	for _, marker := range []string{
		`"active": true`,
		`"activated": true`,
		`"warningPresent": true`,
	} {
		if !strings.Contains(breakGlassBody, marker) {
			t.Fatalf("support bundle break-glass summary missing retained operational marker %q: %s", marker, breakGlassBody)
		}
	}
}

func TestSupportBundleWorkflowSummaryDropsFreeformRequestText(t *testing.T) {
	srv, token, st := newBackupTestServerWithStore(t)
	const freeformMarker = "/var/lib/hexdns/workflow-summary-retained-text"
	changeRequest, err := st.CreateChangeRequest(context.Background(), store.ChangeRequestCreate{
		Title:                "Workflow summary " + freeformMarker,
		Description:          "description " + freeformMarker,
		Reason:               "reason " + freeformMarker,
		TicketRef:            "ticket-" + freeformMarker,
		ZoneID:               "zone-workflow-summary",
		ZoneName:             "workflow-summary.example.",
		RequesterActorID:     "actor-workflow-summary",
		RequesterPrincipalID: "principal-workflow-summary",
		RequesterDisplayName: "Requester " + freeformMarker,
		Items: []models.ChangeRequestItem{{
			Operation: models.ChangeOperationUpsertRecord,
			ZoneID:    "zone-workflow-summary",
			ZoneName:  "workflow-summary.example.",
			Record: &models.RecordChangePayload{
				Name:  "www",
				Type:  models.RecordTypeA,
				TTL:   300,
				Value: "192.0.2.10",
				Owner: "owner " + freeformMarker,
			},
			Payload: map[string]any{"operatorNote": freeformMarker},
		}},
	}, audit.Event{Action: "change_request.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateChangeRequest workflow summary guard: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/support-bundles", nil)
	req.Header.Set("Idempotency-Key", "test-support-workflow-summary-redaction")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("support bundle create failed: %d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data models.SupportBundle `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode support bundle: %v", err)
	}

	body := string(readBackupArchiveEntry(t, envelope.Data.StoragePath, "summary/change-requests.json"))
	for _, marker := range []string{
		freeformMarker,
		"title",
		"description",
		"reason",
		"ticketRef",
		"requesterDisplayName",
		"items",
		`"record"`,
		"payload",
		"operatorNote",
	} {
		if strings.Contains(body, marker) {
			t.Fatalf("support bundle workflow summary leaked marker %q: %s", marker, body)
		}
	}
	for _, marker := range []string{
		changeRequest.ID,
		changeRequest.RequestNumber,
		`"status": "draft"`,
		`"risk": "low"`,
		`"itemCount": 1`,
		`"upsert_record": 1`,
		"zone-workflow-summary",
		"workflow-summary.example.",
	} {
		if !strings.Contains(body, marker) {
			t.Fatalf("support bundle workflow summary missing retained operational marker %q: %s", marker, body)
		}
	}
}

func TestSupportBundleDeploymentSummaryDropsFreeformPlanText(t *testing.T) {
	srv, token, st := newBackupTestServerWithStore(t)
	const freeformMarker = "hexdns_tok_deployment_retained_text"
	now := time.Now().UTC().Format(time.RFC3339Nano)
	plan, err := st.CreateDeploymentPlan(context.Background(), store.DeploymentPlanCreate{
		Plan: models.DeploymentPlan{
			PlanNumber:    "DEP-SUPPORT-DEPLOYMENT-REDACTION",
			Name:          "Deployment plan " + freeformMarker,
			Environment:   models.DeploymentEnvironmentProduction,
			InventoryHash: strings.Repeat("b", 64),
			BundleVersion: "0.22.0-rc3",
			Status:        models.DeploymentStatusSimulated,
			Risk:          models.RiskHigh,
			ValidationResult: models.DeploymentValidationResult{
				Status:        models.TopologyValidationFail,
				Environment:   models.DeploymentEnvironmentProduction,
				Risk:          models.RiskCritical,
				InventoryHash: strings.Repeat("b", 64),
				Findings: []models.DeploymentValidationFinding{{
					RuleID:           "deployment.freeform." + freeformMarker,
					Severity:         "fail",
					Message:          "validation message " + freeformMarker,
					Remediation:      "remediation " + freeformMarker,
					AffectedResource: "resource " + freeformMarker,
					RiskImpact:       models.RiskCritical,
				}},
			},
			Waves: []models.DeploymentWave{{
				ID:          "wave-deployment-summary",
				Order:       1,
				Name:        "wave " + freeformMarker,
				Description: "description " + freeformMarker,
				Steps: []models.DeploymentPlanStep{{
					ID:               "step-deployment-summary",
					Name:             "step " + freeformMarker,
					TargetNodes:      []string{"node-deployment-summary"},
					TargetRoles:      []string{"resolver"},
					Preconditions:    []string{"precondition " + freeformMarker},
					ActionType:       "validate",
					Destructive:      true,
					RequiresApproval: true,
					RollbackStep:     "rollback " + freeformMarker,
					ExpectedResult:   "expected " + freeformMarker,
					TimeoutSeconds:   120,
					Status:           "planned",
				}},
			}},
			RollbackPlan: models.DeploymentRollbackPlan{
				ID:       "rollback-deployment-summary",
				Strategy: "strategy " + freeformMarker,
				Steps: []models.DeploymentPlanStep{{
					ID:               "rollback-step-deployment-summary",
					Name:             "rollback step " + freeformMarker,
					ActionType:       "rollback",
					RequiresApproval: true,
					ExpectedResult:   "rollback expected " + freeformMarker,
					Status:           "planned",
				}},
				Warnings:  []string{"rollback warning " + freeformMarker},
				CreatedAt: now,
			},
			AcceptanceGates: []models.DeploymentAcceptanceGate{{
				ID:       "gate-deployment-summary",
				Name:     "gate " + freeformMarker,
				Required: true,
				Checks:   []string{"check " + freeformMarker, "manager-ready"},
				Status:   "pending",
			}},
			SimulationResult: &models.DeploymentSimulationResult{
				ID:     "simulation-deployment-summary",
				Status: models.DeploymentStatusSimulated,
				StepResults: []models.AcceptanceCheck{{
					Name:     "simulation check " + freeformMarker,
					Status:   "pass",
					Message:  "simulation message " + freeformMarker,
					Metadata: map[string]any{"operatorNote": freeformMarker},
				}},
				Summary:     map[string]any{"operatorNote": freeformMarker, "steps": 1},
				SimulatedAt: now,
			},
			CreatedBy: "actor-deployment-summary",
			CreatedAt: now,
		},
	}, audit.Event{Action: "deployment.plan.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateDeploymentPlan deployment summary guard: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/support-bundles", nil)
	req.Header.Set("Idempotency-Key", "test-support-deployment-summary-redaction")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("support bundle create failed: %d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data models.SupportBundle `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode support bundle: %v", err)
	}

	body := string(readBackupArchiveEntry(t, envelope.Data.StoragePath, "summary/deployment-plans.json"))
	for _, marker := range []string{
		freeformMarker,
		`"name"`,
		"validationResult",
		"findings",
		"ruleId",
		"message",
		"remediation",
		"affectedResource",
		"waves",
		"description",
		"steps",
		"preconditions",
		"rollbackStep",
		"expectedResult",
		"rollbackPlan",
		"strategy",
		"warnings",
		"acceptanceGates",
		"checks",
		"simulationResult",
		`"summary"`,
		"metadata",
		"operatorNote",
	} {
		if strings.Contains(body, marker) {
			t.Fatalf("support bundle deployment summary leaked marker %q: %s", marker, body)
		}
	}
	for _, marker := range []string{
		plan.ID,
		plan.PlanNumber,
		`"environment": "production"`,
		`"status": "simulated"`,
		`"risk": "high"`,
		`"findingCount": 1`,
		`"fail": 1`,
		`"waveCount": 1`,
		`"stepCount": 1`,
		`"destructiveStepCount": 1`,
		`"approvalRequiredStepCount": 1`,
		`"validate": 1`,
		`"planned": 1`,
		`"gateCount": 1`,
		`"requiredGateCount": 1`,
		`"checkCount": 2`,
		`"stepResultCount": 1`,
		`"summaryMetricCount": 2`,
		`"createdBy": "actor-deployment-summary"`,
	} {
		if !strings.Contains(body, marker) {
			t.Fatalf("support bundle deployment summary missing retained operational marker %q: %s", marker, body)
		}
	}
}

func TestSupportBundleNodeHealthSummaryDropsFreeformTelemetryText(t *testing.T) {
	srv, token, st := newBackupTestServerWithStore(t)
	nodes, err := st.ListNodes(context.Background())
	if err != nil {
		t.Fatalf("ListNodes node summary guard: %v", err)
	}
	if len(nodes) == 0 {
		t.Fatal("seed store has no nodes for node summary guard")
	}
	nodeID := nodes[0].ID
	const freeformMarker = "hexdns_tok_node_health_retained_text"
	hostname := "node-health-" + freeformMarker
	site := "site-" + freeformMarker
	managementIP := "192.0.2.88"
	roles := []models.NodeRole{models.NodeRoleResolver}
	status := models.NodeStatusWarning
	if _, err := st.UpdateNode(context.Background(), nodeID, store.NodeUpdate{
		Hostname:     &hostname,
		Site:         &site,
		ManagementIP: &managementIP,
		Roles:        &roles,
		Status:       &status,
	}, audit.Event{Action: "node.updated", Result: "success"}); err != nil {
		t.Fatalf("UpdateNode node summary guard: %v", err)
	}
	certExpiresAt := time.Now().UTC().Add(time.Hour)
	certFingerprint := strings.Repeat("A", 64)
	if _, err := st.UpdateNodeCertificate(context.Background(), nodeID, store.NodeCertificateUpdate{
		Fingerprint: certFingerprint,
		Subject:     "CN=" + freeformMarker,
		ExpiresAt:   &certExpiresAt,
	}, audit.Event{Action: "node.certificate.updated", Result: "success"}); err != nil {
		t.Fatalf("UpdateNodeCertificate node summary guard: %v", err)
	}
	if _, err := st.RecordNodeHeartbeat(context.Background(), nodeID, models.NodeHeartbeat{
		Hostname:             hostname,
		Roles:                roles,
		AgentVersion:         "agent-node-health-summary-v1",
		ActiveConfigVersion:  "node-health-config-v1",
		LastKnownGoodVersion: "node-health-good-v1",
		ServiceHealth: []models.NodeServiceHealth{{
			Service:   "heartbeat-service-" + freeformMarker,
			Status:    "warning",
			Detail:    "heartbeat detail " + freeformMarker,
			CheckedAt: "2026-07-30T12:00:00Z",
		}},
		DiskFreeBytes:       2048,
		CurrentTime:         "2026-07-30T12:00:00Z",
		Warnings:            []string{"heartbeat warning " + freeformMarker},
		Errors:              []string{"heartbeat error " + freeformMarker},
		CertFingerprint:     certFingerprint,
		CertExpiresAt:       certExpiresAt.UTC().Format(time.RFC3339Nano),
		SignatureStatus:     "verified",
		HealthGateStatus:    "failed",
		ServiceReloadStatus: "blocked",
		RollbackStatus:      "skipped",
		Metadata:            map[string]any{"operatorNote": freeformMarker},
	}, audit.Event{Action: "node.heartbeat", Result: "success"}); err != nil {
		t.Fatalf("RecordNodeHeartbeat node summary guard: %v", err)
	}
	if _, err := st.RecordNodeServiceHealth(context.Background(), nodeID, []models.NodeServiceHealth{{
		Service:   "direct-service-" + freeformMarker,
		Status:    "failed",
		Detail:    "direct detail " + freeformMarker,
		CheckedAt: "2026-07-30T12:01:00Z",
	}}, audit.Event{Action: "node.service_health", Result: "success"}); err != nil {
		t.Fatalf("RecordNodeServiceHealth node summary guard: %v", err)
	}
	if _, err := st.RecordNodePreflight(context.Background(), nodeID, models.NodePreflightResult{
		Checks: []models.NodePreflightCheck{{
			Name:     "preflight " + freeformMarker,
			Severity: "warning",
			Status:   "failed",
			Detail:   "preflight detail " + freeformMarker,
		}},
	}, audit.Event{Action: "node.preflight", Result: "success"}); err != nil {
		t.Fatalf("RecordNodePreflight node summary guard: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/support-bundles", nil)
	req.Header.Set("Idempotency-Key", "test-support-node-health-summary-redaction")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("support bundle create failed: %d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data models.SupportBundle `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode support bundle: %v", err)
	}

	nodeBody := string(readBackupArchiveEntry(t, envelope.Data.StoragePath, "summary/nodes.json"))
	for _, marker := range []string{freeformMarker, `"hostname"`, `"site"`, `"managementIp"`, `"certSubject"`} {
		if strings.Contains(nodeBody, marker) {
			t.Fatalf("support bundle node summary leaked marker %q: %s", marker, nodeBody)
		}
	}
	for _, marker := range []string{nodeID, `"status": "critical"`, `"resolver"`, `"agentVersion": "agent-node-health-summary-v1"`, `"configVersion": "node-health-config-v1"`, certFingerprint} {
		if !strings.Contains(nodeBody, marker) {
			t.Fatalf("support bundle node summary missing retained operational marker %q: %s", marker, nodeBody)
		}
	}

	healthBody := string(readBackupArchiveEntry(t, envelope.Data.StoragePath, "summary/service-health.json"))
	for _, marker := range []string{
		freeformMarker,
		`"hostname"`,
		`"node"`,
		`"warnings"`,
		`"errors"`,
		`"metadata"`,
		`"serviceHealth"`,
		`"service"`,
		`"detail"`,
		`"preflight"`,
		`"checks"`,
		`"name"`,
		`"configApplies"`,
		`"result"`,
		"operatorNote",
	} {
		if strings.Contains(healthBody, marker) {
			t.Fatalf("support bundle service-health summary leaked marker %q: %s", marker, healthBody)
		}
	}
	for _, marker := range []string{
		nodeID,
		`"status": "critical"`,
		`"directServiceCount": 1`,
		`"serviceCount": 1`,
		`"warningCount": 1`,
		`"errorCount": 1`,
		`"metadataKeyCount": 1`,
		`"checkCount": 1`,
		`"failed": 1`,
		`"warning": 1`,
		`"signatureStatus": "verified"`,
		`"healthGateStatus": "failed"`,
		`"serviceReloadStatus": "blocked"`,
		`"rollbackStatus": "skipped"`,
	} {
		if !strings.Contains(healthBody, marker) {
			t.Fatalf("support bundle service-health summary missing retained operational marker %q: %s", marker, healthBody)
		}
	}
}

func TestSupportBundleCreateHonorsConfiguredRetentionDays(t *testing.T) {
	srv, token, st := newBackupTestServerWithStoreConfig(t, ServerConfig{SupportBundleRetentionDays: 2})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/support-bundles", nil)
	req.Header.Set("Idempotency-Key", "test-support-bundle-retention")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("unexpected support bundle status: %d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data models.SupportBundle `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode support bundle: %v", err)
	}
	createdAt, err := time.Parse(time.RFC3339Nano, envelope.Data.CreatedAt)
	if err != nil {
		t.Fatalf("parse support bundle createdAt: %v", err)
	}
	expiresAt, err := time.Parse(time.RFC3339Nano, envelope.Data.ExpiresAt)
	if err != nil {
		t.Fatalf("parse support bundle expiresAt: %v", err)
	}
	if age := expiresAt.Sub(createdAt); age < 47*time.Hour || age > 49*time.Hour {
		t.Fatalf("support bundle retention age=%s, want about 48h", age)
	}
	bundles := listSupportBundlesForTest(t, st)
	if len(bundles) != 1 || bundles[0].ExpiresAt != envelope.Data.ExpiresAt {
		t.Fatalf("stored support bundle mismatch: %#v", bundles)
	}
}

func TestBackupRestoreSupportReadEndpointsRejectRequestBodies(t *testing.T) {
	srv, token, _ := newBackupTestServerWithStore(t)

	createBackup := httptest.NewRequest(http.MethodPost, "/api/v1/backups", bytes.NewBufferString(`{"kind":"full"}`))
	createBackup.Header.Set("Idempotency-Key", "test-backup-read-body-create")
	authorize(createBackup, token)
	createBackupRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createBackupRec, createBackup)
	if createBackupRec.Code != http.StatusCreated {
		t.Fatalf("backup create failed: %d body=%s", createBackupRec.Code, createBackupRec.Body.String())
	}
	var backupEnvelope struct {
		Data models.BackupJob `json:"data"`
	}
	if err := json.Unmarshal(createBackupRec.Body.Bytes(), &backupEnvelope); err != nil {
		t.Fatalf("decode backup create: %v", err)
	}
	if backupEnvelope.Data.ID == "" || backupEnvelope.Data.StoragePath == "" {
		t.Fatalf("backup create missing state markers: %#v", backupEnvelope.Data)
	}

	createSupport := httptest.NewRequest(http.MethodPost, "/api/v1/support-bundles", nil)
	createSupport.Header.Set("Idempotency-Key", "test-support-read-body-create")
	authorize(createSupport, token)
	createSupportRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createSupportRec, createSupport)
	if createSupportRec.Code != http.StatusCreated {
		t.Fatalf("support bundle create failed: %d body=%s", createSupportRec.Code, createSupportRec.Body.String())
	}
	var supportEnvelope struct {
		Data models.SupportBundle `json:"data"`
	}
	if err := json.Unmarshal(createSupportRec.Body.Bytes(), &supportEnvelope); err != nil {
		t.Fatalf("decode support bundle create: %v", err)
	}
	if supportEnvelope.Data.ID == "" || supportEnvelope.Data.StoragePath == "" {
		t.Fatalf("support bundle create missing state markers: %#v", supportEnvelope.Data)
	}

	cases := []struct {
		name      string
		path      string
		forbidden []string
	}{
		{
			name:      "backup list",
			path:      "/api/v1/backups",
			forbidden: []string{backupEnvelope.Data.ID, backupEnvelope.Data.StoragePath, backupEnvelope.Data.ChecksumSHA256},
		},
		{
			name:      "backup detail",
			path:      "/api/v1/backups/" + backupEnvelope.Data.ID,
			forbidden: []string{backupEnvelope.Data.ID, backupEnvelope.Data.StoragePath, backupEnvelope.Data.ChecksumSHA256},
		},
		{
			name:      "backup manifest",
			path:      "/api/v1/backups/" + backupEnvelope.Data.ID + "/manifest",
			forbidden: []string{backupEnvelope.Data.ID, backupEnvelope.Data.ManifestPath, "archiveChecksumSha256"},
		},
		{
			name:      "backup download",
			path:      "/api/v1/backups/" + backupEnvelope.Data.ID + "/download",
			forbidden: []string{backupEnvelope.Data.ID, backupEnvelope.Data.StoragePath, backupEnvelope.Data.ChecksumSHA256},
		},
		{
			name:      "restore list",
			path:      "/api/v1/restores",
			forbidden: []string{"restoreNumber", "backupId"},
		},
		{
			name:      "restore detail",
			path:      "/api/v1/restores/nonexistent-restore",
			forbidden: []string{"RESTORE_GET_FAILED", "not found"},
		},
		{
			name:      "support list",
			path:      "/api/v1/support-bundles",
			forbidden: []string{supportEnvelope.Data.ID, supportEnvelope.Data.StoragePath, supportEnvelope.Data.ChecksumSHA256},
		},
		{
			name:      "support detail",
			path:      "/api/v1/support-bundles/" + supportEnvelope.Data.ID,
			forbidden: []string{supportEnvelope.Data.ID, supportEnvelope.Data.StoragePath, supportEnvelope.Data.ChecksumSHA256},
		},
		{
			name:      "support manifest",
			path:      "/api/v1/support-bundles/" + supportEnvelope.Data.ID + "/manifest",
			forbidden: []string{supportEnvelope.Data.ID, supportEnvelope.Data.ManifestPath, "redactionPolicy"},
		},
		{
			name:      "support download",
			path:      "/api/v1/support-bundles/" + supportEnvelope.Data.ID + "/download",
			forbidden: []string{supportEnvelope.Data.ID, supportEnvelope.Data.StoragePath, supportEnvelope.Data.ChecksumSHA256},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, strings.NewReader(`{"unexpected":true}`))
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "REQUEST_BODY_NOT_ALLOWED" {
				t.Fatalf("expected request body rejection, got %d body=%s", rec.Code, rec.Body.String())
			}
			for _, marker := range tc.forbidden {
				if marker != "" && strings.Contains(rec.Body.String(), marker) {
					t.Fatalf("response leaked backup/support state marker %q: %s", marker, rec.Body.String())
				}
			}
		})
	}
}

func TestBackupRestoreSupportDownloadStreamsRetainedArchive(t *testing.T) {
	srv, token := newBackupTestServer(t)
	backup := createBackupJobForTest(t, srv, token, "test-download-stream-backup")

	createSupport := httptest.NewRequest(http.MethodPost, "/api/v1/support-bundles", nil)
	createSupport.Header.Set("Idempotency-Key", "test-download-stream-support")
	authorize(createSupport, token)
	createSupportRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createSupportRec, createSupport)
	if createSupportRec.Code != http.StatusCreated {
		t.Fatalf("support bundle create failed: %d body=%s", createSupportRec.Code, createSupportRec.Body.String())
	}
	var supportEnvelope struct {
		Data models.SupportBundle `json:"data"`
	}
	if err := json.Unmarshal(createSupportRec.Body.Bytes(), &supportEnvelope); err != nil {
		t.Fatalf("decode support bundle create: %v", err)
	}
	support := supportEnvelope.Data

	cases := []struct {
		name         string
		path         string
		storagePath  string
		checksum     string
		artifactType string
		filenamePart string
	}{
		{
			name:         "backup download",
			path:         "/api/v1/backups/" + backup.ID + "/download",
			storagePath:  backup.StoragePath,
			checksum:     backup.ChecksumSHA256,
			artifactType: "backup",
			filenamePart: backup.BackupNumber,
		},
		{
			name:         "support download",
			path:         "/api/v1/support-bundles/" + support.ID + "/download",
			storagePath:  support.StoragePath,
			checksum:     support.ChecksumSHA256,
			artifactType: "support-bundle",
			filenamePart: support.BundleNumber,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wantBody, err := os.ReadFile(tc.storagePath)
			if err != nil {
				t.Fatalf("read retained archive: %v", err)
			}
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("download stream status=%d body=%s", rec.Code, rec.Body.String())
			}
			if !bytes.Equal(rec.Body.Bytes(), wantBody) {
				t.Fatalf("download stream body length=%d, want retained archive length=%d", rec.Body.Len(), len(wantBody))
			}
			if rec.Header().Get("Content-Type") != "application/gzip" {
				t.Fatalf("Content-Type=%q, want application/gzip", rec.Header().Get("Content-Type"))
			}
			if rec.Header().Get("X-Archive-Type") != tc.artifactType {
				t.Fatalf("X-Archive-Type=%q, want %q", rec.Header().Get("X-Archive-Type"), tc.artifactType)
			}
			if rec.Header().Get("X-Checksum-Sha256") != strings.ToLower(tc.checksum) {
				t.Fatalf("X-Checksum-Sha256=%q, want %q", rec.Header().Get("X-Checksum-Sha256"), strings.ToLower(tc.checksum))
			}
			contentDisposition := rec.Header().Get("Content-Disposition")
			if !strings.Contains(contentDisposition, `attachment;`) || !strings.Contains(contentDisposition, tc.filenamePart+".tar.gz") {
				t.Fatalf("Content-Disposition=%q, want attachment filename containing %q", contentDisposition, tc.filenamePart+".tar.gz")
			}
			if strings.Contains(rec.Body.String(), tc.storagePath) {
				t.Fatalf("download stream leaked local storage path")
			}
		})
	}
}

func TestBackupRestoreSupportDownloadRejectsCorruptArchiveBeforeDisclosure(t *testing.T) {
	srv, token := newBackupTestServer(t)
	backup := createBackupJobForTest(t, srv, token, "test-download-corrupt-backup")

	createSupport := httptest.NewRequest(http.MethodPost, "/api/v1/support-bundles", nil)
	createSupport.Header.Set("Idempotency-Key", "test-download-corrupt-support")
	authorize(createSupport, token)
	createSupportRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createSupportRec, createSupport)
	if createSupportRec.Code != http.StatusCreated {
		t.Fatalf("support bundle create failed: %d body=%s", createSupportRec.Code, createSupportRec.Body.String())
	}
	var supportEnvelope struct {
		Data models.SupportBundle `json:"data"`
	}
	if err := json.Unmarshal(createSupportRec.Body.Bytes(), &supportEnvelope); err != nil {
		t.Fatalf("decode support bundle create: %v", err)
	}
	support := supportEnvelope.Data

	cases := []struct {
		name        string
		path        string
		storagePath string
		checksum    string
		wantCode    string
	}{
		{
			name:        "backup download",
			path:        "/api/v1/backups/" + backup.ID + "/download",
			storagePath: backup.StoragePath,
			checksum:    backup.ChecksumSHA256,
			wantCode:    "BACKUP_ARTIFACT_UNAVAILABLE",
		},
		{
			name:        "support download",
			path:        "/api/v1/support-bundles/" + support.ID + "/download",
			storagePath: support.StoragePath,
			checksum:    support.ChecksumSHA256,
			wantCode:    "SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tamperArchiveFirstByte(t, tc.storagePath)
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusConflict || responseErrorCode(t, rec) != tc.wantCode {
				t.Fatalf("corrupt download status/code=%d/%s body=%s, want 409 %s", rec.Code, responseErrorCode(t, rec), rec.Body.String(), tc.wantCode)
			}
			for _, marker := range []string{tc.storagePath, tc.checksum, "Content-Disposition", "application/gzip"} {
				if marker != "" && strings.Contains(rec.Body.String(), marker) {
					t.Fatalf("corrupt download leaked marker %q: %s", marker, rec.Body.String())
				}
			}
		})
	}
}

func TestBackupSupportArtifactReadsRejectExpiredArtifactsBeforeDisclosure(t *testing.T) {
	srv, token, st := newBackupTestServerWithStore(t)
	sourceBackup := createBackupJobForTest(t, srv, token, "test-expired-artifact-backup-source")
	expiredAt := time.Now().UTC().Add(-time.Hour).Format(time.RFC3339Nano)
	expiredBackup, err := st.CreateBackupJob(context.Background(), store.BackupJobCreate{
		BackupNumber:     "BKP-EXPIRED-ARTIFACT-GUARD",
		Kind:             sourceBackup.Kind,
		Status:           models.BackupStatusExpired,
		RequestedBy:      sourceBackup.RequestedBy,
		StoragePath:      sourceBackup.StoragePath,
		ManifestPath:     sourceBackup.ManifestPath,
		SizeBytes:        sourceBackup.SizeBytes,
		ChecksumSHA256:   sourceBackup.ChecksumSHA256,
		EncryptionStatus: sourceBackup.EncryptionStatus,
		Manifest:         *sourceBackup.Manifest,
		Artifacts:        sourceBackup.Manifest.Artifacts,
		StartedAt:        sourceBackup.StartedAt,
		CompletedAt:      sourceBackup.CompletedAt,
		ExpiresAt:        expiredAt,
	}, audit.Event{Action: "backup.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateBackupJob expired artifact guard: %v", err)
	}

	createSupport := httptest.NewRequest(http.MethodPost, "/api/v1/support-bundles", nil)
	createSupport.Header.Set("Idempotency-Key", "test-expired-artifact-support-source")
	authorize(createSupport, token)
	createSupportRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createSupportRec, createSupport)
	if createSupportRec.Code != http.StatusCreated {
		t.Fatalf("support bundle create setup failed: %d body=%s", createSupportRec.Code, createSupportRec.Body.String())
	}
	var supportEnvelope struct {
		Data models.SupportBundle `json:"data"`
	}
	if err := json.Unmarshal(createSupportRec.Body.Bytes(), &supportEnvelope); err != nil {
		t.Fatalf("decode support bundle create setup: %v", err)
	}
	sourceSupport := supportEnvelope.Data
	expiredSupport, err := st.CreateSupportBundle(context.Background(), store.SupportBundleCreate{
		BundleNumber:   "SUP-EXPIRED-ARTIFACT-GUARD",
		Status:         models.SupportBundleStatusExpired,
		RequestedBy:    sourceSupport.RequestedBy,
		StoragePath:    sourceSupport.StoragePath,
		ManifestPath:   sourceSupport.ManifestPath,
		Sanitized:      sourceSupport.Sanitized,
		SizeBytes:      sourceSupport.SizeBytes,
		ChecksumSHA256: sourceSupport.ChecksumSHA256,
		Manifest:       *sourceSupport.Manifest,
		ExpiresAt:      expiredAt,
	}, audit.Event{Action: "support_bundle.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateSupportBundle expired artifact guard: %v", err)
	}

	cases := []struct {
		name      string
		path      string
		wantCode  string
		forbidden []string
	}{
		{
			name:      "backup manifest",
			path:      "/api/v1/backups/" + expiredBackup.ID + "/manifest",
			wantCode:  "BACKUP_ARTIFACT_UNAVAILABLE",
			forbidden: []string{expiredBackup.StoragePath, expiredBackup.ManifestPath, expiredBackup.ChecksumSHA256, "archiveChecksumSha256"},
		},
		{
			name:      "backup download",
			path:      "/api/v1/backups/" + expiredBackup.ID + "/download",
			wantCode:  "BACKUP_ARTIFACT_UNAVAILABLE",
			forbidden: []string{expiredBackup.StoragePath, expiredBackup.ManifestPath, expiredBackup.ChecksumSHA256},
		},
		{
			name:      "support manifest",
			path:      "/api/v1/support-bundles/" + expiredSupport.ID + "/manifest",
			wantCode:  "SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE",
			forbidden: []string{expiredSupport.StoragePath, expiredSupport.ManifestPath, expiredSupport.ChecksumSHA256, "redactionPolicy"},
		},
		{
			name:      "support download",
			path:      "/api/v1/support-bundles/" + expiredSupport.ID + "/download",
			wantCode:  "SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE",
			forbidden: []string{expiredSupport.StoragePath, expiredSupport.ManifestPath, expiredSupport.ChecksumSHA256},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusConflict || responseErrorCode(t, rec) != tc.wantCode {
				t.Fatalf("artifact read status/code=%d/%s body=%s, want 409 %s", rec.Code, responseErrorCode(t, rec), rec.Body.String(), tc.wantCode)
			}
			for _, marker := range tc.forbidden {
				if marker != "" && strings.Contains(rec.Body.String(), marker) {
					t.Fatalf("expired artifact read leaked marker %q: %s", marker, rec.Body.String())
				}
			}
		})
	}
}

func TestBackupSupportArtifactReadsRejectMissingArchiveMaterial(t *testing.T) {
	srv, token, st := newBackupTestServerWithStore(t)
	sourceBackup := createBackupJobForTest(t, srv, token, "test-missing-archive-material-backup-source")
	unexpiredAt := time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano)
	backup, err := st.CreateBackupJob(context.Background(), store.BackupJobCreate{
		BackupNumber:     "BKP-MISSING-ARCHIVE-GUARD",
		Kind:             sourceBackup.Kind,
		Status:           models.BackupStatusSucceeded,
		RequestedBy:      sourceBackup.RequestedBy,
		StoragePath:      "",
		ManifestPath:     "/sensitive/missing-archive-backup.json",
		SizeBytes:        sourceBackup.SizeBytes,
		ChecksumSHA256:   strings.Repeat("e", 64),
		EncryptionStatus: sourceBackup.EncryptionStatus,
		Manifest:         *sourceBackup.Manifest,
		Artifacts:        sourceBackup.Manifest.Artifacts,
		StartedAt:        sourceBackup.StartedAt,
		CompletedAt:      sourceBackup.CompletedAt,
		ExpiresAt:        unexpiredAt,
	}, audit.Event{Action: "backup.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateBackupJob missing archive guard: %v", err)
	}

	createSupport := httptest.NewRequest(http.MethodPost, "/api/v1/support-bundles", nil)
	createSupport.Header.Set("Idempotency-Key", "test-missing-archive-material-support-source")
	authorize(createSupport, token)
	createSupportRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createSupportRec, createSupport)
	if createSupportRec.Code != http.StatusCreated {
		t.Fatalf("support bundle create setup failed: %d body=%s", createSupportRec.Code, createSupportRec.Body.String())
	}
	var supportEnvelope struct {
		Data models.SupportBundle `json:"data"`
	}
	if err := json.Unmarshal(createSupportRec.Body.Bytes(), &supportEnvelope); err != nil {
		t.Fatalf("decode support bundle create setup: %v", err)
	}
	sourceSupport := supportEnvelope.Data
	support, err := st.CreateSupportBundle(context.Background(), store.SupportBundleCreate{
		BundleNumber:   "SUP-MISSING-ARCHIVE-GUARD",
		Status:         models.SupportBundleStatusSucceeded,
		RequestedBy:    sourceSupport.RequestedBy,
		StoragePath:    "/sensitive/missing-archive-support.tar.gz",
		ManifestPath:   "/sensitive/missing-archive-support.json",
		Sanitized:      sourceSupport.Sanitized,
		SizeBytes:      sourceSupport.SizeBytes,
		ChecksumSHA256: "not-a-sha256",
		Manifest:       *sourceSupport.Manifest,
		ExpiresAt:      unexpiredAt,
	}, audit.Event{Action: "support_bundle.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateSupportBundle missing archive guard: %v", err)
	}

	cases := []struct {
		name      string
		path      string
		wantCode  string
		forbidden []string
	}{
		{
			name:      "backup manifest",
			path:      "/api/v1/backups/" + backup.ID + "/manifest",
			wantCode:  "BACKUP_ARTIFACT_UNAVAILABLE",
			forbidden: []string{backup.ManifestPath, backup.ChecksumSHA256, "archiveChecksumSha256"},
		},
		{
			name:      "backup download",
			path:      "/api/v1/backups/" + backup.ID + "/download",
			wantCode:  "BACKUP_ARTIFACT_UNAVAILABLE",
			forbidden: []string{backup.ManifestPath, backup.ChecksumSHA256, "storagePath"},
		},
		{
			name:      "support manifest",
			path:      "/api/v1/support-bundles/" + support.ID + "/manifest",
			wantCode:  "SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE",
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, "redactionPolicy"},
		},
		{
			name:      "support download",
			path:      "/api/v1/support-bundles/" + support.ID + "/download",
			wantCode:  "SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE",
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, "checksumSha256"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusConflict || responseErrorCode(t, rec) != tc.wantCode {
				t.Fatalf("artifact read status/code=%d/%s body=%s, want 409 %s", rec.Code, responseErrorCode(t, rec), rec.Body.String(), tc.wantCode)
			}
			for _, marker := range tc.forbidden {
				if marker != "" && strings.Contains(rec.Body.String(), marker) {
					t.Fatalf("missing archive material read leaked marker %q: %s", marker, rec.Body.String())
				}
			}
		})
	}
}

func TestBackupSupportArtifactReadsRejectPaddedArchivePaths(t *testing.T) {
	srv, token, st := newBackupTestServerWithStore(t)
	sourceBackup := createBackupJobForTest(t, srv, token, "test-padded-archive-path-backup-source")
	unexpiredAt := time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano)
	backupManifest := *sourceBackup.Manifest
	backupManifest.BackupNumber = "BKP-PADDED-ARCHIVE-PATH-GUARD"
	backupManifest.ArchiveChecksumSHA256 = strings.Repeat("c", 64)
	backup, err := st.CreateBackupJob(context.Background(), store.BackupJobCreate{
		BackupNumber:     backupManifest.BackupNumber,
		Kind:             sourceBackup.Kind,
		Status:           models.BackupStatusSucceeded,
		RequestedBy:      sourceBackup.RequestedBy,
		StoragePath:      " /sensitive/padded-archive-path-backup.tar.gz ",
		ManifestPath:     "/sensitive/padded-archive-path-backup.json",
		SizeBytes:        sourceBackup.SizeBytes,
		ChecksumSHA256:   backupManifest.ArchiveChecksumSHA256,
		EncryptionStatus: sourceBackup.EncryptionStatus,
		Manifest:         backupManifest,
		Artifacts:        backupManifest.Artifacts,
		StartedAt:        sourceBackup.StartedAt,
		CompletedAt:      sourceBackup.CompletedAt,
		ExpiresAt:        unexpiredAt,
	}, audit.Event{Action: "backup.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateBackupJob padded archive path guard: %v", err)
	}

	createSupport := httptest.NewRequest(http.MethodPost, "/api/v1/support-bundles", nil)
	createSupport.Header.Set("Idempotency-Key", "test-padded-archive-path-support-source")
	authorize(createSupport, token)
	createSupportRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createSupportRec, createSupport)
	if createSupportRec.Code != http.StatusCreated {
		t.Fatalf("support bundle create setup failed: %d body=%s", createSupportRec.Code, createSupportRec.Body.String())
	}
	var supportEnvelope struct {
		Data models.SupportBundle `json:"data"`
	}
	if err := json.Unmarshal(createSupportRec.Body.Bytes(), &supportEnvelope); err != nil {
		t.Fatalf("decode support bundle create setup: %v", err)
	}
	sourceSupport := supportEnvelope.Data
	supportManifest := *sourceSupport.Manifest
	supportManifest.BundleNumber = "SUP-PADDED-ARCHIVE-PATH-GUARD"
	supportManifest.ArchiveChecksumSHA256 = strings.Repeat("d", 64)
	support, err := st.CreateSupportBundle(context.Background(), store.SupportBundleCreate{
		BundleNumber:   supportManifest.BundleNumber,
		Status:         models.SupportBundleStatusSucceeded,
		RequestedBy:    sourceSupport.RequestedBy,
		StoragePath:    " /sensitive/padded-archive-path-support.tar.gz ",
		ManifestPath:   "/sensitive/padded-archive-path-support.json",
		Sanitized:      sourceSupport.Sanitized,
		SizeBytes:      sourceSupport.SizeBytes,
		ChecksumSHA256: supportManifest.ArchiveChecksumSHA256,
		Manifest:       supportManifest,
		ExpiresAt:      unexpiredAt,
	}, audit.Event{Action: "support_bundle.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateSupportBundle padded archive path guard: %v", err)
	}

	cases := []struct {
		name      string
		path      string
		wantCode  string
		forbidden []string
	}{
		{
			name:      "backup manifest",
			path:      "/api/v1/backups/" + backup.ID + "/manifest",
			wantCode:  "BACKUP_ARTIFACT_UNAVAILABLE",
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, "archiveChecksumSha256", "padded-archive-path-backup"},
		},
		{
			name:      "backup download",
			path:      "/api/v1/backups/" + backup.ID + "/download",
			wantCode:  "BACKUP_ARTIFACT_UNAVAILABLE",
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, "checksumSha256", "padded-archive-path-backup"},
		},
		{
			name:      "support manifest",
			path:      "/api/v1/support-bundles/" + support.ID + "/manifest",
			wantCode:  "SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE",
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, "redactionPolicy", "padded-archive-path-support"},
		},
		{
			name:      "support download",
			path:      "/api/v1/support-bundles/" + support.ID + "/download",
			wantCode:  "SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE",
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, "checksumSha256", "padded-archive-path-support"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusConflict || responseErrorCode(t, rec) != tc.wantCode {
				t.Fatalf("padded archive path read status/code=%d/%s body=%s, want 409 %s", rec.Code, responseErrorCode(t, rec), rec.Body.String(), tc.wantCode)
			}
			for _, marker := range tc.forbidden {
				if marker != "" && strings.Contains(rec.Body.String(), marker) {
					t.Fatalf("padded archive path read leaked marker %q: %s", marker, rec.Body.String())
				}
			}
		})
	}
}

func TestBackupSupportArtifactReadsRejectPaddedManifestPaths(t *testing.T) {
	srv, token, st := newBackupTestServerWithStore(t)
	sourceBackup := createBackupJobForTest(t, srv, token, "test-padded-manifest-path-backup-source")
	unexpiredAt := time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano)
	backupManifest := *sourceBackup.Manifest
	backupManifest.BackupNumber = "BKP-PADDED-MANIFEST-PATH-GUARD"
	backupManifest.ArchiveChecksumSHA256 = strings.Repeat("a", 64)
	backup, err := st.CreateBackupJob(context.Background(), store.BackupJobCreate{
		BackupNumber:     backupManifest.BackupNumber,
		Kind:             sourceBackup.Kind,
		Status:           models.BackupStatusSucceeded,
		RequestedBy:      sourceBackup.RequestedBy,
		StoragePath:      "/sensitive/padded-manifest-path-backup.tar.gz",
		ManifestPath:     " /sensitive/padded-manifest-path-backup.json ",
		SizeBytes:        sourceBackup.SizeBytes,
		ChecksumSHA256:   backupManifest.ArchiveChecksumSHA256,
		EncryptionStatus: sourceBackup.EncryptionStatus,
		Manifest:         backupManifest,
		Artifacts:        backupManifest.Artifacts,
		StartedAt:        sourceBackup.StartedAt,
		CompletedAt:      sourceBackup.CompletedAt,
		ExpiresAt:        unexpiredAt,
	}, audit.Event{Action: "backup.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateBackupJob padded manifest path guard: %v", err)
	}

	createSupport := httptest.NewRequest(http.MethodPost, "/api/v1/support-bundles", nil)
	createSupport.Header.Set("Idempotency-Key", "test-padded-manifest-path-support-source")
	authorize(createSupport, token)
	createSupportRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createSupportRec, createSupport)
	if createSupportRec.Code != http.StatusCreated {
		t.Fatalf("support bundle create setup failed: %d body=%s", createSupportRec.Code, createSupportRec.Body.String())
	}
	var supportEnvelope struct {
		Data models.SupportBundle `json:"data"`
	}
	if err := json.Unmarshal(createSupportRec.Body.Bytes(), &supportEnvelope); err != nil {
		t.Fatalf("decode support bundle create setup: %v", err)
	}
	sourceSupport := supportEnvelope.Data
	supportManifest := *sourceSupport.Manifest
	supportManifest.BundleNumber = "SUP-PADDED-MANIFEST-PATH-GUARD"
	supportManifest.ArchiveChecksumSHA256 = strings.Repeat("b", 64)
	support, err := st.CreateSupportBundle(context.Background(), store.SupportBundleCreate{
		BundleNumber:   supportManifest.BundleNumber,
		Status:         models.SupportBundleStatusSucceeded,
		RequestedBy:    sourceSupport.RequestedBy,
		StoragePath:    "/sensitive/padded-manifest-path-support.tar.gz",
		ManifestPath:   " /sensitive/padded-manifest-path-support.json ",
		Sanitized:      sourceSupport.Sanitized,
		SizeBytes:      sourceSupport.SizeBytes,
		ChecksumSHA256: supportManifest.ArchiveChecksumSHA256,
		Manifest:       supportManifest,
		ExpiresAt:      unexpiredAt,
	}, audit.Event{Action: "support_bundle.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateSupportBundle padded manifest path guard: %v", err)
	}

	readCases := []struct {
		name      string
		path      string
		forbidden []string
	}{
		{
			name:      "backup list",
			path:      "/api/v1/backups",
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, "padded-manifest-path-backup"},
		},
		{
			name:      "backup detail",
			path:      "/api/v1/backups/" + backup.ID,
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, "padded-manifest-path-backup"},
		},
		{
			name:      "support list",
			path:      "/api/v1/support-bundles",
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, "padded-manifest-path-support"},
		},
		{
			name:      "support detail",
			path:      "/api/v1/support-bundles/" + support.ID,
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, "padded-manifest-path-support"},
		},
	}
	for _, tc := range readCases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("padded manifest path metadata read status=%d body=%s, want 200", rec.Code, rec.Body.String())
			}
			for _, marker := range tc.forbidden {
				if marker != "" && strings.Contains(rec.Body.String(), marker) {
					t.Fatalf("padded manifest path metadata read leaked marker %q: %s", marker, rec.Body.String())
				}
			}
		})
	}

	artifactCases := []struct {
		name      string
		path      string
		wantCode  string
		forbidden []string
	}{
		{
			name:      "backup manifest",
			path:      "/api/v1/backups/" + backup.ID + "/manifest",
			wantCode:  "BACKUP_ARTIFACT_UNAVAILABLE",
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, "archiveChecksumSha256", "padded-manifest-path-backup"},
		},
		{
			name:      "backup download",
			path:      "/api/v1/backups/" + backup.ID + "/download",
			wantCode:  "BACKUP_ARTIFACT_UNAVAILABLE",
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, "checksumSha256", "padded-manifest-path-backup"},
		},
		{
			name:      "support manifest",
			path:      "/api/v1/support-bundles/" + support.ID + "/manifest",
			wantCode:  "SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE",
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, "redactionPolicy", "padded-manifest-path-support"},
		},
		{
			name:      "support download",
			path:      "/api/v1/support-bundles/" + support.ID + "/download",
			wantCode:  "SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE",
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, "checksumSha256", "padded-manifest-path-support"},
		},
	}
	for _, tc := range artifactCases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusConflict || responseErrorCode(t, rec) != tc.wantCode {
				t.Fatalf("padded manifest path artifact read status/code=%d/%s body=%s, want 409 %s", rec.Code, responseErrorCode(t, rec), rec.Body.String(), tc.wantCode)
			}
			for _, marker := range tc.forbidden {
				if marker != "" && strings.Contains(rec.Body.String(), marker) {
					t.Fatalf("padded manifest path artifact read leaked marker %q: %s", marker, rec.Body.String())
				}
			}
		})
	}
}

func TestBackupSupportArtifactReadsRejectControlLocalPaths(t *testing.T) {
	srv, token, st := newBackupTestServerWithStore(t)
	sourceBackup := createBackupJobForTest(t, srv, token, "test-control-local-path-backup-source")
	unexpiredAt := time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano)
	backupManifest := *sourceBackup.Manifest
	backupManifest.BackupNumber = "BKP-CONTROL-ARCHIVE-PATH-GUARD"
	backupManifest.ArchiveChecksumSHA256 = strings.Repeat("c", 64)
	backup, err := st.CreateBackupJob(context.Background(), store.BackupJobCreate{
		BackupNumber:     backupManifest.BackupNumber,
		Kind:             sourceBackup.Kind,
		Status:           models.BackupStatusSucceeded,
		RequestedBy:      sourceBackup.RequestedBy,
		StoragePath:      "/sensitive/control-archive\n-path-backup.tar.gz",
		ManifestPath:     "/sensitive/control-archive-path-backup.json",
		SizeBytes:        sourceBackup.SizeBytes,
		ChecksumSHA256:   backupManifest.ArchiveChecksumSHA256,
		EncryptionStatus: sourceBackup.EncryptionStatus,
		Manifest:         backupManifest,
		Artifacts:        backupManifest.Artifacts,
		StartedAt:        sourceBackup.StartedAt,
		CompletedAt:      sourceBackup.CompletedAt,
		ExpiresAt:        unexpiredAt,
	}, audit.Event{Action: "backup.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateBackupJob control local path guard: %v", err)
	}

	createSupport := httptest.NewRequest(http.MethodPost, "/api/v1/support-bundles", nil)
	createSupport.Header.Set("Idempotency-Key", "test-control-local-path-support-source")
	authorize(createSupport, token)
	createSupportRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createSupportRec, createSupport)
	if createSupportRec.Code != http.StatusCreated {
		t.Fatalf("support bundle create setup failed: %d body=%s", createSupportRec.Code, createSupportRec.Body.String())
	}
	var supportEnvelope struct {
		Data models.SupportBundle `json:"data"`
	}
	if err := json.Unmarshal(createSupportRec.Body.Bytes(), &supportEnvelope); err != nil {
		t.Fatalf("decode support bundle create setup: %v", err)
	}
	sourceSupport := supportEnvelope.Data
	supportManifest := *sourceSupport.Manifest
	supportManifest.BundleNumber = "SUP-CONTROL-MANIFEST-PATH-GUARD"
	supportManifest.ArchiveChecksumSHA256 = strings.Repeat("d", 64)
	support, err := st.CreateSupportBundle(context.Background(), store.SupportBundleCreate{
		BundleNumber:   supportManifest.BundleNumber,
		Status:         models.SupportBundleStatusSucceeded,
		RequestedBy:    sourceSupport.RequestedBy,
		StoragePath:    "/sensitive/control-manifest-path-support.tar.gz",
		ManifestPath:   "/sensitive/control-manifest\n-path-support.json",
		Sanitized:      sourceSupport.Sanitized,
		SizeBytes:      sourceSupport.SizeBytes,
		ChecksumSHA256: supportManifest.ArchiveChecksumSHA256,
		Manifest:       supportManifest,
		ExpiresAt:      unexpiredAt,
	}, audit.Event{Action: "support_bundle.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateSupportBundle control local path guard: %v", err)
	}

	readCases := []struct {
		name      string
		path      string
		forbidden []string
	}{
		{
			name:      "backup list",
			path:      "/api/v1/backups",
			forbidden: []string{backup.ManifestPath, backup.ChecksumSHA256, "control-archive"},
		},
		{
			name:      "backup detail",
			path:      "/api/v1/backups/" + backup.ID,
			forbidden: []string{backup.ManifestPath, backup.ChecksumSHA256, "control-archive"},
		},
		{
			name:      "support list",
			path:      "/api/v1/support-bundles",
			forbidden: []string{support.StoragePath, support.ChecksumSHA256, "control-manifest"},
		},
		{
			name:      "support detail",
			path:      "/api/v1/support-bundles/" + support.ID,
			forbidden: []string{support.StoragePath, support.ChecksumSHA256, "control-manifest"},
		},
	}
	for _, tc := range readCases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("control local path metadata read status=%d body=%s, want 200", rec.Code, rec.Body.String())
			}
			for _, marker := range tc.forbidden {
				if marker != "" && strings.Contains(rec.Body.String(), marker) {
					t.Fatalf("control local path metadata read leaked marker %q: %s", marker, rec.Body.String())
				}
			}
		})
	}

	artifactCases := []struct {
		name      string
		path      string
		wantCode  string
		forbidden []string
	}{
		{
			name:      "backup manifest",
			path:      "/api/v1/backups/" + backup.ID + "/manifest",
			wantCode:  "BACKUP_ARTIFACT_UNAVAILABLE",
			forbidden: []string{backup.ManifestPath, backup.ChecksumSHA256, "archiveChecksumSha256", "control-archive"},
		},
		{
			name:      "backup download",
			path:      "/api/v1/backups/" + backup.ID + "/download",
			wantCode:  "BACKUP_ARTIFACT_UNAVAILABLE",
			forbidden: []string{backup.ManifestPath, backup.ChecksumSHA256, "checksumSha256", "control-archive"},
		},
		{
			name:      "support manifest",
			path:      "/api/v1/support-bundles/" + support.ID + "/manifest",
			wantCode:  "SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE",
			forbidden: []string{support.StoragePath, support.ChecksumSHA256, "redactionPolicy", "control-manifest"},
		},
		{
			name:      "support download",
			path:      "/api/v1/support-bundles/" + support.ID + "/download",
			wantCode:  "SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE",
			forbidden: []string{support.StoragePath, support.ChecksumSHA256, "checksumSha256", "control-manifest"},
		},
	}
	for _, tc := range artifactCases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusConflict || responseErrorCode(t, rec) != tc.wantCode {
				t.Fatalf("control local path artifact read status/code=%d/%s body=%s, want 409 %s", rec.Code, responseErrorCode(t, rec), rec.Body.String(), tc.wantCode)
			}
			for _, marker := range tc.forbidden {
				if marker != "" && strings.Contains(rec.Body.String(), marker) {
					t.Fatalf("control local path artifact read leaked marker %q: %s", marker, rec.Body.String())
				}
			}
		})
	}
}

func TestBackupSupportArtifactReadsRejectControlManifestArtifactPaths(t *testing.T) {
	srv, token, st := newBackupTestServerWithStore(t)
	sourceBackup := createBackupJobForTest(t, srv, token, "test-control-manifest-artifact-path-backup-source")
	unexpiredAt := time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano)
	backupManifest := *sourceBackup.Manifest
	backupManifest.BackupNumber = "BKP-CONTROL-MANIFEST-ARTIFACT-PATH-GUARD"
	backupManifest.ArchiveChecksumSHA256 = strings.Repeat("e", 64)
	if len(backupManifest.Artifacts) == 0 {
		t.Fatalf("backup source has no manifest artifacts")
	}
	backupManifest.Artifacts[0].Path = "metadata/control-manifest-artifact\n-path-backup.json"
	backupManifest.Artifacts[0].Name = backupManifest.Artifacts[0].Path
	backup, err := st.CreateBackupJob(context.Background(), store.BackupJobCreate{
		BackupNumber:     backupManifest.BackupNumber,
		Kind:             sourceBackup.Kind,
		Status:           models.BackupStatusSucceeded,
		RequestedBy:      sourceBackup.RequestedBy,
		StoragePath:      "/sensitive/control-manifest-artifact-path-backup.tar.gz",
		ManifestPath:     "/sensitive/control-manifest-artifact-path-backup.json",
		SizeBytes:        sourceBackup.SizeBytes,
		ChecksumSHA256:   backupManifest.ArchiveChecksumSHA256,
		EncryptionStatus: sourceBackup.EncryptionStatus,
		Manifest:         backupManifest,
		Artifacts:        backupManifest.Artifacts,
		StartedAt:        sourceBackup.StartedAt,
		CompletedAt:      sourceBackup.CompletedAt,
		ExpiresAt:        unexpiredAt,
	}, audit.Event{Action: "backup.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateBackupJob control manifest artifact path guard: %v", err)
	}

	createSupport := httptest.NewRequest(http.MethodPost, "/api/v1/support-bundles", nil)
	createSupport.Header.Set("Idempotency-Key", "test-control-manifest-artifact-path-support-source")
	authorize(createSupport, token)
	createSupportRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createSupportRec, createSupport)
	if createSupportRec.Code != http.StatusCreated {
		t.Fatalf("support bundle create setup failed: %d body=%s", createSupportRec.Code, createSupportRec.Body.String())
	}
	var supportEnvelope struct {
		Data models.SupportBundle `json:"data"`
	}
	if err := json.Unmarshal(createSupportRec.Body.Bytes(), &supportEnvelope); err != nil {
		t.Fatalf("decode support bundle create setup: %v", err)
	}
	sourceSupport := supportEnvelope.Data
	supportManifest := *sourceSupport.Manifest
	supportManifest.BundleNumber = "SUP-CONTROL-MANIFEST-ARTIFACT-PATH-GUARD"
	supportManifest.ArchiveChecksumSHA256 = strings.Repeat("f", 64)
	if len(supportManifest.Artifacts) == 0 {
		t.Fatalf("support source has no manifest artifacts")
	}
	supportManifest.Artifacts[0].Path = "metadata/control-manifest-artifact\n-path-support.json"
	supportManifest.Artifacts[0].Name = supportManifest.Artifacts[0].Path
	support, err := st.CreateSupportBundle(context.Background(), store.SupportBundleCreate{
		BundleNumber:   supportManifest.BundleNumber,
		Status:         models.SupportBundleStatusSucceeded,
		RequestedBy:    sourceSupport.RequestedBy,
		StoragePath:    "/sensitive/control-manifest-artifact-path-support.tar.gz",
		ManifestPath:   "/sensitive/control-manifest-artifact-path-support.json",
		Sanitized:      sourceSupport.Sanitized,
		SizeBytes:      sourceSupport.SizeBytes,
		ChecksumSHA256: supportManifest.ArchiveChecksumSHA256,
		Manifest:       supportManifest,
		ExpiresAt:      unexpiredAt,
	}, audit.Event{Action: "support_bundle.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateSupportBundle control manifest artifact path guard: %v", err)
	}

	readCases := []struct {
		name      string
		path      string
		forbidden []string
	}{
		{
			name:      "backup list",
			path:      "/api/v1/backups",
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, "control-manifest-artifact"},
		},
		{
			name:      "backup detail",
			path:      "/api/v1/backups/" + backup.ID,
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, "control-manifest-artifact"},
		},
		{
			name:      "support list",
			path:      "/api/v1/support-bundles",
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, "control-manifest-artifact"},
		},
		{
			name:      "support detail",
			path:      "/api/v1/support-bundles/" + support.ID,
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, "control-manifest-artifact"},
		},
	}
	for _, tc := range readCases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("control manifest artifact path metadata read status=%d body=%s, want 200", rec.Code, rec.Body.String())
			}
			for _, marker := range tc.forbidden {
				if marker != "" && strings.Contains(rec.Body.String(), marker) {
					t.Fatalf("control manifest artifact path metadata read leaked marker %q: %s", marker, rec.Body.String())
				}
			}
		})
	}

	artifactCases := []struct {
		name      string
		path      string
		wantCode  string
		forbidden []string
	}{
		{
			name:      "backup manifest",
			path:      "/api/v1/backups/" + backup.ID + "/manifest",
			wantCode:  "BACKUP_ARTIFACT_UNAVAILABLE",
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, "archiveChecksumSha256", "control-manifest-artifact"},
		},
		{
			name:      "backup download",
			path:      "/api/v1/backups/" + backup.ID + "/download",
			wantCode:  "BACKUP_ARTIFACT_UNAVAILABLE",
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, "checksumSha256", "control-manifest-artifact"},
		},
		{
			name:      "support manifest",
			path:      "/api/v1/support-bundles/" + support.ID + "/manifest",
			wantCode:  "SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE",
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, "redactionPolicy", "control-manifest-artifact"},
		},
		{
			name:      "support download",
			path:      "/api/v1/support-bundles/" + support.ID + "/download",
			wantCode:  "SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE",
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, "checksumSha256", "control-manifest-artifact"},
		},
	}
	for _, tc := range artifactCases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusConflict || responseErrorCode(t, rec) != tc.wantCode {
				t.Fatalf("control manifest artifact path read status/code=%d/%s body=%s, want 409 %s", rec.Code, responseErrorCode(t, rec), rec.Body.String(), tc.wantCode)
			}
			for _, marker := range tc.forbidden {
				if marker != "" && strings.Contains(rec.Body.String(), marker) {
					t.Fatalf("control manifest artifact path read leaked marker %q: %s", marker, rec.Body.String())
				}
			}
		})
	}
}

func TestBackupSupportArtifactReadsRejectOverlongManifestArtifactPaths(t *testing.T) {
	srv, token, st := newBackupTestServerWithStore(t)
	sourceBackup := createBackupJobForTest(t, srv, token, "test-overlong-manifest-artifact-path-backup-source")
	unexpiredAt := time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano)
	overlongBackupPath := "metadata/" + strings.Repeat("backup-overlong-", 40) + ".json"
	overlongSupportPath := "metadata/" + strings.Repeat("support-overlong-", 40) + ".json"

	backupManifest := *sourceBackup.Manifest
	backupManifest.BackupNumber = "BKP-OVERLONG-MANIFEST-ARTIFACT-PATH-GUARD"
	backupManifest.ArchiveChecksumSHA256 = strings.Repeat("a", 64)
	if len(backupManifest.Artifacts) == 0 {
		t.Fatalf("backup source has no manifest artifacts")
	}
	backupManifest.Artifacts[0].Path = overlongBackupPath
	backupManifest.Artifacts[0].Name = overlongBackupPath
	backup, err := st.CreateBackupJob(context.Background(), store.BackupJobCreate{
		BackupNumber:     backupManifest.BackupNumber,
		Kind:             sourceBackup.Kind,
		Status:           models.BackupStatusSucceeded,
		RequestedBy:      sourceBackup.RequestedBy,
		StoragePath:      "/sensitive/overlong-manifest-artifact-path-backup.tar.gz",
		ManifestPath:     "/sensitive/overlong-manifest-artifact-path-backup.json",
		SizeBytes:        sourceBackup.SizeBytes,
		ChecksumSHA256:   backupManifest.ArchiveChecksumSHA256,
		EncryptionStatus: sourceBackup.EncryptionStatus,
		Manifest:         backupManifest,
		Artifacts:        backupManifest.Artifacts,
		StartedAt:        sourceBackup.StartedAt,
		CompletedAt:      sourceBackup.CompletedAt,
		ExpiresAt:        unexpiredAt,
	}, audit.Event{Action: "backup.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateBackupJob overlong manifest artifact path guard: %v", err)
	}

	createSupport := httptest.NewRequest(http.MethodPost, "/api/v1/support-bundles", nil)
	createSupport.Header.Set("Idempotency-Key", "test-overlong-manifest-artifact-path-support-source")
	authorize(createSupport, token)
	createSupportRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createSupportRec, createSupport)
	if createSupportRec.Code != http.StatusCreated {
		t.Fatalf("support bundle create setup failed: %d body=%s", createSupportRec.Code, createSupportRec.Body.String())
	}
	var supportEnvelope struct {
		Data models.SupportBundle `json:"data"`
	}
	if err := json.Unmarshal(createSupportRec.Body.Bytes(), &supportEnvelope); err != nil {
		t.Fatalf("decode support bundle create setup: %v", err)
	}
	sourceSupport := supportEnvelope.Data
	supportManifest := *sourceSupport.Manifest
	supportManifest.BundleNumber = "SUP-OVERLONG-MANIFEST-ARTIFACT-PATH-GUARD"
	supportManifest.ArchiveChecksumSHA256 = strings.Repeat("b", 64)
	if len(supportManifest.Artifacts) == 0 {
		t.Fatalf("support source has no manifest artifacts")
	}
	supportManifest.Artifacts[0].Path = overlongSupportPath
	supportManifest.Artifacts[0].Name = overlongSupportPath
	support, err := st.CreateSupportBundle(context.Background(), store.SupportBundleCreate{
		BundleNumber:   supportManifest.BundleNumber,
		Status:         models.SupportBundleStatusSucceeded,
		RequestedBy:    sourceSupport.RequestedBy,
		StoragePath:    "/sensitive/overlong-manifest-artifact-path-support.tar.gz",
		ManifestPath:   "/sensitive/overlong-manifest-artifact-path-support.json",
		Sanitized:      sourceSupport.Sanitized,
		SizeBytes:      sourceSupport.SizeBytes,
		ChecksumSHA256: supportManifest.ArchiveChecksumSHA256,
		Manifest:       supportManifest,
		ExpiresAt:      unexpiredAt,
	}, audit.Event{Action: "support_bundle.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateSupportBundle overlong manifest artifact path guard: %v", err)
	}

	readCases := []struct {
		name      string
		path      string
		forbidden []string
	}{
		{
			name:      "backup list",
			path:      "/api/v1/backups",
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, "backup-overlong-"},
		},
		{
			name:      "backup detail",
			path:      "/api/v1/backups/" + backup.ID,
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, "backup-overlong-"},
		},
		{
			name:      "support list",
			path:      "/api/v1/support-bundles",
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, "support-overlong-"},
		},
		{
			name:      "support detail",
			path:      "/api/v1/support-bundles/" + support.ID,
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, "support-overlong-"},
		},
	}
	for _, tc := range readCases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("overlong manifest artifact path metadata read status=%d body=%s, want 200", rec.Code, rec.Body.String())
			}
			for _, marker := range tc.forbidden {
				if marker != "" && strings.Contains(rec.Body.String(), marker) {
					t.Fatalf("overlong manifest artifact path metadata read leaked marker %q: %s", marker, rec.Body.String())
				}
			}
		})
	}

	artifactCases := []struct {
		name      string
		path      string
		wantCode  string
		forbidden []string
	}{
		{
			name:      "backup manifest",
			path:      "/api/v1/backups/" + backup.ID + "/manifest",
			wantCode:  "BACKUP_ARTIFACT_UNAVAILABLE",
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, "archiveChecksumSha256", "backup-overlong-"},
		},
		{
			name:      "backup download",
			path:      "/api/v1/backups/" + backup.ID + "/download",
			wantCode:  "BACKUP_ARTIFACT_UNAVAILABLE",
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, "checksumSha256", "backup-overlong-"},
		},
		{
			name:      "support manifest",
			path:      "/api/v1/support-bundles/" + support.ID + "/manifest",
			wantCode:  "SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE",
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, "redactionPolicy", "support-overlong-"},
		},
		{
			name:      "support download",
			path:      "/api/v1/support-bundles/" + support.ID + "/download",
			wantCode:  "SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE",
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, "checksumSha256", "support-overlong-"},
		},
	}
	for _, tc := range artifactCases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusConflict || responseErrorCode(t, rec) != tc.wantCode {
				t.Fatalf("overlong manifest artifact path read status/code=%d/%s body=%s, want 409 %s", rec.Code, responseErrorCode(t, rec), rec.Body.String(), tc.wantCode)
			}
			for _, marker := range tc.forbidden {
				if marker != "" && strings.Contains(rec.Body.String(), marker) {
					t.Fatalf("overlong manifest artifact path read leaked marker %q: %s", marker, rec.Body.String())
				}
			}
		})
	}
}

func TestBackupSupportArtifactReadsRejectExcessiveManifestArtifactSizeBeforeDisclosure(t *testing.T) {
	srv, token, st := newBackupTestServerWithStore(t)
	sourceBackup := createBackupJobForTest(t, srv, token, "test-excessive-manifest-artifact-size-backup-source")
	unexpiredAt := time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano)
	const excessiveArtifactSize int64 = 1 << 60
	sizeMarker := "1152921504606846976"

	backupManifest := *sourceBackup.Manifest
	backupManifest.BackupNumber = "BKP-EXCESSIVE-MANIFEST-ARTIFACT-SIZE-GUARD"
	backupManifest.ArchiveChecksumSHA256 = strings.Repeat("a", 64)
	backupManifest.Artifacts = append([]models.BackupArtifact(nil), sourceBackup.Manifest.Artifacts...)
	backupManifest.Artifacts[0].Path = "metadata/excessive-manifest-artifact-size-backup.json"
	backupManifest.Artifacts[0].Name = backupManifest.Artifacts[0].Path
	backupManifest.Artifacts[0].SizeBytes = excessiveArtifactSize
	backup, err := st.CreateBackupJob(context.Background(), store.BackupJobCreate{
		BackupNumber:     backupManifest.BackupNumber,
		Kind:             sourceBackup.Kind,
		Status:           models.BackupStatusSucceeded,
		RequestedBy:      sourceBackup.RequestedBy,
		StoragePath:      "/sensitive/excessive-manifest-artifact-size-backup.tar.gz",
		ManifestPath:     "/sensitive/excessive-manifest-artifact-size-backup.json",
		SizeBytes:        sourceBackup.SizeBytes,
		ChecksumSHA256:   backupManifest.ArchiveChecksumSHA256,
		EncryptionStatus: sourceBackup.EncryptionStatus,
		Manifest:         backupManifest,
		Artifacts:        backupManifest.Artifacts,
		StartedAt:        sourceBackup.StartedAt,
		CompletedAt:      sourceBackup.CompletedAt,
		ExpiresAt:        unexpiredAt,
	}, audit.Event{Action: "backup.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateBackupJob excessive manifest artifact size guard: %v", err)
	}

	createSupport := httptest.NewRequest(http.MethodPost, "/api/v1/support-bundles", nil)
	createSupport.Header.Set("Idempotency-Key", "test-excessive-manifest-artifact-size-support-source")
	authorize(createSupport, token)
	createSupportRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createSupportRec, createSupport)
	if createSupportRec.Code != http.StatusCreated {
		t.Fatalf("support bundle create setup failed: %d body=%s", createSupportRec.Code, createSupportRec.Body.String())
	}
	var supportEnvelope struct {
		Data models.SupportBundle `json:"data"`
	}
	if err := json.Unmarshal(createSupportRec.Body.Bytes(), &supportEnvelope); err != nil {
		t.Fatalf("decode support bundle create setup: %v", err)
	}
	sourceSupport := supportEnvelope.Data
	supportManifest := *sourceSupport.Manifest
	supportManifest.BundleNumber = "SUP-EXCESSIVE-MANIFEST-ARTIFACT-SIZE-GUARD"
	supportManifest.ArchiveChecksumSHA256 = strings.Repeat("b", 64)
	supportManifest.Artifacts = append([]models.BackupArtifact(nil), sourceSupport.Manifest.Artifacts...)
	supportManifest.Artifacts[0].Path = "metadata/excessive-manifest-artifact-size-support.json"
	supportManifest.Artifacts[0].Name = supportManifest.Artifacts[0].Path
	supportManifest.Artifacts[0].SizeBytes = excessiveArtifactSize
	support, err := st.CreateSupportBundle(context.Background(), store.SupportBundleCreate{
		BundleNumber:   supportManifest.BundleNumber,
		Status:         models.SupportBundleStatusSucceeded,
		RequestedBy:    sourceSupport.RequestedBy,
		StoragePath:    "/sensitive/excessive-manifest-artifact-size-support.tar.gz",
		ManifestPath:   "/sensitive/excessive-manifest-artifact-size-support.json",
		Sanitized:      sourceSupport.Sanitized,
		SizeBytes:      sourceSupport.SizeBytes,
		ChecksumSHA256: supportManifest.ArchiveChecksumSHA256,
		Manifest:       supportManifest,
		ExpiresAt:      unexpiredAt,
	}, audit.Event{Action: "support_bundle.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateSupportBundle excessive manifest artifact size guard: %v", err)
	}

	readCases := []struct {
		name      string
		path      string
		forbidden []string
	}{
		{
			name:      "backup list",
			path:      "/api/v1/backups",
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, sizeMarker, "excessive-manifest-artifact-size-backup"},
		},
		{
			name:      "backup detail",
			path:      "/api/v1/backups/" + backup.ID,
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, sizeMarker, "artifacts", "excessive-manifest-artifact-size-backup"},
		},
		{
			name:      "support list",
			path:      "/api/v1/support-bundles",
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, sizeMarker, "excessive-manifest-artifact-size-support"},
		},
		{
			name:      "support detail",
			path:      "/api/v1/support-bundles/" + support.ID,
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, sizeMarker, "redactionPolicy", "excessive-manifest-artifact-size-support"},
		},
	}
	for _, tc := range readCases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("excessive manifest artifact size metadata read status=%d body=%s, want 200", rec.Code, rec.Body.String())
			}
			for _, marker := range tc.forbidden {
				if marker != "" && strings.Contains(rec.Body.String(), marker) {
					t.Fatalf("excessive manifest artifact size metadata read leaked marker %q: %s", marker, rec.Body.String())
				}
			}
		})
	}

	artifactCases := []struct {
		name      string
		path      string
		wantCode  string
		forbidden []string
	}{
		{
			name:      "backup manifest",
			path:      "/api/v1/backups/" + backup.ID + "/manifest",
			wantCode:  "BACKUP_ARTIFACT_UNAVAILABLE",
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, sizeMarker, "artifacts", "excessive-manifest-artifact-size-backup"},
		},
		{
			name:      "backup download",
			path:      "/api/v1/backups/" + backup.ID + "/download",
			wantCode:  "BACKUP_ARTIFACT_UNAVAILABLE",
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, "checksumSha256"},
		},
		{
			name:      "support manifest",
			path:      "/api/v1/support-bundles/" + support.ID + "/manifest",
			wantCode:  "SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE",
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, sizeMarker, "redactionPolicy", "excessive-manifest-artifact-size-support"},
		},
		{
			name:      "support download",
			path:      "/api/v1/support-bundles/" + support.ID + "/download",
			wantCode:  "SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE",
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, "checksumSha256"},
		},
	}
	for _, tc := range artifactCases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusConflict || responseErrorCode(t, rec) != tc.wantCode {
				t.Fatalf("excessive manifest artifact size artifact read status/code=%d/%s body=%s, want 409 %s", rec.Code, responseErrorCode(t, rec), rec.Body.String(), tc.wantCode)
			}
			for _, marker := range tc.forbidden {
				if marker != "" && strings.Contains(rec.Body.String(), marker) {
					t.Fatalf("excessive manifest artifact size artifact read leaked marker %q: %s", marker, rec.Body.String())
				}
			}
		})
	}
}

func TestBackupSupportArtifactReadsRejectExcessiveArchiveSizeBeforeDisclosure(t *testing.T) {
	srv, token, st := newBackupTestServerWithStore(t)
	sourceBackup := createBackupJobForTest(t, srv, token, "test-excessive-archive-size-backup-source")
	unexpiredAt := time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano)
	const excessiveArchiveSize int64 = 1 << 60
	sizeMarker := "1152921504606846976"

	backupManifest := *sourceBackup.Manifest
	backupManifest.BackupNumber = "BKP-EXCESSIVE-ARCHIVE-SIZE-GUARD"
	backupManifest.ArchiveChecksumSHA256 = strings.Repeat("c", 64)
	backup, err := st.CreateBackupJob(context.Background(), store.BackupJobCreate{
		BackupNumber:     backupManifest.BackupNumber,
		Kind:             sourceBackup.Kind,
		Status:           models.BackupStatusSucceeded,
		RequestedBy:      sourceBackup.RequestedBy,
		StoragePath:      "/sensitive/excessive-archive-size-backup.tar.gz",
		ManifestPath:     "/sensitive/excessive-archive-size-backup.json",
		SizeBytes:        excessiveArchiveSize,
		ChecksumSHA256:   backupManifest.ArchiveChecksumSHA256,
		EncryptionStatus: sourceBackup.EncryptionStatus,
		Manifest:         backupManifest,
		Artifacts:        backupManifest.Artifacts,
		StartedAt:        sourceBackup.StartedAt,
		CompletedAt:      sourceBackup.CompletedAt,
		ExpiresAt:        unexpiredAt,
	}, audit.Event{Action: "backup.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateBackupJob excessive archive size guard: %v", err)
	}

	createSupport := httptest.NewRequest(http.MethodPost, "/api/v1/support-bundles", nil)
	createSupport.Header.Set("Idempotency-Key", "test-excessive-archive-size-support-source")
	authorize(createSupport, token)
	createSupportRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createSupportRec, createSupport)
	if createSupportRec.Code != http.StatusCreated {
		t.Fatalf("support bundle create setup failed: %d body=%s", createSupportRec.Code, createSupportRec.Body.String())
	}
	var supportEnvelope struct {
		Data models.SupportBundle `json:"data"`
	}
	if err := json.Unmarshal(createSupportRec.Body.Bytes(), &supportEnvelope); err != nil {
		t.Fatalf("decode support bundle create setup: %v", err)
	}
	sourceSupport := supportEnvelope.Data
	supportManifest := *sourceSupport.Manifest
	supportManifest.BundleNumber = "SUP-EXCESSIVE-ARCHIVE-SIZE-GUARD"
	supportManifest.ArchiveChecksumSHA256 = strings.Repeat("d", 64)
	support, err := st.CreateSupportBundle(context.Background(), store.SupportBundleCreate{
		BundleNumber:   supportManifest.BundleNumber,
		Status:         models.SupportBundleStatusSucceeded,
		RequestedBy:    sourceSupport.RequestedBy,
		StoragePath:    "/sensitive/excessive-archive-size-support.tar.gz",
		ManifestPath:   "/sensitive/excessive-archive-size-support.json",
		Sanitized:      sourceSupport.Sanitized,
		SizeBytes:      excessiveArchiveSize,
		ChecksumSHA256: supportManifest.ArchiveChecksumSHA256,
		Manifest:       supportManifest,
		ExpiresAt:      unexpiredAt,
	}, audit.Event{Action: "support_bundle.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateSupportBundle excessive archive size guard: %v", err)
	}

	readCases := []struct {
		name      string
		path      string
		forbidden []string
	}{
		{
			name:      "backup list",
			path:      "/api/v1/backups",
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, sizeMarker, "excessive-archive-size-backup"},
		},
		{
			name:      "backup detail",
			path:      "/api/v1/backups/" + backup.ID,
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, sizeMarker, "excessive-archive-size-backup"},
		},
		{
			name:      "support list",
			path:      "/api/v1/support-bundles",
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, sizeMarker, "excessive-archive-size-support"},
		},
		{
			name:      "support detail",
			path:      "/api/v1/support-bundles/" + support.ID,
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, sizeMarker, "redactionPolicy", "excessive-archive-size-support"},
		},
	}
	for _, tc := range readCases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("excessive archive size metadata read status=%d body=%s, want 200", rec.Code, rec.Body.String())
			}
			for _, marker := range tc.forbidden {
				if marker != "" && strings.Contains(rec.Body.String(), marker) {
					t.Fatalf("excessive archive size metadata read leaked marker %q: %s", marker, rec.Body.String())
				}
			}
		})
	}

	artifactCases := []struct {
		name      string
		path      string
		wantCode  string
		forbidden []string
	}{
		{
			name:      "backup manifest",
			path:      "/api/v1/backups/" + backup.ID + "/manifest",
			wantCode:  "BACKUP_ARTIFACT_UNAVAILABLE",
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, sizeMarker, "archiveChecksumSha256", "excessive-archive-size-backup"},
		},
		{
			name:      "backup download",
			path:      "/api/v1/backups/" + backup.ID + "/download",
			wantCode:  "BACKUP_ARTIFACT_UNAVAILABLE",
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, sizeMarker, "checksumSha256"},
		},
		{
			name:      "support manifest",
			path:      "/api/v1/support-bundles/" + support.ID + "/manifest",
			wantCode:  "SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE",
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, sizeMarker, "redactionPolicy", "excessive-archive-size-support"},
		},
		{
			name:      "support download",
			path:      "/api/v1/support-bundles/" + support.ID + "/download",
			wantCode:  "SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE",
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, sizeMarker, "checksumSha256"},
		},
	}
	for _, tc := range artifactCases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusConflict || responseErrorCode(t, rec) != tc.wantCode {
				t.Fatalf("excessive archive size artifact read status/code=%d/%s body=%s, want 409 %s", rec.Code, responseErrorCode(t, rec), rec.Body.String(), tc.wantCode)
			}
			for _, marker := range tc.forbidden {
				if marker != "" && strings.Contains(rec.Body.String(), marker) {
					t.Fatalf("excessive archive size artifact read leaked marker %q: %s", marker, rec.Body.String())
				}
			}
		})
	}
}

func TestBackupSupportArtifactReadsRejectExcessiveManifestArtifacts(t *testing.T) {
	srv, token, st := newBackupTestServerWithStore(t)
	sourceBackup := createBackupJobForTest(t, srv, token, "test-excessive-manifest-artifacts-backup-source")
	unexpiredAt := time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano)

	backupManifest := *sourceBackup.Manifest
	backupManifest.BackupNumber = "BKP-EXCESSIVE-MANIFEST-ARTIFACTS-GUARD"
	backupManifest.ArchiveChecksumSHA256 = strings.Repeat("c", 64)
	backupManifest.Artifacts = excessiveManifestArtifactsForTest("backup")
	backup, err := st.CreateBackupJob(context.Background(), store.BackupJobCreate{
		BackupNumber:     backupManifest.BackupNumber,
		Kind:             sourceBackup.Kind,
		Status:           models.BackupStatusSucceeded,
		RequestedBy:      sourceBackup.RequestedBy,
		StoragePath:      "/sensitive/excessive-manifest-artifacts-backup.tar.gz",
		ManifestPath:     "/sensitive/excessive-manifest-artifacts-backup.json",
		SizeBytes:        sourceBackup.SizeBytes,
		ChecksumSHA256:   backupManifest.ArchiveChecksumSHA256,
		EncryptionStatus: sourceBackup.EncryptionStatus,
		Manifest:         backupManifest,
		Artifacts:        backupManifest.Artifacts,
		StartedAt:        sourceBackup.StartedAt,
		CompletedAt:      sourceBackup.CompletedAt,
		ExpiresAt:        unexpiredAt,
	}, audit.Event{Action: "backup.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateBackupJob excessive manifest artifacts guard: %v", err)
	}

	createSupport := httptest.NewRequest(http.MethodPost, "/api/v1/support-bundles", nil)
	createSupport.Header.Set("Idempotency-Key", "test-excessive-manifest-artifacts-support-source")
	authorize(createSupport, token)
	createSupportRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createSupportRec, createSupport)
	if createSupportRec.Code != http.StatusCreated {
		t.Fatalf("support bundle create setup failed: %d body=%s", createSupportRec.Code, createSupportRec.Body.String())
	}
	var supportEnvelope struct {
		Data models.SupportBundle `json:"data"`
	}
	if err := json.Unmarshal(createSupportRec.Body.Bytes(), &supportEnvelope); err != nil {
		t.Fatalf("decode support bundle create setup: %v", err)
	}
	sourceSupport := supportEnvelope.Data
	supportManifest := *sourceSupport.Manifest
	supportManifest.BundleNumber = "SUP-EXCESSIVE-MANIFEST-ARTIFACTS-GUARD"
	supportManifest.ArchiveChecksumSHA256 = strings.Repeat("d", 64)
	supportManifest.Artifacts = excessiveManifestArtifactsForTest("support")
	support, err := st.CreateSupportBundle(context.Background(), store.SupportBundleCreate{
		BundleNumber:   supportManifest.BundleNumber,
		Status:         models.SupportBundleStatusSucceeded,
		RequestedBy:    sourceSupport.RequestedBy,
		StoragePath:    "/sensitive/excessive-manifest-artifacts-support.tar.gz",
		ManifestPath:   "/sensitive/excessive-manifest-artifacts-support.json",
		Sanitized:      sourceSupport.Sanitized,
		SizeBytes:      sourceSupport.SizeBytes,
		ChecksumSHA256: supportManifest.ArchiveChecksumSHA256,
		Manifest:       supportManifest,
		ExpiresAt:      unexpiredAt,
	}, audit.Event{Action: "support_bundle.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateSupportBundle excessive manifest artifacts guard: %v", err)
	}

	readCases := []struct {
		name      string
		path      string
		forbidden []string
	}{
		{
			name:      "backup list",
			path:      "/api/v1/backups",
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, "excessive-backup-artifact-"},
		},
		{
			name:      "backup detail",
			path:      "/api/v1/backups/" + backup.ID,
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, "excessive-backup-artifact-"},
		},
		{
			name:      "support list",
			path:      "/api/v1/support-bundles",
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, "excessive-support-artifact-"},
		},
		{
			name:      "support detail",
			path:      "/api/v1/support-bundles/" + support.ID,
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, "excessive-support-artifact-"},
		},
	}
	for _, tc := range readCases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("excessive manifest artifacts metadata read status=%d body=%s, want 200", rec.Code, rec.Body.String())
			}
			for _, marker := range tc.forbidden {
				if marker != "" && strings.Contains(rec.Body.String(), marker) {
					t.Fatalf("excessive manifest artifacts metadata read leaked marker %q: %s", marker, rec.Body.String())
				}
			}
		})
	}

	artifactCases := []struct {
		name      string
		path      string
		wantCode  string
		forbidden []string
	}{
		{
			name:      "backup manifest",
			path:      "/api/v1/backups/" + backup.ID + "/manifest",
			wantCode:  "BACKUP_ARTIFACT_UNAVAILABLE",
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, "archiveChecksumSha256", "excessive-backup-artifact-"},
		},
		{
			name:      "backup download",
			path:      "/api/v1/backups/" + backup.ID + "/download",
			wantCode:  "BACKUP_ARTIFACT_UNAVAILABLE",
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, "checksumSha256", "excessive-backup-artifact-"},
		},
		{
			name:      "support manifest",
			path:      "/api/v1/support-bundles/" + support.ID + "/manifest",
			wantCode:  "SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE",
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, "redactionPolicy", "excessive-support-artifact-"},
		},
		{
			name:      "support download",
			path:      "/api/v1/support-bundles/" + support.ID + "/download",
			wantCode:  "SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE",
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, "checksumSha256", "excessive-support-artifact-"},
		},
	}
	for _, tc := range artifactCases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusConflict || responseErrorCode(t, rec) != tc.wantCode {
				t.Fatalf("excessive manifest artifacts read status/code=%d/%s body=%s, want 409 %s", rec.Code, responseErrorCode(t, rec), rec.Body.String(), tc.wantCode)
			}
			for _, marker := range tc.forbidden {
				if marker != "" && strings.Contains(rec.Body.String(), marker) {
					t.Fatalf("excessive manifest artifacts read leaked marker %q: %s", marker, rec.Body.String())
				}
			}
		})
	}
}

func TestBackupSupportArtifactReadsRejectExcessiveManifestIdentityLists(t *testing.T) {
	srv, token, st := newBackupTestServerWithStore(t)
	sourceBackup := createBackupJobForTest(t, srv, token, "test-excessive-manifest-identity-list-backup-source")
	unexpiredAt := time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano)

	backupManifest := *sourceBackup.Manifest
	backupManifest.BackupNumber = "BKP-EXCESSIVE-MANIFEST-IDENTITY-LIST-GUARD"
	backupManifest.ArchiveChecksumSHA256 = strings.Repeat("e", 64)
	backupManifest.Sections = excessiveManifestTextListForTest("backup-section")
	backup, err := st.CreateBackupJob(context.Background(), store.BackupJobCreate{
		BackupNumber:     backupManifest.BackupNumber,
		Kind:             sourceBackup.Kind,
		Status:           models.BackupStatusSucceeded,
		RequestedBy:      sourceBackup.RequestedBy,
		StoragePath:      "/sensitive/excessive-manifest-identity-list-backup.tar.gz",
		ManifestPath:     "/sensitive/excessive-manifest-identity-list-backup.json",
		SizeBytes:        sourceBackup.SizeBytes,
		ChecksumSHA256:   backupManifest.ArchiveChecksumSHA256,
		EncryptionStatus: sourceBackup.EncryptionStatus,
		Manifest:         backupManifest,
		Artifacts:        backupManifest.Artifacts,
		StartedAt:        sourceBackup.StartedAt,
		CompletedAt:      sourceBackup.CompletedAt,
		ExpiresAt:        unexpiredAt,
	}, audit.Event{Action: "backup.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateBackupJob excessive manifest identity list guard: %v", err)
	}

	createSupport := httptest.NewRequest(http.MethodPost, "/api/v1/support-bundles", nil)
	createSupport.Header.Set("Idempotency-Key", "test-excessive-manifest-identity-list-support-source")
	authorize(createSupport, token)
	createSupportRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createSupportRec, createSupport)
	if createSupportRec.Code != http.StatusCreated {
		t.Fatalf("support bundle create setup failed: %d body=%s", createSupportRec.Code, createSupportRec.Body.String())
	}
	var supportEnvelope struct {
		Data models.SupportBundle `json:"data"`
	}
	if err := json.Unmarshal(createSupportRec.Body.Bytes(), &supportEnvelope); err != nil {
		t.Fatalf("decode support bundle create setup: %v", err)
	}
	sourceSupport := supportEnvelope.Data
	supportManifest := *sourceSupport.Manifest
	supportManifest.BundleNumber = "SUP-EXCESSIVE-MANIFEST-IDENTITY-LIST-GUARD"
	supportManifest.ArchiveChecksumSHA256 = strings.Repeat("f", 64)
	supportManifest.Warnings = excessiveManifestTextListForTest("support-warning")
	support, err := st.CreateSupportBundle(context.Background(), store.SupportBundleCreate{
		BundleNumber:   supportManifest.BundleNumber,
		Status:         models.SupportBundleStatusSucceeded,
		RequestedBy:    sourceSupport.RequestedBy,
		StoragePath:    "/sensitive/excessive-manifest-identity-list-support.tar.gz",
		ManifestPath:   "/sensitive/excessive-manifest-identity-list-support.json",
		Sanitized:      sourceSupport.Sanitized,
		SizeBytes:      sourceSupport.SizeBytes,
		ChecksumSHA256: supportManifest.ArchiveChecksumSHA256,
		Manifest:       supportManifest,
		ExpiresAt:      unexpiredAt,
	}, audit.Event{Action: "support_bundle.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateSupportBundle excessive manifest identity list guard: %v", err)
	}

	readCases := []struct {
		name      string
		path      string
		forbidden []string
	}{
		{
			name:      "backup list",
			path:      "/api/v1/backups",
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, "backup-section-"},
		},
		{
			name:      "backup detail",
			path:      "/api/v1/backups/" + backup.ID,
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, "backup-section-"},
		},
		{
			name:      "support list",
			path:      "/api/v1/support-bundles",
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, "support-warning-"},
		},
		{
			name:      "support detail",
			path:      "/api/v1/support-bundles/" + support.ID,
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, "support-warning-"},
		},
	}
	for _, tc := range readCases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("excessive manifest identity list metadata read status=%d body=%s, want 200", rec.Code, rec.Body.String())
			}
			for _, marker := range tc.forbidden {
				if marker != "" && strings.Contains(rec.Body.String(), marker) {
					t.Fatalf("excessive manifest identity list metadata read leaked marker %q: %s", marker, rec.Body.String())
				}
			}
		})
	}

	artifactCases := []struct {
		name      string
		path      string
		wantCode  string
		forbidden []string
	}{
		{
			name:      "backup manifest",
			path:      "/api/v1/backups/" + backup.ID + "/manifest",
			wantCode:  "BACKUP_ARTIFACT_UNAVAILABLE",
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, "backup-section-"},
		},
		{
			name:      "backup download",
			path:      "/api/v1/backups/" + backup.ID + "/download",
			wantCode:  "BACKUP_ARTIFACT_UNAVAILABLE",
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, "checksumSha256", "backup-section-"},
		},
		{
			name:      "support manifest",
			path:      "/api/v1/support-bundles/" + support.ID + "/manifest",
			wantCode:  "SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE",
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, "support-warning-"},
		},
		{
			name:      "support download",
			path:      "/api/v1/support-bundles/" + support.ID + "/download",
			wantCode:  "SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE",
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, "checksumSha256", "support-warning-"},
		},
	}
	for _, tc := range artifactCases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusConflict || responseErrorCode(t, rec) != tc.wantCode {
				t.Fatalf("excessive manifest identity list read status/code=%d/%s body=%s, want 409 %s", rec.Code, responseErrorCode(t, rec), rec.Body.String(), tc.wantCode)
			}
			for _, marker := range tc.forbidden {
				if marker != "" && strings.Contains(rec.Body.String(), marker) {
					t.Fatalf("excessive manifest identity list read leaked marker %q: %s", marker, rec.Body.String())
				}
			}
		})
	}
}

func TestBackupArtifactReadsRejectOverlongManifestMetadataBeforeDisclosure(t *testing.T) {
	srv, token, st := newBackupTestServerWithStore(t)
	sourceBackup := createBackupJobForTest(t, srv, token, "test-overlong-manifest-metadata-backup-source")
	unexpiredAt := time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano)

	metadataMarker := "overlong-backup-manifest-metadata-" + strings.Repeat("x", 1200)
	backupManifest := *sourceBackup.Manifest
	backupManifest.BackupNumber = "BKP-OVERLONG-MANIFEST-METADATA-GUARD"
	backupManifest.ArchiveChecksumSHA256 = strings.Repeat("a", 64)
	backupManifest.Metadata = map[string]any{
		"diagnosticNote": metadataMarker,
	}
	backup, err := st.CreateBackupJob(context.Background(), store.BackupJobCreate{
		BackupNumber:     backupManifest.BackupNumber,
		Kind:             sourceBackup.Kind,
		Status:           models.BackupStatusSucceeded,
		RequestedBy:      sourceBackup.RequestedBy,
		StoragePath:      "/sensitive/overlong-manifest-metadata-backup.tar.gz",
		ManifestPath:     "/sensitive/overlong-manifest-metadata-backup.json",
		SizeBytes:        sourceBackup.SizeBytes,
		ChecksumSHA256:   backupManifest.ArchiveChecksumSHA256,
		EncryptionStatus: sourceBackup.EncryptionStatus,
		Manifest:         backupManifest,
		Artifacts:        backupManifest.Artifacts,
		StartedAt:        sourceBackup.StartedAt,
		CompletedAt:      sourceBackup.CompletedAt,
		ExpiresAt:        unexpiredAt,
	}, audit.Event{Action: "backup.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateBackupJob overlong manifest metadata guard: %v", err)
	}

	readCases := []struct {
		name string
		path string
	}{
		{name: "backup list", path: "/api/v1/backups"},
		{name: "backup detail", path: "/api/v1/backups/" + backup.ID},
	}
	for _, tc := range readCases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("overlong manifest metadata read status=%d body=%s, want 200", rec.Code, rec.Body.String())
			}
			for _, marker := range []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, metadataMarker, "diagnosticNote"} {
				if marker != "" && strings.Contains(rec.Body.String(), marker) {
					t.Fatalf("overlong manifest metadata read leaked marker %q: %s", marker, rec.Body.String())
				}
			}
		})
	}

	artifactCases := []struct {
		name string
		path string
	}{
		{name: "backup manifest", path: "/api/v1/backups/" + backup.ID + "/manifest"},
		{name: "backup download", path: "/api/v1/backups/" + backup.ID + "/download"},
	}
	for _, tc := range artifactCases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusConflict || responseErrorCode(t, rec) != "BACKUP_ARTIFACT_UNAVAILABLE" {
				t.Fatalf("overlong manifest metadata artifact read status/code=%d/%s body=%s, want 409 BACKUP_ARTIFACT_UNAVAILABLE", rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
			for _, marker := range []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, metadataMarker, "diagnosticNote", "checksumSha256"} {
				if marker != "" && strings.Contains(rec.Body.String(), marker) {
					t.Fatalf("overlong manifest metadata artifact read leaked marker %q: %s", marker, rec.Body.String())
				}
			}
		})
	}
}

func TestBackupSupportMetadataReadsRedactExpiredArtifacts(t *testing.T) {
	srv, token, st := newBackupTestServerWithStore(t)
	sourceBackup := createBackupJobForTest(t, srv, token, "test-expired-metadata-backup-source")
	expiredAt := time.Now().UTC().Add(-time.Hour).Format(time.RFC3339Nano)
	expiredBackupManifest := *sourceBackup.Manifest
	expiredBackupManifest.ArchiveChecksumSHA256 = strings.Repeat("a", 64)
	expiredBackup, err := st.CreateBackupJob(context.Background(), store.BackupJobCreate{
		BackupNumber:     "BKP-EXPIRED-METADATA-GUARD",
		Kind:             sourceBackup.Kind,
		Status:           models.BackupStatusExpired,
		RequestedBy:      sourceBackup.RequestedBy,
		StoragePath:      "/sensitive/expired-backup-archive.tar.gz",
		ManifestPath:     "/sensitive/expired-backup-manifest.json",
		SizeBytes:        sourceBackup.SizeBytes,
		ChecksumSHA256:   strings.Repeat("b", 64),
		EncryptionStatus: sourceBackup.EncryptionStatus,
		Manifest:         expiredBackupManifest,
		Artifacts:        expiredBackupManifest.Artifacts,
		StartedAt:        sourceBackup.StartedAt,
		CompletedAt:      sourceBackup.CompletedAt,
		ExpiresAt:        expiredAt,
	}, audit.Event{Action: "backup.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateBackupJob expired metadata guard: %v", err)
	}

	createSupport := httptest.NewRequest(http.MethodPost, "/api/v1/support-bundles", nil)
	createSupport.Header.Set("Idempotency-Key", "test-expired-metadata-support-source")
	authorize(createSupport, token)
	createSupportRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createSupportRec, createSupport)
	if createSupportRec.Code != http.StatusCreated {
		t.Fatalf("support bundle create setup failed: %d body=%s", createSupportRec.Code, createSupportRec.Body.String())
	}
	var supportEnvelope struct {
		Data models.SupportBundle `json:"data"`
	}
	if err := json.Unmarshal(createSupportRec.Body.Bytes(), &supportEnvelope); err != nil {
		t.Fatalf("decode support bundle create setup: %v", err)
	}
	sourceSupport := supportEnvelope.Data
	expiredSupportManifest := *sourceSupport.Manifest
	expiredSupportManifest.ArchiveChecksumSHA256 = strings.Repeat("c", 64)
	expiredSupport, err := st.CreateSupportBundle(context.Background(), store.SupportBundleCreate{
		BundleNumber:   "SUP-EXPIRED-METADATA-GUARD",
		Status:         models.SupportBundleStatusExpired,
		RequestedBy:    sourceSupport.RequestedBy,
		StoragePath:    "/sensitive/expired-support-archive.tar.gz",
		ManifestPath:   "/sensitive/expired-support-manifest.json",
		Sanitized:      sourceSupport.Sanitized,
		SizeBytes:      sourceSupport.SizeBytes,
		ChecksumSHA256: strings.Repeat("d", 64),
		Manifest:       expiredSupportManifest,
		ExpiresAt:      expiredAt,
	}, audit.Event{Action: "support_bundle.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateSupportBundle expired metadata guard: %v", err)
	}

	cases := []struct {
		name      string
		path      string
		forbidden []string
	}{
		{
			name:      "backup list",
			path:      "/api/v1/backups",
			forbidden: []string{expiredBackup.StoragePath, expiredBackup.ManifestPath, expiredBackup.ChecksumSHA256, expiredBackup.Manifest.ArchiveChecksumSHA256},
		},
		{
			name:      "backup detail",
			path:      "/api/v1/backups/" + expiredBackup.ID,
			forbidden: []string{expiredBackup.StoragePath, expiredBackup.ManifestPath, expiredBackup.ChecksumSHA256, expiredBackup.Manifest.ArchiveChecksumSHA256, "archiveChecksumSha256"},
		},
		{
			name:      "support list",
			path:      "/api/v1/support-bundles",
			forbidden: []string{expiredSupport.StoragePath, expiredSupport.ManifestPath, expiredSupport.ChecksumSHA256, expiredSupport.Manifest.ArchiveChecksumSHA256},
		},
		{
			name:      "support detail",
			path:      "/api/v1/support-bundles/" + expiredSupport.ID,
			forbidden: []string{expiredSupport.StoragePath, expiredSupport.ManifestPath, expiredSupport.ChecksumSHA256, expiredSupport.Manifest.ArchiveChecksumSHA256, "redactionPolicy"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("metadata read status=%d body=%s, want 200", rec.Code, rec.Body.String())
			}
			for _, marker := range tc.forbidden {
				if marker != "" && strings.Contains(rec.Body.String(), marker) {
					t.Fatalf("expired metadata read leaked marker %q: %s", marker, rec.Body.String())
				}
			}
		})
	}
}

func TestBackupSupportArtifactReadsRejectManifestArchiveChecksumMismatchBeforeDisclosure(t *testing.T) {
	srv, token, st := newBackupTestServerWithStore(t)
	sourceBackup := createBackupJobForTest(t, srv, token, "test-read-checksum-mismatch-backup-source")
	unexpiredAt := time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano)
	backupManifest := *sourceBackup.Manifest
	backupManifest.ArchiveChecksumSHA256 = strings.Repeat("d", 64)
	if strings.EqualFold(backupManifest.ArchiveChecksumSHA256, sourceBackup.ChecksumSHA256) {
		t.Fatalf("test setup produced matching backup checksums")
	}
	backup, err := st.CreateBackupJob(context.Background(), store.BackupJobCreate{
		BackupNumber:     "BKP-READ-CHECKSUM-MISMATCH-GUARD",
		Kind:             sourceBackup.Kind,
		Status:           models.BackupStatusSucceeded,
		RequestedBy:      sourceBackup.RequestedBy,
		StoragePath:      "/sensitive/read-mismatched-backup-archive.tar.gz",
		ManifestPath:     "/sensitive/read-mismatched-backup-manifest.json",
		SizeBytes:        sourceBackup.SizeBytes,
		ChecksumSHA256:   strings.Repeat("b", 64),
		EncryptionStatus: sourceBackup.EncryptionStatus,
		Manifest:         backupManifest,
		Artifacts:        backupManifest.Artifacts,
		StartedAt:        sourceBackup.StartedAt,
		CompletedAt:      sourceBackup.CompletedAt,
		ExpiresAt:        unexpiredAt,
	}, audit.Event{Action: "backup.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateBackupJob checksum mismatch read guard: %v", err)
	}

	createSupport := httptest.NewRequest(http.MethodPost, "/api/v1/support-bundles", nil)
	createSupport.Header.Set("Idempotency-Key", "test-read-checksum-mismatch-support-source")
	authorize(createSupport, token)
	createSupportRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createSupportRec, createSupport)
	if createSupportRec.Code != http.StatusCreated {
		t.Fatalf("support bundle create setup failed: %d body=%s", createSupportRec.Code, createSupportRec.Body.String())
	}
	var supportEnvelope struct {
		Data models.SupportBundle `json:"data"`
	}
	if err := json.Unmarshal(createSupportRec.Body.Bytes(), &supportEnvelope); err != nil {
		t.Fatalf("decode support bundle create setup: %v", err)
	}
	sourceSupport := supportEnvelope.Data
	supportManifest := *sourceSupport.Manifest
	supportManifest.ArchiveChecksumSHA256 = strings.Repeat("c", 64)
	if strings.EqualFold(supportManifest.ArchiveChecksumSHA256, sourceSupport.ChecksumSHA256) {
		t.Fatalf("test setup produced matching support checksums")
	}
	support, err := st.CreateSupportBundle(context.Background(), store.SupportBundleCreate{
		BundleNumber:   "SUP-READ-CHECKSUM-MISMATCH-GUARD",
		Status:         models.SupportBundleStatusSucceeded,
		RequestedBy:    sourceSupport.RequestedBy,
		StoragePath:    "/sensitive/read-mismatched-support-archive.tar.gz",
		ManifestPath:   "/sensitive/read-mismatched-support-manifest.json",
		Sanitized:      sourceSupport.Sanitized,
		SizeBytes:      sourceSupport.SizeBytes,
		ChecksumSHA256: strings.Repeat("a", 64),
		Manifest:       supportManifest,
		ExpiresAt:      unexpiredAt,
	}, audit.Event{Action: "support_bundle.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateSupportBundle checksum mismatch read guard: %v", err)
	}

	readCases := []struct {
		name      string
		path      string
		forbidden []string
	}{
		{
			name:      "backup list",
			path:      "/api/v1/backups",
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, backupManifest.ArchiveChecksumSHA256, "read-mismatched-backup"},
		},
		{
			name:      "backup detail",
			path:      "/api/v1/backups/" + backup.ID,
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, backupManifest.ArchiveChecksumSHA256, "archiveChecksumSha256", "read-mismatched-backup"},
		},
		{
			name:      "support list",
			path:      "/api/v1/support-bundles",
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, supportManifest.ArchiveChecksumSHA256, "read-mismatched-support"},
		},
		{
			name:      "support detail",
			path:      "/api/v1/support-bundles/" + support.ID,
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, supportManifest.ArchiveChecksumSHA256, "redactionPolicy", "read-mismatched-support"},
		},
	}
	for _, tc := range readCases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("checksum mismatch metadata read status=%d body=%s, want 200", rec.Code, rec.Body.String())
			}
			for _, marker := range tc.forbidden {
				if marker != "" && strings.Contains(rec.Body.String(), marker) {
					t.Fatalf("checksum mismatch metadata read leaked marker %q: %s", marker, rec.Body.String())
				}
			}
		})
	}

	artifactCases := []struct {
		name      string
		path      string
		wantCode  string
		forbidden []string
	}{
		{
			name:      "backup manifest",
			path:      "/api/v1/backups/" + backup.ID + "/manifest",
			wantCode:  "BACKUP_ARTIFACT_UNAVAILABLE",
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, backupManifest.ArchiveChecksumSHA256, "archiveChecksumSha256"},
		},
		{
			name:      "backup download",
			path:      "/api/v1/backups/" + backup.ID + "/download",
			wantCode:  "BACKUP_ARTIFACT_UNAVAILABLE",
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, "checksumSha256"},
		},
		{
			name:      "support manifest",
			path:      "/api/v1/support-bundles/" + support.ID + "/manifest",
			wantCode:  "SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE",
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, supportManifest.ArchiveChecksumSHA256, "redactionPolicy"},
		},
		{
			name:      "support download",
			path:      "/api/v1/support-bundles/" + support.ID + "/download",
			wantCode:  "SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE",
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, "checksumSha256"},
		},
	}
	for _, tc := range artifactCases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusConflict || responseErrorCode(t, rec) != tc.wantCode {
				t.Fatalf("checksum mismatch artifact read status/code=%d/%s body=%s, want 409 %s", rec.Code, responseErrorCode(t, rec), rec.Body.String(), tc.wantCode)
			}
			for _, marker := range tc.forbidden {
				if marker != "" && strings.Contains(rec.Body.String(), marker) {
					t.Fatalf("checksum mismatch artifact read leaked marker %q: %s", marker, rec.Body.String())
				}
			}
		})
	}
}

func TestBackupSupportArtifactReadsRejectMalformedManifestArchiveChecksumBeforeDisclosure(t *testing.T) {
	srv, token, st := newBackupTestServerWithStore(t)
	sourceBackup := createBackupJobForTest(t, srv, token, "test-read-malformed-manifest-checksum-backup-source")
	unexpiredAt := time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano)
	backupManifest := *sourceBackup.Manifest
	backupManifest.ArchiveChecksumSHA256 = strings.Repeat("g", 64)
	backup, err := st.CreateBackupJob(context.Background(), store.BackupJobCreate{
		BackupNumber:     "BKP-READ-MALFORMED-MANIFEST-CHECKSUM-GUARD",
		Kind:             sourceBackup.Kind,
		Status:           models.BackupStatusSucceeded,
		RequestedBy:      sourceBackup.RequestedBy,
		StoragePath:      "/sensitive/read-malformed-manifest-checksum-backup-archive.tar.gz",
		ManifestPath:     "/sensitive/read-malformed-manifest-checksum-backup-manifest.json",
		SizeBytes:        sourceBackup.SizeBytes,
		ChecksumSHA256:   strings.Repeat("b", 64),
		EncryptionStatus: sourceBackup.EncryptionStatus,
		Manifest:         backupManifest,
		Artifacts:        backupManifest.Artifacts,
		StartedAt:        sourceBackup.StartedAt,
		CompletedAt:      sourceBackup.CompletedAt,
		ExpiresAt:        unexpiredAt,
	}, audit.Event{Action: "backup.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateBackupJob malformed manifest checksum read guard: %v", err)
	}

	createSupport := httptest.NewRequest(http.MethodPost, "/api/v1/support-bundles", nil)
	createSupport.Header.Set("Idempotency-Key", "test-read-malformed-manifest-checksum-support-source")
	authorize(createSupport, token)
	createSupportRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createSupportRec, createSupport)
	if createSupportRec.Code != http.StatusCreated {
		t.Fatalf("support bundle create setup failed: %d body=%s", createSupportRec.Code, createSupportRec.Body.String())
	}
	var supportEnvelope struct {
		Data models.SupportBundle `json:"data"`
	}
	if err := json.Unmarshal(createSupportRec.Body.Bytes(), &supportEnvelope); err != nil {
		t.Fatalf("decode support bundle create setup: %v", err)
	}
	sourceSupport := supportEnvelope.Data
	supportManifest := *sourceSupport.Manifest
	supportManifest.ArchiveChecksumSHA256 = strings.Repeat("c", 64) + " "
	support, err := st.CreateSupportBundle(context.Background(), store.SupportBundleCreate{
		BundleNumber:   "SUP-READ-MALFORMED-MANIFEST-CHECKSUM-GUARD",
		Status:         models.SupportBundleStatusSucceeded,
		RequestedBy:    sourceSupport.RequestedBy,
		StoragePath:    "/sensitive/read-malformed-manifest-checksum-support-archive.tar.gz",
		ManifestPath:   "/sensitive/read-malformed-manifest-checksum-support-manifest.json",
		Sanitized:      sourceSupport.Sanitized,
		SizeBytes:      sourceSupport.SizeBytes,
		ChecksumSHA256: strings.Repeat("c", 64),
		Manifest:       supportManifest,
		ExpiresAt:      unexpiredAt,
	}, audit.Event{Action: "support_bundle.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateSupportBundle malformed manifest checksum read guard: %v", err)
	}

	readCases := []struct {
		name      string
		path      string
		forbidden []string
	}{
		{
			name:      "backup list",
			path:      "/api/v1/backups",
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, backupManifest.ArchiveChecksumSHA256, "read-malformed-manifest-checksum-backup"},
		},
		{
			name:      "backup detail",
			path:      "/api/v1/backups/" + backup.ID,
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, backupManifest.ArchiveChecksumSHA256, "archiveChecksumSha256", "read-malformed-manifest-checksum-backup"},
		},
		{
			name:      "support list",
			path:      "/api/v1/support-bundles",
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, supportManifest.ArchiveChecksumSHA256, "read-malformed-manifest-checksum-support"},
		},
		{
			name:      "support detail",
			path:      "/api/v1/support-bundles/" + support.ID,
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, supportManifest.ArchiveChecksumSHA256, "redactionPolicy", "read-malformed-manifest-checksum-support"},
		},
	}
	for _, tc := range readCases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("malformed manifest checksum metadata read status=%d body=%s, want 200", rec.Code, rec.Body.String())
			}
			for _, marker := range tc.forbidden {
				if marker != "" && strings.Contains(rec.Body.String(), marker) {
					t.Fatalf("malformed manifest checksum metadata read leaked marker %q: %s", marker, rec.Body.String())
				}
			}
		})
	}

	artifactCases := []struct {
		name      string
		path      string
		wantCode  string
		forbidden []string
	}{
		{
			name:      "backup manifest",
			path:      "/api/v1/backups/" + backup.ID + "/manifest",
			wantCode:  "BACKUP_ARTIFACT_UNAVAILABLE",
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, backupManifest.ArchiveChecksumSHA256, "archiveChecksumSha256"},
		},
		{
			name:      "backup download",
			path:      "/api/v1/backups/" + backup.ID + "/download",
			wantCode:  "BACKUP_ARTIFACT_UNAVAILABLE",
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, "checksumSha256"},
		},
		{
			name:      "support manifest",
			path:      "/api/v1/support-bundles/" + support.ID + "/manifest",
			wantCode:  "SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE",
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, supportManifest.ArchiveChecksumSHA256, "redactionPolicy"},
		},
		{
			name:      "support download",
			path:      "/api/v1/support-bundles/" + support.ID + "/download",
			wantCode:  "SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE",
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, "checksumSha256"},
		},
	}
	for _, tc := range artifactCases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusConflict || responseErrorCode(t, rec) != tc.wantCode {
				t.Fatalf("malformed manifest checksum artifact read status/code=%d/%s body=%s, want 409 %s", rec.Code, responseErrorCode(t, rec), rec.Body.String(), tc.wantCode)
			}
			for _, marker := range tc.forbidden {
				if marker != "" && strings.Contains(rec.Body.String(), marker) {
					t.Fatalf("malformed manifest checksum artifact read leaked marker %q: %s", marker, rec.Body.String())
				}
			}
		})
	}
}

func TestBackupSupportArtifactReadsRejectMalformedManifestArtifactChecksumBeforeDisclosure(t *testing.T) {
	srv, token, st := newBackupTestServerWithStore(t)
	sourceBackup := createBackupJobForTest(t, srv, token, "test-read-malformed-manifest-artifact-checksum-backup-source")
	unexpiredAt := time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano)
	backupManifest := *sourceBackup.Manifest
	backupManifest.ArchiveChecksumSHA256 = strings.Repeat("b", 64)
	backupManifest.Artifacts = append([]models.BackupArtifact(nil), sourceBackup.Manifest.Artifacts...)
	backupManifest.Artifacts[0].ChecksumSHA256 = strings.Repeat("z", 64)
	backup, err := st.CreateBackupJob(context.Background(), store.BackupJobCreate{
		BackupNumber:     "BKP-READ-MALFORMED-MANIFEST-ARTIFACT-CHECKSUM-GUARD",
		Kind:             sourceBackup.Kind,
		Status:           models.BackupStatusSucceeded,
		RequestedBy:      sourceBackup.RequestedBy,
		StoragePath:      "/sensitive/read-malformed-manifest-artifact-checksum-backup-archive.tar.gz",
		ManifestPath:     "/sensitive/read-malformed-manifest-artifact-checksum-backup-manifest.json",
		SizeBytes:        sourceBackup.SizeBytes,
		ChecksumSHA256:   strings.Repeat("b", 64),
		EncryptionStatus: sourceBackup.EncryptionStatus,
		Manifest:         backupManifest,
		Artifacts:        backupManifest.Artifacts,
		StartedAt:        sourceBackup.StartedAt,
		CompletedAt:      sourceBackup.CompletedAt,
		ExpiresAt:        unexpiredAt,
	}, audit.Event{Action: "backup.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateBackupJob malformed manifest artifact checksum read guard: %v", err)
	}

	createSupport := httptest.NewRequest(http.MethodPost, "/api/v1/support-bundles", nil)
	createSupport.Header.Set("Idempotency-Key", "test-read-malformed-manifest-artifact-checksum-support-source")
	authorize(createSupport, token)
	createSupportRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createSupportRec, createSupport)
	if createSupportRec.Code != http.StatusCreated {
		t.Fatalf("support bundle create setup failed: %d body=%s", createSupportRec.Code, createSupportRec.Body.String())
	}
	var supportEnvelope struct {
		Data models.SupportBundle `json:"data"`
	}
	if err := json.Unmarshal(createSupportRec.Body.Bytes(), &supportEnvelope); err != nil {
		t.Fatalf("decode support bundle create setup: %v", err)
	}
	sourceSupport := supportEnvelope.Data
	supportManifest := *sourceSupport.Manifest
	supportManifest.ArchiveChecksumSHA256 = strings.Repeat("c", 64)
	supportManifest.Artifacts = append([]models.BackupArtifact(nil), sourceSupport.Manifest.Artifacts...)
	supportManifest.Artifacts[0].ChecksumSHA256 = " " + strings.Repeat("c", 64)
	support, err := st.CreateSupportBundle(context.Background(), store.SupportBundleCreate{
		BundleNumber:   "SUP-READ-MALFORMED-MANIFEST-ARTIFACT-CHECKSUM-GUARD",
		Status:         models.SupportBundleStatusSucceeded,
		RequestedBy:    sourceSupport.RequestedBy,
		StoragePath:    "/sensitive/read-malformed-manifest-artifact-checksum-support-archive.tar.gz",
		ManifestPath:   "/sensitive/read-malformed-manifest-artifact-checksum-support-manifest.json",
		Sanitized:      sourceSupport.Sanitized,
		SizeBytes:      sourceSupport.SizeBytes,
		ChecksumSHA256: strings.Repeat("c", 64),
		Manifest:       supportManifest,
		ExpiresAt:      unexpiredAt,
	}, audit.Event{Action: "support_bundle.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateSupportBundle malformed manifest artifact checksum read guard: %v", err)
	}

	readCases := []struct {
		name      string
		path      string
		forbidden []string
	}{
		{
			name:      "backup list",
			path:      "/api/v1/backups",
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, backupManifest.Artifacts[0].ChecksumSHA256, "read-malformed-manifest-artifact-checksum-backup"},
		},
		{
			name:      "backup detail",
			path:      "/api/v1/backups/" + backup.ID,
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, backupManifest.Artifacts[0].ChecksumSHA256, "artifacts", "read-malformed-manifest-artifact-checksum-backup"},
		},
		{
			name:      "support list",
			path:      "/api/v1/support-bundles",
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, supportManifest.Artifacts[0].ChecksumSHA256, "read-malformed-manifest-artifact-checksum-support"},
		},
		{
			name:      "support detail",
			path:      "/api/v1/support-bundles/" + support.ID,
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, supportManifest.Artifacts[0].ChecksumSHA256, "redactionPolicy", "read-malformed-manifest-artifact-checksum-support"},
		},
	}
	for _, tc := range readCases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("malformed manifest artifact checksum metadata read status=%d body=%s, want 200", rec.Code, rec.Body.String())
			}
			for _, marker := range tc.forbidden {
				if marker != "" && strings.Contains(rec.Body.String(), marker) {
					t.Fatalf("malformed manifest artifact checksum metadata read leaked marker %q: %s", marker, rec.Body.String())
				}
			}
		})
	}

	artifactCases := []struct {
		name      string
		path      string
		wantCode  string
		forbidden []string
	}{
		{
			name:      "backup manifest",
			path:      "/api/v1/backups/" + backup.ID + "/manifest",
			wantCode:  "BACKUP_ARTIFACT_UNAVAILABLE",
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, backupManifest.Artifacts[0].ChecksumSHA256, "artifacts"},
		},
		{
			name:      "backup download",
			path:      "/api/v1/backups/" + backup.ID + "/download",
			wantCode:  "BACKUP_ARTIFACT_UNAVAILABLE",
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, "checksumSha256"},
		},
		{
			name:      "support manifest",
			path:      "/api/v1/support-bundles/" + support.ID + "/manifest",
			wantCode:  "SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE",
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, supportManifest.Artifacts[0].ChecksumSHA256, "redactionPolicy"},
		},
		{
			name:      "support download",
			path:      "/api/v1/support-bundles/" + support.ID + "/download",
			wantCode:  "SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE",
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, "checksumSha256"},
		},
	}
	for _, tc := range artifactCases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusConflict || responseErrorCode(t, rec) != tc.wantCode {
				t.Fatalf("malformed manifest artifact checksum artifact read status/code=%d/%s body=%s, want 409 %s", rec.Code, responseErrorCode(t, rec), rec.Body.String(), tc.wantCode)
			}
			for _, marker := range tc.forbidden {
				if marker != "" && strings.Contains(rec.Body.String(), marker) {
					t.Fatalf("malformed manifest artifact checksum artifact read leaked marker %q: %s", marker, rec.Body.String())
				}
			}
		})
	}
}

func TestBackupSupportArtifactReadsRejectMissingManifestArtifactChecksumBeforeDisclosure(t *testing.T) {
	srv, token, st := newBackupTestServerWithStore(t)
	sourceBackup := createBackupJobForTest(t, srv, token, "test-read-missing-manifest-artifact-checksum-backup-source")
	unexpiredAt := time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano)
	backupManifest := *sourceBackup.Manifest
	backupManifest.ArchiveChecksumSHA256 = strings.Repeat("d", 64)
	backupManifest.Artifacts = append([]models.BackupArtifact(nil), sourceBackup.Manifest.Artifacts...)
	backupManifest.Artifacts[0].Name = "read-missing-manifest-artifact-checksum-backup-artifact.json"
	backupManifest.Artifacts[0].Path = "read-missing-manifest-artifact-checksum-backup-artifact.json"
	backupManifest.Artifacts[0].ChecksumSHA256 = ""
	backup, err := st.CreateBackupJob(context.Background(), store.BackupJobCreate{
		BackupNumber:     "BKP-READ-MISSING-MANIFEST-ARTIFACT-CHECKSUM-GUARD",
		Kind:             sourceBackup.Kind,
		Status:           models.BackupStatusSucceeded,
		RequestedBy:      sourceBackup.RequestedBy,
		StoragePath:      "/sensitive/read-missing-manifest-artifact-checksum-backup-archive.tar.gz",
		ManifestPath:     "/sensitive/read-missing-manifest-artifact-checksum-backup-manifest.json",
		SizeBytes:        sourceBackup.SizeBytes,
		ChecksumSHA256:   strings.Repeat("d", 64),
		EncryptionStatus: sourceBackup.EncryptionStatus,
		Manifest:         backupManifest,
		Artifacts:        backupManifest.Artifacts,
		StartedAt:        sourceBackup.StartedAt,
		CompletedAt:      sourceBackup.CompletedAt,
		ExpiresAt:        unexpiredAt,
	}, audit.Event{Action: "backup.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateBackupJob missing manifest artifact checksum read guard: %v", err)
	}

	createSupport := httptest.NewRequest(http.MethodPost, "/api/v1/support-bundles", nil)
	createSupport.Header.Set("Idempotency-Key", "test-read-missing-manifest-artifact-checksum-support-source")
	authorize(createSupport, token)
	createSupportRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createSupportRec, createSupport)
	if createSupportRec.Code != http.StatusCreated {
		t.Fatalf("support bundle create setup failed: %d body=%s", createSupportRec.Code, createSupportRec.Body.String())
	}
	var supportEnvelope struct {
		Data models.SupportBundle `json:"data"`
	}
	if err := json.Unmarshal(createSupportRec.Body.Bytes(), &supportEnvelope); err != nil {
		t.Fatalf("decode support bundle create setup: %v", err)
	}
	sourceSupport := supportEnvelope.Data
	supportManifest := *sourceSupport.Manifest
	supportManifest.ArchiveChecksumSHA256 = strings.Repeat("e", 64)
	supportManifest.Artifacts = append([]models.BackupArtifact(nil), sourceSupport.Manifest.Artifacts...)
	supportManifest.Artifacts[0].Name = "read-missing-manifest-artifact-checksum-support-artifact.json"
	supportManifest.Artifacts[0].Path = "read-missing-manifest-artifact-checksum-support-artifact.json"
	supportManifest.Artifacts[0].ChecksumSHA256 = ""
	support, err := st.CreateSupportBundle(context.Background(), store.SupportBundleCreate{
		BundleNumber:   "SUP-READ-MISSING-MANIFEST-ARTIFACT-CHECKSUM-GUARD",
		Status:         models.SupportBundleStatusSucceeded,
		RequestedBy:    sourceSupport.RequestedBy,
		StoragePath:    "/sensitive/read-missing-manifest-artifact-checksum-support-archive.tar.gz",
		ManifestPath:   "/sensitive/read-missing-manifest-artifact-checksum-support-manifest.json",
		Sanitized:      sourceSupport.Sanitized,
		SizeBytes:      sourceSupport.SizeBytes,
		ChecksumSHA256: strings.Repeat("e", 64),
		Manifest:       supportManifest,
		ExpiresAt:      unexpiredAt,
	}, audit.Event{Action: "support_bundle.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateSupportBundle missing manifest artifact checksum read guard: %v", err)
	}

	readCases := []struct {
		name      string
		path      string
		forbidden []string
	}{
		{
			name:      "backup list",
			path:      "/api/v1/backups",
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, backupManifest.Artifacts[0].Path, "read-missing-manifest-artifact-checksum-backup"},
		},
		{
			name:      "backup detail",
			path:      "/api/v1/backups/" + backup.ID,
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, backupManifest.Artifacts[0].Path, "artifacts", "read-missing-manifest-artifact-checksum-backup"},
		},
		{
			name:      "support list",
			path:      "/api/v1/support-bundles",
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, supportManifest.Artifacts[0].Path, "read-missing-manifest-artifact-checksum-support"},
		},
		{
			name:      "support detail",
			path:      "/api/v1/support-bundles/" + support.ID,
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, supportManifest.Artifacts[0].Path, "redactionPolicy", "read-missing-manifest-artifact-checksum-support"},
		},
	}
	for _, tc := range readCases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("missing manifest artifact checksum metadata read status=%d body=%s, want 200", rec.Code, rec.Body.String())
			}
			for _, marker := range tc.forbidden {
				if marker != "" && strings.Contains(rec.Body.String(), marker) {
					t.Fatalf("missing manifest artifact checksum metadata read leaked marker %q: %s", marker, rec.Body.String())
				}
			}
		})
	}

	artifactCases := []struct {
		name      string
		path      string
		wantCode  string
		forbidden []string
	}{
		{
			name:      "backup manifest",
			path:      "/api/v1/backups/" + backup.ID + "/manifest",
			wantCode:  "BACKUP_ARTIFACT_UNAVAILABLE",
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, backupManifest.Artifacts[0].Path, "artifacts"},
		},
		{
			name:      "backup download",
			path:      "/api/v1/backups/" + backup.ID + "/download",
			wantCode:  "BACKUP_ARTIFACT_UNAVAILABLE",
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, "checksumSha256"},
		},
		{
			name:      "support manifest",
			path:      "/api/v1/support-bundles/" + support.ID + "/manifest",
			wantCode:  "SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE",
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, supportManifest.Artifacts[0].Path, "redactionPolicy"},
		},
		{
			name:      "support download",
			path:      "/api/v1/support-bundles/" + support.ID + "/download",
			wantCode:  "SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE",
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, "checksumSha256"},
		},
	}
	for _, tc := range artifactCases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusConflict || responseErrorCode(t, rec) != tc.wantCode {
				t.Fatalf("missing manifest artifact checksum artifact read status/code=%d/%s body=%s, want 409 %s", rec.Code, responseErrorCode(t, rec), rec.Body.String(), tc.wantCode)
			}
			for _, marker := range tc.forbidden {
				if marker != "" && strings.Contains(rec.Body.String(), marker) {
					t.Fatalf("missing manifest artifact checksum artifact read leaked marker %q: %s", marker, rec.Body.String())
				}
			}
		})
	}
}

func TestBackupSupportArtifactReadsRejectMalformedManifestArtifactIdentityBeforeDisclosure(t *testing.T) {
	srv, token, st := newBackupTestServerWithStore(t)
	sourceBackup := createBackupJobForTest(t, srv, token, "test-read-malformed-manifest-artifact-identity-backup-source")
	unexpiredAt := time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano)
	backupManifest := *sourceBackup.Manifest
	backupManifest.ArchiveChecksumSHA256 = strings.Repeat("a", 64)
	backupManifest.Artifacts = append([]models.BackupArtifact(nil), sourceBackup.Manifest.Artifacts...)
	backupManifest.Artifacts[0].Name = "read-malformed-manifest-artifact-identity-backup-artifact.json"
	backupManifest.Artifacts[0].Path = " read-malformed-manifest-artifact-identity-backup-artifact.json "
	backupManifest.Artifacts[0].ChecksumSHA256 = strings.Repeat("b", 64)
	backup, err := st.CreateBackupJob(context.Background(), store.BackupJobCreate{
		BackupNumber:     "BKP-READ-MALFORMED-MANIFEST-ARTIFACT-IDENTITY-GUARD",
		Kind:             sourceBackup.Kind,
		Status:           models.BackupStatusSucceeded,
		RequestedBy:      sourceBackup.RequestedBy,
		StoragePath:      "/sensitive/read-malformed-manifest-artifact-identity-backup-archive.tar.gz",
		ManifestPath:     "/sensitive/read-malformed-manifest-artifact-identity-backup-manifest.json",
		SizeBytes:        sourceBackup.SizeBytes,
		ChecksumSHA256:   strings.Repeat("a", 64),
		EncryptionStatus: sourceBackup.EncryptionStatus,
		Manifest:         backupManifest,
		Artifacts:        backupManifest.Artifacts,
		StartedAt:        sourceBackup.StartedAt,
		CompletedAt:      sourceBackup.CompletedAt,
		ExpiresAt:        unexpiredAt,
	}, audit.Event{Action: "backup.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateBackupJob malformed manifest artifact identity read guard: %v", err)
	}

	createSupport := httptest.NewRequest(http.MethodPost, "/api/v1/support-bundles", nil)
	createSupport.Header.Set("Idempotency-Key", "test-read-malformed-manifest-artifact-identity-support-source")
	authorize(createSupport, token)
	createSupportRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createSupportRec, createSupport)
	if createSupportRec.Code != http.StatusCreated {
		t.Fatalf("support bundle create setup failed: %d body=%s", createSupportRec.Code, createSupportRec.Body.String())
	}
	var supportEnvelope struct {
		Data models.SupportBundle `json:"data"`
	}
	if err := json.Unmarshal(createSupportRec.Body.Bytes(), &supportEnvelope); err != nil {
		t.Fatalf("decode support bundle create setup: %v", err)
	}
	sourceSupport := supportEnvelope.Data
	supportManifest := *sourceSupport.Manifest
	supportManifest.ArchiveChecksumSHA256 = strings.Repeat("c", 64)
	supportManifest.Artifacts = append([]models.BackupArtifact(nil), sourceSupport.Manifest.Artifacts...)
	supportManifest.Artifacts[0].Name = "read-malformed-manifest-artifact-identity-support-name.json"
	supportManifest.Artifacts[0].Path = "read-malformed-manifest-artifact-identity-support-path.json"
	supportManifest.Artifacts[0].ChecksumSHA256 = strings.Repeat("d", 64)
	support, err := st.CreateSupportBundle(context.Background(), store.SupportBundleCreate{
		BundleNumber:   "SUP-READ-MALFORMED-MANIFEST-ARTIFACT-IDENTITY-GUARD",
		Status:         models.SupportBundleStatusSucceeded,
		RequestedBy:    sourceSupport.RequestedBy,
		StoragePath:    "/sensitive/read-malformed-manifest-artifact-identity-support-archive.tar.gz",
		ManifestPath:   "/sensitive/read-malformed-manifest-artifact-identity-support-manifest.json",
		Sanitized:      sourceSupport.Sanitized,
		SizeBytes:      sourceSupport.SizeBytes,
		ChecksumSHA256: strings.Repeat("c", 64),
		Manifest:       supportManifest,
		ExpiresAt:      unexpiredAt,
	}, audit.Event{Action: "support_bundle.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateSupportBundle malformed manifest artifact identity read guard: %v", err)
	}

	readCases := []struct {
		name      string
		path      string
		forbidden []string
	}{
		{
			name:      "backup list",
			path:      "/api/v1/backups",
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, backupManifest.Artifacts[0].Path, "read-malformed-manifest-artifact-identity-backup"},
		},
		{
			name:      "backup detail",
			path:      "/api/v1/backups/" + backup.ID,
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, backupManifest.Artifacts[0].Path, "artifacts", "read-malformed-manifest-artifact-identity-backup"},
		},
		{
			name:      "support list",
			path:      "/api/v1/support-bundles",
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, supportManifest.Artifacts[0].Path, "read-malformed-manifest-artifact-identity-support"},
		},
		{
			name:      "support detail",
			path:      "/api/v1/support-bundles/" + support.ID,
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, supportManifest.Artifacts[0].Path, "redactionPolicy", "read-malformed-manifest-artifact-identity-support"},
		},
	}
	for _, tc := range readCases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("malformed manifest artifact identity metadata read status=%d body=%s, want 200", rec.Code, rec.Body.String())
			}
			for _, marker := range tc.forbidden {
				if marker != "" && strings.Contains(rec.Body.String(), marker) {
					t.Fatalf("malformed manifest artifact identity metadata read leaked marker %q: %s", marker, rec.Body.String())
				}
			}
		})
	}

	artifactCases := []struct {
		name      string
		path      string
		wantCode  string
		forbidden []string
	}{
		{
			name:      "backup manifest",
			path:      "/api/v1/backups/" + backup.ID + "/manifest",
			wantCode:  "BACKUP_ARTIFACT_UNAVAILABLE",
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, backupManifest.Artifacts[0].Path, "artifacts"},
		},
		{
			name:      "backup download",
			path:      "/api/v1/backups/" + backup.ID + "/download",
			wantCode:  "BACKUP_ARTIFACT_UNAVAILABLE",
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, "checksumSha256"},
		},
		{
			name:      "support manifest",
			path:      "/api/v1/support-bundles/" + support.ID + "/manifest",
			wantCode:  "SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE",
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, supportManifest.Artifacts[0].Path, "redactionPolicy"},
		},
		{
			name:      "support download",
			path:      "/api/v1/support-bundles/" + support.ID + "/download",
			wantCode:  "SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE",
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, "checksumSha256"},
		},
	}
	for _, tc := range artifactCases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusConflict || responseErrorCode(t, rec) != tc.wantCode {
				t.Fatalf("malformed manifest artifact identity artifact read status/code=%d/%s body=%s, want 409 %s", rec.Code, responseErrorCode(t, rec), rec.Body.String(), tc.wantCode)
			}
			for _, marker := range tc.forbidden {
				if marker != "" && strings.Contains(rec.Body.String(), marker) {
					t.Fatalf("malformed manifest artifact identity artifact read leaked marker %q: %s", marker, rec.Body.String())
				}
			}
		})
	}
}

func TestBackupSupportArtifactReadsRejectMalformedManifestIdentityBeforeDisclosure(t *testing.T) {
	srv, token, st := newBackupTestServerWithStore(t)
	sourceBackup := createBackupJobForTest(t, srv, token, "test-read-malformed-manifest-identity-backup-source")
	unexpiredAt := time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano)
	backupManifest := *sourceBackup.Manifest
	backupManifest.ArchiveChecksumSHA256 = strings.Repeat("e", 64)
	backupManifest.Product = "AegisDNS Airgap"
	backupManifest.Metadata = map[string]any{"apiToken": "hexdns_tok_read_manifest_identity"}
	backup, err := st.CreateBackupJob(context.Background(), store.BackupJobCreate{
		BackupNumber:     "BKP-READ-MALFORMED-MANIFEST-IDENTITY-GUARD",
		Kind:             sourceBackup.Kind,
		Status:           models.BackupStatusSucceeded,
		RequestedBy:      sourceBackup.RequestedBy,
		StoragePath:      "/sensitive/read-malformed-manifest-identity-backup-archive.tar.gz",
		ManifestPath:     "/sensitive/read-malformed-manifest-identity-backup-manifest.json",
		SizeBytes:        sourceBackup.SizeBytes,
		ChecksumSHA256:   strings.Repeat("e", 64),
		EncryptionStatus: sourceBackup.EncryptionStatus,
		Manifest:         backupManifest,
		Artifacts:        backupManifest.Artifacts,
		StartedAt:        sourceBackup.StartedAt,
		CompletedAt:      sourceBackup.CompletedAt,
		ExpiresAt:        unexpiredAt,
	}, audit.Event{Action: "backup.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateBackupJob malformed manifest identity read guard: %v", err)
	}

	createSupport := httptest.NewRequest(http.MethodPost, "/api/v1/support-bundles", nil)
	createSupport.Header.Set("Idempotency-Key", "test-read-malformed-manifest-identity-support-source")
	authorize(createSupport, token)
	createSupportRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createSupportRec, createSupport)
	if createSupportRec.Code != http.StatusCreated {
		t.Fatalf("support bundle create setup failed: %d body=%s", createSupportRec.Code, createSupportRec.Body.String())
	}
	var supportEnvelope struct {
		Data models.SupportBundle `json:"data"`
	}
	if err := json.Unmarshal(createSupportRec.Body.Bytes(), &supportEnvelope); err != nil {
		t.Fatalf("decode support bundle create setup: %v", err)
	}
	sourceSupport := supportEnvelope.Data
	supportManifest := *sourceSupport.Manifest
	supportManifest.ArchiveChecksumSHA256 = strings.Repeat("f", 64)
	supportManifest.CreatedAt = "2026-07-30 00:00:00"
	supportManifest.Warnings = []string{"read manifest identity warning\x7f"}
	support, err := st.CreateSupportBundle(context.Background(), store.SupportBundleCreate{
		BundleNumber:   "SUP-READ-MALFORMED-MANIFEST-IDENTITY-GUARD",
		Status:         models.SupportBundleStatusSucceeded,
		RequestedBy:    sourceSupport.RequestedBy,
		StoragePath:    "/sensitive/read-malformed-manifest-identity-support-archive.tar.gz",
		ManifestPath:   "/sensitive/read-malformed-manifest-identity-support-manifest.json",
		Sanitized:      sourceSupport.Sanitized,
		SizeBytes:      sourceSupport.SizeBytes,
		ChecksumSHA256: strings.Repeat("f", 64),
		Manifest:       supportManifest,
		ExpiresAt:      unexpiredAt,
	}, audit.Event{Action: "support_bundle.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateSupportBundle malformed manifest identity read guard: %v", err)
	}

	readCases := []struct {
		name      string
		path      string
		forbidden []string
	}{
		{
			name:      "backup list",
			path:      "/api/v1/backups",
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, backupManifest.Product, "hexdns_tok_read_manifest_identity", "read-malformed-manifest-identity-backup"},
		},
		{
			name:      "backup detail",
			path:      "/api/v1/backups/" + backup.ID,
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, backupManifest.Product, "metadata", "hexdns_tok_read_manifest_identity", "read-malformed-manifest-identity-backup"},
		},
		{
			name:      "support list",
			path:      "/api/v1/support-bundles",
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, supportManifest.CreatedAt, supportManifest.Warnings[0], "read-malformed-manifest-identity-support"},
		},
		{
			name:      "support detail",
			path:      "/api/v1/support-bundles/" + support.ID,
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, supportManifest.CreatedAt, supportManifest.Warnings[0], "redactionPolicy", "read-malformed-manifest-identity-support"},
		},
	}
	for _, tc := range readCases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("malformed manifest identity metadata read status=%d body=%s, want 200", rec.Code, rec.Body.String())
			}
			for _, marker := range tc.forbidden {
				if marker != "" && strings.Contains(rec.Body.String(), marker) {
					t.Fatalf("malformed manifest identity metadata read leaked marker %q: %s", marker, rec.Body.String())
				}
			}
		})
	}

	artifactCases := []struct {
		name      string
		path      string
		wantCode  string
		forbidden []string
	}{
		{
			name:      "backup manifest",
			path:      "/api/v1/backups/" + backup.ID + "/manifest",
			wantCode:  "BACKUP_ARTIFACT_UNAVAILABLE",
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, backupManifest.Product, "hexdns_tok_read_manifest_identity"},
		},
		{
			name:      "backup download",
			path:      "/api/v1/backups/" + backup.ID + "/download",
			wantCode:  "BACKUP_ARTIFACT_UNAVAILABLE",
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, "checksumSha256"},
		},
		{
			name:      "support manifest",
			path:      "/api/v1/support-bundles/" + support.ID + "/manifest",
			wantCode:  "SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE",
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, supportManifest.CreatedAt, supportManifest.Warnings[0], "redactionPolicy"},
		},
		{
			name:      "support download",
			path:      "/api/v1/support-bundles/" + support.ID + "/download",
			wantCode:  "SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE",
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, "checksumSha256"},
		},
	}
	for _, tc := range artifactCases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusConflict || responseErrorCode(t, rec) != tc.wantCode {
				t.Fatalf("malformed manifest identity artifact read status/code=%d/%s body=%s, want 409 %s", rec.Code, responseErrorCode(t, rec), rec.Body.String(), tc.wantCode)
			}
			for _, marker := range tc.forbidden {
				if marker != "" && strings.Contains(rec.Body.String(), marker) {
					t.Fatalf("malformed manifest identity artifact read leaked marker %q: %s", marker, rec.Body.String())
				}
			}
		})
	}
}

func TestBackupSupportArtifactReadsRejectReplacementRuneManifestTextBeforeDisclosure(t *testing.T) {
	srv, token, st := newBackupTestServerWithStore(t)
	sourceBackup := createBackupJobForTest(t, srv, token, "test-read-replacement-rune-manifest-text-backup-source")
	unexpiredAt := time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano)
	backupNumber := "BKP-READ-REPLACEMENT-RUNE-MANIFEST-TEXT-GUARD"
	backupChecksum := strings.Repeat("8", 64)
	replacementBackupWarning := "read replacement \ufffd manifest warning"
	backupManifest := *sourceBackup.Manifest
	backupManifest.BackupNumber = backupNumber
	backupManifest.ArchiveChecksumSHA256 = backupChecksum
	backupManifest.Warnings = []string{replacementBackupWarning}
	backup, err := st.CreateBackupJob(context.Background(), store.BackupJobCreate{
		BackupNumber:     backupNumber,
		Kind:             sourceBackup.Kind,
		Status:           models.BackupStatusSucceeded,
		RequestedBy:      sourceBackup.RequestedBy,
		StoragePath:      "/sensitive/read-replacement-rune-manifest-text-backup-archive.tar.gz",
		ManifestPath:     "/sensitive/read-replacement-rune-manifest-text-backup-manifest.json",
		SizeBytes:        sourceBackup.SizeBytes,
		ChecksumSHA256:   backupChecksum,
		EncryptionStatus: sourceBackup.EncryptionStatus,
		Manifest:         backupManifest,
		Artifacts:        backupManifest.Artifacts,
		StartedAt:        sourceBackup.StartedAt,
		CompletedAt:      sourceBackup.CompletedAt,
		ExpiresAt:        unexpiredAt,
	}, audit.Event{Action: "backup.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateBackupJob replacement rune manifest text read guard: %v", err)
	}

	createSupport := httptest.NewRequest(http.MethodPost, "/api/v1/support-bundles", nil)
	createSupport.Header.Set("Idempotency-Key", "test-read-replacement-rune-manifest-text-support-source")
	authorize(createSupport, token)
	createSupportRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createSupportRec, createSupport)
	if createSupportRec.Code != http.StatusCreated {
		t.Fatalf("support bundle create setup failed: %d body=%s", createSupportRec.Code, createSupportRec.Body.String())
	}
	var supportEnvelope struct {
		Data models.SupportBundle `json:"data"`
	}
	if err := json.Unmarshal(createSupportRec.Body.Bytes(), &supportEnvelope); err != nil {
		t.Fatalf("decode support bundle create setup: %v", err)
	}
	sourceSupport := supportEnvelope.Data
	supportNumber := "SUP-READ-REPLACEMENT-RUNE-MANIFEST-TEXT-GUARD"
	supportChecksum := strings.Repeat("9", 64)
	replacementSupportWarning := "read replacement \ufffd support warning"
	supportManifest := *sourceSupport.Manifest
	supportManifest.BundleNumber = supportNumber
	supportManifest.ArchiveChecksumSHA256 = supportChecksum
	supportManifest.Warnings = []string{replacementSupportWarning}
	support, err := st.CreateSupportBundle(context.Background(), store.SupportBundleCreate{
		BundleNumber:   supportNumber,
		Status:         models.SupportBundleStatusSucceeded,
		RequestedBy:    sourceSupport.RequestedBy,
		StoragePath:    "/sensitive/read-replacement-rune-manifest-text-support-archive.tar.gz",
		ManifestPath:   "/sensitive/read-replacement-rune-manifest-text-support-manifest.json",
		Sanitized:      sourceSupport.Sanitized,
		SizeBytes:      sourceSupport.SizeBytes,
		ChecksumSHA256: supportChecksum,
		Manifest:       supportManifest,
		ExpiresAt:      unexpiredAt,
	}, audit.Event{Action: "support_bundle.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateSupportBundle replacement rune manifest text read guard: %v", err)
	}

	readCases := []struct {
		name      string
		path      string
		forbidden []string
	}{
		{
			name:      "backup list",
			path:      "/api/v1/backups",
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, replacementBackupWarning, "read-replacement-rune-manifest-text-backup"},
		},
		{
			name:      "backup detail",
			path:      "/api/v1/backups/" + backup.ID,
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, replacementBackupWarning, "warnings", "read-replacement-rune-manifest-text-backup"},
		},
		{
			name:      "support list",
			path:      "/api/v1/support-bundles",
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, replacementSupportWarning, "read-replacement-rune-manifest-text-support"},
		},
		{
			name:      "support detail",
			path:      "/api/v1/support-bundles/" + support.ID,
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, replacementSupportWarning, "redactionPolicy", "read-replacement-rune-manifest-text-support"},
		},
	}
	for _, tc := range readCases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("replacement rune manifest text metadata read status=%d body=%s, want 200", rec.Code, rec.Body.String())
			}
			for _, marker := range tc.forbidden {
				if marker != "" && strings.Contains(rec.Body.String(), marker) {
					t.Fatalf("replacement rune manifest text metadata read leaked marker %q: %s", marker, rec.Body.String())
				}
			}
		})
	}

	artifactCases := []struct {
		name      string
		path      string
		wantCode  string
		forbidden []string
	}{
		{
			name:      "backup manifest",
			path:      "/api/v1/backups/" + backup.ID + "/manifest",
			wantCode:  "BACKUP_ARTIFACT_UNAVAILABLE",
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, replacementBackupWarning, "warnings"},
		},
		{
			name:      "backup download",
			path:      "/api/v1/backups/" + backup.ID + "/download",
			wantCode:  "BACKUP_ARTIFACT_UNAVAILABLE",
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, "checksumSha256"},
		},
		{
			name:      "support manifest",
			path:      "/api/v1/support-bundles/" + support.ID + "/manifest",
			wantCode:  "SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE",
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, replacementSupportWarning, "redactionPolicy"},
		},
		{
			name:      "support download",
			path:      "/api/v1/support-bundles/" + support.ID + "/download",
			wantCode:  "SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE",
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, "checksumSha256"},
		},
	}
	for _, tc := range artifactCases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusConflict || responseErrorCode(t, rec) != tc.wantCode {
				t.Fatalf("replacement rune manifest text artifact read status/code=%d/%s body=%s, want 409 %s", rec.Code, responseErrorCode(t, rec), rec.Body.String(), tc.wantCode)
			}
			for _, marker := range tc.forbidden {
				if marker != "" && strings.Contains(rec.Body.String(), marker) {
					t.Fatalf("replacement rune manifest text artifact read leaked marker %q: %s", marker, rec.Body.String())
				}
			}
		})
	}
}

func TestBackupSupportArtifactReadsRejectManifestRowIdentityMismatchBeforeDisclosure(t *testing.T) {
	srv, token, st := newBackupTestServerWithStore(t)
	sourceBackup := createBackupJobForTest(t, srv, token, "test-read-manifest-row-identity-mismatch-backup-source")
	unexpiredAt := time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano)
	backupNumber := "BKP-READ-MANIFEST-ROW-IDENTITY-MISMATCH-GUARD"
	backupManifest := *sourceBackup.Manifest
	backupManifest.BackupNumber = backupNumber
	backupManifest.ArchiveChecksumSHA256 = strings.Repeat("e", 64)
	backupManifest.Kind = models.BackupKindDNSExport
	backup, err := st.CreateBackupJob(context.Background(), store.BackupJobCreate{
		BackupNumber:     backupNumber,
		Kind:             models.BackupKindFull,
		Status:           models.BackupStatusSucceeded,
		RequestedBy:      sourceBackup.RequestedBy,
		StoragePath:      "/sensitive/read-manifest-row-identity-mismatch-backup-archive.tar.gz",
		ManifestPath:     "/sensitive/read-manifest-row-identity-mismatch-backup-manifest.json",
		SizeBytes:        sourceBackup.SizeBytes,
		ChecksumSHA256:   strings.Repeat("e", 64),
		EncryptionStatus: sourceBackup.EncryptionStatus,
		Manifest:         backupManifest,
		Artifacts:        backupManifest.Artifacts,
		StartedAt:        sourceBackup.StartedAt,
		CompletedAt:      sourceBackup.CompletedAt,
		ExpiresAt:        unexpiredAt,
	}, audit.Event{Action: "backup.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateBackupJob manifest row identity mismatch read guard: %v", err)
	}

	createSupport := httptest.NewRequest(http.MethodPost, "/api/v1/support-bundles", nil)
	createSupport.Header.Set("Idempotency-Key", "test-read-manifest-row-identity-mismatch-support-source")
	authorize(createSupport, token)
	createSupportRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createSupportRec, createSupport)
	if createSupportRec.Code != http.StatusCreated {
		t.Fatalf("support bundle create setup failed: %d body=%s", createSupportRec.Code, createSupportRec.Body.String())
	}
	var supportEnvelope struct {
		Data models.SupportBundle `json:"data"`
	}
	if err := json.Unmarshal(createSupportRec.Body.Bytes(), &supportEnvelope); err != nil {
		t.Fatalf("decode support bundle create setup: %v", err)
	}
	sourceSupport := supportEnvelope.Data
	supportNumber := "SUP-READ-MANIFEST-ROW-IDENTITY-MISMATCH-GUARD"
	supportManifest := *sourceSupport.Manifest
	supportManifest.BundleNumber = supportNumber
	supportManifest.ArchiveChecksumSHA256 = strings.Repeat("f", 64)
	supportManifest.RedactionPolicy = "read manifest row identity mismatch policy"
	supportManifest.Sanitized = !sourceSupport.Sanitized
	support, err := st.CreateSupportBundle(context.Background(), store.SupportBundleCreate{
		BundleNumber:   supportNumber,
		Status:         models.SupportBundleStatusSucceeded,
		RequestedBy:    sourceSupport.RequestedBy,
		StoragePath:    "/sensitive/read-manifest-row-identity-mismatch-support-archive.tar.gz",
		ManifestPath:   "/sensitive/read-manifest-row-identity-mismatch-support-manifest.json",
		Sanitized:      sourceSupport.Sanitized,
		SizeBytes:      sourceSupport.SizeBytes,
		ChecksumSHA256: strings.Repeat("f", 64),
		Manifest:       supportManifest,
		ExpiresAt:      unexpiredAt,
	}, audit.Event{Action: "support_bundle.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateSupportBundle manifest row identity mismatch read guard: %v", err)
	}

	readCases := []struct {
		name      string
		path      string
		forbidden []string
	}{
		{
			name:      "backup list",
			path:      "/api/v1/backups",
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, "dns-export", "read-manifest-row-identity-mismatch-backup"},
		},
		{
			name:      "backup detail",
			path:      "/api/v1/backups/" + backup.ID,
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, "dns-export", "read-manifest-row-identity-mismatch-backup"},
		},
		{
			name:      "support list",
			path:      "/api/v1/support-bundles",
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, supportManifest.RedactionPolicy, "read-manifest-row-identity-mismatch-support"},
		},
		{
			name:      "support detail",
			path:      "/api/v1/support-bundles/" + support.ID,
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, supportManifest.RedactionPolicy, "read-manifest-row-identity-mismatch-support"},
		},
	}
	for _, tc := range readCases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("manifest row identity mismatch metadata read status=%d body=%s, want 200", rec.Code, rec.Body.String())
			}
			for _, marker := range tc.forbidden {
				if marker != "" && strings.Contains(rec.Body.String(), marker) {
					t.Fatalf("manifest row identity mismatch metadata read leaked marker %q: %s", marker, rec.Body.String())
				}
			}
		})
	}

	artifactCases := []struct {
		name      string
		path      string
		wantCode  string
		forbidden []string
	}{
		{
			name:      "backup manifest",
			path:      "/api/v1/backups/" + backup.ID + "/manifest",
			wantCode:  "BACKUP_ARTIFACT_UNAVAILABLE",
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, "dns-export"},
		},
		{
			name:      "backup download",
			path:      "/api/v1/backups/" + backup.ID + "/download",
			wantCode:  "BACKUP_ARTIFACT_UNAVAILABLE",
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, "checksumSha256"},
		},
		{
			name:      "support manifest",
			path:      "/api/v1/support-bundles/" + support.ID + "/manifest",
			wantCode:  "SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE",
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, supportManifest.RedactionPolicy},
		},
		{
			name:      "support download",
			path:      "/api/v1/support-bundles/" + support.ID + "/download",
			wantCode:  "SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE",
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, "checksumSha256"},
		},
	}
	for _, tc := range artifactCases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusConflict || responseErrorCode(t, rec) != tc.wantCode {
				t.Fatalf("manifest row identity mismatch artifact read status/code=%d/%s body=%s, want 409 %s", rec.Code, responseErrorCode(t, rec), rec.Body.String(), tc.wantCode)
			}
			for _, marker := range tc.forbidden {
				if marker != "" && strings.Contains(rec.Body.String(), marker) {
					t.Fatalf("manifest row identity mismatch artifact read leaked marker %q: %s", marker, rec.Body.String())
				}
			}
		})
	}
}

func TestSupportBundleArtifactReadsRejectUnreviewedRedactionPolicyBeforeDisclosure(t *testing.T) {
	srv, token, st := newBackupTestServerWithStore(t)
	createSupport := httptest.NewRequest(http.MethodPost, "/api/v1/support-bundles", nil)
	createSupport.Header.Set("Idempotency-Key", "test-read-unreviewed-redaction-policy-support-source")
	authorize(createSupport, token)
	createSupportRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createSupportRec, createSupport)
	if createSupportRec.Code != http.StatusCreated {
		t.Fatalf("support bundle create setup failed: %d body=%s", createSupportRec.Code, createSupportRec.Body.String())
	}
	var supportEnvelope struct {
		Data models.SupportBundle `json:"data"`
	}
	if err := json.Unmarshal(createSupportRec.Body.Bytes(), &supportEnvelope); err != nil {
		t.Fatalf("decode support bundle create setup: %v", err)
	}
	sourceSupport := supportEnvelope.Data
	unexpiredAt := time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano)
	supportNumber := "SUP-READ-UNREVIEWED-REDACTION-POLICY-GUARD"
	supportManifest := *sourceSupport.Manifest
	supportManifest.BundleNumber = supportNumber
	supportManifest.ArchiveChecksumSHA256 = strings.Repeat("f", 64)
	supportManifest.RedactionPolicy = "retain diagnostic values for review"
	support, err := st.CreateSupportBundle(context.Background(), store.SupportBundleCreate{
		BundleNumber:   supportNumber,
		Status:         models.SupportBundleStatusSucceeded,
		RequestedBy:    sourceSupport.RequestedBy,
		StoragePath:    "/sensitive/read-unreviewed-redaction-policy-support-archive.tar.gz",
		ManifestPath:   "/sensitive/read-unreviewed-redaction-policy-support-manifest.json",
		Sanitized:      sourceSupport.Sanitized,
		SizeBytes:      sourceSupport.SizeBytes,
		ChecksumSHA256: strings.Repeat("f", 64),
		Manifest:       supportManifest,
		ExpiresAt:      unexpiredAt,
	}, audit.Event{Action: "support_bundle.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateSupportBundle unreviewed redaction policy read guard: %v", err)
	}

	readCases := []struct {
		name string
		path string
	}{
		{name: "support list", path: "/api/v1/support-bundles"},
		{name: "support detail", path: "/api/v1/support-bundles/" + support.ID},
	}
	for _, tc := range readCases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("unreviewed redaction policy metadata read status=%d body=%s, want 200", rec.Code, rec.Body.String())
			}
			for _, marker := range []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, supportManifest.RedactionPolicy, "read-unreviewed-redaction-policy-support"} {
				if marker != "" && strings.Contains(rec.Body.String(), marker) {
					t.Fatalf("unreviewed redaction policy metadata read leaked marker %q: %s", marker, rec.Body.String())
				}
			}
		})
	}

	artifactCases := []struct {
		name string
		path string
	}{
		{name: "support manifest", path: "/api/v1/support-bundles/" + support.ID + "/manifest"},
		{name: "support download", path: "/api/v1/support-bundles/" + support.ID + "/download"},
	}
	for _, tc := range artifactCases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusConflict || responseErrorCode(t, rec) != "SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE" {
				t.Fatalf("unreviewed redaction policy artifact read status/code=%d/%s body=%s, want 409 SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE", rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
			for _, marker := range []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, supportManifest.RedactionPolicy, "checksumSha256"} {
				if marker != "" && strings.Contains(rec.Body.String(), marker) {
					t.Fatalf("unreviewed redaction policy artifact read leaked marker %q: %s", marker, rec.Body.String())
				}
			}
		})
	}
}

func TestSupportBundleArtifactReadsRejectUnsanitizedRowsBeforeDisclosure(t *testing.T) {
	srv, token, st := newBackupTestServerWithStore(t)
	createSupport := httptest.NewRequest(http.MethodPost, "/api/v1/support-bundles", nil)
	createSupport.Header.Set("Idempotency-Key", "test-read-unsanitized-support-source")
	authorize(createSupport, token)
	createSupportRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createSupportRec, createSupport)
	if createSupportRec.Code != http.StatusCreated {
		t.Fatalf("support bundle create setup failed: %d body=%s", createSupportRec.Code, createSupportRec.Body.String())
	}
	var supportEnvelope struct {
		Data models.SupportBundle `json:"data"`
	}
	if err := json.Unmarshal(createSupportRec.Body.Bytes(), &supportEnvelope); err != nil {
		t.Fatalf("decode support bundle create setup: %v", err)
	}
	sourceSupport := supportEnvelope.Data
	unexpiredAt := time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano)
	supportNumber := "SUP-READ-UNSANITIZED-ROW-GUARD"
	supportManifest := *sourceSupport.Manifest
	supportManifest.BundleNumber = supportNumber
	supportManifest.ArchiveChecksumSHA256 = strings.Repeat("f", 64)
	supportManifest.Sanitized = false
	support, err := st.CreateSupportBundle(context.Background(), store.SupportBundleCreate{
		BundleNumber:   supportNumber,
		Status:         models.SupportBundleStatusSucceeded,
		RequestedBy:    sourceSupport.RequestedBy,
		StoragePath:    "/sensitive/read-unsanitized-support-archive.tar.gz",
		ManifestPath:   "/sensitive/read-unsanitized-support-manifest.json",
		Sanitized:      false,
		SizeBytes:      sourceSupport.SizeBytes,
		ChecksumSHA256: strings.Repeat("f", 64),
		Manifest:       supportManifest,
		ExpiresAt:      unexpiredAt,
	}, audit.Event{Action: "support_bundle.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateSupportBundle unsanitized row read guard: %v", err)
	}

	readCases := []struct {
		name string
		path string
	}{
		{name: "support list", path: "/api/v1/support-bundles"},
		{name: "support detail", path: "/api/v1/support-bundles/" + support.ID},
	}
	for _, tc := range readCases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("unsanitized support metadata read status=%d body=%s, want 200", rec.Code, rec.Body.String())
			}
			for _, marker := range []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, "read-unsanitized-support"} {
				if marker != "" && strings.Contains(rec.Body.String(), marker) {
					t.Fatalf("unsanitized support metadata read leaked marker %q: %s", marker, rec.Body.String())
				}
			}
		})
	}

	artifactCases := []struct {
		name string
		path string
	}{
		{name: "support manifest", path: "/api/v1/support-bundles/" + support.ID + "/manifest"},
		{name: "support download", path: "/api/v1/support-bundles/" + support.ID + "/download"},
	}
	for _, tc := range artifactCases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusConflict || responseErrorCode(t, rec) != "SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE" {
				t.Fatalf("unsanitized support artifact read status/code=%d/%s body=%s, want 409 SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE", rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
			for _, marker := range []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, "checksumSha256"} {
				if marker != "" && strings.Contains(rec.Body.String(), marker) {
					t.Fatalf("unsanitized support artifact read leaked marker %q: %s", marker, rec.Body.String())
				}
			}
		})
	}
}

func TestBackupSupportManifestReadsRejectMissingManifestMaterial(t *testing.T) {
	srv, token, st := newBackupTestServerWithStore(t)
	sourceBackup := createBackupJobForTest(t, srv, token, "test-missing-manifest-backup-source")
	unexpiredAt := time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano)
	backup, err := st.CreateBackupJob(context.Background(), store.BackupJobCreate{
		BackupNumber:     "BKP-MISSING-MANIFEST-GUARD",
		Kind:             sourceBackup.Kind,
		Status:           models.BackupStatusSucceeded,
		RequestedBy:      sourceBackup.RequestedBy,
		StoragePath:      "/sensitive/missing-manifest-backup.tar.gz",
		ManifestPath:     "/sensitive/missing-manifest-backup.json",
		SizeBytes:        sourceBackup.SizeBytes,
		ChecksumSHA256:   strings.Repeat("e", 64),
		EncryptionStatus: sourceBackup.EncryptionStatus,
		Manifest:         models.BackupManifest{},
		StartedAt:        sourceBackup.StartedAt,
		CompletedAt:      sourceBackup.CompletedAt,
		ExpiresAt:        unexpiredAt,
	}, audit.Event{Action: "backup.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateBackupJob missing manifest guard: %v", err)
	}

	support, err := st.CreateSupportBundle(context.Background(), store.SupportBundleCreate{
		BundleNumber:   "SUP-MISSING-MANIFEST-GUARD",
		Status:         models.SupportBundleStatusSucceeded,
		RequestedBy:    sourceBackup.RequestedBy,
		StoragePath:    "/sensitive/missing-manifest-support.tar.gz",
		ManifestPath:   "/sensitive/missing-manifest-support.json",
		Sanitized:      true,
		SizeBytes:      1,
		ChecksumSHA256: strings.Repeat("f", 64),
		Manifest:       models.SupportBundleManifest{},
		ExpiresAt:      unexpiredAt,
	}, audit.Event{Action: "support_bundle.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateSupportBundle missing manifest guard: %v", err)
	}

	cases := []struct {
		name      string
		path      string
		wantCode  string
		forbidden []string
	}{
		{
			name:      "backup manifest",
			path:      "/api/v1/backups/" + backup.ID + "/manifest",
			wantCode:  "BACKUP_MANIFEST_UNAVAILABLE",
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, "manifestPath"},
		},
		{
			name:      "support manifest",
			path:      "/api/v1/support-bundles/" + support.ID + "/manifest",
			wantCode:  "SUPPORT_BUNDLE_MANIFEST_UNAVAILABLE",
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, "redactionPolicy"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusConflict || responseErrorCode(t, rec) != tc.wantCode {
				t.Fatalf("manifest read status/code=%d/%s body=%s, want 409 %s", rec.Code, responseErrorCode(t, rec), rec.Body.String(), tc.wantCode)
			}
			for _, marker := range tc.forbidden {
				if marker != "" && strings.Contains(rec.Body.String(), marker) {
					t.Fatalf("missing manifest read leaked marker %q: %s", marker, rec.Body.String())
				}
			}
		})
	}

	readCases := []struct {
		name      string
		path      string
		forbidden []string
	}{
		{
			name:      "backup list",
			path:      "/api/v1/backups",
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, "missing-manifest-backup"},
		},
		{
			name:      "backup detail",
			path:      "/api/v1/backups/" + backup.ID,
			forbidden: []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, "missing-manifest-backup"},
		},
		{
			name:      "support list",
			path:      "/api/v1/support-bundles",
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, "missing-manifest-support"},
		},
		{
			name:      "support detail",
			path:      "/api/v1/support-bundles/" + support.ID,
			forbidden: []string{support.StoragePath, support.ManifestPath, support.ChecksumSHA256, "missing-manifest-support"},
		},
	}
	for _, tc := range readCases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("missing manifest metadata read status=%d body=%s, want 200", rec.Code, rec.Body.String())
			}
			for _, marker := range tc.forbidden {
				if marker != "" && strings.Contains(rec.Body.String(), marker) {
					t.Fatalf("missing manifest metadata read leaked marker %q: %s", marker, rec.Body.String())
				}
			}
		})
	}

	downloadCases := []struct {
		name     string
		path     string
		wantCode string
	}{
		{name: "backup download", path: "/api/v1/backups/" + backup.ID + "/download", wantCode: "BACKUP_ARTIFACT_UNAVAILABLE"},
		{name: "support download", path: "/api/v1/support-bundles/" + support.ID + "/download", wantCode: "SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE"},
	}
	for _, tc := range downloadCases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusConflict || responseErrorCode(t, rec) != tc.wantCode {
				t.Fatalf("missing manifest download status/code=%d/%s body=%s, want 409 %s", rec.Code, responseErrorCode(t, rec), rec.Body.String(), tc.wantCode)
			}
			for _, marker := range []string{backup.StoragePath, backup.ManifestPath, backup.ChecksumSHA256, support.StoragePath, support.ManifestPath, support.ChecksumSHA256, "checksumSha256"} {
				if marker != "" && strings.Contains(rec.Body.String(), marker) {
					t.Fatalf("missing manifest download leaked marker %q: %s", marker, rec.Body.String())
				}
			}
		})
	}
}

func TestBackupRestoreSupportReadEndpointsRejectUnsupportedQueryBeforeDisclosure(t *testing.T) {
	srv, token, st := newBackupTestServerWithStoreConfig(t, ServerConfig{
		EnableRestore:              true,
		RestoreRequireConfirmation: false,
		BackupRetentionDays:        30,
		SupportBundleRetentionDays: 7,
	})
	backup := createBackupJobForTest(t, srv, token, "test-backup-read-query-backup")

	createRestore := httptest.NewRequest(http.MethodPost, "/api/v1/restores", bytes.NewBufferString(`{"backupId":"`+backup.ID+`"}`))
	createRestore.Header.Set("Idempotency-Key", "test-backup-read-query-restore")
	authorize(createRestore, token)
	createRestoreRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createRestoreRec, createRestore)
	if createRestoreRec.Code != http.StatusAccepted {
		t.Fatalf("restore create setup failed: %d body=%s", createRestoreRec.Code, createRestoreRec.Body.String())
	}
	var restoreEnvelope struct {
		Data models.RestoreJob `json:"data"`
	}
	if err := json.Unmarshal(createRestoreRec.Body.Bytes(), &restoreEnvelope); err != nil {
		t.Fatalf("decode restore create setup: %v", err)
	}

	createSupport := httptest.NewRequest(http.MethodPost, "/api/v1/support-bundles", nil)
	createSupport.Header.Set("Idempotency-Key", "test-backup-read-query-support")
	authorize(createSupport, token)
	createSupportRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createSupportRec, createSupport)
	if createSupportRec.Code != http.StatusCreated {
		t.Fatalf("support bundle create setup failed: %d body=%s", createSupportRec.Code, createSupportRec.Body.String())
	}
	var supportEnvelope struct {
		Data models.SupportBundle `json:"data"`
	}
	if err := json.Unmarshal(createSupportRec.Body.Bytes(), &supportEnvelope); err != nil {
		t.Fatalf("decode support bundle create setup: %v", err)
	}

	auditsBefore := len(st.AuditEvents())
	cases := []struct {
		name      string
		path      string
		forbidden []string
	}{
		{
			name:      "backup list",
			path:      "/api/v1/backups?kind=query-backup-read-secret",
			forbidden: []string{"query-backup-read-secret", backup.ID, backup.StoragePath, backup.ChecksumSHA256},
		},
		{
			name:      "backup detail",
			path:      "/api/v1/backups/" + backup.ID + "?include=query-backup-read-secret",
			forbidden: []string{"query-backup-read-secret", backup.ID, backup.StoragePath, backup.ChecksumSHA256},
		},
		{
			name:      "backup manifest",
			path:      "/api/v1/backups/" + backup.ID + "/manifest?format=query-backup-read-secret",
			forbidden: []string{"query-backup-read-secret", backup.ID, backup.ManifestPath, "archiveChecksumSha256"},
		},
		{
			name:      "backup download",
			path:      "/api/v1/backups/" + backup.ID + "/download?stream=query-backup-read-secret",
			forbidden: []string{"query-backup-read-secret", backup.ID, backup.StoragePath, backup.ChecksumSHA256},
		},
		{
			name:      "restore list",
			path:      "/api/v1/restores?backupId=query-backup-read-secret",
			forbidden: []string{"query-backup-read-secret", restoreEnvelope.Data.ID, backup.ID, "restoreNumber"},
		},
		{
			name:      "restore detail",
			path:      "/api/v1/restores/" + restoreEnvelope.Data.ID + "?include=query-backup-read-secret",
			forbidden: []string{"query-backup-read-secret", restoreEnvelope.Data.ID, backup.ID, "latestRehearsalStatus"},
		},
		{
			name:      "support list",
			path:      "/api/v1/support-bundles?include=query-backup-read-secret",
			forbidden: []string{"query-backup-read-secret", supportEnvelope.Data.ID, supportEnvelope.Data.StoragePath, supportEnvelope.Data.ChecksumSHA256},
		},
		{
			name:      "support detail",
			path:      "/api/v1/support-bundles/" + supportEnvelope.Data.ID + "?include=query-backup-read-secret",
			forbidden: []string{"query-backup-read-secret", supportEnvelope.Data.ID, supportEnvelope.Data.StoragePath, supportEnvelope.Data.ChecksumSHA256},
		},
		{
			name:      "support manifest",
			path:      "/api/v1/support-bundles/" + supportEnvelope.Data.ID + "/manifest?format=query-backup-read-secret",
			forbidden: []string{"query-backup-read-secret", supportEnvelope.Data.ID, supportEnvelope.Data.ManifestPath, "redactionPolicy"},
		},
		{
			name:      "support download",
			path:      "/api/v1/support-bundles/" + supportEnvelope.Data.ID + "/download?stream=query-backup-read-secret",
			forbidden: []string{"query-backup-read-secret", supportEnvelope.Data.ID, supportEnvelope.Data.StoragePath, supportEnvelope.Data.ChecksumSHA256},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			authorize(req, token)
			rec := httptest.NewRecorder()

			srv.Handler().ServeHTTP(rec, req)

			assertBackupQueryRejected(t, rec, tc.forbidden...)
		})
	}
	if len(st.AuditEvents()) != auditsBefore {
		t.Fatalf("query-bearing backup/restore/support reads appended audit events: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents()[auditsBefore:])
	}
}

func TestBackupRestoreSupportPathIDsRejectMalformedBeforeLookup(t *testing.T) {
	srv, token, st := newBackupTestServerWithStoreConfig(t, ServerConfig{
		EnableRestore:              true,
		RestoreRequireConfirmation: false,
		BackupRetentionDays:        30,
		SupportBundleRetentionDays: 7,
	})
	backup := createBackupJobForTest(t, srv, token, "test-backup-path-id-backup")

	createRestore := httptest.NewRequest(http.MethodPost, "/api/v1/restores", bytes.NewBufferString(`{"backupId":"`+backup.ID+`"}`))
	createRestore.Header.Set("Idempotency-Key", "test-backup-path-id-restore")
	authorize(createRestore, token)
	createRestoreRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createRestoreRec, createRestore)
	if createRestoreRec.Code != http.StatusAccepted {
		t.Fatalf("restore create setup failed: %d body=%s", createRestoreRec.Code, createRestoreRec.Body.String())
	}
	var restoreEnvelope struct {
		Data models.RestoreJob `json:"data"`
	}
	if err := json.Unmarshal(createRestoreRec.Body.Bytes(), &restoreEnvelope); err != nil {
		t.Fatalf("decode restore create setup: %v", err)
	}

	createSupport := httptest.NewRequest(http.MethodPost, "/api/v1/support-bundles", nil)
	createSupport.Header.Set("Idempotency-Key", "test-backup-path-id-support")
	authorize(createSupport, token)
	createSupportRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createSupportRec, createSupport)
	if createSupportRec.Code != http.StatusCreated {
		t.Fatalf("support bundle create setup failed: %d body=%s", createSupportRec.Code, createSupportRec.Body.String())
	}
	var supportEnvelope struct {
		Data models.SupportBundle `json:"data"`
	}
	if err := json.Unmarshal(createSupportRec.Body.Bytes(), &supportEnvelope); err != nil {
		t.Fatalf("decode support bundle create setup: %v", err)
	}

	auditsBefore := len(st.AuditEvents())
	cases := []struct {
		name      string
		method    string
		path      string
		forbidden []string
	}{
		{
			name:      "backup detail",
			method:    http.MethodGet,
			path:      "/api/v1/backups/" + backup.ID + "%2Fpath-secret",
			forbidden: []string{backup.ID, backup.StoragePath, backup.ChecksumSHA256, "path-secret", "not found"},
		},
		{
			name:      "backup manifest",
			method:    http.MethodGet,
			path:      "/api/v1/backups/" + backup.ID + "%2Fmanifest-secret/manifest",
			forbidden: []string{backup.ID, backup.ManifestPath, "manifest-secret", "archiveChecksumSha256", "not found"},
		},
		{
			name:      "backup download",
			method:    http.MethodGet,
			path:      "/api/v1/backups/" + backup.ID + "%2Fdownload-secret/download",
			forbidden: []string{backup.ID, backup.StoragePath, backup.ChecksumSHA256, "download-secret", "not found"},
		},
		{
			name:      "backup verify",
			method:    http.MethodPost,
			path:      "/api/v1/backups/" + backup.ID + "%2Fverify-secret/verify",
			forbidden: []string{backup.ID, backup.StoragePath, backup.ChecksumSHA256, "verify-secret", "IDEMPOTENCY_KEY_REQUIRED", "not found"},
		},
		{
			name:      "restore detail",
			method:    http.MethodGet,
			path:      "/api/v1/restores/" + restoreEnvelope.Data.ID + "%2Frestore-secret",
			forbidden: []string{restoreEnvelope.Data.ID, backup.ID, "restore-secret", "not found"},
		},
		{
			name:      "restore cancel",
			method:    http.MethodPost,
			path:      "/api/v1/restores/" + restoreEnvelope.Data.ID + "%2Fcancel-secret/cancel",
			forbidden: []string{restoreEnvelope.Data.ID, backup.ID, "cancel-secret", "IDEMPOTENCY_KEY_REQUIRED", "not found"},
		},
		{
			name:      "support detail",
			method:    http.MethodGet,
			path:      "/api/v1/support-bundles/" + supportEnvelope.Data.ID + "%2Fsupport-secret",
			forbidden: []string{supportEnvelope.Data.ID, supportEnvelope.Data.StoragePath, supportEnvelope.Data.ChecksumSHA256, "support-secret", "not found"},
		},
		{
			name:      "support manifest",
			method:    http.MethodGet,
			path:      "/api/v1/support-bundles/" + supportEnvelope.Data.ID + "%2Fsupport-manifest-secret/manifest",
			forbidden: []string{supportEnvelope.Data.ID, supportEnvelope.Data.ManifestPath, "support-manifest-secret", "redactionPolicy", "not found"},
		},
		{
			name:      "support download",
			method:    http.MethodGet,
			path:      "/api/v1/support-bundles/" + supportEnvelope.Data.ID + "%2Fsupport-download-secret/download",
			forbidden: []string{supportEnvelope.Data.ID, supportEnvelope.Data.StoragePath, supportEnvelope.Data.ChecksumSHA256, "support-download-secret", "not found"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, nil)
			authorize(req, token)
			rec := httptest.NewRecorder()

			srv.Handler().ServeHTTP(rec, req)

			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "BACKUP_RESTORE_SUPPORT_ID_INVALID" {
				t.Fatalf("malformed backup/restore/support path status/code=%d/%s body=%s, want path-id rejection", rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
			for _, marker := range tc.forbidden {
				if marker != "" && strings.Contains(rec.Body.String(), marker) {
					t.Fatalf("malformed backup/restore/support path reflected forbidden marker %q: %s", marker, rec.Body.String())
				}
			}
		})
	}
	if len(st.AuditEvents()) != auditsBefore {
		t.Fatalf("malformed backup/restore/support paths appended audit events: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents()[auditsBefore:])
	}
}

func TestBackupRestoreSupportNoPayloadMutationsRejectRequestBodies(t *testing.T) {
	t.Run("backup verify", func(t *testing.T) {
		srv, token, st := newBackupTestServerWithStore(t)
		job := createBackupJobForTest(t, srv, token, "test-backup-verify-body-guard")
		auditsBefore := len(st.AuditEvents())

		req := httptest.NewRequest(http.MethodPost, "/api/v1/backups/"+job.ID+"/verify", bytes.NewBufferString(`{"checksum":"body-backup-secret"}`))
		req.Header.Set("Idempotency-Key", "test-backup-verify-body-guard")
		authorize(req, token)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)

		if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "REQUEST_BODY_NOT_ALLOWED" {
			t.Fatalf("backup verify body status/code=%d/%s body=%s, want request-body rejection", rec.Code, responseErrorCode(t, rec), rec.Body.String())
		}
		after, err := st.GetBackupJob(context.Background(), job.ID)
		if err != nil {
			t.Fatalf("GetBackupJob after body verify: %v", err)
		}
		if after.Status != job.Status || after.Verification != nil {
			t.Fatalf("body-bearing backup verify changed backup state: before=%#v after=%#v", job, after)
		}
		if len(st.AuditEvents()) != auditsBefore {
			t.Fatalf("body-bearing backup verify appended audit events: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents())
		}
		for _, marker := range []string{"body-backup-secret", job.StoragePath, job.ChecksumSHA256} {
			if marker != "" && strings.Contains(rec.Body.String(), marker) {
				t.Fatalf("backup verify body rejection leaked marker %q: %s", marker, rec.Body.String())
			}
		}
	})

	t.Run("restore cancel", func(t *testing.T) {
		srv, token, st := newBackupTestServerWithStore(t)
		backupJob := createBackupJobForTest(t, srv, token, "test-restore-cancel-body-guard-backup")
		restoreJob, err := st.CreateRestoreJob(context.Background(), store.RestoreJobCreate{
			RestoreNumber: "RST-BODY-GUARD",
			BackupID:      backupJob.ID,
			Status:        models.RestoreStatusRunning,
			DryRun:        true,
			RequestedBy:   backupJob.RequestedBy,
			Result:        models.RestoreResult{Status: "running"},
			StartedAt:     time.Now().UTC().Format(time.RFC3339Nano),
		}, audit.Event{Action: "restore.created", Result: "success"})
		if err != nil {
			t.Fatalf("CreateRestoreJob body guard: %v", err)
		}
		auditsBefore := len(st.AuditEvents())

		req := httptest.NewRequest(http.MethodPost, "/api/v1/restores/"+restoreJob.ID+"/cancel", bytes.NewBufferString(`{"status":"body-restore-secret"}`))
		req.Header.Set("Idempotency-Key", "test-restore-cancel-body-guard")
		authorize(req, token)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)

		if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "REQUEST_BODY_NOT_ALLOWED" {
			t.Fatalf("restore cancel body status/code=%d/%s body=%s, want request-body rejection", rec.Code, responseErrorCode(t, rec), rec.Body.String())
		}
		after, err := st.GetRestoreJob(context.Background(), restoreJob.ID)
		if err != nil {
			t.Fatalf("GetRestoreJob after body cancel: %v", err)
		}
		if after.Status != models.RestoreStatusRunning {
			t.Fatalf("body-bearing restore cancel changed restore status: before=%#v after=%#v", restoreJob, after)
		}
		if len(st.AuditEvents()) != auditsBefore {
			t.Fatalf("body-bearing restore cancel appended audit events: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents())
		}
		for _, marker := range []string{"body-restore-secret", restoreJob.ID, backupJob.StoragePath, backupJob.ChecksumSHA256} {
			if marker != "" && strings.Contains(rec.Body.String(), marker) {
				t.Fatalf("restore cancel body rejection leaked marker %q: %s", marker, rec.Body.String())
			}
		}
	})

	t.Run("support bundle create", func(t *testing.T) {
		srv, token, st := newBackupTestServerWithStore(t)
		bundlesBefore := listSupportBundlesForTest(t, st)
		supportFilesBefore := dirEntryNamesForTest(t, srv.supportBundleDir)
		auditsBefore := len(st.AuditEvents())

		req := httptest.NewRequest(http.MethodPost, "/api/v1/support-bundles", bytes.NewBufferString(`{"include":"body-support-secret"}`))
		req.Header.Set("Idempotency-Key", "test-support-create-body-guard")
		authorize(req, token)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)

		if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "REQUEST_BODY_NOT_ALLOWED" {
			t.Fatalf("support create body status/code=%d/%s body=%s, want request-body rejection", rec.Code, responseErrorCode(t, rec), rec.Body.String())
		}
		if bundlesAfter := listSupportBundlesForTest(t, st); !reflect.DeepEqual(bundlesBefore, bundlesAfter) {
			t.Fatalf("body-bearing support create changed bundles before=%#v after=%#v", bundlesBefore, bundlesAfter)
		}
		if supportFilesAfter := dirEntryNamesForTest(t, srv.supportBundleDir); !reflect.DeepEqual(supportFilesBefore, supportFilesAfter) {
			t.Fatalf("body-bearing support create changed files before=%#v after=%#v", supportFilesBefore, supportFilesAfter)
		}
		if len(st.AuditEvents()) != auditsBefore {
			t.Fatalf("body-bearing support create appended audit events: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents())
		}
		if strings.Contains(rec.Body.String(), "body-support-secret") {
			t.Fatalf("support create body rejection leaked body marker: %s", rec.Body.String())
		}
	})
}

func TestBackupRestoreMutationsRejectDuplicateJSONFieldsBeforeMutation(t *testing.T) {
	t.Run("backup create duplicate kind", func(t *testing.T) {
		srv, token, st := newBackupTestServerWithStore(t)
		backupsBefore := listBackupJobsForTest(t, st)
		auditsBefore := len(st.AuditEvents())
		req := httptest.NewRequest(http.MethodPost, "/api/v1/backups", bytes.NewBufferString(`{"kind":"full","Kind":"database"}`))
		req.Header.Set("Idempotency-Key", "backup-duplicate-json-kind")
		authorize(req, token)
		rec := httptest.NewRecorder()

		srv.Handler().ServeHTTP(rec, req)

		if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_JSON" {
			t.Fatalf("duplicate backup create JSON status/code=%d/%s body=%s, want invalid JSON", rec.Code, responseErrorCode(t, rec), rec.Body.String())
		}
		if backupsAfter := listBackupJobsForTest(t, st); len(backupsAfter) != len(backupsBefore) {
			t.Fatalf("duplicate backup create mutated backup list from %d to %d: %#v", len(backupsBefore), len(backupsAfter), backupsAfter)
		}
		if len(st.AuditEvents()) != auditsBefore {
			t.Fatalf("duplicate backup create appended audit events: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents())
		}
	})

	t.Run("restore plan duplicate dryRun", func(t *testing.T) {
		srv, token, st := newBackupTestServerWithStoreConfig(t, ServerConfig{EnableRestore: true, RestoreRequireConfirmation: true})
		job := createBackupJobForTest(t, srv, token, "restore-plan-duplicate-json-setup")
		auditsBefore := len(st.AuditEvents())
		req := httptest.NewRequest(http.MethodPost, "/api/v1/restores/plan", bytes.NewBufferString(`{"backupId":"`+job.ID+`","dryRun":false,"DryRun":true}`))
		authorize(req, token)
		rec := httptest.NewRecorder()

		srv.Handler().ServeHTTP(rec, req)

		if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_JSON" {
			t.Fatalf("duplicate restore plan JSON status/code=%d/%s body=%s, want invalid JSON", rec.Code, responseErrorCode(t, rec), rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), job.ID) {
			t.Fatalf("duplicate restore plan JSON rejection leaked backup id: %s", rec.Body.String())
		}
		if len(st.AuditEvents()) != auditsBefore {
			t.Fatalf("duplicate restore plan appended audit events: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents())
		}
	})

	t.Run("restore create duplicate dryRun", func(t *testing.T) {
		srv, token, st := newBackupTestServerWithStoreConfig(t, ServerConfig{EnableRestore: true, RestoreRequireConfirmation: true})
		job := createBackupJobForTest(t, srv, token, "restore-create-duplicate-json-setup")
		restoresBefore := listRestoreJobsForTest(t, st)
		auditsBefore := len(st.AuditEvents())
		req := httptest.NewRequest(http.MethodPost, "/api/v1/restores", bytes.NewBufferString(`{"backupId":"`+job.ID+`","dryRun":false,"DryRun":true,"confirmation":"RESTORE"}`))
		req.Header.Set("Idempotency-Key", "restore-duplicate-json-dryrun")
		authorize(req, token)
		rec := httptest.NewRecorder()

		srv.Handler().ServeHTTP(rec, req)

		if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_JSON" {
			t.Fatalf("duplicate restore create JSON status/code=%d/%s body=%s, want invalid JSON", rec.Code, responseErrorCode(t, rec), rec.Body.String())
		}
		if restoresAfter := listRestoreJobsForTest(t, st); len(restoresAfter) != len(restoresBefore) {
			t.Fatalf("duplicate restore create mutated restore list from %d to %d: %#v", len(restoresBefore), len(restoresAfter), restoresAfter)
		}
		if len(st.AuditEvents()) != auditsBefore {
			t.Fatalf("duplicate restore create appended audit events: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents())
		}
	})
}

func TestRestoreCreateRejectsMachinePrincipalBeforeRestoreJob(t *testing.T) {
	srv, token, st := newBackupTestServerWithStoreConfig(t, ServerConfig{EnableRestore: true, RestoreRequireConfirmation: true})
	job := createBackupJobForTest(t, srv, token, "test-restore-machine-denial-backup")
	owner, err := st.GetUserByUsername(context.Background(), "backup-admin")
	if err != nil {
		t.Fatalf("GetUserByUsername: %v", err)
	}
	rawToken, tokenHash, tokenPrefix, err := auth.NewAPIToken()
	if err != nil {
		t.Fatalf("NewAPIToken: %v", err)
	}
	if _, err := st.CreateAPIToken(context.Background(), store.APITokenCreate{
		TokenHash: tokenHash, TokenPrefix: tokenPrefix, DisplayName: "restore machine principal", OwnerUserID: owner.ID,
		Scopes: []string{string(rbac.PermissionBackupsWrite)},
	}, audit.Event{EventType: "test", Action: "test.api_token", ObjectType: "api_token", Result: "success"}); err != nil {
		t.Fatalf("CreateAPIToken: %v", err)
	}

	restore := httptest.NewRequest(http.MethodPost, "/api/v1/restores", bytes.NewBufferString(`{"backupId":"`+job.ID+`","confirmation":"RESTORE"}`))
	restore.Header.Set("Idempotency-Key", "test-restore-machine-denial")
	authorize(restore, rawToken)
	restoreRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(restoreRec, restore)
	if restoreRec.Code != http.StatusForbidden || responseErrorCode(t, restoreRec) != "FORBIDDEN" {
		t.Fatalf("machine restore status/code = %d/%s body=%s, want generic forbidden", restoreRec.Code, responseErrorCode(t, restoreRec), restoreRec.Body.String())
	}
	restores, err := st.ListRestoreJobs(context.Background())
	if err != nil {
		t.Fatalf("ListRestoreJobs: %v", err)
	}
	if len(restores) != 0 {
		t.Fatalf("machine restore denial created restore jobs: %#v", restores)
	}
	if !hasAuditEvent(st.AuditEvents(), "authz.human_principal_required", "denied") {
		t.Fatalf("missing human-principal denial audit: %#v", st.AuditEvents())
	}
}

func TestBackupSupportMutationsRejectMachinePrincipalBeforeStateChange(t *testing.T) {
	tests := []struct {
		name   string
		method string
		path   func(string) string
		body   string
		setup  func(*testing.T, *Server, string, *store.SeedStore) string
		scopes []string
	}{
		{
			name:   "backup create",
			method: http.MethodPost,
			path:   func(string) string { return "/api/v1/backups" },
			body:   `{"kind":"full"}`,
			scopes: []string{string(rbac.PermissionBackupsWrite)},
		},
		{
			name:   "backup verify",
			method: http.MethodPost,
			path:   func(id string) string { return "/api/v1/backups/" + id + "/verify" },
			setup: func(t *testing.T, srv *Server, humanToken string, _ *store.SeedStore) string {
				t.Helper()
				return createBackupJobForTest(t, srv, humanToken, "test-backup-support-machine-denial-verify-setup").ID
			},
			scopes: []string{string(rbac.PermissionBackupsWrite)},
		},
		{
			name:   "support bundle create",
			method: http.MethodPost,
			path:   func(string) string { return "/api/v1/support-bundles" },
			scopes: []string{string(rbac.PermissionSupportWrite)},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			srv, humanToken, st := newBackupTestServerWithStore(t)
			targetID := ""
			if test.setup != nil {
				targetID = test.setup(t, srv, humanToken, st)
			}
			owner, err := st.GetUserByUsername(context.Background(), "backup-admin")
			if err != nil {
				t.Fatalf("GetUserByUsername: %v", err)
			}
			rawToken, tokenHash, tokenPrefix, err := auth.NewAPIToken()
			if err != nil {
				t.Fatalf("NewAPIToken: %v", err)
			}
			machine, err := st.CreateAPIToken(context.Background(), store.APITokenCreate{
				TokenHash:   tokenHash,
				TokenPrefix: tokenPrefix,
				DisplayName: "machine backup support principal",
				OwnerUserID: owner.ID,
				Scopes:      test.scopes,
			}, audit.Event{EventType: "test", Action: "test.api_token", ObjectType: "api_token", Result: "success"})
			if err != nil {
				t.Fatalf("CreateAPIToken: %v", err)
			}

			backupsBefore := listBackupJobsForTest(t, st)
			bundlesBefore := listSupportBundlesForTest(t, st)
			backupFilesBefore := dirEntryNamesForTest(t, srv.backupDir)
			supportFilesBefore := dirEntryNamesForTest(t, srv.supportBundleDir)
			auditsBefore := len(st.AuditEvents())
			var req *http.Request
			if test.body == "" {
				req = httptest.NewRequest(test.method, test.path(targetID), nil)
			} else {
				req = httptest.NewRequest(test.method, test.path(targetID), strings.NewReader(test.body))
			}
			req.Header.Set("Idempotency-Key", "backup-support-machine-denial-"+strings.ReplaceAll(test.name, " ", "-"))
			authorize(req, rawToken)
			rec := httptest.NewRecorder()

			srv.Handler().ServeHTTP(rec, req)

			if rec.Code != http.StatusForbidden || responseErrorCode(t, rec) != "FORBIDDEN" {
				t.Fatalf("machine backup/support %s status/code=%d/%s body=%s, want generic forbidden", test.name, rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
			if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Pragma") != "no-cache" {
				t.Fatalf("denial cache headers = Cache-Control %q Pragma %q, want no-store and no-cache",
					rec.Header().Get("Cache-Control"), rec.Header().Get("Pragma"))
			}
			for _, forbidden := range []string{rawToken, tokenHash, "machine backup", targetID} {
				if forbidden != "" && strings.Contains(rec.Body.String(), forbidden) {
					t.Fatalf("machine backup/support denial exposed forbidden marker %q: %s", forbidden, rec.Body.String())
				}
			}
			if backupsAfter := listBackupJobsForTest(t, st); !reflect.DeepEqual(backupsBefore, backupsAfter) {
				t.Fatalf("machine backup/support %s changed backup jobs before=%#v after=%#v", test.name, backupsBefore, backupsAfter)
			}
			if bundlesAfter := listSupportBundlesForTest(t, st); !reflect.DeepEqual(bundlesBefore, bundlesAfter) {
				t.Fatalf("machine backup/support %s changed support bundles before=%#v after=%#v", test.name, bundlesBefore, bundlesAfter)
			}
			if backupFilesAfter := dirEntryNamesForTest(t, srv.backupDir); !reflect.DeepEqual(backupFilesBefore, backupFilesAfter) {
				t.Fatalf("machine backup/support %s changed backup files before=%#v after=%#v", test.name, backupFilesBefore, backupFilesAfter)
			}
			if supportFilesAfter := dirEntryNamesForTest(t, srv.supportBundleDir); !reflect.DeepEqual(supportFilesBefore, supportFilesAfter) {
				t.Fatalf("machine backup/support %s changed support files before=%#v after=%#v", test.name, supportFilesBefore, supportFilesAfter)
			}
			newEvents := st.AuditEvents()[auditsBefore:]
			if len(newEvents) != 1 || newEvents[0].Action != "authz.human_principal_required" ||
				newEvents[0].Result != "denied" || newEvents[0].ActorType != auth.ActorTypeAPIToken ||
				newEvents[0].ActorID != machine.ID {
				t.Fatalf("denial audit = %#v, want one machine-principal denial", newEvents)
			}
		})
	}
}

func TestRestoreCancelRejectsMachinePrincipalBeforeMutation(t *testing.T) {
	srv, token, st := newBackupTestServerWithStoreConfig(t, ServerConfig{EnableRestore: true, RestoreRequireConfirmation: true})
	job := createBackupJobForTest(t, srv, token, "test-restore-cancel-machine-denial-backup")
	restore := httptest.NewRequest(http.MethodPost, "/api/v1/restores", bytes.NewBufferString(`{"backupId":"`+job.ID+`","confirmation":"RESTORE"}`))
	restore.Header.Set("Idempotency-Key", "test-restore-cancel-machine-denial-setup")
	authorize(restore, token)
	restoreRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(restoreRec, restore)
	if restoreRec.Code != http.StatusAccepted {
		t.Fatalf("restore setup failed: %d body=%s", restoreRec.Code, restoreRec.Body.String())
	}
	var restoreEnvelope struct {
		Data models.RestoreJob `json:"data"`
	}
	if err := json.Unmarshal(restoreRec.Body.Bytes(), &restoreEnvelope); err != nil {
		t.Fatalf("decode restore setup: %v", err)
	}

	owner, err := st.GetUserByUsername(context.Background(), "backup-admin")
	if err != nil {
		t.Fatalf("GetUserByUsername: %v", err)
	}
	rawToken, tokenHash, tokenPrefix, err := auth.NewAPIToken()
	if err != nil {
		t.Fatalf("NewAPIToken: %v", err)
	}
	if _, err := st.CreateAPIToken(context.Background(), store.APITokenCreate{
		TokenHash: tokenHash, TokenPrefix: tokenPrefix, DisplayName: "restore cancel machine principal", OwnerUserID: owner.ID,
		Scopes: []string{string(rbac.PermissionBackupsWrite)},
	}, audit.Event{EventType: "test", Action: "test.api_token", ObjectType: "api_token", Result: "success"}); err != nil {
		t.Fatalf("CreateAPIToken: %v", err)
	}

	cancel := httptest.NewRequest(http.MethodPost, "/api/v1/restores/"+restoreEnvelope.Data.ID+"/cancel", nil)
	cancel.Header.Set("Idempotency-Key", "test-restore-cancel-machine-denial")
	authorize(cancel, rawToken)
	cancelRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(cancelRec, cancel)
	if cancelRec.Code != http.StatusForbidden || responseErrorCode(t, cancelRec) != "FORBIDDEN" {
		t.Fatalf("machine restore cancel status/code = %d/%s body=%s, want generic forbidden", cancelRec.Code, responseErrorCode(t, cancelRec), cancelRec.Body.String())
	}
	current, err := st.GetRestoreJob(context.Background(), restoreEnvelope.Data.ID)
	if err != nil {
		t.Fatalf("GetRestoreJob: %v", err)
	}
	if current.Status != models.RestoreStatusSucceeded {
		t.Fatalf("machine cancel mutated restore status to %q", current.Status)
	}
	if !hasAuditEvent(st.AuditEvents(), "authz.human_principal_required", "denied") {
		t.Fatalf("missing human-principal denial audit: %#v", st.AuditEvents())
	}
}

func TestBackupRestoreSupportPostEndpointsRejectUnsupportedQueryBeforeMutation(t *testing.T) {
	t.Run("backup create", func(t *testing.T) {
		srv, token, st := newBackupTestServerWithStore(t)
		backupsBefore := listBackupJobsForTest(t, st)
		auditsBefore := len(st.AuditEvents())
		req := httptest.NewRequest(http.MethodPost, "/api/v1/backups?kind=query-backup-secret", bytes.NewBufferString(`{"kind":"full"}`))
		req.Header.Set("Idempotency-Key", "backup-query-create")
		authorize(req, token)
		rec := httptest.NewRecorder()

		srv.Handler().ServeHTTP(rec, req)

		assertBackupQueryRejected(t, rec, "query-backup-secret")
		if backupsAfter := listBackupJobsForTest(t, st); len(backupsAfter) != len(backupsBefore) {
			t.Fatalf("query-bearing backup create changed backup count from %d to %d: %#v", len(backupsBefore), len(backupsAfter), backupsAfter)
		}
		if len(st.AuditEvents()) != auditsBefore {
			t.Fatalf("query-bearing backup create appended audit events: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents())
		}
	})

	t.Run("backup verify", func(t *testing.T) {
		srv, token, st := newBackupTestServerWithStore(t)
		job := createBackupJobForTest(t, srv, token, "backup-query-verify-setup")
		auditsBefore := len(st.AuditEvents())
		req := httptest.NewRequest(http.MethodPost, "/api/v1/backups/"+job.ID+"/verify?checksum=query-backup-secret", nil)
		req.Header.Set("Idempotency-Key", "backup-query-verify")
		authorize(req, token)
		rec := httptest.NewRecorder()

		srv.Handler().ServeHTTP(rec, req)

		assertBackupQueryRejected(t, rec, "query-backup-secret", job.ID)
		after, err := st.GetBackupJob(context.Background(), job.ID)
		if err != nil {
			t.Fatalf("GetBackupJob after query verify: %v", err)
		}
		if after.Status != job.Status || after.Verification != nil {
			t.Fatalf("query-bearing backup verify changed backup state: before=%#v after=%#v", job, after)
		}
		if len(st.AuditEvents()) != auditsBefore {
			t.Fatalf("query-bearing backup verify appended audit events: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents())
		}
	})

	t.Run("restore plan", func(t *testing.T) {
		srv, token, st := newBackupTestServerWithStore(t)
		job := createBackupJobForTest(t, srv, token, "backup-query-restore-plan-setup")
		auditsBefore := len(st.AuditEvents())
		req := httptest.NewRequest(http.MethodPost, "/api/v1/restores/plan?backupId=query-backup-secret", bytes.NewBufferString(`{"backupId":"`+job.ID+`"}`))
		authorize(req, token)
		rec := httptest.NewRecorder()

		srv.Handler().ServeHTTP(rec, req)

		assertBackupQueryRejected(t, rec, "query-backup-secret", job.ID)
		if len(st.AuditEvents()) != auditsBefore {
			t.Fatalf("query-bearing restore plan appended audit events: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents())
		}
	})

	t.Run("restore create disabled", func(t *testing.T) {
		srv, token, st := newBackupTestServerWithStore(t)
		job := createBackupJobForTest(t, srv, token, "backup-query-restore-create-setup")
		restoresBefore := listRestoreJobsForTest(t, st)
		auditsBefore := len(st.AuditEvents())
		req := httptest.NewRequest(http.MethodPost, "/api/v1/restores?backupId=query-backup-secret", bytes.NewBufferString(`{"backupId":"`+job.ID+`","confirmation":"RESTORE"}`))
		req.Header.Set("Idempotency-Key", "backup-query-restore-create")
		authorize(req, token)
		rec := httptest.NewRecorder()

		srv.Handler().ServeHTTP(rec, req)

		assertBackupQueryRejected(t, rec, "query-backup-secret", job.ID)
		if restoresAfter := listRestoreJobsForTest(t, st); len(restoresAfter) != len(restoresBefore) {
			t.Fatalf("query-bearing restore create changed restore count from %d to %d: %#v", len(restoresBefore), len(restoresAfter), restoresAfter)
		}
		if len(st.AuditEvents()) != auditsBefore {
			t.Fatalf("query-bearing restore create appended audit events: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents())
		}
	})

	t.Run("restore cancel", func(t *testing.T) {
		srv, token, st := newBackupTestServerWithStoreConfig(t, ServerConfig{EnableRestore: true, RestoreRequireConfirmation: false})
		job := createBackupJobForTest(t, srv, token, "backup-query-restore-cancel-setup")
		createRestore := httptest.NewRequest(http.MethodPost, "/api/v1/restores", bytes.NewBufferString(`{"backupId":"`+job.ID+`"}`))
		createRestore.Header.Set("Idempotency-Key", "backup-query-restore-cancel-restore")
		authorize(createRestore, token)
		createRestoreRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(createRestoreRec, createRestore)
		if createRestoreRec.Code != http.StatusAccepted {
			t.Fatalf("restore create setup failed: %d body=%s", createRestoreRec.Code, createRestoreRec.Body.String())
		}
		var restoreEnvelope struct {
			Data models.RestoreJob `json:"data"`
		}
		if err := json.Unmarshal(createRestoreRec.Body.Bytes(), &restoreEnvelope); err != nil {
			t.Fatalf("decode restore create setup: %v", err)
		}
		auditsBefore := len(st.AuditEvents())
		cancel := httptest.NewRequest(http.MethodPost, "/api/v1/restores/"+restoreEnvelope.Data.ID+"/cancel?status=query-backup-secret", nil)
		cancel.Header.Set("Idempotency-Key", "backup-query-restore-cancel")
		authorize(cancel, token)
		cancelRec := httptest.NewRecorder()

		srv.Handler().ServeHTTP(cancelRec, cancel)

		assertBackupQueryRejected(t, cancelRec, "query-backup-secret", restoreEnvelope.Data.ID)
		after, err := st.GetRestoreJob(context.Background(), restoreEnvelope.Data.ID)
		if err != nil {
			t.Fatalf("GetRestoreJob after query cancel: %v", err)
		}
		if after.Status != restoreEnvelope.Data.Status {
			t.Fatalf("query-bearing restore cancel changed restore status from %s to %s: %#v", restoreEnvelope.Data.Status, after.Status, after)
		}
		if len(st.AuditEvents()) != auditsBefore {
			t.Fatalf("query-bearing restore cancel appended audit events: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents())
		}
	})

	t.Run("support bundle create", func(t *testing.T) {
		srv, token, st := newBackupTestServerWithStore(t)
		bundlesBefore := listSupportBundlesForTest(t, st)
		auditsBefore := len(st.AuditEvents())
		req := httptest.NewRequest(http.MethodPost, "/api/v1/support-bundles?include=query-backup-secret", nil)
		req.Header.Set("Idempotency-Key", "backup-query-support-create")
		authorize(req, token)
		rec := httptest.NewRecorder()

		srv.Handler().ServeHTTP(rec, req)

		assertBackupQueryRejected(t, rec, "query-backup-secret")
		if bundlesAfter := listSupportBundlesForTest(t, st); len(bundlesAfter) != len(bundlesBefore) {
			t.Fatalf("query-bearing support create changed bundle count from %d to %d: %#v", len(bundlesBefore), len(bundlesAfter), bundlesAfter)
		}
		if len(st.AuditEvents()) != auditsBefore {
			t.Fatalf("query-bearing support create appended audit events: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents())
		}
	})
}

func TestBackupRestoreSupportMutationsRejectQueryBeforeIdempotencyAndBody(t *testing.T) {
	tests := []struct {
		name            string
		path            string
		body            string
		beforeSnapshot  func(t *testing.T, st *store.SeedStore) any
		afterSnapshot   func(t *testing.T, st *store.SeedStore) any
		forbiddenMarker string
	}{
		{
			name: "backup create",
			path: "/api/v1/backups?kind=query-backup-secret",
			body: `{"kind":`,
			beforeSnapshot: func(t *testing.T, st *store.SeedStore) any {
				return listBackupJobsForTest(t, st)
			},
			afterSnapshot: func(t *testing.T, st *store.SeedStore) any {
				return listBackupJobsForTest(t, st)
			},
			forbiddenMarker: "query-backup-secret",
		},
		{
			name: "backup verify",
			path: "/api/v1/backups/backup-query-id/verify?checksum=query-backup-secret",
			beforeSnapshot: func(t *testing.T, st *store.SeedStore) any {
				return listBackupJobsForTest(t, st)
			},
			afterSnapshot: func(t *testing.T, st *store.SeedStore) any {
				return listBackupJobsForTest(t, st)
			},
			forbiddenMarker: "query-backup-secret",
		},
		{
			name: "restore create",
			path: "/api/v1/restores?backupId=query-backup-secret",
			body: `{"backupId":`,
			beforeSnapshot: func(t *testing.T, st *store.SeedStore) any {
				return listRestoreJobsForTest(t, st)
			},
			afterSnapshot: func(t *testing.T, st *store.SeedStore) any {
				return listRestoreJobsForTest(t, st)
			},
			forbiddenMarker: "query-backup-secret",
		},
		{
			name: "restore cancel",
			path: "/api/v1/restores/restore-query-id/cancel?status=query-backup-secret",
			beforeSnapshot: func(t *testing.T, st *store.SeedStore) any {
				return listRestoreJobsForTest(t, st)
			},
			afterSnapshot: func(t *testing.T, st *store.SeedStore) any {
				return listRestoreJobsForTest(t, st)
			},
			forbiddenMarker: "query-backup-secret",
		},
		{
			name: "support bundle create",
			path: "/api/v1/support-bundles?include=query-backup-secret",
			body: `{"include":`,
			beforeSnapshot: func(t *testing.T, st *store.SeedStore) any {
				return listSupportBundlesForTest(t, st)
			},
			afterSnapshot: func(t *testing.T, st *store.SeedStore) any {
				return listSupportBundlesForTest(t, st)
			},
			forbiddenMarker: "query-backup-secret",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv, token, st := newBackupTestServerWithStore(t)
			before := tc.beforeSnapshot(t, st)
			auditsBefore := len(st.AuditEvents())
			req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
			authorize(req, token)
			rec := httptest.NewRecorder()

			srv.Handler().ServeHTTP(rec, req)

			assertBackupQueryRejected(t, rec, tc.forbiddenMarker)
			if strings.Contains(rec.Body.String(), "IDEMPOTENCY_KEY_REQUIRED") {
				t.Fatalf("query-bearing %s returned idempotency-key error before query rejection: %s", tc.name, rec.Body.String())
			}
			if after := tc.afterSnapshot(t, st); !reflect.DeepEqual(before, after) {
				t.Fatalf("query-bearing %s mutated state: before=%#v after=%#v", tc.name, before, after)
			}
			if len(st.AuditEvents()) != auditsBefore {
				t.Fatalf("query-bearing %s appended audit events: before=%d after=%d events=%#v", tc.name, auditsBefore, len(st.AuditEvents()), st.AuditEvents()[auditsBefore:])
			}
		})
	}
}

func TestBackupEndpointsRequireAuth(t *testing.T) {
	srv := newTestServerWithSlice7Config(store.NewSeedStore(), dns.NewMockProvider(nil), ServerConfig{
		Version:             "test",
		BackupDir:           t.TempDir(),
		SupportBundleDir:    t.TempDir(),
		BackupRetentionDays: 30,
	})
	req := httptest.NewRequest(http.MethodGet, "/api/v1/backups", nil)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected unauthenticated backup list to return 401, got %d", rec.Code)
	}
}

func newBackupTestServer(t *testing.T) (*Server, string) {
	srv, token, _ := newBackupTestServerWithStore(t)
	return srv, token
}

func newBackupTestServerWithStore(t *testing.T) (*Server, string, *store.SeedStore) {
	t.Helper()
	return newBackupTestServerWithStoreConfig(t, ServerConfig{})
}

func newBackupTestServerWithStoreConfig(t *testing.T, overrides ServerConfig) (*Server, string, *store.SeedStore) {
	t.Helper()
	st := store.NewSeedStore()
	token := addAuthenticatedUser(t, st, "backup-admin", []string{rbac.RolePlatformAdmin})
	cfg := ServerConfig{
		Version:                    "test",
		BackupDir:                  t.TempDir(),
		SupportBundleDir:           t.TempDir(),
		BackupRetentionDays:        30,
		SupportBundleRetentionDays: 7,
	}
	if overrides.EnableRestore {
		cfg.EnableRestore = true
	}
	if overrides.RestoreRequireConfirmation {
		cfg.RestoreRequireConfirmation = true
	}
	if overrides.BackupEncryptionMode != "" {
		cfg.BackupEncryptionMode = overrides.BackupEncryptionMode
	}
	if overrides.BackupRequireEncryption {
		cfg.BackupRequireEncryption = true
	}
	if overrides.BackupEncryptionKeyFile != "" {
		cfg.BackupEncryptionKeyFile = overrides.BackupEncryptionKeyFile
	}
	if overrides.BackupEncryptionManager != nil {
		cfg.BackupEncryptionManager = overrides.BackupEncryptionManager
	}
	if overrides.DesiredStateSigner != nil {
		cfg.DesiredStateSigner = overrides.DesiredStateSigner
	}
	if overrides.SupportBundleRetentionDays != 0 {
		cfg.SupportBundleRetentionDays = overrides.SupportBundleRetentionDays
	}
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), cfg)
	return srv, token, st
}

func newBackupAPITestSecretsManager(t *testing.T, keyFile string, keyID string) *secrets.Manager {
	t.Helper()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	if err := os.WriteFile(keyFile, []byte(base64.StdEncoding.EncodeToString(key)+"\n"), 0o600); err != nil {
		t.Fatalf("write backup key: %v", err)
	}
	manager, err := secrets.New(secrets.Config{Mode: secrets.ModeFileKey, KeyFile: keyFile, KeyID: keyID})
	if err != nil {
		t.Fatalf("create backup secrets manager: %v", err)
	}
	return manager
}

func createBackupJobForTest(t *testing.T, srv *Server, token string, idempotencyKey string) models.BackupJob {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/backups", bytes.NewBufferString(`{"kind":"full"}`))
	req.Header.Set("Idempotency-Key", idempotencyKey)
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("backup create setup failed: %d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data models.BackupJob `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode backup create setup: %v", err)
	}
	return envelope.Data
}

func requestRestorePlanForTest(t *testing.T, srv *Server, token string, backupID string) models.RestorePlan {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/restores/plan", bytes.NewBufferString(`{"backupId":"`+backupID+`"}`))
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("restore plan request failed: %d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data models.RestorePlan `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode restore plan: %v", err)
	}
	return envelope.Data
}

func backupManifestHasArtifact(manifest *models.BackupManifest, path string) bool {
	if manifest == nil {
		return false
	}
	for _, artifact := range manifest.Artifacts {
		if artifact.Path == path || artifact.Name == path {
			return true
		}
	}
	return false
}

func backupRecoverySectionsForAPITest() []string {
	return []string{"restore-safety-state", "audit-state", "tsig-state", "dnssec-state", "signing-key-metadata", "agent-journal-policy", "post-restore-reconciliation-policy"}
}

func stringSliceFromResponseForTest(value any) []string {
	items, ok := value.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		text, ok := item.(string)
		if !ok {
			return nil
		}
		out = append(out, text)
	}
	return out
}

func backupPostRestorePolicyEntryForAPITest() backupops.Entry {
	return backupops.Entry{
		Name: "metadata/post-restore-reconciliation-policy.json",
		Body: []byte(`{
			"databaseReplacementBlocked": true,
			"recoveryEpochAssignmentRequired": true,
			"postRestoreReconciliationRequired": true,
			"authoritativeObservationRequired": true,
			"staleWriterRejectionRequired": true,
			"forwardRecoveryGenerationRequired": true,
			"policy": "Destructive database replacement remains blocked until restored state is reconciled, stale writers are rejected, and forward recovery advances desired state.",
			"destructiveRestoreBlockers": [
				"physical-database-restore",
				"postgresql-wal-pitr",
				"isolated-restore-target",
				"destructive-database-replacement",
				"controlled-service-restart"
			],
			"requiredDestructiveRestoreProofs": [
				"successful-restore-rehearsal",
				"verified-pre-restore-backup",
				"assigned-recovery-epoch",
				"post-restore-manager-powerdns-reconciliation",
				"independent-authoritative-observation",
				"stale-writer-rejection",
				"forward-recovery-generation"
			],
			"requiredPostRestoreControls": [
				"assign recovery epoch",
				"reconcile Manager database with PowerDNS state",
				"verify independent authoritative observations",
				"reject stale writers",
				"advance forward recovery generation"
			]
		}`),
		Kind: "post-restore-reconciliation-policy",
	}
}

func restorePlanStepStatus(plan models.RestorePlan, name string) string {
	for _, step := range plan.Steps {
		if step.Name == name {
			return step.Status
		}
	}
	return ""
}

func readBackupArchiveEntry(t *testing.T, archivePath string, entryName string) []byte {
	t.Helper()
	file, err := os.Open(archivePath)
	if err != nil {
		t.Fatalf("open backup archive: %v", err)
	}
	defer file.Close()
	gzipReader, err := gzip.NewReader(file)
	if err != nil {
		t.Fatalf("open backup gzip: %v", err)
	}
	defer gzipReader.Close()
	tarReader := tar.NewReader(gzipReader)
	for {
		header, err := tarReader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("read backup tar: %v", err)
		}
		if header.Name != entryName {
			continue
		}
		body, err := io.ReadAll(tarReader)
		if err != nil {
			t.Fatalf("read backup entry %s: %v", entryName, err)
		}
		return body
	}
	t.Fatalf("backup archive entry %s not found", entryName)
	return nil
}

func tamperArchiveFirstByte(t *testing.T, archivePath string) {
	t.Helper()
	file, err := os.OpenFile(archivePath, os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("open archive for tamper: %v", err)
	}
	defer file.Close()
	var buf [1]byte
	if _, err := file.ReadAt(buf[:], 0); err != nil {
		t.Fatalf("read archive byte for tamper: %v", err)
	}
	buf[0] ^= 0xff
	if _, err := file.WriteAt(buf[:], 0); err != nil {
		t.Fatalf("write archive byte for tamper: %v", err)
	}
}

func assertBackupQueryRejected(t *testing.T, rec *httptest.ResponseRecorder, forbidden ...string) {
	t.Helper()
	if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_QUERY_PARAMETER" {
		t.Fatalf("query-bearing backup/restore/support POST status/code=%d/%s body=%s, want query rejection", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	for _, marker := range forbidden {
		if marker != "" && strings.Contains(rec.Body.String(), marker) {
			t.Fatalf("query-bearing backup/restore/support POST reflected forbidden marker %q: %s", marker, rec.Body.String())
		}
	}
}

func listBackupJobsForTest(t *testing.T, st *store.SeedStore) []models.BackupJob {
	t.Helper()
	jobs, err := st.ListBackupJobs(context.Background())
	if err != nil {
		t.Fatalf("ListBackupJobs: %v", err)
	}
	return jobs
}

func listRestoreJobsForTest(t *testing.T, st *store.SeedStore) []models.RestoreJob {
	t.Helper()
	jobs, err := st.ListRestoreJobs(context.Background())
	if err != nil {
		t.Fatalf("ListRestoreJobs: %v", err)
	}
	return jobs
}

func overrideBackupEntriesForAPITest(base []backupops.Entry, overrides []backupops.Entry) []backupops.Entry {
	entriesByName := map[string]backupops.Entry{}
	orderedNames := make([]string, 0, len(base))
	for _, entry := range base {
		entriesByName[entry.Name] = entry
		orderedNames = append(orderedNames, entry.Name)
	}
	for _, entry := range overrides {
		entriesByName[entry.Name] = entry
	}
	entries := make([]backupops.Entry, 0, len(orderedNames))
	for _, name := range orderedNames {
		entries = append(entries, entriesByName[name])
	}
	return entries
}

func listSupportBundlesForTest(t *testing.T, st *store.SeedStore) []models.SupportBundle {
	t.Helper()
	bundles, err := st.ListSupportBundles(context.Background())
	if err != nil {
		t.Fatalf("ListSupportBundles: %v", err)
	}
	return bundles
}

func excessiveManifestArtifactsForTest(prefix string) []models.BackupArtifact {
	artifacts := make([]models.BackupArtifact, 513)
	for i := range artifacts {
		path := "metadata/excessive-" + prefix + "-artifact-" + strconv.Itoa(i) + ".json"
		artifacts[i] = models.BackupArtifact{
			Name:           path,
			Path:           path,
			Kind:           "metadata",
			SizeBytes:      int64(i + 1),
			ChecksumSHA256: strings.Repeat("a", 64),
			CreatedAt:      "2026-07-30T00:00:00Z",
		}
	}
	return artifacts
}

func excessiveManifestTextListForTest(prefix string) []string {
	values := make([]string, 129)
	for i := range values {
		values[i] = prefix + "-" + strconv.Itoa(i)
	}
	return values
}

func dirEntryNamesForTest(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir(%s): %v", dir, err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}
