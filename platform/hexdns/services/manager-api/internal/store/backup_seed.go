package store

import (
	"context"
	"strings"
	"time"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/models"
)

func (s *SeedStore) CreateBackupJob(ctx context.Context, input BackupJobCreate, event audit.Event) (models.BackupJob, error) {
	if err := ctx.Err(); err != nil {
		return models.BackupJob{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := nowString()
	job := models.BackupJob{
		ID:               nextID("backup", len(s.backupJobs)+1),
		BackupNumber:     input.BackupNumber,
		Kind:             input.Kind,
		Status:           input.Status,
		RequestedBy:      input.RequestedBy,
		StoragePath:      input.StoragePath,
		ManifestPath:     input.ManifestPath,
		SizeBytes:        input.SizeBytes,
		ChecksumSHA256:   input.ChecksumSHA256,
		Signature:        input.Signature,
		EncryptionStatus: input.EncryptionStatus,
		Manifest:         cloneBackupManifestPtr(&input.Manifest),
		StartedAt:        input.StartedAt,
		CompletedAt:      input.CompletedAt,
		ExpiresAt:        input.ExpiresAt,
		CreatedAt:        now,
		UpdatedAt:        now,
	}
	s.backupJobs = append(s.backupJobs, job)
	event.ObjectID = job.ID
	event.AfterValue = job
	s.appendAuditLocked(event)
	return cloneBackupJob(job), nil
}

func (s *SeedStore) ListBackupJobs(ctx context.Context) ([]models.BackupJob, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]models.BackupJob, len(s.backupJobs))
	for i, job := range s.backupJobs {
		out[i] = cloneBackupJob(job)
	}
	return out, nil
}

func (s *SeedStore) GetBackupJob(ctx context.Context, id string) (models.BackupJob, error) {
	if err := ctx.Err(); err != nil {
		return models.BackupJob{}, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, job := range s.backupJobs {
		if job.ID == id || job.BackupNumber == id {
			return cloneBackupJob(job), nil
		}
	}
	return models.BackupJob{}, ErrNotFound
}

func (s *SeedStore) ExpireBackupJobs(ctx context.Context, cutoff time.Time, event audit.Event) ([]models.BackupJob, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cutoff = cutoff.UTC()
	expired := []models.BackupJob{}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	for i := range s.backupJobs {
		job := &s.backupJobs[i]
		if !backupJobStatusExpires(job.Status) || backupJobExpiresAfter(job.ExpiresAt, cutoff) {
			continue
		}
		before := cloneBackupJob(*job)
		job.Status = models.BackupStatusExpired
		job.UpdatedAt = now
		after := cloneBackupJob(*job)
		expiryEvent := event
		expiryEvent.ObjectID = job.ID
		expiryEvent.BeforeValue = before
		expiryEvent.AfterValue = after
		s.appendAuditLocked(expiryEvent)
		expired = append(expired, after)
	}
	return expired, nil
}

func (s *SeedStore) UpdateBackupVerification(ctx context.Context, id string, verification models.BackupVerificationResult, event audit.Event) (models.BackupJob, error) {
	if err := ctx.Err(); err != nil {
		return models.BackupJob{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.backupJobs {
		if s.backupJobs[i].ID != id && s.backupJobs[i].BackupNumber != id {
			continue
		}
		before := cloneBackupJob(s.backupJobs[i])
		if !backupJobVerificationAllowed(before, time.Now().UTC()) {
			return models.BackupJob{}, ErrConflict
		}
		s.backupJobs[i].Verification = &verification
		if verification.Status == "verified" {
			s.backupJobs[i].Status = models.BackupStatusVerified
		} else {
			s.backupJobs[i].Status = models.BackupStatusFailed
		}
		s.backupJobs[i].UpdatedAt = nowString()
		event.ObjectID = s.backupJobs[i].ID
		event.BeforeValue = before
		event.AfterValue = s.backupJobs[i]
		s.appendAuditLocked(event)
		return cloneBackupJob(s.backupJobs[i]), nil
	}
	return models.BackupJob{}, ErrNotFound
}

func backupJobStatusVerifiable(status models.BackupStatus) bool {
	return status == models.BackupStatusSucceeded || status == models.BackupStatusVerified
}

func backupJobVerificationAllowed(job models.BackupJob, now time.Time) bool {
	if !backupJobStatusVerifiable(job.Status) {
		return false
	}
	expiresAt := strings.TrimSpace(job.ExpiresAt)
	if expiresAt == "" {
		return false
	}
	parsed, err := time.Parse(time.RFC3339Nano, expiresAt)
	if err != nil {
		parsed, err = time.Parse(time.RFC3339, expiresAt)
	}
	return err == nil && parsed.After(now)
}

func backupJobStatusExpires(status models.BackupStatus) bool {
	return status == models.BackupStatusSucceeded || status == models.BackupStatusVerified || status == models.BackupStatusFailed
}

func backupJobExpiresAfter(expiresAt string, cutoff time.Time) bool {
	if strings.TrimSpace(expiresAt) == "" {
		return true
	}
	parsed, err := time.Parse(time.RFC3339Nano, expiresAt)
	if err != nil {
		parsed, err = time.Parse(time.RFC3339, expiresAt)
	}
	if err != nil {
		return true
	}
	return parsed.After(cutoff)
}

func (s *SeedStore) CreateRestoreJob(ctx context.Context, input RestoreJobCreate, event audit.Event) (models.RestoreJob, error) {
	if err := ctx.Err(); err != nil {
		return models.RestoreJob{}, err
	}
	if !restoreJobCreateLifecycleAllowed(input) {
		return models.RestoreJob{}, ErrConflict
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := nowString()
	result := restoreJobResultWithLifecycleTimestamp(input.Status, input.Result, input.CompletedAt)
	job := models.RestoreJob{
		ID:            nextID("restore", len(s.restoreJobs)+1),
		RestoreNumber: input.RestoreNumber,
		BackupID:      input.BackupID,
		Status:        input.Status,
		DryRun:        input.DryRun,
		RequestedBy:   input.RequestedBy,
		Plan:          input.Plan,
		Result:        result,
		StartedAt:     input.StartedAt,
		CompletedAt:   input.CompletedAt,
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	s.restoreJobs = append(s.restoreJobs, job)
	event.ObjectID = job.ID
	event.AfterValue = job
	s.appendAuditLocked(event)
	return job, nil
}

func (s *SeedStore) ListRestoreJobs(ctx context.Context) ([]models.RestoreJob, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]models.RestoreJob, len(s.restoreJobs))
	copy(out, s.restoreJobs)
	return out, nil
}

func (s *SeedStore) GetRestoreJob(ctx context.Context, id string) (models.RestoreJob, error) {
	if err := ctx.Err(); err != nil {
		return models.RestoreJob{}, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, job := range s.restoreJobs {
		if job.ID == id || job.RestoreNumber == id {
			return job, nil
		}
	}
	return models.RestoreJob{}, ErrNotFound
}

func (s *SeedStore) UpdateRestoreJob(ctx context.Context, id string, status models.RestoreStatus, result models.RestoreResult, event audit.Event) (models.RestoreJob, error) {
	if err := ctx.Err(); err != nil {
		return models.RestoreJob{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.restoreJobs {
		if s.restoreJobs[i].ID != id && s.restoreJobs[i].RestoreNumber != id {
			continue
		}
		before := s.restoreJobs[i]
		if !before.DryRun {
			return models.RestoreJob{}, ErrConflict
		}
		if !restoreJobStatusTransitionAllowed(before.Status, status) {
			return models.RestoreJob{}, ErrConflict
		}
		if !restoreJobResultStatusMatches(status, result) {
			return models.RestoreJob{}, ErrConflict
		}
		if !restoreJobTerminalRehearsalProofAllowed(before.DryRun, status, result) {
			return models.RestoreJob{}, ErrConflict
		}
		now := nowString()
		completedAt := ""
		if restoreJobTerminalStatus(status) {
			completedAt = now
		}
		startedAt, ok := restoreJobUpdateStartedAt(before, status, now)
		if !ok {
			return models.RestoreJob{}, ErrConflict
		}
		if !restoreJobTerminalUpdateLifecycleAllowed(before, status, completedAt) {
			return models.RestoreJob{}, ErrConflict
		}
		result = restoreJobResultWithLifecycleTimestamp(status, result, completedAt)
		s.restoreJobs[i].Status = status
		s.restoreJobs[i].Result = result
		s.restoreJobs[i].StartedAt = startedAt
		s.restoreJobs[i].UpdatedAt = now
		s.restoreJobs[i].CompletedAt = completedAt
		event.ObjectID = s.restoreJobs[i].ID
		event.BeforeValue = before
		event.AfterValue = s.restoreJobs[i]
		s.appendAuditLocked(event)
		return s.restoreJobs[i], nil
	}
	return models.RestoreJob{}, ErrNotFound
}

func restoreJobStatusKnown(status models.RestoreStatus) bool {
	switch status {
	case models.RestoreStatusPlanned,
		models.RestoreStatusRunning,
		models.RestoreStatusSucceeded,
		models.RestoreStatusFailed,
		models.RestoreStatusCancelled:
		return true
	default:
		return false
	}
}

func restoreJobTerminalStatus(status models.RestoreStatus) bool {
	return status == models.RestoreStatusSucceeded ||
		status == models.RestoreStatusFailed ||
		status == models.RestoreStatusCancelled
}

func restoreJobTerminalExecutionStatus(status models.RestoreStatus) bool {
	return status == models.RestoreStatusSucceeded ||
		status == models.RestoreStatusFailed
}

func restoreJobUpdateStartedAt(before models.RestoreJob, status models.RestoreStatus, now string) (string, bool) {
	if status != models.RestoreStatusRunning {
		return before.StartedAt, true
	}
	if strings.TrimSpace(before.StartedAt) == "" {
		return now, true
	}
	startedAt, ok := parseRestoreJobLifecycleTimestamp(before.StartedAt)
	if !ok {
		return "", false
	}
	updatedAt, ok := parseRestoreJobLifecycleTimestamp(now)
	if !ok {
		return "", false
	}
	if startedAt.After(updatedAt) {
		return "", false
	}
	return before.StartedAt, true
}

func restoreJobTerminalUpdateLifecycleAllowed(before models.RestoreJob, status models.RestoreStatus, completedAt string) bool {
	if !restoreJobTerminalExecutionStatus(status) {
		return true
	}
	startedAt, ok := parseRestoreJobLifecycleTimestamp(before.StartedAt)
	if !ok {
		return false
	}
	completed, ok := parseRestoreJobLifecycleTimestamp(completedAt)
	if !ok {
		return false
	}
	return !completed.Before(startedAt)
}

func restoreJobCreateLifecycleAllowed(input RestoreJobCreate) bool {
	if !input.DryRun {
		return false
	}
	if !restoreJobStatusKnown(input.Status) {
		return false
	}
	if !restoreJobResultStatusMatches(input.Status, input.Result) {
		return false
	}
	if !restoreJobTerminalRehearsalProofAllowed(input.DryRun, input.Status, input.Result) {
		return false
	}
	if !restoreJobTerminalStatus(input.Status) {
		if input.CompletedAt != "" {
			return false
		}
		if input.Status != models.RestoreStatusRunning {
			return true
		}
		_, ok := parseRestoreJobLifecycleTimestamp(input.StartedAt)
		return ok
	}
	startedAt, ok := parseRestoreJobLifecycleTimestamp(input.StartedAt)
	if !ok {
		return false
	}
	completedAt, ok := parseRestoreJobLifecycleTimestamp(input.CompletedAt)
	if !ok {
		return false
	}
	return !completedAt.Before(startedAt)
}

func parseRestoreJobLifecycleTimestamp(value string) (time.Time, bool) {
	if value == "" {
		return time.Time{}, false
	}
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		parsed, err = time.Parse(time.RFC3339, value)
	}
	if err != nil {
		return time.Time{}, false
	}
	return parsed.UTC(), true
}

func restoreJobStatusTransitionAllowed(before models.RestoreStatus, next models.RestoreStatus) bool {
	switch before {
	case models.RestoreStatusPlanned:
		return next == models.RestoreStatusRunning ||
			next == models.RestoreStatusFailed ||
			next == models.RestoreStatusCancelled
	case models.RestoreStatusRunning:
		return next == models.RestoreStatusSucceeded ||
			next == models.RestoreStatusFailed ||
			next == models.RestoreStatusCancelled
	default:
		return false
	}
}

func restoreJobResultStatusMatches(status models.RestoreStatus, result models.RestoreResult) bool {
	return result.Status == string(status)
}

func restoreJobTerminalRehearsalProofAllowed(dryRun bool, status models.RestoreStatus, result models.RestoreResult) bool {
	if status != models.RestoreStatusSucceeded && status != models.RestoreStatusFailed {
		return true
	}
	if status == models.RestoreStatusSucceeded {
		return dryRun && restoreJobSucceededRehearsalProofAllowed(result)
	}
	return dryRun && restoreJobFailedRehearsalProofAllowed(result)
}

func restoreJobSucceededRehearsalProofAllowed(result models.RestoreResult) bool {
	if !result.Rehearsal || !result.ArchiveChecksumValid {
		return false
	}
	if result.ArtifactCount <= 0 || result.VerifiedArtifacts <= 0 || result.VerifiedArtifacts != result.ArtifactCount {
		return false
	}
	recovery := result.RecoveryMetadataPreflight
	if recovery == nil ||
		recovery.Status != "passed" ||
		!recovery.RequiredMetadataPresent ||
		!recovery.AuditArtifactPresent ||
		!recovery.TSIGKeysArtifactPresent ||
		!recovery.DNSSECStatusArtifactPresent ||
		!recovery.DNSSECKeysArtifactPresent ||
		!recovery.DNSSECTrustAnchorsArtifactPresent ||
		!recovery.SigningKeyMetadataArtifactPresent ||
		!recovery.AgentJournalPolicyArtifactPresent ||
		!recovery.PostRestoreReconciliationPolicyPresent ||
		!recovery.RequiredPostRestoreControlsVerified ||
		!recovery.DestructiveRestoreBlockersVerified ||
		!recovery.RequiredDestructiveRestoreProofsVerified ||
		recovery.VerifiedRecoveryMetadataArtifactCount != recovery.RequiredRecoveryMetadataArtifactCount ||
		recovery.RequiredRecoveryMetadataArtifactCount <= 0 ||
		len(recovery.Warnings) != 0 {
		return false
	}
	preflight := result.ReplaySafetyPreflight
	if preflight == nil || strings.TrimSpace(preflight.Status) == "" || preflight.StaleRestoreBlocked {
		return false
	}
	if preflight.RequiredMetadataPresent {
		return preflight.Status == "passed" &&
			len(preflight.Warnings) == 0 &&
			preflight.ZoneDesiredStateArtifactPresent &&
			preflight.NodeDesiredStateArtifactPresent &&
			preflight.ZoneDesiredStateCount > 0 &&
			preflight.ZoneDesiredStateGenerationCount > 0 &&
			preflight.NodeDesiredStateCount > 0 &&
			preflight.NodeDesiredStateGenerationCount > 0 &&
			preflight.ZoneDeliveryFenceCount > 0 &&
			preflight.MaxZoneEpoch > 0 &&
			preflight.MaxRecoveryEpoch > 0 &&
			preflight.MaxFencingToken > 0
	}
	return preflight.Status == "blocked" &&
		preflight.ZoneDesiredStateGenerationCount == 0 &&
		preflight.NodeDesiredStateGenerationCount == 0 &&
		preflight.ZoneDeliveryFenceCount == 0 &&
		preflight.MaxZoneGeneration == 0 &&
		preflight.MaxNodeDesiredGeneration == 0 &&
		preflight.MaxZoneEpoch == 0 &&
		preflight.MaxRecoveryEpoch == 0 &&
		preflight.MaxFencingToken == 0
}

func restoreJobFailedRehearsalProofAllowed(result models.RestoreResult) bool {
	if !result.Rehearsal || strings.TrimSpace(result.Message) == "" {
		return false
	}
	if restoreJobWarningsContainFailureEvidence(result.Warnings) {
		return true
	}
	if restoreJobFailurePreflightEvidenceAllowed(result.ReplaySafetyPreflight) {
		return true
	}
	if result.ArtifactCount > 0 && result.VerifiedArtifacts >= 0 && result.VerifiedArtifacts < result.ArtifactCount {
		return true
	}
	return false
}

func restoreJobWarningsContainFailureEvidence(warnings []string) bool {
	for _, warning := range warnings {
		if strings.TrimSpace(warning) != "" {
			return true
		}
	}
	return false
}

func restoreJobFailurePreflightEvidenceAllowed(preflight *models.RestoreReplaySafetyPreflight) bool {
	if preflight == nil {
		return false
	}
	status := strings.TrimSpace(preflight.Status)
	return status == "blocked" || restoreJobWarningsContainFailureEvidence(preflight.Warnings)
}

func restoreJobResultWithLifecycleTimestamp(status models.RestoreStatus, result models.RestoreResult, completedAt string) models.RestoreResult {
	if restoreJobTerminalStatus(status) {
		result.CompletedAt = completedAt
	} else {
		result.CompletedAt = ""
	}
	return result
}

func (s *SeedStore) CreateSupportBundle(ctx context.Context, input SupportBundleCreate, event audit.Event) (models.SupportBundle, error) {
	if err := ctx.Err(); err != nil {
		return models.SupportBundle{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := nowString()
	bundle := models.SupportBundle{
		ID:             nextID("support", len(s.supportBundles)+1),
		BundleNumber:   input.BundleNumber,
		Status:         input.Status,
		RequestedBy:    input.RequestedBy,
		StoragePath:    input.StoragePath,
		ManifestPath:   input.ManifestPath,
		Sanitized:      input.Sanitized,
		SizeBytes:      input.SizeBytes,
		ChecksumSHA256: input.ChecksumSHA256,
		Manifest:       cloneSupportManifestPtr(&input.Manifest),
		CreatedAt:      now,
		ExpiresAt:      input.ExpiresAt,
	}
	s.supportBundles = append(s.supportBundles, bundle)
	event.ObjectID = bundle.ID
	event.AfterValue = bundle
	s.appendAuditLocked(event)
	return cloneSupportBundle(bundle), nil
}

func (s *SeedStore) ListSupportBundles(ctx context.Context) ([]models.SupportBundle, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]models.SupportBundle, len(s.supportBundles))
	for i, bundle := range s.supportBundles {
		out[i] = cloneSupportBundle(bundle)
	}
	return out, nil
}

func (s *SeedStore) GetSupportBundle(ctx context.Context, id string) (models.SupportBundle, error) {
	if err := ctx.Err(); err != nil {
		return models.SupportBundle{}, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, bundle := range s.supportBundles {
		if bundle.ID == id || bundle.BundleNumber == id {
			return cloneSupportBundle(bundle), nil
		}
	}
	return models.SupportBundle{}, ErrNotFound
}

func (s *SeedStore) PurgeExpiredSupportBundles(ctx context.Context, cutoff time.Time) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cutoff = cutoff.UTC()
	activeBundles := s.supportBundles[:0]
	var purged int64
	for _, bundle := range s.supportBundles {
		expiresAt, err := time.Parse(time.RFC3339Nano, bundle.ExpiresAt)
		if err != nil {
			expiresAt, err = time.Parse(time.RFC3339, bundle.ExpiresAt)
		}
		if err == nil && !expiresAt.After(cutoff) {
			purged++
			continue
		}
		activeBundles = append(activeBundles, bundle)
	}
	s.supportBundles = activeBundles
	return purged, nil
}

func cloneBackupJob(job models.BackupJob) models.BackupJob {
	job.Manifest = cloneBackupManifestPtr(job.Manifest)
	if job.Verification != nil {
		verification := *job.Verification
		verification.Warnings = append([]string(nil), verification.Warnings...)
		job.Verification = &verification
	}
	return job
}

func cloneBackupManifestPtr(manifest *models.BackupManifest) *models.BackupManifest {
	if manifest == nil {
		return nil
	}
	out := *manifest
	out.Artifacts = append([]models.BackupArtifact(nil), manifest.Artifacts...)
	out.Sections = append([]string(nil), manifest.Sections...)
	out.Warnings = append([]string(nil), manifest.Warnings...)
	out.Metadata = cloneAnyMap(manifest.Metadata)
	return &out
}

func cloneSupportBundle(bundle models.SupportBundle) models.SupportBundle {
	bundle.Manifest = cloneSupportManifestPtr(bundle.Manifest)
	return bundle
}

func cloneSupportManifestPtr(manifest *models.SupportBundleManifest) *models.SupportBundleManifest {
	if manifest == nil {
		return nil
	}
	out := *manifest
	out.Artifacts = append([]models.BackupArtifact(nil), manifest.Artifacts...)
	out.Warnings = append([]string(nil), manifest.Warnings...)
	return &out
}
