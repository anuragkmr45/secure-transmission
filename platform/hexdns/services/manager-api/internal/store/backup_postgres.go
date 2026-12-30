package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/models"
)

func (s *PostgresStore) CreateBackupJob(ctx context.Context, input BackupJobCreate, event audit.Event) (models.BackupJob, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return models.BackupJob{}, err
	}
	defer rollback(tx)
	manifestJSON, _ := json.Marshal(input.Manifest)
	verificationJSON := []byte("null")
	var job models.BackupJob
	err = tx.QueryRowContext(ctx, `
		INSERT INTO backup_jobs (
			backup_number, kind, status, requested_by, storage_path, manifest_path,
			size_bytes, checksum_sha256, signature, encryption_status, manifest,
			verification, started_at, completed_at, expires_at
		)
		VALUES ($1, $2, $3, NULLIF($4, ''), NULLIF($5, ''), NULLIF($6, ''),
		        $7, NULLIF($8, ''), NULLIF($9, ''), $10, $11::jsonb, $12::jsonb,
		        NULLIF($13, '')::timestamptz, NULLIF($14, '')::timestamptz, NULLIF($15, '')::timestamptz)
		RETURNING id::text, backup_number, kind, status, COALESCE(requested_by, ''),
		          COALESCE(storage_path, ''), COALESCE(manifest_path, ''), COALESCE(size_bytes, 0),
		          COALESCE(checksum_sha256, ''), COALESCE(signature, ''), encryption_status,
		          manifest::text, verification::text, started_at, completed_at, expires_at, created_at, updated_at`,
		input.BackupNumber, input.Kind, input.Status, input.RequestedBy, input.StoragePath, input.ManifestPath,
		input.SizeBytes, input.ChecksumSHA256, input.Signature, input.EncryptionStatus, string(manifestJSON), string(verificationJSON),
		input.StartedAt, input.CompletedAt, input.ExpiresAt).Scan(
		&job.ID,
		&job.BackupNumber,
		&job.Kind,
		&job.Status,
		&job.RequestedBy,
		&job.StoragePath,
		&job.ManifestPath,
		&job.SizeBytes,
		&job.ChecksumSHA256,
		&job.Signature,
		&job.EncryptionStatus,
		&backupManifestJSON{target: &job.Manifest},
		&backupVerificationJSON{target: &job.Verification},
		&nullableStringTime{target: &job.StartedAt},
		&nullableStringTime{target: &job.CompletedAt},
		&nullableStringTime{target: &job.ExpiresAt},
		&sqlTime{target: &job.CreatedAt},
		&sqlTime{target: &job.UpdatedAt},
	)
	if err != nil {
		return models.BackupJob{}, mapWriteErr(err)
	}
	for _, artifact := range input.Artifacts {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO backup_artifacts (backup_id, name, path, kind, size_bytes, checksum_sha256)
			VALUES ($1, $2, $3, $4, $5, $6)`, job.ID, artifact.Name, artifact.Path, artifact.Kind, artifact.SizeBytes, artifact.ChecksumSHA256); err != nil {
			return models.BackupJob{}, err
		}
	}
	event.ObjectID = job.ID
	event.AfterValue = job
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return models.BackupJob{}, err
	}
	if err := tx.Commit(); err != nil {
		return models.BackupJob{}, err
	}
	return job, nil
}

func (s *PostgresStore) ListBackupJobs(ctx context.Context) ([]models.BackupJob, error) {
	rows, err := s.db.QueryContext(ctx, backupSelectSQL()+` ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.BackupJob{}
	for rows.Next() {
		job, err := scanBackupJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, job)
	}
	return out, rows.Err()
}

func (s *PostgresStore) GetBackupJob(ctx context.Context, id string) (models.BackupJob, error) {
	job, err := scanBackupJob(s.db.QueryRowContext(ctx, backupSelectSQL()+` WHERE id::text = $1 OR backup_number = $1`, id))
	if err != nil {
		return models.BackupJob{}, mapReadErr(err)
	}
	return job, nil
}

func (s *PostgresStore) ExpireBackupJobs(ctx context.Context, cutoff time.Time, event audit.Event) ([]models.BackupJob, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer rollback(tx)
	rows, err := tx.QueryContext(ctx, `
		UPDATE backup_jobs
		SET status = 'expired', updated_at = now()
		WHERE expires_at IS NOT NULL
		  AND expires_at <= $1
		  AND status IN ('succeeded', 'verified', 'failed')
		RETURNING id::text, backup_number, kind, status, COALESCE(requested_by, ''),
		          COALESCE(storage_path, ''), COALESCE(manifest_path, ''), COALESCE(size_bytes, 0),
		          COALESCE(checksum_sha256, ''), COALESCE(signature, ''), encryption_status,
		          manifest::text, verification::text, started_at, completed_at, expires_at, created_at, updated_at`,
		cutoff.UTC())
	if err != nil {
		return nil, mapWriteErr(err)
	}
	expired := []models.BackupJob{}
	for rows.Next() {
		job, err := scanBackupJob(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		expired = append(expired, job)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, mapReadErr(err)
	}
	if err := rows.Close(); err != nil {
		return nil, mapReadErr(err)
	}
	for _, job := range expired {
		expiryEvent := event
		expiryEvent.ObjectID = job.ID
		expiryEvent.AfterValue = job
		if err := appendAuditTx(ctx, tx, expiryEvent); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return expired, nil
}

func (s *PostgresStore) UpdateBackupVerification(ctx context.Context, id string, verification models.BackupVerificationResult, event audit.Event) (models.BackupJob, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return models.BackupJob{}, err
	}
	defer rollback(tx)
	before, err := scanBackupJob(tx.QueryRowContext(ctx, backupSelectSQL()+` WHERE id::text = $1 OR backup_number = $1`, id))
	if err != nil {
		return models.BackupJob{}, mapReadErr(err)
	}
	if !backupJobVerificationAllowed(before, time.Now().UTC()) {
		return models.BackupJob{}, ErrConflict
	}
	status := models.BackupStatusFailed
	if verification.Status == "verified" {
		status = models.BackupStatusVerified
	}
	verificationJSON, _ := json.Marshal(verification)
	res, err := tx.ExecContext(ctx, `
		UPDATE backup_jobs
		SET status = $2, verification = $3::jsonb
		WHERE id = $1
		  AND status IN ('succeeded','verified')
		  AND expires_at IS NOT NULL
		  AND expires_at > now()`, before.ID, status, string(verificationJSON))
	if err != nil {
		return models.BackupJob{}, mapWriteErr(err)
	}
	changed, err := res.RowsAffected()
	if err != nil {
		return models.BackupJob{}, err
	}
	if changed == 0 {
		return models.BackupJob{}, ErrConflict
	}
	job, err := scanBackupJob(tx.QueryRowContext(ctx, backupSelectSQL()+` WHERE id = $1`, before.ID))
	if err != nil {
		return models.BackupJob{}, err
	}
	event.ObjectID = job.ID
	event.BeforeValue = before
	event.AfterValue = job
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return models.BackupJob{}, err
	}
	if err := tx.Commit(); err != nil {
		return models.BackupJob{}, err
	}
	return job, nil
}

func (s *PostgresStore) CreateRestoreJob(ctx context.Context, input RestoreJobCreate, event audit.Event) (models.RestoreJob, error) {
	if !restoreJobCreateLifecycleAllowed(input) {
		return models.RestoreJob{}, ErrConflict
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return models.RestoreJob{}, err
	}
	defer rollback(tx)
	planJSON, _ := json.Marshal(input.Plan)
	completedAt := input.CompletedAt
	if restoreJobTerminalStatus(input.Status) {
		completedAt = restoreJobPostgresTimestamp(input.CompletedAt)
	}
	result := restoreJobResultWithLifecycleTimestamp(input.Status, input.Result, completedAt)
	resultJSON, _ := json.Marshal(result)
	var job models.RestoreJob
	err = tx.QueryRowContext(ctx, `
		INSERT INTO restore_jobs (
			restore_number, backup_id, status, dry_run, requested_by, plan, result,
			started_at, completed_at
		)
		VALUES ($1, NULLIF($2, '')::uuid, $3, $4, NULLIF($5, ''), $6::jsonb, $7::jsonb,
		        NULLIF($8, '')::timestamptz, NULLIF($9, '')::timestamptz)
		RETURNING id::text, restore_number, COALESCE(backup_id::text, ''), status, dry_run,
		          COALESCE(requested_by, ''), plan::text, result::text, started_at, completed_at, created_at, updated_at`,
		input.RestoreNumber, input.BackupID, input.Status, input.DryRun, input.RequestedBy, string(planJSON), string(resultJSON),
		input.StartedAt, completedAt).Scan(
		&job.ID,
		&job.RestoreNumber,
		&job.BackupID,
		&job.Status,
		&job.DryRun,
		&job.RequestedBy,
		&restorePlanJSON{target: &job.Plan},
		&restoreResultJSON{target: &job.Result},
		&nullableStringTime{target: &job.StartedAt},
		&nullableStringTime{target: &job.CompletedAt},
		&sqlTime{target: &job.CreatedAt},
		&sqlTime{target: &job.UpdatedAt},
	)
	if err != nil {
		return models.RestoreJob{}, mapWriteErr(err)
	}
	event.ObjectID = job.ID
	event.AfterValue = job
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return models.RestoreJob{}, err
	}
	if err := tx.Commit(); err != nil {
		return models.RestoreJob{}, err
	}
	return job, nil
}

func restoreJobPostgresTimestamp(value string) string {
	parsed, ok := parseRestoreJobLifecycleTimestamp(value)
	if !ok {
		return value
	}
	return parsed.Truncate(time.Microsecond).Format(time.RFC3339Nano)
}

func (s *PostgresStore) ListRestoreJobs(ctx context.Context) ([]models.RestoreJob, error) {
	rows, err := s.db.QueryContext(ctx, restoreSelectSQL()+` ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.RestoreJob{}
	for rows.Next() {
		job, err := scanRestoreJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, job)
	}
	return out, rows.Err()
}

func (s *PostgresStore) GetRestoreJob(ctx context.Context, id string) (models.RestoreJob, error) {
	job, err := scanRestoreJob(s.db.QueryRowContext(ctx, restoreSelectSQL()+` WHERE id::text = $1 OR restore_number = $1`, id))
	if err != nil {
		return models.RestoreJob{}, mapReadErr(err)
	}
	return job, nil
}

func (s *PostgresStore) UpdateRestoreJob(ctx context.Context, id string, status models.RestoreStatus, result models.RestoreResult, event audit.Event) (models.RestoreJob, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return models.RestoreJob{}, err
	}
	defer rollback(tx)
	before, err := s.GetRestoreJob(ctx, id)
	if err != nil {
		return models.RestoreJob{}, err
	}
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
	now := time.Now().UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano)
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
	resultJSON, _ := json.Marshal(result)
	res, err := tx.ExecContext(ctx, `
		UPDATE restore_jobs
		SET status = $2,
		    result = $3::jsonb,
		    started_at = CASE WHEN $2 = 'running' THEN NULLIF($6, '')::timestamptz ELSE started_at END,
		    completed_at = CASE WHEN $2 IN ('succeeded','failed','cancelled') THEN NULLIF($5, '')::timestamptz ELSE NULL END
		WHERE id = $1 AND status = $4 AND dry_run = true`, before.ID, status, string(resultJSON), before.Status, completedAt, startedAt)
	if err != nil {
		return models.RestoreJob{}, mapWriteErr(err)
	}
	changed, err := res.RowsAffected()
	if err != nil {
		return models.RestoreJob{}, err
	}
	if changed == 0 {
		return models.RestoreJob{}, ErrConflict
	}
	job, err := scanRestoreJob(tx.QueryRowContext(ctx, restoreSelectSQL()+` WHERE id = $1`, before.ID))
	if err != nil {
		return models.RestoreJob{}, err
	}
	event.ObjectID = job.ID
	event.BeforeValue = before
	event.AfterValue = job
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return models.RestoreJob{}, err
	}
	if err := tx.Commit(); err != nil {
		return models.RestoreJob{}, err
	}
	return job, nil
}

func (s *PostgresStore) CreateSupportBundle(ctx context.Context, input SupportBundleCreate, event audit.Event) (models.SupportBundle, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return models.SupportBundle{}, err
	}
	defer rollback(tx)
	manifestJSON, _ := json.Marshal(input.Manifest)
	var bundle models.SupportBundle
	err = tx.QueryRowContext(ctx, `
		INSERT INTO support_bundles (
			bundle_number, status, requested_by, storage_path, manifest_path, sanitized,
			size_bytes, checksum_sha256, manifest, expires_at
		)
		VALUES ($1, $2, NULLIF($3, ''), NULLIF($4, ''), NULLIF($5, ''), $6, $7, NULLIF($8, ''), $9::jsonb,
		        NULLIF($10, '')::timestamptz)
		RETURNING id::text, bundle_number, status, COALESCE(requested_by, ''), COALESCE(storage_path, ''),
		          COALESCE(manifest_path, ''), sanitized, COALESCE(size_bytes, 0), COALESCE(checksum_sha256, ''),
		          manifest::text, created_at, expires_at`,
		input.BundleNumber, input.Status, input.RequestedBy, input.StoragePath, input.ManifestPath, input.Sanitized,
		input.SizeBytes, input.ChecksumSHA256, string(manifestJSON), input.ExpiresAt).Scan(
		&bundle.ID,
		&bundle.BundleNumber,
		&bundle.Status,
		&bundle.RequestedBy,
		&bundle.StoragePath,
		&bundle.ManifestPath,
		&bundle.Sanitized,
		&bundle.SizeBytes,
		&bundle.ChecksumSHA256,
		&supportManifestJSON{target: &bundle.Manifest},
		&sqlTime{target: &bundle.CreatedAt},
		&nullableStringTime{target: &bundle.ExpiresAt},
	)
	if err != nil {
		return models.SupportBundle{}, mapWriteErr(err)
	}
	event.ObjectID = bundle.ID
	event.AfterValue = bundle
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return models.SupportBundle{}, err
	}
	if err := tx.Commit(); err != nil {
		return models.SupportBundle{}, err
	}
	return bundle, nil
}

func (s *PostgresStore) ListSupportBundles(ctx context.Context) ([]models.SupportBundle, error) {
	rows, err := s.db.QueryContext(ctx, supportSelectSQL()+` ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.SupportBundle{}
	for rows.Next() {
		bundle, err := scanSupportBundle(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, bundle)
	}
	return out, rows.Err()
}

func (s *PostgresStore) GetSupportBundle(ctx context.Context, id string) (models.SupportBundle, error) {
	bundle, err := scanSupportBundle(s.db.QueryRowContext(ctx, supportSelectSQL()+` WHERE id::text = $1 OR bundle_number = $1`, id))
	if err != nil {
		return models.SupportBundle{}, mapReadErr(err)
	}
	return bundle, nil
}

func (s *PostgresStore) PurgeExpiredSupportBundles(ctx context.Context, cutoff time.Time) (int64, error) {
	result, err := s.db.ExecContext(ctx, `
		DELETE FROM support_bundles
		WHERE expires_at IS NOT NULL AND expires_at <= $1`, cutoff.UTC())
	if err != nil {
		return 0, mapWriteErr(err)
	}
	return result.RowsAffected()
}

func backupSelectSQL() string {
	return `SELECT id::text, backup_number, kind, status, COALESCE(requested_by, ''),
		          COALESCE(storage_path, ''), COALESCE(manifest_path, ''), COALESCE(size_bytes, 0),
		          COALESCE(checksum_sha256, ''), COALESCE(signature, ''), encryption_status,
		          manifest::text, verification::text, started_at, completed_at, expires_at, created_at, updated_at
		FROM backup_jobs`
}

func restoreSelectSQL() string {
	return `SELECT id::text, restore_number, COALESCE(backup_id::text, ''), status, dry_run,
		          COALESCE(requested_by, ''), plan::text, result::text, started_at, completed_at, created_at, updated_at
		FROM restore_jobs`
}

func supportSelectSQL() string {
	return `SELECT id::text, bundle_number, status, COALESCE(requested_by, ''), COALESCE(storage_path, ''),
		          COALESCE(manifest_path, ''), sanitized, COALESCE(size_bytes, 0), COALESCE(checksum_sha256, ''),
		          manifest::text, created_at, expires_at
		FROM support_bundles`
}

func scanBackupJob(scanner interface{ Scan(dest ...any) error }) (models.BackupJob, error) {
	var job models.BackupJob
	err := scanner.Scan(
		&job.ID, &job.BackupNumber, &job.Kind, &job.Status, &job.RequestedBy,
		&job.StoragePath, &job.ManifestPath, &job.SizeBytes, &job.ChecksumSHA256,
		&job.Signature, &job.EncryptionStatus,
		&backupManifestJSON{target: &job.Manifest},
		&backupVerificationJSON{target: &job.Verification},
		&nullableStringTime{target: &job.StartedAt},
		&nullableStringTime{target: &job.CompletedAt},
		&nullableStringTime{target: &job.ExpiresAt},
		&sqlTime{target: &job.CreatedAt},
		&sqlTime{target: &job.UpdatedAt},
	)
	return job, err
}

func scanRestoreJob(scanner interface{ Scan(dest ...any) error }) (models.RestoreJob, error) {
	var job models.RestoreJob
	err := scanner.Scan(
		&job.ID, &job.RestoreNumber, &job.BackupID, &job.Status, &job.DryRun,
		&job.RequestedBy,
		&restorePlanJSON{target: &job.Plan},
		&restoreResultJSON{target: &job.Result},
		&nullableStringTime{target: &job.StartedAt},
		&nullableStringTime{target: &job.CompletedAt},
		&sqlTime{target: &job.CreatedAt},
		&sqlTime{target: &job.UpdatedAt},
	)
	return job, err
}

func scanSupportBundle(scanner interface{ Scan(dest ...any) error }) (models.SupportBundle, error) {
	var bundle models.SupportBundle
	err := scanner.Scan(
		&bundle.ID, &bundle.BundleNumber, &bundle.Status, &bundle.RequestedBy,
		&bundle.StoragePath, &bundle.ManifestPath, &bundle.Sanitized, &bundle.SizeBytes,
		&bundle.ChecksumSHA256,
		&supportManifestJSON{target: &bundle.Manifest},
		&sqlTime{target: &bundle.CreatedAt},
		&nullableStringTime{target: &bundle.ExpiresAt},
	)
	return bundle, err
}

type backupManifestJSON struct{ target **models.BackupManifest }
type backupVerificationJSON struct {
	target **models.BackupVerificationResult
}
type restorePlanJSON struct{ target *models.RestorePlan }
type restoreResultJSON struct{ target *models.RestoreResult }
type supportManifestJSON struct {
	target **models.SupportBundleManifest
}

func (s *backupManifestJSON) Scan(value any) error {
	var manifest models.BackupManifest
	if err := scanJSON(value, &manifest); err != nil {
		return err
	}
	if manifest.ManifestVersion == "" {
		*s.target = nil
		return nil
	}
	*s.target = &manifest
	return nil
}

func (s *backupVerificationJSON) Scan(value any) error {
	var verification models.BackupVerificationResult
	if err := scanJSON(value, &verification); err != nil {
		return err
	}
	if verification.Status == "" {
		*s.target = nil
		return nil
	}
	*s.target = &verification
	return nil
}

func (s *restorePlanJSON) Scan(value any) error {
	return scanJSON(value, s.target)
}

func (s *restoreResultJSON) Scan(value any) error {
	return scanJSON(value, s.target)
}

func (s *supportManifestJSON) Scan(value any) error {
	var manifest models.SupportBundleManifest
	if err := scanJSON(value, &manifest); err != nil {
		return err
	}
	if manifest.ManifestVersion == "" {
		*s.target = nil
		return nil
	}
	*s.target = &manifest
	return nil
}

var _ = sql.ErrNoRows
