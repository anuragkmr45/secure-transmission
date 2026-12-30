package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/migrate"
	"hexdns.local/manager-api/internal/models"
)

func TestPostgresRestoreJobCreateRejectsUnknownInitialStatus(t *testing.T) {
	databaseURL := os.Getenv("HEXDNS_POSTGRES_INTEGRATION_URL")
	if databaseURL == "" {
		t.Skip("HEXDNS_POSTGRES_INTEGRATION_URL is not set")
	}
	migrationsDir := os.Getenv("HEXDNS_MIGRATIONS_DIR")
	if migrationsDir == "" {
		migrationsDir = "migrations"
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	st, err := OpenPostgres(ctx, databaseURL)
	if err != nil {
		t.Fatalf("OpenPostgres: %v", err)
	}
	defer st.Close()
	if _, err := migrate.Up(ctx, st.DB(), migrationsDir); err != nil {
		t.Fatalf("apply migrations: %v", err)
	}

	restoreNumber := fmt.Sprintf("RST-PG-UNKNOWN-%d", time.Now().UnixNano())
	auditsBefore := countRestoreJobAuditsForTest(t, ctx, st, restoreNumber)
	if _, err := st.CreateRestoreJob(ctx, RestoreJobCreate{
		RestoreNumber: restoreNumber,
		Status:        models.RestoreStatus("operator_override"),
		Result:        models.RestoreResult{Status: "operator_override"},
	}, audit.Event{Action: "restore.created", Result: "success"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("CreateRestoreJob unknown initial status error = %v, want ErrConflict", err)
	}
	if _, err := st.GetRestoreJob(ctx, restoreNumber); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetRestoreJob after denied unknown status create error = %v, want ErrNotFound", err)
	}
	if got := countRestoreJobAuditsForTest(t, ctx, st, restoreNumber); got != auditsBefore {
		t.Fatalf("denied unknown status create appended audit events: before=%d after=%d", auditsBefore, got)
	}
}

func TestPostgresBackupVerificationRejectsExpiredSucceededMutation(t *testing.T) {
	databaseURL := os.Getenv("HEXDNS_POSTGRES_INTEGRATION_URL")
	if databaseURL == "" {
		t.Skip("HEXDNS_POSTGRES_INTEGRATION_URL is not set")
	}
	migrationsDir := os.Getenv("HEXDNS_MIGRATIONS_DIR")
	if migrationsDir == "" {
		migrationsDir = "migrations"
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	st, err := OpenPostgres(ctx, databaseURL)
	if err != nil {
		t.Fatalf("OpenPostgres: %v", err)
	}
	defer st.Close()
	if _, err := migrate.Up(ctx, st.DB(), migrationsDir); err != nil {
		t.Fatalf("apply migrations: %v", err)
	}

	now := time.Now().UTC()
	job, err := st.CreateBackupJob(ctx, BackupJobCreate{
		BackupNumber:     fmt.Sprintf("BKP-PG-EXPIRED-SUCCEEDED-%d", time.Now().UnixNano()),
		Kind:             models.BackupKindFull,
		Status:           models.BackupStatusSucceeded,
		EncryptionStatus: "not_encrypted",
		StartedAt:        now.Add(-2 * time.Hour).Format(time.RFC3339Nano),
		CompletedAt:      now.Add(-time.Hour).Format(time.RFC3339Nano),
		ExpiresAt:        now.Add(-time.Minute).Format(time.RFC3339Nano),
	}, audit.Event{Action: "backup.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateBackupJob expired succeeded: %v", err)
	}
	auditsBefore := countBackupJobAuditsForTest(t, ctx, st, job.ID)
	if _, err := st.UpdateBackupVerification(ctx, job.ID, models.BackupVerificationResult{Status: "verified", ChecksumValid: true}, audit.Event{Action: "backup.verified", Result: "success"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("UpdateBackupVerification expired succeeded error = %v, want ErrConflict", err)
	}
	after, err := st.GetBackupJob(ctx, job.ID)
	if err != nil {
		t.Fatalf("GetBackupJob after denied expired succeeded verification: %v", err)
	}
	if after.Status != models.BackupStatusSucceeded || after.Verification != nil {
		t.Fatalf("expired succeeded backup was mutated by denied verification: %#v", after)
	}
	if got := countBackupJobAuditsForTest(t, ctx, st, job.ID); got != auditsBefore {
		t.Fatalf("denied expired succeeded verification appended audit events: before=%d after=%d", auditsBefore, got)
	}
}

func TestPostgresRestoreJobCreateRejectsTerminalTimestampRewind(t *testing.T) {
	databaseURL := os.Getenv("HEXDNS_POSTGRES_INTEGRATION_URL")
	if databaseURL == "" {
		t.Skip("HEXDNS_POSTGRES_INTEGRATION_URL is not set")
	}
	migrationsDir := os.Getenv("HEXDNS_MIGRATIONS_DIR")
	if migrationsDir == "" {
		migrationsDir = "migrations"
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	st, err := OpenPostgres(ctx, databaseURL)
	if err != nil {
		t.Fatalf("OpenPostgres: %v", err)
	}
	defer st.Close()
	if _, err := migrate.Up(ctx, st.DB(), migrationsDir); err != nil {
		t.Fatalf("apply migrations: %v", err)
	}

	restoreNumber := fmt.Sprintf("RST-PG-REWOUND-%d", time.Now().UnixNano())
	now := time.Now().UTC()
	auditsBefore := countRestoreJobAuditsForTest(t, ctx, st, restoreNumber)
	if _, err := st.CreateRestoreJob(ctx, RestoreJobCreate{
		RestoreNumber: restoreNumber,
		Status:        models.RestoreStatusSucceeded,
		DryRun:        true,
		Result:        models.RestoreResult{Status: "succeeded", Rehearsal: true},
		StartedAt:     now.Format(time.RFC3339Nano),
		CompletedAt:   now.Add(-time.Second).Format(time.RFC3339Nano),
	}, audit.Event{Action: "restore.rehearsed", Result: "success"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("CreateRestoreJob terminal timestamp rewind error = %v, want ErrConflict", err)
	}
	if _, err := st.GetRestoreJob(ctx, restoreNumber); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetRestoreJob after denied terminal timestamp rewind error = %v, want ErrNotFound", err)
	}
	if got := countRestoreJobAuditsForTest(t, ctx, st, restoreNumber); got != auditsBefore {
		t.Fatalf("denied terminal timestamp rewind appended audit events: before=%d after=%d", auditsBefore, got)
	}
}

func TestPostgresRestoreJobRejectsMismatchedResultStatusMutation(t *testing.T) {
	databaseURL := os.Getenv("HEXDNS_POSTGRES_INTEGRATION_URL")
	if databaseURL == "" {
		t.Skip("HEXDNS_POSTGRES_INTEGRATION_URL is not set")
	}
	migrationsDir := os.Getenv("HEXDNS_MIGRATIONS_DIR")
	if migrationsDir == "" {
		migrationsDir = "migrations"
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	st, err := OpenPostgres(ctx, databaseURL)
	if err != nil {
		t.Fatalf("OpenPostgres: %v", err)
	}
	defer st.Close()
	if _, err := migrate.Up(ctx, st.DB(), migrationsDir); err != nil {
		t.Fatalf("apply migrations: %v", err)
	}

	now := time.Now().UTC()
	restoreNumber := fmt.Sprintf("RST-PG-MISMATCHED-CREATE-%d", time.Now().UnixNano())
	auditsBefore := countRestoreJobAuditsForTest(t, ctx, st, restoreNumber)
	if _, err := st.CreateRestoreJob(ctx, RestoreJobCreate{
		RestoreNumber: restoreNumber,
		Status:        models.RestoreStatusSucceeded,
		DryRun:        true,
		Result:        models.RestoreResult{Status: "failed", Rehearsal: true},
		StartedAt:     now.Format(time.RFC3339Nano),
		CompletedAt:   now.Add(time.Second).Format(time.RFC3339Nano),
	}, audit.Event{Action: "restore.rehearsed", Result: "success"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("CreateRestoreJob mismatched result status error = %v, want ErrConflict", err)
	}
	if _, err := st.GetRestoreJob(ctx, restoreNumber); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetRestoreJob after denied mismatched create error = %v, want ErrNotFound", err)
	}
	if got := countRestoreJobAuditsForTest(t, ctx, st, restoreNumber); got != auditsBefore {
		t.Fatalf("denied mismatched create appended audit events: before=%d after=%d", auditsBefore, got)
	}

	running, err := st.CreateRestoreJob(ctx, RestoreJobCreate{
		RestoreNumber: fmt.Sprintf("RST-PG-MISMATCHED-UPDATE-%d", time.Now().UnixNano()),
		Status:        models.RestoreStatusRunning,
		DryRun:        true,
		Result:        models.RestoreResult{Status: "running"},
		StartedAt:     now.Format(time.RFC3339Nano),
	}, audit.Event{Action: "restore.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateRestoreJob running: %v", err)
	}
	auditsBefore = countRestoreJobAuditsForTest(t, ctx, st, running.ID)
	if _, err := st.UpdateRestoreJob(ctx, running.ID, models.RestoreStatusSucceeded, models.RestoreResult{Status: "failed", Rehearsal: true}, audit.Event{Action: "restore.updated", Result: "success"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("UpdateRestoreJob mismatched result status error = %v, want ErrConflict", err)
	}
	after, err := st.GetRestoreJob(ctx, running.ID)
	if err != nil {
		t.Fatalf("GetRestoreJob after denied mismatched update: %v", err)
	}
	if after.Status != models.RestoreStatusRunning || after.Result.Status != "running" || after.CompletedAt != "" {
		t.Fatalf("running restore job was mutated after denied mismatched update: %#v", after)
	}
	if got := countRestoreJobAuditsForTest(t, ctx, st, running.ID); got != auditsBefore {
		t.Fatalf("denied mismatched update appended audit events: before=%d after=%d", auditsBefore, got)
	}
}

func TestPostgresRestoreJobRejectsTerminalNonRehearsalProof(t *testing.T) {
	databaseURL := os.Getenv("HEXDNS_POSTGRES_INTEGRATION_URL")
	if databaseURL == "" {
		t.Skip("HEXDNS_POSTGRES_INTEGRATION_URL is not set")
	}
	migrationsDir := os.Getenv("HEXDNS_MIGRATIONS_DIR")
	if migrationsDir == "" {
		migrationsDir = "migrations"
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	st, err := OpenPostgres(ctx, databaseURL)
	if err != nil {
		t.Fatalf("OpenPostgres: %v", err)
	}
	defer st.Close()
	if _, err := migrate.Up(ctx, st.DB(), migrationsDir); err != nil {
		t.Fatalf("apply migrations: %v", err)
	}
	now := time.Now().UTC()

	for _, tc := range []struct {
		name   string
		dryRun bool
		result models.RestoreResult
	}{
		{
			name:   "non-dry-run-success",
			dryRun: false,
			result: models.RestoreResult{Status: "succeeded", Rehearsal: true},
		},
		{
			name:   "non-rehearsal-success",
			dryRun: true,
			result: models.RestoreResult{Status: "succeeded", Rehearsal: false},
		},
		{
			name:   "non-dry-run-failure",
			dryRun: false,
			result: models.RestoreResult{Status: "failed", Rehearsal: true},
		},
		{
			name:   "non-rehearsal-failure",
			dryRun: true,
			result: models.RestoreResult{Status: "failed", Rehearsal: false},
		},
	} {
		t.Run("create/"+tc.name, func(t *testing.T) {
			status := models.RestoreStatus(tc.result.Status)
			restoreNumber := fmt.Sprintf("RST-PG-TERMINAL-%s-%d", tc.name, time.Now().UnixNano())
			auditsBefore := countRestoreJobAuditsForTest(t, ctx, st, restoreNumber)
			if _, err := st.CreateRestoreJob(ctx, RestoreJobCreate{
				RestoreNumber: restoreNumber,
				Status:        status,
				DryRun:        tc.dryRun,
				Result:        tc.result,
				StartedAt:     now.Format(time.RFC3339Nano),
				CompletedAt:   now.Add(time.Second).Format(time.RFC3339Nano),
			}, audit.Event{Action: "restore.rehearsed", Result: "success"}); !errors.Is(err, ErrConflict) {
				t.Fatalf("CreateRestoreJob terminal non-rehearsal proof error = %v, want ErrConflict", err)
			}
			if _, err := st.GetRestoreJob(ctx, restoreNumber); !errors.Is(err, ErrNotFound) {
				t.Fatalf("GetRestoreJob after denied terminal proof error = %v, want ErrNotFound", err)
			}
			if got := countRestoreJobAuditsForTest(t, ctx, st, restoreNumber); got != auditsBefore {
				t.Fatalf("denied terminal proof create appended audit events: before=%d after=%d", auditsBefore, got)
			}
		})
		if !tc.dryRun {
			continue
		}

		t.Run("update/"+tc.name, func(t *testing.T) {
			status := models.RestoreStatus(tc.result.Status)
			running, err := st.CreateRestoreJob(ctx, RestoreJobCreate{
				RestoreNumber: fmt.Sprintf("RST-PG-RUNNING-%s-%d", tc.name, time.Now().UnixNano()),
				Status:        models.RestoreStatusRunning,
				DryRun:        tc.dryRun,
				Result:        models.RestoreResult{Status: "running"},
				StartedAt:     now.Format(time.RFC3339Nano),
			}, audit.Event{Action: "restore.created", Result: "success"})
			if err != nil {
				t.Fatalf("CreateRestoreJob running: %v", err)
			}
			auditsBefore := countRestoreJobAuditsForTest(t, ctx, st, running.ID)
			if _, err := st.UpdateRestoreJob(ctx, running.ID, status, tc.result, audit.Event{Action: "restore.updated", Result: "success"}); !errors.Is(err, ErrConflict) {
				t.Fatalf("UpdateRestoreJob terminal non-rehearsal proof error = %v, want ErrConflict", err)
			}
			after, err := st.GetRestoreJob(ctx, running.ID)
			if err != nil {
				t.Fatalf("GetRestoreJob after denied terminal proof update: %v", err)
			}
			if after.Status != models.RestoreStatusRunning || after.Result.Status != "running" || after.CompletedAt != "" {
				t.Fatalf("running restore job was mutated after denied terminal proof: %#v", after)
			}
			if got := countRestoreJobAuditsForTest(t, ctx, st, running.ID); got != auditsBefore {
				t.Fatalf("denied terminal proof update appended audit events: before=%d after=%d", auditsBefore, got)
			}
		})
	}
}

func TestPostgresRestoreJobCreateRejectsNonDryRunExecutionState(t *testing.T) {
	databaseURL := os.Getenv("HEXDNS_POSTGRES_INTEGRATION_URL")
	if databaseURL == "" {
		t.Skip("HEXDNS_POSTGRES_INTEGRATION_URL is not set")
	}
	migrationsDir := os.Getenv("HEXDNS_MIGRATIONS_DIR")
	if migrationsDir == "" {
		migrationsDir = "migrations"
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	st, err := OpenPostgres(ctx, databaseURL)
	if err != nil {
		t.Fatalf("OpenPostgres: %v", err)
	}
	defer st.Close()
	if _, err := migrate.Up(ctx, st.DB(), migrationsDir); err != nil {
		t.Fatalf("apply migrations: %v", err)
	}
	now := time.Now().UTC()

	for _, tc := range []struct {
		name        string
		status      models.RestoreStatus
		result      models.RestoreResult
		startedAt   string
		completedAt string
	}{
		{
			name:   "planned",
			status: models.RestoreStatusPlanned,
			result: models.RestoreResult{Status: "planned"},
		},
		{
			name:   "running",
			status: models.RestoreStatusRunning,
			result: models.RestoreResult{Status: "running"},
		},
		{
			name:        "cancelled",
			status:      models.RestoreStatusCancelled,
			result:      models.RestoreResult{Status: "cancelled"},
			startedAt:   now.Format(time.RFC3339Nano),
			completedAt: now.Add(time.Second).Format(time.RFC3339Nano),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			restoreNumber := fmt.Sprintf("RST-PG-NON-DRY-RUN-%s-%d", tc.name, time.Now().UnixNano())
			auditsBefore := countRestoreJobAuditsForTest(t, ctx, st, restoreNumber)
			if _, err := st.CreateRestoreJob(ctx, RestoreJobCreate{
				RestoreNumber: restoreNumber,
				Status:        tc.status,
				DryRun:        false,
				Result:        tc.result,
				StartedAt:     tc.startedAt,
				CompletedAt:   tc.completedAt,
			}, audit.Event{Action: "restore.created", Result: "success"}); !errors.Is(err, ErrConflict) {
				t.Fatalf("CreateRestoreJob non-dry-run %s error = %v, want ErrConflict", tc.status, err)
			}
			if _, err := st.GetRestoreJob(ctx, restoreNumber); !errors.Is(err, ErrNotFound) {
				t.Fatalf("GetRestoreJob after denied non-dry-run create error = %v, want ErrNotFound", err)
			}
			if got := countRestoreJobAuditsForTest(t, ctx, st, restoreNumber); got != auditsBefore {
				t.Fatalf("denied non-dry-run create appended audit events: before=%d after=%d", auditsBefore, got)
			}
		})
	}
}

func TestPostgresRestoreJobCreateRejectsRunningWithoutStartedAt(t *testing.T) {
	databaseURL := os.Getenv("HEXDNS_POSTGRES_INTEGRATION_URL")
	if databaseURL == "" {
		t.Skip("HEXDNS_POSTGRES_INTEGRATION_URL is not set")
	}
	migrationsDir := os.Getenv("HEXDNS_MIGRATIONS_DIR")
	if migrationsDir == "" {
		migrationsDir = "migrations"
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	st, err := OpenPostgres(ctx, databaseURL)
	if err != nil {
		t.Fatalf("OpenPostgres: %v", err)
	}
	defer st.Close()
	if _, err := migrate.Up(ctx, st.DB(), migrationsDir); err != nil {
		t.Fatalf("apply migrations: %v", err)
	}

	restoreNumber := fmt.Sprintf("RST-PG-RUNNING-MISSING-STARTED-AT-%d", time.Now().UnixNano())
	auditsBefore := countRestoreJobAuditsForTest(t, ctx, st, restoreNumber)
	if _, err := st.CreateRestoreJob(ctx, RestoreJobCreate{
		RestoreNumber: restoreNumber,
		Status:        models.RestoreStatusRunning,
		DryRun:        true,
		Result:        models.RestoreResult{Status: "running"},
	}, audit.Event{Action: "restore.created", Result: "success"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("CreateRestoreJob running without startedAt error = %v, want ErrConflict", err)
	}
	if _, err := st.GetRestoreJob(ctx, restoreNumber); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetRestoreJob after denied running without startedAt error = %v, want ErrNotFound", err)
	}
	if got := countRestoreJobAuditsForTest(t, ctx, st, restoreNumber); got != auditsBefore {
		t.Fatalf("denied running without startedAt create appended audit events: before=%d after=%d", auditsBefore, got)
	}
}

func TestPostgresRestoreJobUpdateRejectsRetainedNonDryRunJob(t *testing.T) {
	databaseURL := os.Getenv("HEXDNS_POSTGRES_INTEGRATION_URL")
	if databaseURL == "" {
		t.Skip("HEXDNS_POSTGRES_INTEGRATION_URL is not set")
	}
	migrationsDir := os.Getenv("HEXDNS_MIGRATIONS_DIR")
	if migrationsDir == "" {
		migrationsDir = "migrations"
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	st, err := OpenPostgres(ctx, databaseURL)
	if err != nil {
		t.Fatalf("OpenPostgres: %v", err)
	}
	defer st.Close()
	if _, err := migrate.Up(ctx, st.DB(), migrationsDir); err != nil {
		t.Fatalf("apply migrations: %v", err)
	}

	restoreNumber := fmt.Sprintf("RST-PG-LEGACY-NON-DRY-RUN-%d", time.Now().UnixNano())
	if _, err := st.DB().ExecContext(ctx, `
		INSERT INTO restore_jobs (restore_number, status, dry_run, result)
		VALUES ($1, 'planned', false, '{"status":"planned"}'::jsonb)`, restoreNumber); err != nil {
		t.Fatalf("insert legacy non-dry-run restore job: %v", err)
	}
	auditsBefore := countRestoreJobAuditsForTest(t, ctx, st, restoreNumber)
	if _, err := st.UpdateRestoreJob(ctx, restoreNumber, models.RestoreStatusCancelled, models.RestoreResult{Status: "cancelled"}, audit.Event{Action: "restore.cancelled", Result: "success"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("UpdateRestoreJob retained non-dry-run error = %v, want ErrConflict", err)
	}
	after, err := st.GetRestoreJob(ctx, restoreNumber)
	if err != nil {
		t.Fatalf("GetRestoreJob after denied retained non-dry-run update: %v", err)
	}
	if after.Status != models.RestoreStatusPlanned || after.Result.Status != "planned" || after.CompletedAt != "" {
		t.Fatalf("retained non-dry-run restore job was mutated after denied update: %#v", after)
	}
	if got := countRestoreJobAuditsForTest(t, ctx, st, restoreNumber); got != auditsBefore {
		t.Fatalf("denied retained non-dry-run update appended audit events: before=%d after=%d", auditsBefore, got)
	}
}

func TestPostgresRestoreJobUpdateAssignsRunningStartedAt(t *testing.T) {
	databaseURL := os.Getenv("HEXDNS_POSTGRES_INTEGRATION_URL")
	if databaseURL == "" {
		t.Skip("HEXDNS_POSTGRES_INTEGRATION_URL is not set")
	}
	migrationsDir := os.Getenv("HEXDNS_MIGRATIONS_DIR")
	if migrationsDir == "" {
		migrationsDir = "migrations"
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	st, err := OpenPostgres(ctx, databaseURL)
	if err != nil {
		t.Fatalf("OpenPostgres: %v", err)
	}
	defer st.Close()
	if _, err := migrate.Up(ctx, st.DB(), migrationsDir); err != nil {
		t.Fatalf("apply migrations: %v", err)
	}

	planned, err := st.CreateRestoreJob(ctx, RestoreJobCreate{
		RestoreNumber: fmt.Sprintf("RST-PG-PLANNED-TO-RUNNING-STARTED-AT-%d", time.Now().UnixNano()),
		Status:        models.RestoreStatusPlanned,
		DryRun:        true,
		Result:        models.RestoreResult{Status: "planned"},
	}, audit.Event{Action: "restore.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateRestoreJob planned: %v", err)
	}
	updated, err := st.UpdateRestoreJob(ctx, planned.ID, models.RestoreStatusRunning, models.RestoreResult{Status: "running"}, audit.Event{Action: "restore.running", Result: "success"})
	if err != nil {
		t.Fatalf("UpdateRestoreJob planned->running: %v", err)
	}
	if updated.Status != models.RestoreStatusRunning || updated.Result.Status != "running" {
		t.Fatalf("updated restore job status/result mismatch: %#v", updated)
	}
	if updated.StartedAt == "" || updated.CompletedAt != "" || updated.Result.CompletedAt != "" {
		t.Fatalf("planned->running update did not assign only startedAt: %#v", updated)
	}
	if _, ok := parseRestoreJobLifecycleTimestamp(updated.StartedAt); !ok {
		t.Fatalf("planned->running update assigned malformed startedAt: %q", updated.StartedAt)
	}
	after, err := st.GetRestoreJob(ctx, planned.ID)
	if err != nil {
		t.Fatalf("GetRestoreJob after planned->running: %v", err)
	}
	if after.StartedAt != updated.StartedAt || after.CompletedAt != "" || after.Result.CompletedAt != "" {
		t.Fatalf("retained planned->running lifecycle timestamps mismatch: %#v", after)
	}
}

func TestPostgresRestoreJobUpdateScrubsNonTerminalCompletedAt(t *testing.T) {
	databaseURL := os.Getenv("HEXDNS_POSTGRES_INTEGRATION_URL")
	if databaseURL == "" {
		t.Skip("HEXDNS_POSTGRES_INTEGRATION_URL is not set")
	}
	migrationsDir := os.Getenv("HEXDNS_MIGRATIONS_DIR")
	if migrationsDir == "" {
		migrationsDir = "migrations"
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	st, err := OpenPostgres(ctx, databaseURL)
	if err != nil {
		t.Fatalf("OpenPostgres: %v", err)
	}
	defer st.Close()
	if _, err := migrate.Up(ctx, st.DB(), migrationsDir); err != nil {
		t.Fatalf("apply migrations: %v", err)
	}

	restoreNumber := fmt.Sprintf("RST-PG-LEGACY-NONTERMINAL-COMPLETED-AT-%d", time.Now().UnixNano())
	staleCompletedAt := time.Now().UTC().Add(-time.Hour).Format(time.RFC3339Nano)
	if _, err := st.DB().ExecContext(ctx, `
		INSERT INTO restore_jobs (restore_number, status, dry_run, result, completed_at)
		VALUES ($1, 'planned', true, $2::jsonb, $3::timestamptz)`, restoreNumber, fmt.Sprintf(`{"status":"planned","completedAt":%q}`, staleCompletedAt), staleCompletedAt); err != nil {
		t.Fatalf("insert legacy non-terminal completedAt restore job: %v", err)
	}
	updated, err := st.UpdateRestoreJob(ctx, restoreNumber, models.RestoreStatusRunning, models.RestoreResult{Status: "running", CompletedAt: staleCompletedAt}, audit.Event{Action: "restore.running", Result: "success"})
	if err != nil {
		t.Fatalf("UpdateRestoreJob retained non-terminal completedAt: %v", err)
	}
	if updated.Status != models.RestoreStatusRunning || updated.Result.Status != "running" {
		t.Fatalf("updated restore job status/result mismatch: %#v", updated)
	}
	if updated.CompletedAt != "" || updated.Result.CompletedAt != "" {
		t.Fatalf("non-terminal restore update preserved completedAt: job=%q result=%q", updated.CompletedAt, updated.Result.CompletedAt)
	}
	after, err := st.GetRestoreJob(ctx, restoreNumber)
	if err != nil {
		t.Fatalf("GetRestoreJob after non-terminal completedAt scrub: %v", err)
	}
	if after.CompletedAt != "" || after.Result.CompletedAt != "" {
		t.Fatalf("retained non-terminal restore job kept completedAt after update: %#v", after)
	}
}

func TestPostgresRestoreJobUpdateRejectsTerminalTimestampRewind(t *testing.T) {
	databaseURL := os.Getenv("HEXDNS_POSTGRES_INTEGRATION_URL")
	if databaseURL == "" {
		t.Skip("HEXDNS_POSTGRES_INTEGRATION_URL is not set")
	}
	migrationsDir := os.Getenv("HEXDNS_MIGRATIONS_DIR")
	if migrationsDir == "" {
		migrationsDir = "migrations"
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	st, err := OpenPostgres(ctx, databaseURL)
	if err != nil {
		t.Fatalf("OpenPostgres: %v", err)
	}
	defer st.Close()
	if _, err := migrate.Up(ctx, st.DB(), migrationsDir); err != nil {
		t.Fatalf("apply migrations: %v", err)
	}

	restoreNumber := fmt.Sprintf("RST-PG-LEGACY-FUTURE-STARTED-AT-%d", time.Now().UnixNano())
	futureStartedAt := time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano)
	if _, err := st.DB().ExecContext(ctx, `
		INSERT INTO restore_jobs (restore_number, status, dry_run, result, started_at)
		VALUES ($1, 'running', true, '{"status":"running"}'::jsonb, $2::timestamptz)`, restoreNumber, futureStartedAt); err != nil {
		t.Fatalf("insert legacy future-started restore job: %v", err)
	}
	auditsBefore := countRestoreJobAuditsForTest(t, ctx, st, restoreNumber)
	if _, err := st.UpdateRestoreJob(ctx, restoreNumber, models.RestoreStatusSucceeded, models.RestoreResult{Status: "succeeded", Rehearsal: true}, audit.Event{Action: "restore.updated", Result: "success"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("UpdateRestoreJob terminal timestamp rewind error = %v, want ErrConflict", err)
	}
	after, err := st.GetRestoreJob(ctx, restoreNumber)
	if err != nil {
		t.Fatalf("GetRestoreJob after denied terminal timestamp rewind: %v", err)
	}
	if after.Status != models.RestoreStatusRunning || after.Result.Status != "running" || after.CompletedAt != "" {
		t.Fatalf("running restore job was mutated after denied terminal timestamp rewind: %#v", after)
	}
	if got := countRestoreJobAuditsForTest(t, ctx, st, restoreNumber); got != auditsBefore {
		t.Fatalf("denied terminal timestamp rewind appended audit events: before=%d after=%d", auditsBefore, got)
	}
}

func TestPostgresRestoreJobCanonicalizesResultCompletedAt(t *testing.T) {
	databaseURL := os.Getenv("HEXDNS_POSTGRES_INTEGRATION_URL")
	if databaseURL == "" {
		t.Skip("HEXDNS_POSTGRES_INTEGRATION_URL is not set")
	}
	migrationsDir := os.Getenv("HEXDNS_MIGRATIONS_DIR")
	if migrationsDir == "" {
		migrationsDir = "migrations"
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	st, err := OpenPostgres(ctx, databaseURL)
	if err != nil {
		t.Fatalf("OpenPostgres: %v", err)
	}
	defer st.Close()
	if _, err := migrate.Up(ctx, st.DB(), migrationsDir); err != nil {
		t.Fatalf("apply migrations: %v", err)
	}

	now := time.Now().UTC().Truncate(time.Microsecond)
	staleCompletedAt := now.Add(-24 * time.Hour).Format(time.RFC3339Nano)
	created, err := st.CreateRestoreJob(ctx, RestoreJobCreate{
		RestoreNumber: fmt.Sprintf("RST-PG-CANONICAL-CREATE-%d", time.Now().UnixNano()),
		Status:        models.RestoreStatusSucceeded,
		DryRun:        true,
		Result: func() models.RestoreResult {
			result := validRestoreSucceededResultForTest()
			result.CompletedAt = staleCompletedAt
			return result
		}(),
		StartedAt:   now.Format(time.RFC3339Nano),
		CompletedAt: now.Add(time.Second).Format(time.RFC3339Nano),
	}, audit.Event{Action: "restore.rehearsed", Result: "success"})
	if err != nil {
		t.Fatalf("CreateRestoreJob terminal with stale result completedAt: %v", err)
	}
	if created.Result.CompletedAt != created.CompletedAt || created.Result.CompletedAt == staleCompletedAt {
		t.Fatalf("created restore result completedAt not canonicalized to job completedAt: job=%q result=%q stale=%q", created.CompletedAt, created.Result.CompletedAt, staleCompletedAt)
	}

	running, err := st.CreateRestoreJob(ctx, RestoreJobCreate{
		RestoreNumber: fmt.Sprintf("RST-PG-CANONICAL-UPDATE-%d", time.Now().UnixNano()),
		Status:        models.RestoreStatusRunning,
		DryRun:        true,
		Result:        models.RestoreResult{Status: "running"},
		StartedAt:     now.Format(time.RFC3339Nano),
	}, audit.Event{Action: "restore.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateRestoreJob running: %v", err)
	}
	updateResult := validRestoreSucceededResultForTest()
	updateResult.CompletedAt = staleCompletedAt
	updated, err := st.UpdateRestoreJob(ctx, running.ID, models.RestoreStatusSucceeded, updateResult, audit.Event{Action: "restore.updated", Result: "success"})
	if err != nil {
		t.Fatalf("UpdateRestoreJob terminal with stale result completedAt: %v", err)
	}
	if updated.CompletedAt == "" {
		t.Fatalf("terminal restore update missing job completedAt: %#v", updated)
	}
	if updated.Result.CompletedAt != updated.CompletedAt || updated.Result.CompletedAt == staleCompletedAt {
		t.Fatalf("updated restore result completedAt not canonicalized to job completedAt: job=%q result=%q stale=%q", updated.CompletedAt, updated.Result.CompletedAt, staleCompletedAt)
	}
}

func TestPostgresRestoreJobUpdateRejectsBackwardAndUnknownStatusMutation(t *testing.T) {
	databaseURL := os.Getenv("HEXDNS_POSTGRES_INTEGRATION_URL")
	if databaseURL == "" {
		t.Skip("HEXDNS_POSTGRES_INTEGRATION_URL is not set")
	}
	migrationsDir := os.Getenv("HEXDNS_MIGRATIONS_DIR")
	if migrationsDir == "" {
		migrationsDir = "migrations"
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	st, err := OpenPostgres(ctx, databaseURL)
	if err != nil {
		t.Fatalf("OpenPostgres: %v", err)
	}
	defer st.Close()
	if _, err := migrate.Up(ctx, st.DB(), migrationsDir); err != nil {
		t.Fatalf("apply migrations: %v", err)
	}

	running, err := st.CreateRestoreJob(ctx, RestoreJobCreate{
		RestoreNumber: fmt.Sprintf("RST-PG-RUNNING-%d", time.Now().UnixNano()),
		Status:        models.RestoreStatusRunning,
		DryRun:        true,
		Result:        models.RestoreResult{Status: "running"},
		StartedAt:     time.Now().UTC().Format(time.RFC3339Nano),
	}, audit.Event{Action: "restore.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateRestoreJob running: %v", err)
	}
	auditsBefore := countRestoreJobAuditsForTest(t, ctx, st, running.ID)

	if _, err := st.UpdateRestoreJob(ctx, running.ID, models.RestoreStatusPlanned, models.RestoreResult{Status: "planned"}, audit.Event{Action: "restore.rewound", Result: "success"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("UpdateRestoreJob running->planned error = %v, want ErrConflict", err)
	}
	after, err := st.GetRestoreJob(ctx, running.ID)
	if err != nil {
		t.Fatalf("GetRestoreJob after denied rewind: %v", err)
	}
	if after.Status != models.RestoreStatusRunning || after.Result.Status != "running" || after.CompletedAt != "" {
		t.Fatalf("running restore job was mutated after denied rewind: %#v", after)
	}
	if got := countRestoreJobAuditsForTest(t, ctx, st, running.ID); got != auditsBefore {
		t.Fatalf("denied rewind appended audit events: before=%d after=%d", auditsBefore, got)
	}

	if _, err := st.UpdateRestoreJob(ctx, running.ID, models.RestoreStatus("operator_override"), models.RestoreResult{Status: "operator_override"}, audit.Event{Action: "restore.unknown", Result: "success"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("UpdateRestoreJob unknown target status error = %v, want ErrConflict", err)
	}
	afterUnknown, err := st.GetRestoreJob(ctx, running.ID)
	if err != nil {
		t.Fatalf("GetRestoreJob after denied unknown status: %v", err)
	}
	if afterUnknown.Status != models.RestoreStatusRunning || afterUnknown.Result.Status != "running" || afterUnknown.CompletedAt != "" {
		t.Fatalf("running restore job was mutated after denied unknown status: %#v", afterUnknown)
	}
	if got := countRestoreJobAuditsForTest(t, ctx, st, running.ID); got != auditsBefore {
		t.Fatalf("denied unknown status appended audit events: before=%d after=%d", auditsBefore, got)
	}
}

func countRestoreJobAuditsForTest(t *testing.T, ctx context.Context, st *PostgresStore, restoreJobID string) int {
	t.Helper()
	var count int
	if err := st.DB().QueryRowContext(ctx, `
		SELECT count(*)
		FROM audit_events
		WHERE object_id = $1`, restoreJobID).Scan(&count); err != nil {
		t.Fatalf("count restore job audits: %v", err)
	}
	return count
}

func countBackupJobAuditsForTest(t *testing.T, ctx context.Context, st *PostgresStore, backupJobID string) int {
	t.Helper()
	var count int
	if err := st.DB().QueryRowContext(ctx, `
		SELECT count(*)
		FROM audit_events
		WHERE object_id = $1`, backupJobID).Scan(&count); err != nil {
		t.Fatalf("count backup job audits: %v", err)
	}
	return count
}
