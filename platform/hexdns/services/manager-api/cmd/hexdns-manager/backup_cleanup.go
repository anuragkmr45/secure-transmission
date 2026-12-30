package main

import (
	"context"
	"log/slog"
	"strings"
	"time"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/models"
)

type backupCleaner interface {
	ExpireBackupJobs(context.Context, time.Time, audit.Event) ([]models.BackupJob, error)
}

func runBackupCleanup(ctx context.Context, cleaner backupCleaner, interval time.Duration, backupDir string, logger *slog.Logger) {
	if cleaner == nil || interval <= 0 || strings.TrimSpace(backupDir) == "" {
		return
	}
	if logger == nil {
		logger = slog.Default()
	}

	cleanup := func() {
		expired, err := cleaner.ExpireBackupJobs(ctx, time.Now().UTC(), backupCleanupAuditEvent())
		if err != nil {
			logger.Error("backup cleanup failed", "error", err)
			return
		}
		for _, job := range expired {
			removeManagedArtifactFile(logger, backupDir, job.StoragePath, "backup cleanup")
			removeManagedArtifactFile(logger, backupDir, job.ManifestPath, "backup cleanup")
		}
		if len(expired) > 0 {
			logger.Info("backup cleanup completed", "expired", len(expired))
		}
	}

	cleanup()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			cleanup()
		}
	}
}

func backupCleanupAuditEvent() audit.Event {
	return audit.Event{
		EventType:        "backup",
		ActorID:          "backup-cleanup",
		ActorType:        "system",
		ActorDisplayName: "Backup cleanup worker",
		Action:           "backup.expired",
		ObjectType:       "backup",
		Result:           "success",
	}
}
