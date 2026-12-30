package main

import (
	"context"
	"log/slog"
	"time"
)

type nodeCertificateOverlapCleaner interface {
	PurgeExpiredNodeCertificateOverlaps(context.Context) (int64, error)
}

func runNodeCertificateOverlapCleanup(ctx context.Context, cleaner nodeCertificateOverlapCleaner, interval time.Duration, logger *slog.Logger) {
	if cleaner == nil || interval <= 0 {
		return
	}

	cleanup := func() {
		purged, err := cleaner.PurgeExpiredNodeCertificateOverlaps(ctx)
		if err != nil {
			logger.Error("node certificate overlap cleanup failed", "error", err)
			return
		}
		if purged > 0 {
			logger.Info("node certificate overlap cleanup completed", "purged", purged)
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
