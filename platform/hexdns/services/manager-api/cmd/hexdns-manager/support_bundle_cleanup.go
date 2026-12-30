package main

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"hexdns.local/manager-api/internal/models"
)

type supportBundleCleaner interface {
	ListSupportBundles(context.Context) ([]models.SupportBundle, error)
	PurgeExpiredSupportBundles(context.Context, time.Time) (int64, error)
}

func runSupportBundleCleanup(ctx context.Context, cleaner supportBundleCleaner, interval time.Duration, supportBundleDir string, logger *slog.Logger) {
	if cleaner == nil || interval <= 0 || strings.TrimSpace(supportBundleDir) == "" {
		return
	}
	if logger == nil {
		logger = slog.Default()
	}

	cleanup := func() {
		now := time.Now().UTC()
		bundles, err := cleaner.ListSupportBundles(ctx)
		if err != nil {
			logger.Error("support bundle cleanup list failed", "error", err)
			return
		}
		purged, err := cleaner.PurgeExpiredSupportBundles(ctx, now)
		if err != nil {
			logger.Error("support bundle cleanup failed", "error", err)
			return
		}
		for _, bundle := range bundles {
			if !isSupportBundleExpired(bundle, now) {
				continue
			}
			removeSupportBundleFile(logger, supportBundleDir, bundle.StoragePath)
			removeSupportBundleFile(logger, supportBundleDir, bundle.ManifestPath)
		}
		if purged > 0 {
			logger.Info("support bundle cleanup completed", "purged", purged)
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

func isSupportBundleExpired(bundle models.SupportBundle, now time.Time) bool {
	if bundle.ExpiresAt == "" {
		return false
	}
	expiresAt, err := time.Parse(time.RFC3339Nano, bundle.ExpiresAt)
	if err != nil {
		expiresAt, err = time.Parse(time.RFC3339, bundle.ExpiresAt)
	}
	if err != nil {
		return false
	}
	return !expiresAt.After(now)
}

func removeSupportBundleFile(logger *slog.Logger, supportBundleDir string, path string) {
	removeManagedArtifactFile(logger, supportBundleDir, path, "support bundle cleanup")
}

func removeManagedArtifactFile(logger *slog.Logger, baseDir string, path string, label string) {
	if path == "" {
		return
	}
	baseAbs, err := filepath.Abs(baseDir)
	if err != nil {
		logger.Warn(label+" base path rejected", "path", baseDir, "error", err)
		return
	}
	targetAbs, err := filepath.Abs(path)
	if err != nil {
		logger.Warn(label+" file path rejected", "path", path, "error", err)
		return
	}
	rel, err := filepath.Rel(baseAbs, targetAbs)
	if err != nil || rel == "." || rel == ".." || filepath.IsAbs(rel) || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		logger.Warn(label+" skipped file outside managed directory", "path", path)
		return
	}
	info, err := os.Lstat(targetAbs)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err != nil {
		logger.Warn(label+" file stat failed", "path", path, "error", err)
		return
	}
	if info.IsDir() {
		logger.Warn(label+" skipped directory path", "path", path)
		return
	}
	if !info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0 {
		logger.Warn(label+" skipped non-regular file path", "path", path)
		return
	}
	if err := os.Remove(targetAbs); err != nil && !errors.Is(err, os.ErrNotExist) {
		logger.Warn(label+" file removal failed", "path", path, "error", err)
	}
}
