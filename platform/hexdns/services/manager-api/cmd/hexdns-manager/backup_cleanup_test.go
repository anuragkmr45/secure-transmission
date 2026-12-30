package main

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/models"
)

type backupCleanupStub struct {
	callCount atomic.Int64
	err       error
	jobs      []models.BackupJob
	cutoff    atomic.Int64
	action    atomic.Value
}

func (s *backupCleanupStub) ExpireBackupJobs(_ context.Context, cutoff time.Time, event audit.Event) ([]models.BackupJob, error) {
	s.callCount.Add(1)
	s.cutoff.Store(cutoff.UnixNano())
	s.action.Store(event.Action)
	if s.err != nil {
		return nil, s.err
	}
	return append([]models.BackupJob(nil), s.jobs...), nil
}

func TestRunBackupCleanupRunsImmediatelyAndOnInterval(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	workDir := t.TempDir()
	expiredArchive := filepath.Join(workDir, "expired-backup.tar.gz")
	expiredManifest := filepath.Join(workDir, "expired-manifest.json")
	if err := os.WriteFile(expiredArchive, []byte("archive"), 0o600); err != nil {
		t.Fatalf("write expired archive: %v", err)
	}
	if err := os.WriteFile(expiredManifest, []byte("manifest"), 0o600); err != nil {
		t.Fatalf("write expired manifest: %v", err)
	}
	stub := &backupCleanupStub{
		jobs: []models.BackupJob{{
			ID:             "backup-expired-1",
			BackupNumber:   "BKP-EXPIRED-1",
			Status:         models.BackupStatusExpired,
			StoragePath:    expiredArchive,
			ManifestPath:   expiredManifest,
			ChecksumSHA256: "abcdef",
		}},
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	done := make(chan struct{})
	go func() {
		runBackupCleanup(ctx, stub, 5*time.Millisecond, workDir, logger)
		close(done)
	}()

	deadline := time.Now().Add(time.Second)
	for stub.callCount.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := stub.callCount.Load(); got < 2 {
		t.Fatalf("cleanup calls=%d, want immediate call plus interval call", got)
	}
	if stub.cutoff.Load() == 0 {
		t.Fatal("cleanup did not pass a deterministic cutoff to the store expiry")
	}
	if got := stub.action.Load(); got != "backup.expired" {
		t.Fatalf("cleanup audit action=%v, want backup.expired", got)
	}
	if _, err := os.Stat(expiredArchive); err == nil {
		t.Fatalf("expired archive was not removed: %s", expiredArchive)
	}
	if _, err := os.Stat(expiredManifest); err == nil {
		t.Fatalf("expired manifest was not removed: %s", expiredManifest)
	}

	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("backup cleanup worker did not stop after cancellation")
	}
}

func TestRunBackupCleanupSkipsInvalidInputs(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	stub := &backupCleanupStub{
		jobs: []models.BackupJob{{ID: "kept", Status: models.BackupStatusExpired}},
	}
	runBackupCleanup(ctx, nil, time.Second, t.TempDir(), logger)
	runBackupCleanup(ctx, stub, 0, t.TempDir(), logger)
	runBackupCleanup(ctx, stub, time.Second, "", logger)
	if got := stub.callCount.Load(); got != 0 {
		t.Fatalf("invalid inputs triggered cleanup calls=%d, want zero", got)
	}
}

func TestRunBackupCleanupSkipsFilesOutsideBackupDir(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	workDir := t.TempDir()
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "do-not-remove.tar.gz")
	if err := os.WriteFile(outsideFile, []byte("archive"), 0o600); err != nil {
		t.Fatalf("write outside archive: %v", err)
	}
	stub := &backupCleanupStub{
		jobs: []models.BackupJob{{
			ID:             "outside",
			BackupNumber:   "BKP-OUTSIDE",
			Status:         models.BackupStatusExpired,
			StoragePath:    outsideFile,
			ManifestPath:   filepath.Join(workDir, "missing-manifest.json"),
			ChecksumSHA256: "abcdef",
		}},
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	done := make(chan struct{})
	go func() {
		runBackupCleanup(ctx, stub, time.Hour, workDir, logger)
		close(done)
	}()
	deadline := time.Now().Add(time.Second)
	for stub.callCount.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("backup cleanup worker did not stop after cancellation")
	}
	if _, err := os.Stat(outsideFile); err != nil {
		t.Fatalf("outside archive should not have been removed: %v", err)
	}
}
