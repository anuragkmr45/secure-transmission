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

	"hexdns.local/manager-api/internal/models"
)

type supportCleanupStub struct {
	callCount   atomic.Int64
	purgeCalled atomic.Int64
	listError   error
	purgeError  error
	bundles     []models.SupportBundle
	purgeCount  int64
	cutoff      atomic.Int64
}

func (s *supportCleanupStub) ListSupportBundles(context.Context) ([]models.SupportBundle, error) {
	s.callCount.Add(1)
	if s.listError != nil {
		return nil, s.listError
	}
	return append([]models.SupportBundle(nil), s.bundles...), nil
}

func (s *supportCleanupStub) PurgeExpiredSupportBundles(_ context.Context, cutoff time.Time) (int64, error) {
	s.purgeCalled.Add(1)
	s.cutoff.Store(cutoff.UnixNano())
	if s.purgeError != nil {
		return 0, s.purgeError
	}
	return s.purgeCount, nil
}

func TestRunSupportBundleCleanupRunsImmediatelyAndOnInterval(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stub := &supportCleanupStub{
		bundles: []models.SupportBundle{
			{
				ID:             "bundle-expired-1",
				StoragePath:    "expired-bundle.tar.gz",
				ManifestPath:   "expired-manifest.json",
				ExpiresAt:      time.Now().UTC().Add(-time.Minute).Format(time.RFC3339Nano),
				ChecksumSHA256: "abcdef",
			},
		},
		purgeCount: 1,
	}
	workDir := t.TempDir()
	expiredArchive := filepath.Join(workDir, "expired-bundle.tar.gz")
	expiredManifest := filepath.Join(workDir, "expired-manifest.json")
	if err := os.WriteFile(expiredArchive, []byte("archive"), 0o600); err != nil {
		t.Fatalf("write expired archive: %v", err)
	}
	if err := os.WriteFile(expiredManifest, []byte("manifest"), 0o600); err != nil {
		t.Fatalf("write expired manifest: %v", err)
	}
	stub.bundles[0].StoragePath = expiredArchive
	stub.bundles[0].ManifestPath = expiredManifest

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	done := make(chan struct{})
	go func() {
		runSupportBundleCleanup(ctx, stub, 5*time.Millisecond, workDir, logger)
		close(done)
	}()

	deadline := time.Now().Add(time.Second)
	for (stub.purgeCalled.Load() < 2 || stub.callCount.Load() < 2) && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := stub.purgeCalled.Load(); got < 2 {
		t.Fatalf("cleanup calls=%d, want immediate call plus interval call", got)
	}
	if stub.cutoff.Load() == 0 {
		t.Fatal("cleanup did not pass a deterministic cutoff to the store purge")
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
		t.Fatal("support bundle cleanup worker did not stop after cancellation")
	}
}

func TestRunSupportBundleCleanupSkipsInvalidInputs(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	stub := &supportCleanupStub{
		bundles: []models.SupportBundle{
			{ID: "kept", ExpiresAt: time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano)},
		},
	}
	runSupportBundleCleanup(ctx, nil, time.Second, t.TempDir(), logger)
	runSupportBundleCleanup(ctx, stub, 0, t.TempDir(), logger)
	runSupportBundleCleanup(ctx, stub, time.Second, "", logger)
	if got := stub.purgeCalled.Load(); got != 0 || stub.callCount.Load() != 0 {
		t.Fatalf("invalid inputs triggered cleanup calls=%d/%d, want zero", stub.purgeCalled.Load(), stub.callCount.Load())
	}
}

func TestRunSupportBundleCleanupSkipsFilesOutsideSupportBundleDir(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	workDir := t.TempDir()
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "do-not-remove.tar.gz")
	if err := os.WriteFile(outsideFile, []byte("archive"), 0o600); err != nil {
		t.Fatalf("write outside archive: %v", err)
	}
	stub := &supportCleanupStub{
		bundles: []models.SupportBundle{{
			ID:             "outside",
			StoragePath:    outsideFile,
			ManifestPath:   filepath.Join(workDir, "missing-manifest.json"),
			ExpiresAt:      time.Now().UTC().Add(-time.Minute).Format(time.RFC3339Nano),
			ChecksumSHA256: "abcdef",
		}},
		purgeCount: 1,
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	done := make(chan struct{})
	go func() {
		runSupportBundleCleanup(ctx, stub, time.Hour, workDir, logger)
		close(done)
	}()
	deadline := time.Now().Add(time.Second)
	for stub.purgeCalled.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("support bundle cleanup worker did not stop after cancellation")
	}
	if _, err := os.Stat(outsideFile); err != nil {
		t.Fatalf("outside archive should not have been removed: %v", err)
	}
}
