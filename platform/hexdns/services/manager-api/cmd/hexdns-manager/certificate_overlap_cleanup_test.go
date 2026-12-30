package main

import (
	"context"
	"io"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"
)

type overlapCleanupStub struct {
	calls atomic.Int64
}

func (s *overlapCleanupStub) PurgeExpiredNodeCertificateOverlaps(context.Context) (int64, error) {
	s.calls.Add(1)
	return 1, nil
}

func TestRunNodeCertificateOverlapCleanupRunsImmediatelyAndOnInterval(t *testing.T) {
	stub := &overlapCleanupStub{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	done := make(chan struct{})
	go func() {
		runNodeCertificateOverlapCleanup(ctx, stub, 5*time.Millisecond, logger)
		close(done)
	}()

	deadline := time.Now().Add(time.Second)
	for stub.calls.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := stub.calls.Load(); got < 2 {
		t.Fatalf("cleanup calls=%d, want immediate call plus interval call", got)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("cleanup worker did not stop after cancellation")
	}
}

func TestRunNodeCertificateOverlapCleanupSkipsInvalidInputs(t *testing.T) {
	stub := &overlapCleanupStub{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	runNodeCertificateOverlapCleanup(ctx, nil, time.Second, logger)
	runNodeCertificateOverlapCleanup(ctx, stub, 0, logger)
	if got := stub.calls.Load(); got != 0 {
		t.Fatalf("cleanup calls=%d, want zero for invalid inputs", got)
	}
}
