package main

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestCertificateRenewalRunnerRenewsWhenDue(t *testing.T) {
	var checks atomic.Int32
	var renewals atomic.Int32
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runner := certificateRenewalRunner{
		interval: 10 * time.Millisecond,
		due: func() (bool, error) {
			checks.Add(1)
			return true, nil
		},
		renew: func(context.Context) error {
			if renewals.Add(1) == 1 {
				cancel()
			}
			return nil
		},
	}
	runner.run(ctx)
	if checks.Load() != 1 || renewals.Load() != 1 {
		t.Fatalf("checks=%d renewals=%d, want one immediate renewal", checks.Load(), renewals.Load())
	}
}

func TestCertificateRenewalRunnerRetainsIdentityAndRetriesAfterFailure(t *testing.T) {
	var renewals atomic.Int32
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runner := certificateRenewalRunner{
		interval: 10 * time.Millisecond,
		due:      func() (bool, error) { return true, nil },
		renew: func(context.Context) error {
			if renewals.Add(1) == 2 {
				cancel()
			}
			return errors.New("Manager unavailable")
		},
	}
	runner.run(ctx)
	if got := renewals.Load(); got != 2 {
		t.Fatalf("renewals=%d, want immediate attempt plus one retry", got)
	}
}

func TestCertificateRenewalRunnerStopsBeforeRetryWhenCanceled(t *testing.T) {
	var renewals atomic.Int32
	ctx, cancel := context.WithCancel(context.Background())
	runner := certificateRenewalRunner{
		interval: time.Hour,
		due:      func() (bool, error) { return true, nil },
		renew: func(context.Context) error {
			renewals.Add(1)
			return nil
		},
	}
	cancel()
	runner.run(ctx)
	if renewals.Load() != 0 {
		t.Fatalf("renewals=%d, want no renewal after cancellation", renewals.Load())
	}
}
