package reconcile

import (
	"context"
	"errors"
	"math"
	"reflect"
	"testing"
	"time"
)

func TestLoopPollsImmediatelyBacksOffAndResetsAfterSuccess(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var delays []time.Duration
	polls := 0
	loop := Loop{
		Interval:       10 * time.Second,
		RetryMin:       2 * time.Second,
		RetryMax:       8 * time.Second,
		JitterFraction: 0.20,
		Random:         func() float64 { return 0.5 },
		Sleep: func(_ context.Context, delay time.Duration) error {
			delays = append(delays, delay)
			if len(delays) == 4 {
				cancel()
				return context.Canceled
			}
			return nil
		},
	}
	pollErr := errors.New("manager unavailable")
	err := loop.Run(ctx, func(context.Context) error {
		polls++
		switch polls {
		case 1, 2:
			return pollErr
		default:
			return nil
		}
	})
	if err != nil {
		t.Fatalf("Run returned error after cancellation: %v", err)
	}
	if polls != 4 {
		t.Fatalf("poll count = %d, want 4", polls)
	}
	want := []time.Duration{2 * time.Second, 4 * time.Second, 10 * time.Second, 10 * time.Second}
	if !reflect.DeepEqual(delays, want) {
		t.Fatalf("delays = %v, want %v", delays, want)
	}
}

func TestLoopCancellationInterruptsSleepWithoutAnotherPoll(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	polls := 0
	loop := Loop{
		Interval:       time.Hour,
		RetryMin:       time.Second,
		RetryMax:       time.Minute,
		JitterFraction: 0,
		Sleep: func(ctx context.Context, _ time.Duration) error {
			cancel()
			<-ctx.Done()
			return ctx.Err()
		},
	}
	if err := loop.Run(ctx, func(context.Context) error {
		polls++
		return nil
	}); err != nil {
		t.Fatalf("Run returned error after cancellation: %v", err)
	}
	if polls != 1 {
		t.Fatalf("poll count = %d, want 1", polls)
	}
}

func TestLoopExitsWithoutRetrySleepWhenPollIsCanceledByShutdown(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	polls := 0
	slept := false
	loop := Loop{
		Interval:       time.Hour,
		RetryMin:       time.Second,
		RetryMax:       time.Minute,
		JitterFraction: 0,
		Sleep: func(context.Context, time.Duration) error {
			slept = true
			return nil
		},
	}
	if err := loop.Run(ctx, func(context.Context) error {
		polls++
		cancel()
		return context.Canceled
	}); err != nil {
		t.Fatalf("Run returned error after poll cancellation: %v", err)
	}
	if polls != 1 {
		t.Fatalf("poll count = %d, want 1", polls)
	}
	if slept {
		t.Fatal("loop slept after shutdown-canceled poll")
	}
}

func TestLoopRetryBackoffSaturatesWithoutOverflow(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var delays []time.Duration
	loop := Loop{
		Interval:       time.Hour,
		RetryMin:       time.Duration(math.MaxInt64/2 + 1),
		RetryMax:       time.Duration(math.MaxInt64),
		JitterFraction: 0,
		Sleep: func(_ context.Context, delay time.Duration) error {
			delays = append(delays, delay)
			if len(delays) == 2 {
				cancel()
				return context.Canceled
			}
			return nil
		},
	}
	err := loop.Run(ctx, func(context.Context) error {
		return errors.New("manager unavailable")
	})
	if err != nil {
		t.Fatalf("Run returned error after cancellation: %v", err)
	}
	want := []time.Duration{time.Duration(math.MaxInt64/2 + 1), time.Duration(math.MaxInt64)}
	if !reflect.DeepEqual(delays, want) {
		t.Fatalf("delays = %v, want %v", delays, want)
	}
}

func TestLoopRejectsInvalidConfigurationBeforePolling(t *testing.T) {
	tests := []Loop{
		{Interval: 0, RetryMin: time.Second, RetryMax: time.Second},
		{Interval: time.Second, RetryMin: 0, RetryMax: time.Second},
		{Interval: time.Second, RetryMin: 2 * time.Second, RetryMax: time.Second},
		{Interval: time.Second, RetryMin: time.Second, RetryMax: time.Second, JitterFraction: -0.01},
		{Interval: time.Second, RetryMin: time.Second, RetryMax: time.Second, JitterFraction: 0.51},
		{Interval: time.Second, RetryMin: time.Second, RetryMax: time.Second, JitterFraction: math.NaN()},
	}
	for index, loop := range tests {
		polled := false
		if err := loop.Run(context.Background(), func(context.Context) error {
			polled = true
			return nil
		}); err == nil {
			t.Errorf("case %d unexpectedly accepted invalid configuration", index)
		}
		if polled {
			t.Errorf("case %d polled before rejecting invalid configuration", index)
		}
	}
}

func TestJitterDurationIsDeterministicAndBounded(t *testing.T) {
	base := 10 * time.Second
	if got := JitterDuration(base, 0.20, 0); got != 8*time.Second {
		t.Fatalf("low jitter = %s, want 8s", got)
	}
	if got := JitterDuration(base, 0.20, 0.5); got != 10*time.Second {
		t.Fatalf("mid jitter = %s, want 10s", got)
	}
	if got := JitterDuration(base, 0.20, 1); got != 12*time.Second {
		t.Fatalf("high jitter = %s, want 12s", got)
	}
	for _, sample := range []float64{math.NaN(), math.Inf(-1), math.Inf(1)} {
		if got := JitterDuration(base, 0.20, sample); got != base {
			t.Fatalf("non-finite jitter sample produced %s, want %s", got, base)
		}
	}
	if got := JitterDuration(base, math.NaN(), 1); got != base {
		t.Fatalf("non-finite jitter fraction produced %s, want %s", got, base)
	}
	if got := JitterDuration(time.Duration(math.MaxInt64), 0.5, 1); got != time.Duration(math.MaxInt64) {
		t.Fatalf("overflowing high jitter = %s, want max duration", got)
	}
	if got := JitterDuration(-time.Second, 0.5, 1); got != -time.Second {
		t.Fatalf("negative base jitter = %s, want unchanged negative duration", got)
	}
}
