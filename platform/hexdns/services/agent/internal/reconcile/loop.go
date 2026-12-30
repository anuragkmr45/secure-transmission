package reconcile

import (
	"context"
	"errors"
	"fmt"
	"math"
	"math/rand"
	"time"
)

type PollFunc func(context.Context) error

type SleepFunc func(context.Context, time.Duration) error

type Loop struct {
	Interval       time.Duration
	RetryMin       time.Duration
	RetryMax       time.Duration
	JitterFraction float64
	Random         func() float64
	Sleep          SleepFunc
}

func (loop Loop) Run(ctx context.Context, poll PollFunc) error {
	if err := loop.validate(poll); err != nil {
		return err
	}
	random := loop.Random
	if random == nil {
		random = rand.Float64
	}
	sleep := loop.Sleep
	if sleep == nil {
		sleep = sleepContext
	}
	retry := loop.RetryMin
	for {
		if err := ctx.Err(); err != nil {
			return nil
		}
		pollErr := poll(ctx)
		if pollErr != nil && ctx.Err() != nil && (errors.Is(pollErr, context.Canceled) || errors.Is(pollErr, context.DeadlineExceeded)) {
			return nil
		}
		delay := loop.Interval
		if pollErr != nil {
			delay = retry
			if retry < loop.RetryMax {
				if retry > loop.RetryMax/2 {
					retry = loop.RetryMax
				} else {
					retry *= 2
					if retry > loop.RetryMax {
						retry = loop.RetryMax
					}
				}
			}
		} else {
			retry = loop.RetryMin
		}
		if err := sleep(ctx, JitterDuration(delay, loop.JitterFraction, random())); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("reconciliation sleep: %w", err)
		}
	}
}

func (loop Loop) validate(poll PollFunc) error {
	if poll == nil {
		return fmt.Errorf("poll function is required")
	}
	if loop.Interval <= 0 {
		return fmt.Errorf("poll interval must be positive")
	}
	if loop.RetryMin <= 0 {
		return fmt.Errorf("minimum retry delay must be positive")
	}
	if loop.RetryMax < loop.RetryMin {
		return fmt.Errorf("maximum retry delay must be greater than or equal to minimum retry delay")
	}
	if math.IsNaN(loop.JitterFraction) || math.IsInf(loop.JitterFraction, 0) || loop.JitterFraction < 0 || loop.JitterFraction > 0.5 {
		return fmt.Errorf("jitter fraction must be between 0 and 0.5")
	}
	return nil
}

func JitterDuration(base time.Duration, fraction float64, sample float64) time.Duration {
	if base <= 0 {
		return base
	}
	if math.IsNaN(fraction) || math.IsInf(fraction, 0) || fraction < 0 {
		fraction = 0
	}
	if fraction > 0.5 {
		fraction = 0.5
	}
	if math.IsNaN(sample) || math.IsInf(sample, 0) {
		sample = 0.5
	}
	if sample < 0 {
		sample = 0
	}
	if sample > 1 {
		sample = 1
	}
	multiplier := 1 - fraction + (2 * fraction * sample)
	adjusted := float64(base) * multiplier
	if adjusted > float64(maxDuration) {
		return maxDuration
	}
	return time.Duration(adjusted)
}

const maxDuration = time.Duration(1<<63 - 1)

func sleepContext(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
