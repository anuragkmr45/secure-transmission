package api

import (
	"errors"
	"testing"
	"time"
)

func TestAgentLeaseClockAcceptsBoundedWallAndMonotonicProgress(t *testing.T) {
	wall := time.Date(2026, time.July, 16, 4, 0, 0, 0, time.UTC)
	monotonic := wall
	clock := newAgentLeaseClock(func() agentLeaseClockSample {
		return agentLeaseClockSample{wall: wall, monotonic: monotonic}
	}, time.Second)

	first, err := clock.Now()
	if err != nil || !first.Equal(wall) {
		t.Fatalf("first lease-clock sample = %s error=%v", first, err)
	}
	wall = wall.Add(10*time.Second + 250*time.Millisecond)
	monotonic = monotonic.Add(10 * time.Second)
	second, err := clock.Now()
	if err != nil || !second.Equal(wall) {
		t.Fatalf("bounded lease-clock sample = %s error=%v", second, err)
	}
	if status := clock.Status(); status != agentLeaseClockSafe {
		t.Fatalf("lease-clock status = %q, want %q", status, agentLeaseClockSafe)
	}
}

func TestAgentLeaseClockLatchesUnsafeOnWallJump(t *testing.T) {
	tests := []struct {
		name     string
		wallStep time.Duration
		monoStep time.Duration
	}{
		{name: "forward", wallStep: 10 * time.Minute, monoStep: time.Second},
		{name: "backward", wallStep: -10 * time.Minute, monoStep: time.Second},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wall := time.Date(2026, time.July, 16, 4, 0, 0, 0, time.UTC)
			monotonic := wall
			clock := newAgentLeaseClock(func() agentLeaseClockSample {
				return agentLeaseClockSample{wall: wall, monotonic: monotonic}
			}, time.Second)
			if _, err := clock.Now(); err != nil {
				t.Fatalf("initialize lease clock: %v", err)
			}
			wall = wall.Add(tt.wallStep)
			monotonic = monotonic.Add(tt.monoStep)
			if _, err := clock.Now(); !errors.Is(err, errAgentLeaseClockUnsafe) {
				t.Fatalf("jump error = %v, want unsafe clock", err)
			}
			wall = wall.Add(time.Second)
			monotonic = monotonic.Add(time.Second)
			if _, err := clock.Now(); !errors.Is(err, errAgentLeaseClockUnsafe) {
				t.Fatalf("latched error = %v, want unsafe clock", err)
			}
			if status := clock.Status(); status != agentLeaseClockUnsafe {
				t.Fatalf("lease-clock status = %q, want %q", status, agentLeaseClockUnsafe)
			}
		})
	}
}

func TestAgentLeaseClockRejectsMonotonicRegressionAndInvalidSources(t *testing.T) {
	wall := time.Date(2026, time.July, 16, 4, 0, 0, 0, time.UTC)
	monotonic := wall
	clock := newAgentLeaseClock(func() agentLeaseClockSample {
		return agentLeaseClockSample{wall: wall, monotonic: monotonic}
	}, time.Second)
	if _, err := clock.Now(); err != nil {
		t.Fatalf("initialize lease clock: %v", err)
	}
	wall = wall.Add(time.Second)
	monotonic = monotonic.Add(-time.Second)
	if _, err := clock.Now(); !errors.Is(err, errAgentLeaseClockUnsafe) {
		t.Fatalf("monotonic regression error = %v, want unsafe clock", err)
	}

	zero := newAgentLeaseClock(func() agentLeaseClockSample { return agentLeaseClockSample{} }, time.Second)
	if _, err := zero.Now(); !errors.Is(err, errAgentLeaseClockUnsafe) {
		t.Fatalf("zero wall-clock error = %v, want unsafe clock", err)
	}
	invalidTolerance := newAgentLeaseClock(systemAgentLeaseClockSample, 0)
	if _, err := invalidTolerance.Now(); !errors.Is(err, errAgentLeaseClockUnsafe) {
		t.Fatalf("invalid tolerance error = %v, want unsafe clock", err)
	}
}
