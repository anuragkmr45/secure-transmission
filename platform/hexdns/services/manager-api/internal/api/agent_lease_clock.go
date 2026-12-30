package api

import (
	"errors"
	"sync"
	"time"
)

const (
	agentLeaseClockUnobserved = "unobserved"
	agentLeaseClockSafe       = "safe"
	agentLeaseClockUnsafe     = "unsafe"

	agentLeaseMaxClockDrift = 5 * time.Second
)

var errAgentLeaseClockUnsafe = errors.New("agent lease clock is unsafe")

// agentLeaseClock detects abrupt wall-clock movement relative to a monotonic
// source. Once unsafe, it stays unsafe for the life of the Manager process so
// a later sample cannot silently re-authorize lease mutation.
type agentLeaseClock struct {
	mu sync.Mutex

	sample   func() agentLeaseClockSample
	maxDrift time.Duration

	initialized   bool
	unsafe        bool
	lastWall      time.Time
	lastMonotonic time.Time
}

type agentLeaseClockSample struct {
	wall      time.Time
	monotonic time.Time
}

func systemAgentLeaseClockSample() agentLeaseClockSample {
	now := time.Now()
	return agentLeaseClockSample{wall: now, monotonic: now}
}

func newAgentLeaseClock(sample func() agentLeaseClockSample, maxDrift time.Duration) *agentLeaseClock {
	return &agentLeaseClock{
		sample:   sample,
		maxDrift: maxDrift,
	}
}

func (c *agentLeaseClock) Now() (time.Time, error) {
	if c == nil {
		return time.Time{}, errAgentLeaseClockUnsafe
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.unsafe {
		return time.Time{}, errAgentLeaseClockUnsafe
	}
	if c.sample == nil || c.maxDrift <= 0 {
		c.unsafe = true
		return time.Time{}, errAgentLeaseClockUnsafe
	}

	sample := c.sample()
	// Round strips Go's embedded monotonic reading so wall movement can be
	// compared independently with the dedicated monotonic sample.
	wall := sample.wall.UTC().Round(0)
	monotonic := sample.monotonic
	if wall.IsZero() || monotonic.IsZero() {
		c.unsafe = true
		return time.Time{}, errAgentLeaseClockUnsafe
	}
	if !c.initialized {
		c.initialized = true
		c.lastWall = wall
		c.lastMonotonic = monotonic
		return wall, nil
	}

	monotonicElapsed := monotonic.Sub(c.lastMonotonic)
	if monotonicElapsed < 0 {
		c.unsafe = true
		return time.Time{}, errAgentLeaseClockUnsafe
	}
	wallElapsed := wall.Sub(c.lastWall)
	drift := wallElapsed - monotonicElapsed
	if drift < 0 {
		drift = -drift
	}
	if drift > c.maxDrift {
		c.unsafe = true
		return time.Time{}, errAgentLeaseClockUnsafe
	}

	c.lastWall = wall
	c.lastMonotonic = monotonic
	return wall, nil
}

func (c *agentLeaseClock) Status() string {
	if c == nil {
		return agentLeaseClockUnsafe
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case c.unsafe:
		return agentLeaseClockUnsafe
	case c.initialized:
		return agentLeaseClockSafe
	default:
		return agentLeaseClockUnobserved
	}
}
