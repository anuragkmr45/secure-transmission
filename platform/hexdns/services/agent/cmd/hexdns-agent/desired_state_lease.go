package main

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"hexdns.local/agent/internal/enrollment"
)

var errDesiredStateLeaseLost = errors.New("desired-state delivery lease was lost")

type desiredStateLeaseClient interface {
	RenewDesiredStateClaim(context.Context, string, enrollment.DesiredStateClaimRenewalRequest) (enrollment.DesiredStateClaimRenewal, error)
}

type desiredStateLeaseRenewer struct {
	cancel context.CancelFunc
	stop   chan struct{}
	done   chan struct{}
	once   sync.Once
	mu     sync.RWMutex
	err    error
}

func startDesiredStateLeaseRenewer(parent context.Context, client desiredStateLeaseClient, credential string, desired enrollment.DesiredState) (context.Context, *desiredStateLeaseRenewer, error) {
	if desired.DeliveryTaskID == "" && desired.DeliveryClaimToken == "" && desired.DeliveryClaimExpiresAt == "" && desired.DeliveryClaimDeadline.IsZero() {
		return parent, nil, nil
	}
	if client == nil || !enrollment.ValidNodeCredential(credential) {
		return parent, nil, fmt.Errorf("%w: renewal boundary is unavailable", errDesiredStateLeaseLost)
	}
	if !enrollment.ValidDesiredStateClaimIdentity(desired.DeliveryTaskID) || !enrollment.ValidDesiredStateClaimIdentity(desired.DeliveryClaimToken) || desired.DeliveryClaimDeadline.IsZero() {
		return parent, nil, fmt.Errorf("%w: claim identity is incomplete", errDesiredStateLeaseLost)
	}
	now := time.Now()
	expiresAt, err := parseCanonicalDesiredStateClaimExpiry(desired.DeliveryClaimExpiresAt)
	if err != nil || !validDesiredStateClaimDeadline(desired.DeliveryClaimDeadline, expiresAt, now) {
		return parent, nil, fmt.Errorf("%w: claim expiry is invalid or elapsed", errDesiredStateLeaseLost)
	}
	workCtx, cancel := context.WithCancel(parent)
	renewer := &desiredStateLeaseRenewer{
		cancel: cancel,
		stop:   make(chan struct{}),
		done:   make(chan struct{}),
	}
	go renewer.run(workCtx, client, credential, desired.DeliveryTaskID, desired.DeliveryClaimToken, expiresAt, desired.DeliveryClaimDeadline)
	return workCtx, renewer, nil
}

func (r *desiredStateLeaseRenewer) run(ctx context.Context, client desiredStateLeaseClient, credential string, taskID string, claimToken string, managerExpiresAt time.Time, localDeadline time.Time) {
	defer close(r.done)
	retrying := false
	for {
		remaining := time.Until(localDeadline)
		if remaining <= 0 {
			r.fail(fmt.Errorf("%w: renewal deadline elapsed", errDesiredStateLeaseLost))
			return
		}
		delay := remaining / 2
		if retrying {
			delay = remaining / 4
			if delay > time.Second {
				delay = time.Second
			}
		}
		if delay < time.Millisecond {
			delay = time.Millisecond
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-r.stop:
			timer.Stop()
			return
		case <-timer.C:
		}

		renewCtx, cancel := context.WithDeadline(ctx, localDeadline)
		renewed, err := client.RenewDesiredStateClaim(renewCtx, credential, enrollment.DesiredStateClaimRenewalRequest{
			TaskID: taskID, ClaimToken: claimToken,
		})
		cancel()
		if err != nil {
			if errors.Is(err, enrollment.ErrInvalidDesiredStateRenewal) {
				r.fail(fmt.Errorf("%w: %v", errDesiredStateLeaseLost, err))
				return
			}
			retrying = true
			continue
		}
		newExpiry, err := parseCanonicalDesiredStateClaimExpiry(renewed.ClaimExpiresAt)
		if err != nil || renewed.TaskID != taskID || !newExpiry.After(managerExpiresAt) || !renewed.LeaseDeadline.After(localDeadline) || !validDesiredStateClaimDeadline(renewed.LeaseDeadline, newExpiry, time.Now()) {
			r.fail(fmt.Errorf("%w: Manager returned a non-advancing renewal", errDesiredStateLeaseLost))
			return
		}
		managerExpiresAt = newExpiry
		localDeadline = renewed.LeaseDeadline
		retrying = false
	}
}

func parseCanonicalDesiredStateClaimExpiry(value string) (time.Time, error) {
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil || parsed.UTC().Format(time.RFC3339Nano) != value {
		return time.Time{}, errors.New("desired-state claim expiry is not canonical UTC")
	}
	return parsed.UTC(), nil
}

func validDesiredStateClaimDeadline(localDeadline time.Time, managerExpiresAt time.Time, now time.Time) bool {
	return !localDeadline.IsZero() && localDeadline.After(now) && !localDeadline.After(managerExpiresAt)
}

func (r *desiredStateLeaseRenewer) fail(err error) {
	r.mu.Lock()
	if r.err == nil {
		r.err = err
	}
	r.mu.Unlock()
	r.cancel()
}

func (r *desiredStateLeaseRenewer) Err() error {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.err
}

func (r *desiredStateLeaseRenewer) Stop() error {
	if r == nil {
		return nil
	}
	r.once.Do(func() {
		close(r.stop)
		r.cancel()
	})
	<-r.done
	return r.Err()
}
