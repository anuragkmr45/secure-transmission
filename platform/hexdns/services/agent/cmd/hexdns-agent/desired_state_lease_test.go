package main

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"hexdns.local/agent/internal/enrollment"
)

type testDesiredStateLeaseClient struct {
	calls          atomic.Int32
	fail           bool
	bad            bool
	wait           bool
	claimExpiresAt string
	leaseDeadline  time.Time
}

func (c *testDesiredStateLeaseClient) RenewDesiredStateClaim(ctx context.Context, _ string, request enrollment.DesiredStateClaimRenewalRequest) (enrollment.DesiredStateClaimRenewal, error) {
	c.calls.Add(1)
	if c.wait {
		<-ctx.Done()
		return enrollment.DesiredStateClaimRenewal{}, ctx.Err()
	}
	if c.fail {
		return enrollment.DesiredStateClaimRenewal{}, errors.New("Manager unavailable")
	}
	if c.bad {
		return enrollment.DesiredStateClaimRenewal{}, enrollment.ErrInvalidDesiredStateRenewal
	}
	claimExpiry := time.Now().Add(80 * time.Millisecond)
	claimExpiresAt := claimExpiry.UTC().Format(time.RFC3339Nano)
	if c.claimExpiresAt != "" {
		claimExpiresAt = c.claimExpiresAt
	}
	leaseDeadline := claimExpiry
	if !c.leaseDeadline.IsZero() {
		leaseDeadline = c.leaseDeadline
	}
	return enrollment.DesiredStateClaimRenewal{
		TaskID: request.TaskID, ServerTime: time.Now().UTC().Format(time.RFC3339Nano),
		ClaimExpiresAt: claimExpiresAt,
		LeaseDeadline:  leaseDeadline,
	}, nil
}

func TestDesiredStateLeaseRenewerExtendsUntilStopped(t *testing.T) {
	client := &testDesiredStateLeaseClient{}
	claimExpiry := time.Now().Add(80 * time.Millisecond)
	desired := enrollment.DesiredState{
		DeliveryTaskID: "task-1", DeliveryClaimToken: "claim-secret",
		DeliveryClaimExpiresAt: claimExpiry.UTC().Format(time.RFC3339Nano),
		DeliveryClaimDeadline:  claimExpiry,
	}
	workCtx, renewer, err := startDesiredStateLeaseRenewer(context.Background(), client, "node-secret", desired)
	if err != nil {
		t.Fatalf("start lease renewer: %v", err)
	}
	deadline := time.Now().Add(time.Second)
	for client.calls.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := client.calls.Load(); got < 2 {
		t.Fatalf("renewal calls = %d, want at least 2", got)
	}
	if err := workCtx.Err(); err != nil {
		t.Fatalf("live work context was canceled before stop: %v", err)
	}
	if err := renewer.Stop(); err != nil {
		t.Fatalf("stop live renewer: %v", err)
	}
	got := client.calls.Load()
	time.Sleep(100 * time.Millisecond)
	if client.calls.Load() != got {
		t.Fatalf("renewer continued after stop: before=%d after=%d", got, client.calls.Load())
	}
}

func TestDesiredStateLeaseRenewerCancelsWorkAfterExpiry(t *testing.T) {
	client := &testDesiredStateLeaseClient{fail: true}
	claimExpiry := time.Now().Add(60 * time.Millisecond)
	desired := enrollment.DesiredState{
		DeliveryTaskID: "task-1", DeliveryClaimToken: "claim-secret",
		DeliveryClaimExpiresAt: claimExpiry.UTC().Format(time.RFC3339Nano),
		DeliveryClaimDeadline:  claimExpiry,
	}
	workCtx, renewer, err := startDesiredStateLeaseRenewer(context.Background(), client, "node-secret", desired)
	if err != nil {
		t.Fatalf("start lease renewer: %v", err)
	}
	select {
	case <-workCtx.Done():
	case <-time.After(time.Second):
		t.Fatal("lease loss did not cancel work")
	}
	if err := renewer.Stop(); !errors.Is(err, errDesiredStateLeaseLost) {
		t.Fatalf("stop expired renewer = %v, want lease loss", err)
	}
	if client.calls.Load() == 0 {
		t.Fatal("lease loss occurred without a renewal attempt")
	}
}

func TestDesiredStateLeaseRenewerFailsFastOnInvalidRenewal(t *testing.T) {
	client := &testDesiredStateLeaseClient{bad: true}
	claimExpiry := time.Now().Add(time.Second)
	desired := enrollment.DesiredState{
		DeliveryTaskID: "task-1", DeliveryClaimToken: "claim-secret",
		DeliveryClaimExpiresAt: claimExpiry.UTC().Format(time.RFC3339Nano),
		DeliveryClaimDeadline:  claimExpiry,
	}
	workCtx, renewer, err := startDesiredStateLeaseRenewer(context.Background(), client, "node-secret", desired)
	if err != nil {
		t.Fatalf("start lease renewer: %v", err)
	}
	select {
	case <-workCtx.Done():
	case <-time.After(700 * time.Millisecond):
		t.Fatal("invalid renewal did not cancel work before original lease expiry")
	}
	if err := renewer.Stop(); !errors.Is(err, errDesiredStateLeaseLost) {
		t.Fatalf("stop invalid-renewal renewer = %v, want lease loss", err)
	}
	if got := client.calls.Load(); got != 1 {
		t.Fatalf("invalid renewal calls = %d, want one fail-closed attempt", got)
	}
}

func TestDesiredStateLeaseRenewerRejectsExpiredManagerClaim(t *testing.T) {
	client := &testDesiredStateLeaseClient{}
	claimExpiry := time.Now().Add(-time.Minute)
	desired := enrollment.DesiredState{
		DeliveryTaskID: "task-1", DeliveryClaimToken: "claim-secret",
		DeliveryClaimExpiresAt: claimExpiry.UTC().Format(time.RFC3339Nano),
		DeliveryClaimDeadline:  time.Now().Add(time.Minute),
	}
	_, renewer, err := startDesiredStateLeaseRenewer(context.Background(), client, "node-secret", desired)
	if !errors.Is(err, errDesiredStateLeaseLost) {
		t.Fatalf("start lease renewer error = %v, want lease lost", err)
	}
	if renewer != nil {
		t.Fatal("expired Manager claim started a lease renewer")
	}
	if got := client.calls.Load(); got != 0 {
		t.Fatalf("expired Manager claim reached renewal client %d times", got)
	}
}

func TestDesiredStateLeaseRenewerRejectsLocalDeadlineBeyondManagerExpiry(t *testing.T) {
	client := &testDesiredStateLeaseClient{}
	managerExpiry := time.Now().Add(100 * time.Millisecond)
	desired := enrollment.DesiredState{
		DeliveryTaskID: "task-1", DeliveryClaimToken: "claim-secret",
		DeliveryClaimExpiresAt: managerExpiry.UTC().Format(time.RFC3339Nano),
		DeliveryClaimDeadline:  managerExpiry.Add(time.Minute),
	}
	_, renewer, err := startDesiredStateLeaseRenewer(context.Background(), client, "node-secret", desired)
	if !errors.Is(err, errDesiredStateLeaseLost) {
		t.Fatalf("start lease renewer error = %v, want lease lost", err)
	}
	if renewer != nil {
		t.Fatal("overextended local deadline started a lease renewer")
	}
	if got := client.calls.Load(); got != 0 {
		t.Fatalf("overextended local deadline reached renewal client %d times", got)
	}
}

func TestDesiredStateLeaseRenewerRejectsMalformedClaimIdentityBeforeRenewal(t *testing.T) {
	for _, test := range []struct {
		name       string
		taskID     string
		claimToken string
	}{
		{name: "padded task", taskID: " task-1", claimToken: "claim-secret"},
		{name: "padded token", taskID: "task-1", claimToken: "claim-secret "},
		{name: "control task", taskID: "task-1\n", claimToken: "claim-secret"},
		{name: "replacement token", taskID: "task-1", claimToken: "claim-secret\ufffd"},
	} {
		t.Run(test.name, func(t *testing.T) {
			client := &testDesiredStateLeaseClient{}
			claimExpiry := time.Now().Add(time.Minute)
			desired := enrollment.DesiredState{
				DeliveryTaskID: test.taskID, DeliveryClaimToken: test.claimToken,
				DeliveryClaimExpiresAt: claimExpiry.UTC().Format(time.RFC3339Nano),
				DeliveryClaimDeadline:  claimExpiry,
			}
			_, renewer, err := startDesiredStateLeaseRenewer(context.Background(), client, "node-secret", desired)
			if !errors.Is(err, errDesiredStateLeaseLost) {
				t.Fatalf("start lease renewer error = %v, want lease lost", err)
			}
			if renewer != nil {
				t.Fatal("malformed claim identity started a lease renewer")
			}
			if got := client.calls.Load(); got != 0 {
				t.Fatalf("malformed claim identity reached renewal client %d times", got)
			}
		})
	}
}

func TestDesiredStateLeaseRenewerRejectsNonCanonicalManagerClaimExpiry(t *testing.T) {
	client := &testDesiredStateLeaseClient{}
	for _, test := range []struct {
		name      string
		expiresAt string
	}{
		{name: "offset timestamp", expiresAt: time.Now().Add(time.Minute).In(time.FixedZone("offset", 5*60*60+30*60)).Format(time.RFC3339Nano)},
		{name: "padded fractional timestamp", expiresAt: time.Now().Add(time.Minute).UTC().Truncate(time.Second).Format("2006-01-02T15:04:05.000Z")},
	} {
		t.Run(test.name, func(t *testing.T) {
			claimDeadline := time.Now().Add(time.Minute)
			desired := enrollment.DesiredState{
				DeliveryTaskID: "task-1", DeliveryClaimToken: "claim-secret",
				DeliveryClaimExpiresAt: test.expiresAt,
				DeliveryClaimDeadline:  claimDeadline,
			}
			_, renewer, err := startDesiredStateLeaseRenewer(context.Background(), client, "node-secret", desired)
			if !errors.Is(err, errDesiredStateLeaseLost) {
				t.Fatalf("start lease renewer error = %v, want lease lost", err)
			}
			if renewer != nil {
				t.Fatal("non-canonical Manager claim expiry started a lease renewer")
			}
		})
	}
	if got := client.calls.Load(); got != 0 {
		t.Fatalf("non-canonical Manager claim reached renewal client %d times", got)
	}
}

func TestDesiredStateLeaseRenewerFailsOnOverextendedRenewalDeadline(t *testing.T) {
	renewalExpiry := time.Now().Add(90 * time.Millisecond)
	client := &testDesiredStateLeaseClient{
		claimExpiresAt: renewalExpiry.UTC().Format(time.RFC3339Nano),
		leaseDeadline:  renewalExpiry.Add(time.Minute),
	}
	initialExpiry := time.Now().Add(60 * time.Millisecond)
	desired := enrollment.DesiredState{
		DeliveryTaskID: "task-1", DeliveryClaimToken: "claim-secret",
		DeliveryClaimExpiresAt: initialExpiry.UTC().Format(time.RFC3339Nano),
		DeliveryClaimDeadline:  initialExpiry,
	}
	workCtx, renewer, err := startDesiredStateLeaseRenewer(context.Background(), client, "node-secret", desired)
	if err != nil {
		t.Fatalf("start lease renewer: %v", err)
	}
	select {
	case <-workCtx.Done():
	case <-time.After(time.Second):
		t.Fatal("overextended renewal deadline did not cancel work")
	}
	if err := renewer.Stop(); !errors.Is(err, errDesiredStateLeaseLost) {
		t.Fatalf("stop overextended-renewal renewer = %v, want lease loss", err)
	}
	if got := client.calls.Load(); got != 1 {
		t.Fatalf("overextended renewal calls = %d, want one fail-closed attempt", got)
	}
}

func TestDesiredStateLeaseRenewerFailsOnNonCanonicalRenewalExpiry(t *testing.T) {
	client := &testDesiredStateLeaseClient{
		claimExpiresAt: time.Now().Add(time.Minute).In(time.FixedZone("offset", 5*60*60+30*60)).Format(time.RFC3339Nano),
		leaseDeadline:  time.Now().Add(time.Minute),
	}
	initialExpiry := time.Now().Add(80 * time.Millisecond)
	desired := enrollment.DesiredState{
		DeliveryTaskID: "task-1", DeliveryClaimToken: "claim-secret",
		DeliveryClaimExpiresAt: initialExpiry.UTC().Format(time.RFC3339Nano),
		DeliveryClaimDeadline:  initialExpiry,
	}
	workCtx, renewer, err := startDesiredStateLeaseRenewer(context.Background(), client, "node-secret", desired)
	if err != nil {
		t.Fatalf("start lease renewer: %v", err)
	}
	select {
	case <-workCtx.Done():
	case <-time.After(time.Second):
		t.Fatal("non-canonical renewal expiry did not cancel work")
	}
	if err := renewer.Stop(); !errors.Is(err, errDesiredStateLeaseLost) {
		t.Fatalf("stop non-canonical-renewal renewer = %v, want lease loss", err)
	}
	if got := client.calls.Load(); got != 1 {
		t.Fatalf("non-canonical renewal calls = %d, want one fail-closed attempt", got)
	}
}

func TestDesiredStateLeaseRenewerRejectsUnavailableRenewalBoundary(t *testing.T) {
	claimExpiry := time.Now().Add(time.Minute)
	validDesired := enrollment.DesiredState{
		DeliveryTaskID: "task-1", DeliveryClaimToken: "claim-secret",
		DeliveryClaimExpiresAt: claimExpiry.UTC().Format(time.RFC3339Nano),
		DeliveryClaimDeadline:  claimExpiry,
	}
	for _, test := range []struct {
		name       string
		client     desiredStateLeaseClient
		credential string
	}{
		{name: "nil client", client: nil, credential: "node-secret"},
		{name: "blank credential", client: &testDesiredStateLeaseClient{}, credential: ""},
		{name: "whitespace credential", client: &testDesiredStateLeaseClient{}, credential: " \t"},
		{name: "padded credential", client: &testDesiredStateLeaseClient{}, credential: " node-secret"},
		{name: "control credential", client: &testDesiredStateLeaseClient{}, credential: "node-secret\n"},
		{name: "replacement credential", client: &testDesiredStateLeaseClient{}, credential: "node-secret\ufffd"},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, renewer, err := startDesiredStateLeaseRenewer(context.Background(), test.client, test.credential, validDesired)
			if !errors.Is(err, errDesiredStateLeaseLost) {
				t.Fatalf("start lease renewer error = %v, want lease lost", err)
			}
			if renewer != nil {
				t.Fatal("unavailable renewal boundary started a lease renewer")
			}
			if client, ok := test.client.(*testDesiredStateLeaseClient); ok && client.calls.Load() != 0 {
				t.Fatalf("unavailable renewal boundary reached renewal client %d times", client.calls.Load())
			}
		})
	}
}

func TestDesiredStateLeaseRenewerStopCancelsInflightRenewal(t *testing.T) {
	client := &testDesiredStateLeaseClient{wait: true}
	claimExpiry := time.Now().Add(200 * time.Millisecond)
	desired := enrollment.DesiredState{
		DeliveryTaskID: "task-1", DeliveryClaimToken: "claim-secret",
		DeliveryClaimExpiresAt: claimExpiry.UTC().Format(time.RFC3339Nano),
		DeliveryClaimDeadline:  claimExpiry,
	}
	_, renewer, err := startDesiredStateLeaseRenewer(context.Background(), client, "node-secret", desired)
	if err != nil {
		t.Fatalf("start lease renewer: %v", err)
	}
	deadline := time.Now().Add(time.Second)
	for client.calls.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if client.calls.Load() == 0 {
		t.Fatal("renewal did not start")
	}
	started := time.Now()
	if err := renewer.Stop(); err != nil {
		t.Fatalf("stop renewer with in-flight request: %v", err)
	}
	if elapsed := time.Since(started); elapsed > 100*time.Millisecond {
		t.Fatalf("stop waited %s for the old lease instead of canceling the renewal", elapsed)
	}
}
