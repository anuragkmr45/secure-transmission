package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/models"
)

func TestSeedResolverCacheInvalidationOrderedReplayAndConvergence(t *testing.T) {
	ctx := context.Background()
	seed := NewSeedStore()
	enableSeedResolverCapability(t, seed)

	first, err := seed.CreateResolverCacheInvalidation(ctx, resolverCacheTestCreate("a", "attempt-1", false), audit.Event{})
	if err != nil {
		t.Fatalf("create first invalidation: %v", err)
	}
	second, err := seed.CreateResolverCacheInvalidation(ctx, resolverCacheTestCreate("b", "attempt-2", false), audit.Event{})
	if err != nil {
		t.Fatalf("create second invalidation: %v", err)
	}
	if first.AggregateState != ResolverCacheInvalidationPending || first.TargetCount != 1 || len(first.Tasks) != 1 {
		t.Fatalf("first invalidation = %#v, want one pending resolver task", first)
	}
	if first.Tasks[0].NodeID != "node-dc1-resolver" || first.Tasks[0].Status != ResolverCacheInvalidationTaskPending {
		t.Fatalf("first task = %#v", first.Tasks[0])
	}

	now := time.Now().UTC().Add(time.Second)
	claim, err := seed.ClaimResolverCacheInvalidation(ctx, "node-dc1-resolver", now, 30*time.Second, audit.Event{})
	if err != nil || claim.Event.ID != first.ID || claim.Attempt != 1 {
		t.Fatalf("first claim = %#v, error %v", claim, err)
	}
	if _, err := seed.ClaimResolverCacheInvalidation(ctx, "node-dc1-resolver", now.Add(time.Second), 30*time.Second, audit.Event{}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("later task bypassed per-node ordering: %v", err)
	}
	result := ResolverCacheInvalidationResult{
		ClaimToken: claim.ClaimToken, Status: "succeeded", ObservedStateHash: first.ExpectedStateHash,
		ObservedSOASerial: first.ExpectedSOASerial, RCode: "NOERROR",
	}
	recorded, err := seed.RecordResolverCacheInvalidationResult(ctx, "node-dc1-resolver", claim.TaskID, result, now.Add(2*time.Second), audit.Event{})
	if err != nil || recorded.Status != ResolverCacheInvalidationTaskSucceeded {
		t.Fatalf("record successful result = %#v, error %v", recorded, err)
	}
	replayed, err := seed.RecordResolverCacheInvalidationResult(ctx, "node-dc1-resolver", claim.TaskID, result, now.Add(3*time.Second), audit.Event{})
	if err != nil || replayed.Status != ResolverCacheInvalidationTaskSucceeded {
		t.Fatalf("idempotent result replay = %#v, error %v", replayed, err)
	}

	next, err := seed.ClaimResolverCacheInvalidation(ctx, "node-dc1-resolver", now.Add(4*time.Second), 30*time.Second, audit.Event{})
	if err != nil || next.Event.ID != second.ID {
		t.Fatalf("second ordered claim = %#v, error %v", next, err)
	}
	items, err := seed.ListZoneResolverCacheInvalidations(ctx, "z1", 10)
	if err != nil || len(items) != 2 || items[1].AggregateState != ResolverCacheInvalidationConverged {
		t.Fatalf("inventory after convergence = %#v, error %v", items, err)
	}
}

func TestSeedResolverCacheInvalidationCapabilityAndDeadLetter(t *testing.T) {
	ctx := context.Background()
	unsupported := NewSeedStore()
	event, err := unsupported.CreateResolverCacheInvalidation(ctx, resolverCacheTestCreate("c", "attempt-unsupported", false), audit.Event{})
	if err != nil {
		t.Fatalf("create unsupported invalidation: %v", err)
	}
	if event.AggregateState != ResolverCacheInvalidationUnsupported || event.UnsupportedCount != 1 || event.Tasks[0].Status != ResolverCacheInvalidationTaskUnsupported {
		t.Fatalf("unsupported capability event = %#v", event)
	}
	if _, err := unsupported.ClaimResolverCacheInvalidation(ctx, "node-dc1-resolver", time.Now().Add(time.Second), 30*time.Second, audit.Event{}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unsupported resolver received a task: %v", err)
	}

	seed := NewSeedStore()
	enableSeedResolverCapability(t, seed)
	created, err := seed.CreateResolverCacheInvalidation(ctx, resolverCacheTestCreate("d", "attempt-dead-letter", false), audit.Event{})
	if err != nil {
		t.Fatalf("create retry invalidation: %v", err)
	}
	claimAt := time.Now().UTC().Add(time.Second)
	for attempt := 1; attempt <= DefaultResolverCacheInvalidationMaxAttempts; attempt++ {
		claim, claimErr := seed.ClaimResolverCacheInvalidation(ctx, "node-dc1-resolver", claimAt, 30*time.Second, audit.Event{})
		if claimErr != nil {
			t.Fatalf("claim attempt %d: %v", attempt, claimErr)
		}
		task, resultErr := seed.RecordResolverCacheInvalidationResult(ctx, "node-dc1-resolver", claim.TaskID, ResolverCacheInvalidationResult{
			ClaimToken: claim.ClaimToken, Status: "failed", ErrorCode: "RESOLVER_CACHE_PROBE_TIMEOUT",
		}, claimAt.Add(time.Second), audit.Event{})
		if resultErr != nil {
			t.Fatalf("result attempt %d: %v", attempt, resultErr)
		}
		want := ResolverCacheInvalidationTaskRetryWait
		if attempt == DefaultResolverCacheInvalidationMaxAttempts {
			want = ResolverCacheInvalidationTaskDeadLetter
		}
		if task.Status != want {
			t.Fatalf("attempt %d status = %s, want %s", attempt, task.Status, want)
		}
		claimAt = claimAt.Add(24 * time.Hour)
	}
	items, err := seed.ListZoneResolverCacheInvalidations(ctx, "z1", 10)
	if err != nil || len(items) != 1 || items[0].ID != created.ID || items[0].AggregateState != ResolverCacheInvalidationPublishedDegraded || items[0].FailedCount != 1 {
		t.Fatalf("dead-letter aggregate = %#v, error %v", items, err)
	}
}

func TestSeedHeartbeatUpgradesResolverCapabilityWithoutReenrollment(t *testing.T) {
	ctx := context.Background()
	seed := NewSeedStore()
	before, err := seed.CreateResolverCacheInvalidation(ctx, resolverCacheTestCreate("1", "attempt-before-upgrade", false), audit.Event{})
	if err != nil || before.AggregateState != ResolverCacheInvalidationUnsupported {
		t.Fatalf("pre-upgrade invalidation = %#v, error %v", before, err)
	}
	if _, err := seed.RecordNodeHeartbeat(ctx, "node-dc1-resolver", models.NodeHeartbeat{
		Capabilities: []string{ResolverCacheInvalidationCapability},
	}, audit.Event{}); err != nil {
		t.Fatalf("record upgraded resolver heartbeat: %v", err)
	}
	node, err := seed.GetNode(ctx, "node-dc1-resolver")
	if err != nil || len(node.Capabilities) != 1 || node.Capabilities[0] != ResolverCacheInvalidationCapability {
		t.Fatalf("upgraded resolver capabilities = %#v, error %v", node.Capabilities, err)
	}
	after, err := seed.CreateResolverCacheInvalidation(ctx, resolverCacheTestCreate("2", "attempt-after-upgrade", false), audit.Event{})
	if err != nil || after.AggregateState != ResolverCacheInvalidationPending || after.Tasks[0].Status != ResolverCacheInvalidationTaskPending {
		t.Fatalf("post-upgrade invalidation = %#v, error %v", after, err)
	}
}

func TestSeedResolverCacheInvalidationWaitsForAuthoritativeSerial(t *testing.T) {
	ctx := context.Background()
	seed := NewSeedStore()
	enableSeedResolverCapability(t, seed)
	input := resolverCacheTestCreate("e", "attempt-ha", true)
	input.ExpectedSOASerial = 2026060702
	created, err := seed.CreateResolverCacheInvalidation(ctx, input, audit.Event{})
	if err != nil || created.Tasks[0].Status != ResolverCacheInvalidationWaitingAuthoritative {
		t.Fatalf("create waiting invalidation = %#v, error %v", created, err)
	}
	now := time.Now().UTC().Add(time.Second)
	if _, err := seed.ClaimResolverCacheInvalidation(ctx, "node-dc1-resolver", now, 30*time.Second, audit.Event{}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("invalidation claimed before secondary serial convergence: %v", err)
	}

	seed.mu.Lock()
	seed.replicationStatuses = append(seed.replicationStatuses, models.ZoneReplicationStatus{
		ID: "replication-ready", PolicyID: "replication-corp-internal", ZoneID: "z1",
		SourceNodeID: "node-dc1-auth1", TargetNodeID: "node-dc2-auth2", Status: "in-sync",
		TargetSOASerial: input.ExpectedSOASerial, SerialMatch: true,
		UpdatedAt: now.Add(time.Second).Format(time.RFC3339Nano),
	})
	seed.mu.Unlock()
	claim, err := seed.ClaimResolverCacheInvalidation(ctx, "node-dc1-resolver", now.Add(2*time.Second), 30*time.Second, audit.Event{})
	if err != nil || claim.Event.ID != created.ID {
		t.Fatalf("claim after authoritative convergence = %#v, error %v", claim, err)
	}
}

func TestSeedResolverCacheInvalidationRejectsStaleResolverSerial(t *testing.T) {
	ctx := context.Background()
	seed := NewSeedStore()
	enableSeedResolverCapability(t, seed)
	created, err := seed.CreateResolverCacheInvalidation(ctx, resolverCacheTestCreate("3", "attempt-stale-serial", false), audit.Event{})
	if err != nil {
		t.Fatalf("create invalidation: %v", err)
	}
	now := time.Now().UTC().Add(time.Second)
	claim, err := seed.ClaimResolverCacheInvalidation(ctx, "node-dc1-resolver", now, 30*time.Second, audit.Event{})
	if err != nil {
		t.Fatalf("claim invalidation: %v", err)
	}
	task, err := seed.RecordResolverCacheInvalidationResult(ctx, "node-dc1-resolver", claim.TaskID, ResolverCacheInvalidationResult{
		ClaimToken: claim.ClaimToken, Status: "succeeded", ObservedStateHash: created.ExpectedStateHash,
		ObservedSOASerial: created.ExpectedSOASerial - 1, RCode: "NOERROR",
	}, now.Add(time.Second), audit.Event{})
	if err != nil || task.Status != ResolverCacheInvalidationTaskRetryWait || task.LastErrorCode != "RESOLVER_CACHE_SOA_SERIAL_STALE" {
		t.Fatalf("stale serial result = %#v, error %v", task, err)
	}
}

func TestResolverCacheInvalidationCanonicalScopeAndRedaction(t *testing.T) {
	valid := resolverCacheTestCreate("f", "attempt-validation", false)
	if err := ValidateResolverCacheInvalidationCreate(valid); err != nil {
		t.Fatalf("valid create rejected: %v", err)
	}
	for _, mutate := range []func(*ResolverCacheInvalidationCreate){
		func(input *ResolverCacheInvalidationCreate) { input.ZoneName = "" },
		func(input *ResolverCacheInvalidationCreate) { input.ExpectedStateHash = "not-a-hash" },
		func(input *ResolverCacheInvalidationCreate) { input.OwnerName = "outside.example." },
		func(input *ResolverCacheInvalidationCreate) { input.Action = ResolverCacheInvalidationFlushZone },
	} {
		invalid := valid
		mutate(&invalid)
		if err := ValidateResolverCacheInvalidationCreate(invalid); !errors.Is(err, ErrConflict) {
			t.Fatalf("invalid scope accepted: %#v", invalid)
		}
	}

	payload, err := json.Marshal(resolverCacheInvalidationAuditValue(ResolverCacheInvalidationEvent{
		ID: "event", ZoneID: "z1", ZoneName: "corp.internal.", Scope: ResolverCacheInvalidationScopeRRSet,
		Action: ResolverCacheInvalidationFlushType, ExpectedStateHash: strings.Repeat("f", 64),
	}))
	if err != nil {
		t.Fatalf("marshal audit value: %v", err)
	}
	if strings.Contains(string(payload), "rrValues") || strings.Contains(string(payload), "recordValues") {
		t.Fatalf("audit value contains RR values: %s", payload)
	}
}

func resolverCacheTestCreate(hashCharacter string, attemptID string, wait bool) ResolverCacheInvalidationCreate {
	return ResolverCacheInvalidationCreate{
		ZoneID: "z1", ZoneName: "corp.internal.", Scope: ResolverCacheInvalidationScopeRRSet,
		Action: ResolverCacheInvalidationFlushType, OwnerName: "repo", RecordType: "A",
		ExpectedStateHash: strings.Repeat(hashCharacter, 64), ExpectedSOASerial: 2026060701,
		ProviderMutationAttemptID: attemptID, WaitForAuthoritative: wait,
	}
}

func enableSeedResolverCapability(t *testing.T, seed *SeedStore) {
	t.Helper()
	seed.mu.Lock()
	defer seed.mu.Unlock()
	for index := range seed.nodes {
		if seed.nodes[index].ID == "node-dc1-resolver" {
			seed.nodes[index].Capabilities = []string{ResolverCacheInvalidationCapability}
			return
		}
	}
	t.Fatal("seed resolver node not found")
}
