package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/models"
	"hexdns.local/manager-api/internal/rbac"
	"hexdns.local/manager-api/internal/store"
)

type failOnceSchedulerStore struct {
	store.Store
	changeRequestID string
	remaining       int
}

func (s *failOnceSchedulerStore) GetChangeRequest(ctx context.Context, id string) (models.ChangeRequest, error) {
	if id == s.changeRequestID && s.remaining > 0 {
		s.remaining--
		return models.ChangeRequest{}, errors.New("temporary scheduler read failure")
	}
	return s.Store.GetChangeRequest(ctx, id)
}

func TestDurableWorkflowSchedulerExecutesDueJobWithoutManualRunDue(t *testing.T) {
	seed := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, seed, "durable-scheduler-requester", []string{rbac.RoleDNSAdmin})
	operatorToken := addAuthenticatedUser(t, seed, "durable-scheduler-operator", []string{rbac.RoleDNSAdmin})
	srv := newWorkflowScheduleTestServer(seed, nil)
	cr := createApprovedWorkflowScheduleRequest(t, srv, requesterToken, operatorToken, "durable-scheduler-auto")
	if _, err := seed.ScheduleChangeRequest(context.Background(), cr.ID, time.Now().UTC().Add(-time.Minute), testSchedulerAudit("test.schedule")); err != nil {
		t.Fatalf("ScheduleChangeRequest returned error: %v", err)
	}

	result, err := srv.RunWorkflowSchedulerOnce(context.Background(), testWorkflowSchedulerConfig("worker-auto"))
	if err != nil {
		t.Fatalf("RunWorkflowSchedulerOnce returned error: %v", err)
	}
	if result.Claimed != 1 || result.Succeeded != 1 || result.Retried != 0 || result.Dead != 0 {
		t.Fatalf("unexpected scheduler result: %#v", result)
	}
	persisted, err := seed.GetChangeRequest(context.Background(), cr.ID)
	if err != nil {
		t.Fatalf("GetChangeRequest returned error: %v", err)
	}
	if persisted.Status != models.ChangeRequestStatusSucceeded || persisted.ExecutedAt == "" {
		t.Fatalf("due request was not executed automatically: %#v", persisted)
	}

	result, err = srv.RunWorkflowSchedulerOnce(context.Background(), testWorkflowSchedulerConfig("worker-auto"))
	if err != nil {
		t.Fatalf("second RunWorkflowSchedulerOnce returned error: %v", err)
	}
	if result.Claimed != 0 || result.Succeeded != 0 {
		t.Fatalf("completed job was dispatched twice: %#v", result)
	}

	var claimed, completed bool
	for _, event := range seed.AuditEvents() {
		if event.ObjectID != cr.ID || event.ActorType != "system" {
			continue
		}
		claimed = claimed || event.Action == "change_request.scheduler_job_claimed"
		completed = completed || event.Action == "change_request.scheduler_job_completed"
	}
	if !claimed || !completed {
		t.Fatalf("scheduler claim/completion audit evidence is incomplete: claimed=%t completed=%t", claimed, completed)
	}
}

func TestWorkflowSchedulerClaimLeaseExpiryPreservesStableExecutionIdentity(t *testing.T) {
	seed := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, seed, "scheduler-lease-requester", []string{rbac.RoleDNSAdmin})
	operatorToken := addAuthenticatedUser(t, seed, "scheduler-lease-operator", []string{rbac.RoleDNSAdmin})
	srv := newWorkflowScheduleTestServer(seed, nil)
	cr := createApprovedWorkflowScheduleRequest(t, srv, requesterToken, operatorToken, "scheduler-lease")
	due := time.Now().UTC().Add(-time.Minute)
	if _, err := seed.ScheduleChangeRequest(context.Background(), cr.ID, due, testSchedulerAudit("test.schedule")); err != nil {
		t.Fatalf("ScheduleChangeRequest returned error: %v", err)
	}

	first, err := seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-a", time.Now().UTC(), 5*time.Second, 1, testSchedulerClaimAudit("worker-a"))
	if err != nil || len(first) != 1 {
		t.Fatalf("first claim: claims=%#v err=%v", first, err)
	}
	second, err := seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-b", time.Now().UTC().Add(4*time.Second), 5*time.Second, 1, testSchedulerClaimAudit("worker-b"))
	if err != nil || len(second) != 0 {
		t.Fatalf("unexpired lease was stolen: claims=%#v err=%v", second, err)
	}
	recovered, err := seed.RecoverWorkflowScheduleJobs(context.Background(), time.Now().UTC().Add(6*time.Second), testSchedulerRecoveryAudit("worker-a"))
	if err != nil || recovered != 1 {
		t.Fatalf("expired claim recovery: recovered=%d err=%v", recovered, err)
	}
	reclaimed, err := seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-b", time.Now().UTC().Add(6*time.Second), 5*time.Second, 1, testSchedulerClaimAudit("worker-b"))
	if err != nil || len(reclaimed) != 1 {
		t.Fatalf("expired lease was not reclaimed: claims=%#v err=%v", reclaimed, err)
	}
	if reclaimed[0].ExecutionKey != first[0].ExecutionKey || reclaimed[0].ClaimToken == first[0].ClaimToken || reclaimed[0].Attempt != 2 {
		t.Fatalf("reclaim did not preserve stable execution identity with a new lease: first=%#v reclaimed=%#v", first[0], reclaimed[0])
	}
}

func TestWorkflowSchedulerClaimAppendsSchedulerAuditEvidence(t *testing.T) {
	seed := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, seed, "scheduler-claim-audit-requester", []string{rbac.RoleDNSAdmin})
	operatorToken := addAuthenticatedUser(t, seed, "scheduler-claim-audit-operator", []string{rbac.RoleDNSAdmin})
	srv := newWorkflowScheduleTestServer(seed, nil)
	cr := createApprovedWorkflowScheduleRequest(t, srv, requesterToken, operatorToken, "scheduler-claim-audit")
	now := time.Now().UTC()
	if _, err := seed.ScheduleChangeRequest(context.Background(), cr.ID, now.Add(-time.Minute), testSchedulerAudit("test.schedule")); err != nil {
		t.Fatalf("ScheduleChangeRequest returned error: %v", err)
	}

	auditsBefore := len(seed.AuditEvents())
	claims, err := seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-claim-audit", now, 5*time.Second, 1, testSchedulerClaimAudit("worker-claim-audit"))
	if err != nil || len(claims) != 1 {
		t.Fatalf("claim due jobs: claims=%#v err=%v", claims, err)
	}
	claim := claims[0]
	for _, event := range seed.AuditEvents()[auditsBefore:] {
		if event.Action == "change_request.scheduler_job_claimed" &&
			event.ObjectID == cr.ID &&
			event.CorrelationID == claim.ExecutionKey &&
			event.IdempotencyKey == claim.ExecutionKey &&
			event.ActorID == "system" &&
			event.SourceIP == "internal" {
			return
		}
	}
	t.Fatalf("missing store-owned scheduler claim audit evidence: claim=%#v events=%#v", claim, seed.AuditEvents()[auditsBefore:])
}

func TestWorkflowSchedulerClaimRejectsNonSchedulerAuditBeforeMutation(t *testing.T) {
	seed := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, seed, "scheduler-claim-audit-invalid-requester", []string{rbac.RoleDNSAdmin})
	operatorToken := addAuthenticatedUser(t, seed, "scheduler-claim-audit-invalid-operator", []string{rbac.RoleDNSAdmin})
	srv := newWorkflowScheduleTestServer(seed, nil)
	cr := createApprovedWorkflowScheduleRequest(t, srv, requesterToken, operatorToken, "scheduler-claim-audit-invalid")
	now := time.Now().UTC()
	if _, err := seed.ScheduleChangeRequest(context.Background(), cr.ID, now.Add(-time.Minute), testSchedulerAudit("test.schedule")); err != nil {
		t.Fatalf("ScheduleChangeRequest returned error: %v", err)
	}

	claims, err := seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-claim-audit-invalid", now, 5*time.Second, 1, testSchedulerAudit("test.claim"))
	if !errors.Is(err, store.ErrConflict) || len(claims) != 0 {
		t.Fatalf("invalid claim audit was accepted: claims=%#v err=%v", claims, err)
	}
	reclaimed, err := seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-claim-audit-next", now.Add(time.Second), 5*time.Second, 1, testSchedulerClaimAudit("worker-claim-audit-next"))
	if err != nil || len(reclaimed) != 1 {
		t.Fatalf("invalid claim audit mutated the due job: claims=%#v err=%v", reclaimed, err)
	}
}

func TestWorkflowSchedulerRecoveryRejectsExtremeFutureClockBeforeMutation(t *testing.T) {
	seed := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, seed, "scheduler-recovery-clock-requester", []string{rbac.RoleDNSAdmin})
	operatorToken := addAuthenticatedUser(t, seed, "scheduler-recovery-clock-operator", []string{rbac.RoleDNSAdmin})
	srv := newWorkflowScheduleTestServer(seed, nil)
	cr := createApprovedWorkflowScheduleRequest(t, srv, requesterToken, operatorToken, "scheduler-recovery-clock")
	now := time.Now().UTC()
	if _, err := seed.ScheduleChangeRequest(context.Background(), cr.ID, now.Add(-time.Minute), testSchedulerAudit("test.schedule")); err != nil {
		t.Fatalf("ScheduleChangeRequest returned error: %v", err)
	}
	claims, err := seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-recovery-clock", now, 5*time.Second, 1, testSchedulerClaimAudit("worker-recovery-clock"))
	if err != nil || len(claims) != 1 {
		t.Fatalf("initial claim: claims=%#v err=%v", claims, err)
	}

	recovered, err := seed.RecoverWorkflowScheduleJobs(context.Background(), now.Add(24*time.Hour), testSchedulerRecoveryAudit("worker-recovery-clock"))
	if !errors.Is(err, store.ErrConflict) || recovered != 0 {
		t.Fatalf("extreme future recovery clock = recovered %d error %v, want ErrConflict without mutation", recovered, err)
	}
	reclaimed, err := seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-recovery-clock-next", now.Add(time.Second), 5*time.Second, 1, testSchedulerClaimAudit("worker-recovery-clock-next"))
	if err != nil || len(reclaimed) != 0 {
		t.Fatalf("extreme future recovery cleared the active claim: claims=%#v err=%v", reclaimed, err)
	}

	recovered, err = seed.RecoverWorkflowScheduleJobs(context.Background(), now.Add(6*time.Second), testSchedulerRecoveryAudit("worker-recovery-clock"))
	if err != nil || recovered != 1 {
		t.Fatalf("bounded expired claim recovery: recovered=%d err=%v", recovered, err)
	}
}

func TestWorkflowSchedulerRecoveryRejectsNonSchedulerAuditBeforeMutation(t *testing.T) {
	seed := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, seed, "scheduler-recovery-audit-requester", []string{rbac.RoleDNSAdmin})
	operatorToken := addAuthenticatedUser(t, seed, "scheduler-recovery-audit-operator", []string{rbac.RoleDNSAdmin})
	srv := newWorkflowScheduleTestServer(seed, nil)
	cr := createApprovedWorkflowScheduleRequest(t, srv, requesterToken, operatorToken, "scheduler-recovery-audit")
	now := time.Now().UTC()
	if _, err := seed.ScheduleChangeRequest(context.Background(), cr.ID, now.Add(-time.Minute), testSchedulerAudit("test.schedule")); err != nil {
		t.Fatalf("ScheduleChangeRequest returned error: %v", err)
	}
	claims, err := seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-recovery-audit", now, 5*time.Second, 1, testSchedulerClaimAudit("worker-recovery-audit"))
	if err != nil || len(claims) != 1 {
		t.Fatalf("initial claim: claims=%#v err=%v", claims, err)
	}

	recovered, err := seed.RecoverWorkflowScheduleJobs(context.Background(), now.Add(6*time.Second), testSchedulerAudit("test.recover_human_audit"))
	if !errors.Is(err, store.ErrConflict) || recovered != 0 {
		t.Fatalf("recovery with non-scheduler audit = recovered %d error %v, want ErrConflict without mutation", recovered, err)
	}
	reclaimed, err := seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-recovery-audit-next", now.Add(6*time.Second), 5*time.Second, 1, testSchedulerClaimAudit("worker-recovery-audit-next"))
	if err != nil || len(reclaimed) != 1 || reclaimed[0].Attempt != claims[0].Attempt+1 {
		t.Fatalf("non-scheduler recovery audit cleared or lost the expired claim: claims=%#v err=%v", reclaimed, err)
	}
}

func TestWorkflowSchedulerClaimRejectsExtremeFutureClockBeforeMutation(t *testing.T) {
	seed := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, seed, "scheduler-claim-clock-requester", []string{rbac.RoleDNSAdmin})
	operatorToken := addAuthenticatedUser(t, seed, "scheduler-claim-clock-operator", []string{rbac.RoleDNSAdmin})
	srv := newWorkflowScheduleTestServer(seed, nil)
	cr := createApprovedWorkflowScheduleRequest(t, srv, requesterToken, operatorToken, "scheduler-claim-clock")
	now := time.Now().UTC()
	if _, err := seed.ScheduleChangeRequest(context.Background(), cr.ID, now.Add(-time.Minute), testSchedulerAudit("test.schedule")); err != nil {
		t.Fatalf("ScheduleChangeRequest returned error: %v", err)
	}

	claims, err := seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-claim-clock", now.Add(24*time.Hour), 5*time.Second, 1, testSchedulerClaimAudit("worker-claim-clock"))
	if !errors.Is(err, store.ErrConflict) || len(claims) != 0 {
		t.Fatalf("extreme future claim clock = claims %#v error %v, want ErrConflict without mutation", claims, err)
	}
	claims, err = seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-claim-clock", now, 5*time.Second, 1, testSchedulerClaimAudit("worker-claim-clock"))
	if err != nil || len(claims) != 1 {
		t.Fatalf("extreme future claim clock mutated the due job: claims=%#v err=%v", claims, err)
	}
}

func TestWorkflowSchedulerClaimRejectsExtremePastClockBeforeMutation(t *testing.T) {
	seed := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, seed, "scheduler-claim-past-clock-requester", []string{rbac.RoleDNSAdmin})
	operatorToken := addAuthenticatedUser(t, seed, "scheduler-claim-past-clock-operator", []string{rbac.RoleDNSAdmin})
	srv := newWorkflowScheduleTestServer(seed, nil)
	cr := createApprovedWorkflowScheduleRequest(t, srv, requesterToken, operatorToken, "scheduler-claim-past-clock")
	now := time.Now().UTC()
	if _, err := seed.ScheduleChangeRequest(context.Background(), cr.ID, now.Add(-25*time.Hour), testSchedulerAudit("test.schedule")); err != nil {
		t.Fatalf("ScheduleChangeRequest returned error: %v", err)
	}

	claims, err := seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-claim-past-clock", now.Add(-24*time.Hour), 5*time.Second, 1, testSchedulerClaimAudit("worker-claim-past-clock"))
	if !errors.Is(err, store.ErrConflict) || len(claims) != 0 {
		t.Fatalf("extreme past claim clock = claims %#v error %v, want ErrConflict without mutation", claims, err)
	}
	claims, err = seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-claim-past-clock", now, 5*time.Second, 1, testSchedulerClaimAudit("worker-claim-past-clock"))
	if err != nil || len(claims) != 1 {
		t.Fatalf("extreme past claim clock mutated the due job: claims=%#v err=%v", claims, err)
	}
}

func TestWorkflowSchedulerPreservesPerZoneOrder(t *testing.T) {
	seed := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, seed, "scheduler-order-requester", []string{rbac.RoleDNSAdmin})
	operatorToken := addAuthenticatedUser(t, seed, "scheduler-order-operator", []string{rbac.RoleDNSAdmin})
	srv := newWorkflowScheduleTestServer(seed, nil)
	firstRequest := createApprovedWorkflowScheduleRequest(t, srv, requesterToken, operatorToken, "scheduler-order-first")
	secondRequest := createApprovedWorkflowScheduleRequest(t, srv, requesterToken, operatorToken, "scheduler-order-second")
	now := time.Now().UTC()
	if _, err := seed.ScheduleChangeRequest(context.Background(), firstRequest.ID, now.Add(-2*time.Minute), testSchedulerAudit("test.schedule")); err != nil {
		t.Fatalf("schedule first request: %v", err)
	}
	if _, err := seed.ScheduleChangeRequest(context.Background(), secondRequest.ID, now.Add(-time.Minute), testSchedulerAudit("test.schedule")); err != nil {
		t.Fatalf("schedule second request: %v", err)
	}

	claims, err := seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-order", now, 5*time.Second, 2, testSchedulerClaimAudit("worker-order"))
	if err != nil || len(claims) != 1 || claims[0].ChangeRequestID != firstRequest.ID {
		t.Fatalf("first per-zone claim was not ordered: claims=%#v err=%v", claims, err)
	}
	if err := seed.FinishWorkflowScheduleJob(context.Background(), claims[0], store.WorkflowScheduleFinish{Status: store.WorkflowScheduleJobCompleted}, testSchedulerFinishAudit(claims[0], store.WorkflowScheduleJobCompleted, "success", "", "")); err != nil {
		t.Fatalf("finish first job: %v", err)
	}
	claims, err = seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-order", now.Add(time.Second), 5*time.Second, 2, testSchedulerClaimAudit("worker-order"))
	if err != nil || len(claims) != 1 || claims[0].ChangeRequestID != secondRequest.ID {
		t.Fatalf("second per-zone claim was not released in order: claims=%#v err=%v", claims, err)
	}
}

func TestWorkflowSchedulerRetriesTransientPreExecutionFailure(t *testing.T) {
	seed := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, seed, "scheduler-retry-requester", []string{rbac.RoleDNSAdmin})
	operatorToken := addAuthenticatedUser(t, seed, "scheduler-retry-operator", []string{rbac.RoleDNSAdmin})
	baseServer := newWorkflowScheduleTestServer(seed, nil)
	cr := createApprovedWorkflowScheduleRequest(t, baseServer, requesterToken, operatorToken, "scheduler-retry")
	if _, err := seed.ScheduleChangeRequest(context.Background(), cr.ID, time.Now().UTC().Add(-time.Minute), testSchedulerAudit("test.schedule")); err != nil {
		t.Fatalf("ScheduleChangeRequest returned error: %v", err)
	}

	failing := &failOnceSchedulerStore{Store: seed, changeRequestID: cr.ID, remaining: 1}
	srv := newWorkflowScheduleTestServer(failing, nil)
	result, err := srv.RunWorkflowSchedulerOnce(context.Background(), testWorkflowSchedulerConfig("worker-retry"))
	if err != nil {
		t.Fatalf("RunWorkflowSchedulerOnce returned error: %v", err)
	}
	if result.Claimed != 1 || result.Retried != 1 || result.Succeeded != 0 || result.Dead != 0 {
		t.Fatalf("transient failure was not retained for retry: %#v", result)
	}
	persisted, err := seed.GetChangeRequest(context.Background(), cr.ID)
	if err != nil {
		t.Fatalf("GetChangeRequest returned error: %v", err)
	}
	if persisted.Status != models.ChangeRequestStatusScheduled {
		t.Fatalf("transient pre-execution failure mutated request state: %#v", persisted)
	}
}

func TestWorkflowSchedulerRecoveryDoesNotReplayAmbiguousExecution(t *testing.T) {
	seed := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, seed, "scheduler-recovery-requester", []string{rbac.RoleDNSAdmin})
	operatorToken := addAuthenticatedUser(t, seed, "scheduler-recovery-operator", []string{rbac.RoleDNSAdmin})
	srv := newWorkflowScheduleTestServer(seed, nil)
	cr := createApprovedWorkflowScheduleRequest(t, srv, requesterToken, operatorToken, "scheduler-recovery")
	scheduledFor := time.Now().UTC().Add(-time.Minute)
	if _, err := seed.ScheduleChangeRequest(context.Background(), cr.ID, scheduledFor, testSchedulerAudit("test.schedule")); err != nil {
		t.Fatalf("ScheduleChangeRequest returned error: %v", err)
	}
	claims, err := seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-before-restart", time.Now().UTC(), 5*time.Second, 1, testSchedulerClaimAudit("worker-before-restart"))
	if err != nil || len(claims) != 1 {
		t.Fatalf("claim before simulated restart: claims=%#v err=%v", claims, err)
	}
	if _, err := seed.RecordExecutionStart(context.Background(), cr.ID, store.ExecutionStartCondition{
		ExpectedStatus: models.ChangeRequestStatusScheduled, ExpectedScheduledFor: scheduledFor,
	}, models.ExecutionResult{ChangeRequestID: cr.ID, Type: "execute", Status: "started", Provider: "mock"}, nil, testSchedulerAudit("test.execution_started")); err != nil {
		t.Fatalf("RecordExecutionStart returned error: %v", err)
	}

	recovered, err := seed.RecoverWorkflowScheduleJobs(context.Background(), time.Now().UTC().Add(4*time.Second), testSchedulerRecoveryAudit("worker-before-restart"))
	if err != nil || recovered != 0 {
		t.Fatalf("active execution claim was recovered prematurely: recovered=%d err=%v", recovered, err)
	}
	recovered, err = seed.RecoverWorkflowScheduleJobs(context.Background(), time.Now().UTC().Add(6*time.Second), testSchedulerRecoveryAudit("worker-before-restart"))
	if err != nil || recovered != 1 {
		t.Fatalf("ambiguous expired execution recovery: recovered=%d err=%v", recovered, err)
	}
	claims, err = seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-after-restart", time.Now().UTC().Add(10*time.Second), 5*time.Second, 1, testSchedulerClaimAudit("worker-after-restart"))
	if err != nil || len(claims) != 0 {
		t.Fatalf("ambiguous execution was replayed after restart: claims=%#v err=%v", claims, err)
	}
}

func TestWorkflowSchedulerConfigRejectsUnsafeBounds(t *testing.T) {
	srv := newWorkflowScheduleTestServer(store.NewSeedStore(), nil)
	tests := []WorkflowSchedulerConfig{
		{},
		{WorkerID: " worker ", PollInterval: time.Second, ClaimTTL: 5 * time.Second, BatchSize: 1, RetryBase: time.Second},
		{WorkerID: "worker\none", PollInterval: time.Second, ClaimTTL: 5 * time.Second, BatchSize: 1, RetryBase: time.Second},
		{WorkerID: strings.Repeat("w", 129), PollInterval: time.Second, ClaimTTL: 5 * time.Second, BatchSize: 1, RetryBase: time.Second},
		{WorkerID: "worker", PollInterval: 99 * time.Millisecond, ClaimTTL: 5 * time.Second, BatchSize: 1, RetryBase: time.Second},
		{WorkerID: "worker", PollInterval: time.Second, ClaimTTL: 4 * time.Second, BatchSize: 1, RetryBase: time.Second},
		{WorkerID: "worker", PollInterval: time.Second, ClaimTTL: 5 * time.Second, BatchSize: 51, RetryBase: time.Second},
		{WorkerID: "worker", PollInterval: time.Second, ClaimTTL: 5 * time.Second, BatchSize: 1, RetryBase: 500 * time.Millisecond},
	}
	for index, cfg := range tests {
		if _, err := srv.RunWorkflowSchedulerOnce(context.Background(), cfg); err == nil {
			t.Fatalf("unsafe scheduler config %d was accepted: %#v", index, cfg)
		}
	}
}

func TestWorkflowSchedulerStoreRejectsNonExactClaimOwnerBeforeMutation(t *testing.T) {
	seed := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, seed, "scheduler-owner-requester", []string{rbac.RoleDNSAdmin})
	operatorToken := addAuthenticatedUser(t, seed, "scheduler-owner-operator", []string{rbac.RoleDNSAdmin})
	srv := newWorkflowScheduleTestServer(seed, nil)
	cr := createApprovedWorkflowScheduleRequest(t, srv, requesterToken, operatorToken, "scheduler-owner")
	now := time.Now().UTC()
	if _, err := seed.ScheduleChangeRequest(context.Background(), cr.ID, now.Add(-time.Minute), testSchedulerAudit("test.schedule")); err != nil {
		t.Fatalf("ScheduleChangeRequest returned error: %v", err)
	}

	claims, err := seed.ClaimDueWorkflowScheduleJobs(context.Background(), " worker-owner ", now, 5*time.Second, 1, testSchedulerClaimAudit(" worker-owner "))
	if err == nil || len(claims) != 0 {
		t.Fatalf("padded owner claim should fail closed before mutation: claims=%#v err=%v", claims, err)
	}

	claims, err = seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-owner", now, 5*time.Second, 1, testSchedulerClaimAudit("worker-owner"))
	if err != nil || len(claims) != 1 {
		t.Fatalf("valid owner should claim the still-due job: claims=%#v err=%v", claims, err)
	}
}

func TestWorkflowSchedulerStoreRejectsUnsafeClaimBoundsBeforeMutation(t *testing.T) {
	seed := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, seed, "scheduler-claim-bounds-requester", []string{rbac.RoleDNSAdmin})
	operatorToken := addAuthenticatedUser(t, seed, "scheduler-claim-bounds-operator", []string{rbac.RoleDNSAdmin})
	srv := newWorkflowScheduleTestServer(seed, nil)
	cr := createApprovedWorkflowScheduleRequest(t, srv, requesterToken, operatorToken, "scheduler-claim-bounds")
	now := time.Now().UTC()
	if _, err := seed.ScheduleChangeRequest(context.Background(), cr.ID, now.Add(-time.Minute), testSchedulerAudit("test.schedule")); err != nil {
		t.Fatalf("ScheduleChangeRequest returned error: %v", err)
	}

	claims, err := seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-claim-bounds", now, time.Second, 1, testSchedulerClaimAudit("worker-claim-bounds"))
	if err == nil || len(claims) != 0 {
		t.Fatalf("short claim lease should fail closed before mutation: claims=%#v err=%v", claims, err)
	}

	claims, err = seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-claim-bounds", now, 16*time.Minute, 1, testSchedulerClaimAudit("worker-claim-bounds"))
	if err == nil || len(claims) != 0 {
		t.Fatalf("overlong claim lease should fail closed before mutation: claims=%#v err=%v", claims, err)
	}

	claims, err = seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-claim-bounds", now, 5*time.Second, 101, testSchedulerClaimAudit("worker-claim-bounds"))
	if err == nil || len(claims) != 0 {
		t.Fatalf("oversized claim limit should fail closed before mutation: claims=%#v err=%v", claims, err)
	}

	claims, err = seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-claim-bounds", now, 5*time.Second, 1, testSchedulerClaimAudit("worker-claim-bounds"))
	if err != nil || len(claims) != 1 {
		t.Fatalf("valid bounded claim should still claim the due job: claims=%#v err=%v", claims, err)
	}
}

func TestWorkflowSchedulerStoreRejectsNonFutureRetryAvailabilityBeforeMutation(t *testing.T) {
	seed := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, seed, "scheduler-retry-time-requester", []string{rbac.RoleDNSAdmin})
	operatorToken := addAuthenticatedUser(t, seed, "scheduler-retry-time-operator", []string{rbac.RoleDNSAdmin})
	srv := newWorkflowScheduleTestServer(seed, nil)
	cr := createApprovedWorkflowScheduleRequest(t, srv, requesterToken, operatorToken, "scheduler-retry-time")
	now := time.Now().UTC()
	if _, err := seed.ScheduleChangeRequest(context.Background(), cr.ID, now.Add(-time.Minute), testSchedulerAudit("test.schedule")); err != nil {
		t.Fatalf("ScheduleChangeRequest returned error: %v", err)
	}
	claims, err := seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-retry-time", now, 5*time.Second, 1, testSchedulerClaimAudit("worker-retry-time"))
	if err != nil || len(claims) != 1 {
		t.Fatalf("initial claim: claims=%#v err=%v", claims, err)
	}

	err = seed.FinishWorkflowScheduleJob(context.Background(), claims[0], store.WorkflowScheduleFinish{Status: store.WorkflowScheduleJobRetry}, testSchedulerAudit("test.retry_missing_available_at"))
	if err == nil {
		t.Fatalf("retry finish without AvailableAt should fail closed before mutation")
	}
	reclaimed, err := seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-retry-time-next", now.Add(time.Second), 5*time.Second, 1, testSchedulerClaimAudit("worker-retry-time-next"))
	if err != nil || len(reclaimed) != 0 {
		t.Fatalf("missing retry time cleared the active claim: claims=%#v err=%v", reclaimed, err)
	}

	err = seed.FinishWorkflowScheduleJob(context.Background(), claims[0], store.WorkflowScheduleFinish{Status: store.WorkflowScheduleJobRetry, AvailableAt: now.Add(-time.Second)}, testSchedulerAudit("test.retry_past_available_at"))
	if err == nil {
		t.Fatalf("retry finish with past AvailableAt should fail closed before mutation")
	}
	reclaimed, err = seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-retry-time-next", now.Add(2*time.Second), 5*time.Second, 1, testSchedulerClaimAudit("worker-retry-time-next"))
	if err != nil || len(reclaimed) != 0 {
		t.Fatalf("past retry time cleared the active claim: claims=%#v err=%v", reclaimed, err)
	}

	retryAt := now.Add(30 * time.Second)
	if err := seed.FinishWorkflowScheduleJob(context.Background(), claims[0], store.WorkflowScheduleFinish{
		Status:       store.WorkflowScheduleJobRetry,
		AvailableAt:  retryAt,
		ErrorCode:    "SCHEDULER_READ_FAILED",
		ErrorMessage: "temporary scheduler read failure",
	}, testSchedulerFinishAudit(claims[0], store.WorkflowScheduleJobRetry, "failure", "SCHEDULER_READ_FAILED", "temporary scheduler read failure")); err != nil {
		t.Fatalf("retry finish with AvailableAt returned error: %v", err)
	}
	reclaimed, err = seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-retry-time-next", retryAt.Add(-time.Second), 5*time.Second, 1, testSchedulerClaimAudit("worker-retry-time-next"))
	if err != nil || len(reclaimed) != 0 {
		t.Fatalf("retry became claimable before explicit AvailableAt: claims=%#v err=%v", reclaimed, err)
	}
	reclaimed, err = seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-retry-time-next", retryAt, 5*time.Second, 1, testSchedulerClaimAudit("worker-retry-time-next"))
	if err != nil || len(reclaimed) != 1 || reclaimed[0].Attempt != 2 {
		t.Fatalf("retry was not claimable at explicit AvailableAt: claims=%#v err=%v", reclaimed, err)
	}
}

func TestWorkflowSchedulerStoreRejectsExtremeFutureRetryAvailabilityBeforeMutation(t *testing.T) {
	seed := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, seed, "scheduler-retry-future-bound-requester", []string{rbac.RoleDNSAdmin})
	operatorToken := addAuthenticatedUser(t, seed, "scheduler-retry-future-bound-operator", []string{rbac.RoleDNSAdmin})
	srv := newWorkflowScheduleTestServer(seed, nil)
	cr := createApprovedWorkflowScheduleRequest(t, srv, requesterToken, operatorToken, "scheduler-retry-future-bound")
	now := time.Now().UTC()
	if _, err := seed.ScheduleChangeRequest(context.Background(), cr.ID, now.Add(-time.Minute), testSchedulerAudit("test.schedule")); err != nil {
		t.Fatalf("ScheduleChangeRequest returned error: %v", err)
	}
	claims, err := seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-retry-future-bound", now, 5*time.Second, 1, testSchedulerClaimAudit("worker-retry-future-bound"))
	if err != nil || len(claims) != 1 {
		t.Fatalf("initial claim: claims=%#v err=%v", claims, err)
	}

	err = seed.FinishWorkflowScheduleJob(context.Background(), claims[0], store.WorkflowScheduleFinish{
		Status:       store.WorkflowScheduleJobRetry,
		AvailableAt:  now.Add(24 * time.Hour),
		ErrorCode:    "SCHEDULER_READ_FAILED",
		ErrorMessage: "temporary scheduler read failure",
	}, testSchedulerAudit("test.retry_extreme_future_available_at"))
	if !errors.Is(err, store.ErrConflict) {
		t.Fatalf("extreme future retry availability error=%v, want ErrConflict", err)
	}
	reclaimed, err := seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-retry-future-bound-next", now.Add(time.Second), 5*time.Second, 1, testSchedulerClaimAudit("worker-retry-future-bound-next"))
	if err != nil || len(reclaimed) != 0 {
		t.Fatalf("extreme future retry availability cleared the active claim: claims=%#v err=%v", reclaimed, err)
	}

	retryAt := now.Add(30 * time.Second)
	if err := seed.FinishWorkflowScheduleJob(context.Background(), claims[0], store.WorkflowScheduleFinish{
		Status:       store.WorkflowScheduleJobRetry,
		AvailableAt:  retryAt,
		ErrorCode:    "SCHEDULER_READ_FAILED",
		ErrorMessage: "temporary scheduler read failure",
	}, testSchedulerFinishAudit(claims[0], store.WorkflowScheduleJobRetry, "failure", "SCHEDULER_READ_FAILED", "temporary scheduler read failure")); err != nil {
		t.Fatalf("bounded future retry availability returned error: %v", err)
	}
}

func TestWorkflowSchedulerStoreRejectsNonExactFinishEvidenceBeforeMutation(t *testing.T) {
	seed := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, seed, "scheduler-finish-evidence-requester", []string{rbac.RoleDNSAdmin})
	operatorToken := addAuthenticatedUser(t, seed, "scheduler-finish-evidence-operator", []string{rbac.RoleDNSAdmin})
	srv := newWorkflowScheduleTestServer(seed, nil)
	cr := createApprovedWorkflowScheduleRequest(t, srv, requesterToken, operatorToken, "scheduler-finish-evidence")
	now := time.Now().UTC()
	if _, err := seed.ScheduleChangeRequest(context.Background(), cr.ID, now.Add(-time.Minute), testSchedulerAudit("test.schedule")); err != nil {
		t.Fatalf("ScheduleChangeRequest returned error: %v", err)
	}
	claims, err := seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-finish-evidence", now, 5*time.Second, 1, testSchedulerClaimAudit("worker-finish-evidence"))
	if err != nil || len(claims) != 1 {
		t.Fatalf("initial claim: claims=%#v err=%v", claims, err)
	}

	retryAt := now.Add(30 * time.Second)
	err = seed.FinishWorkflowScheduleJob(context.Background(), claims[0], store.WorkflowScheduleFinish{
		Status:      store.WorkflowScheduleJobRetry,
		AvailableAt: retryAt,
	}, testSchedulerAudit("test.retry_missing_failure_evidence"))
	if !errors.Is(err, store.ErrConflict) {
		t.Fatalf("retry finish without failure evidence error=%v, want ErrConflict", err)
	}
	reclaimed, err := seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-finish-evidence-next", now.Add(time.Second), 5*time.Second, 1, testSchedulerClaimAudit("worker-finish-evidence-next"))
	if err != nil || len(reclaimed) != 0 {
		t.Fatalf("missing failure evidence cleared the active claim: claims=%#v err=%v", reclaimed, err)
	}

	err = seed.FinishWorkflowScheduleJob(context.Background(), claims[0], store.WorkflowScheduleFinish{
		Status:       store.WorkflowScheduleJobRetry,
		AvailableAt:  retryAt,
		ErrorCode:    " SCHEDULER_READ_FAILED ",
		ErrorMessage: "temporary scheduler read failure",
	}, testSchedulerAudit("test.retry_padded_error_code"))
	if err == nil {
		t.Fatalf("retry finish with padded error code should fail closed before mutation")
	}
	reclaimed, err = seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-finish-evidence-next", now.Add(2*time.Second), 5*time.Second, 1, testSchedulerClaimAudit("worker-finish-evidence-next"))
	if err != nil || len(reclaimed) != 0 {
		t.Fatalf("padded finish evidence cleared the active claim: claims=%#v err=%v", reclaimed, err)
	}

	err = seed.FinishWorkflowScheduleJob(context.Background(), claims[0], store.WorkflowScheduleFinish{
		Status:       store.WorkflowScheduleJobRetry,
		AvailableAt:  retryAt,
		ErrorCode:    "SCHEDULER_READ_FAILED",
		ErrorMessage: "temporary scheduler read failure\nretry pending",
	}, testSchedulerAudit("test.retry_control_error_message"))
	if err == nil {
		t.Fatalf("retry finish with control-character evidence should fail closed before mutation")
	}
	reclaimed, err = seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-finish-evidence-next", now.Add(3*time.Second), 5*time.Second, 1, testSchedulerClaimAudit("worker-finish-evidence-next"))
	if err != nil || len(reclaimed) != 0 {
		t.Fatalf("control-character finish evidence cleared the active claim: claims=%#v err=%v", reclaimed, err)
	}

	err = seed.FinishWorkflowScheduleJob(context.Background(), claims[0], store.WorkflowScheduleFinish{
		Status:    store.WorkflowScheduleJobDead,
		ErrorCode: "SCHEDULER_READ_FAILED",
	}, testSchedulerAudit("test.dead_missing_error_message"))
	if !errors.Is(err, store.ErrConflict) {
		t.Fatalf("dead finish without error message error=%v, want ErrConflict", err)
	}
	reclaimed, err = seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-finish-evidence-next", now.Add(4*time.Second), 5*time.Second, 1, testSchedulerClaimAudit("worker-finish-evidence-next"))
	if err != nil || len(reclaimed) != 0 {
		t.Fatalf("dead finish without error message cleared the active claim: claims=%#v err=%v", reclaimed, err)
	}

	err = seed.FinishWorkflowScheduleJob(context.Background(), claims[0], store.WorkflowScheduleFinish{
		Status:       store.WorkflowScheduleJobRetry,
		AvailableAt:  retryAt,
		ErrorMessage: "temporary scheduler read failure",
	}, testSchedulerAudit("test.retry_message_without_code"))
	if err == nil {
		t.Fatalf("retry finish with message but no error code should fail closed before mutation")
	}
	reclaimed, err = seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-finish-evidence-next", now.Add(4*time.Second), 5*time.Second, 1, testSchedulerClaimAudit("worker-finish-evidence-next"))
	if err != nil || len(reclaimed) != 0 {
		t.Fatalf("message-only finish evidence cleared the active claim: claims=%#v err=%v", reclaimed, err)
	}

	err = seed.FinishWorkflowScheduleJob(context.Background(), claims[0], store.WorkflowScheduleFinish{
		Status:       store.WorkflowScheduleJobRetry,
		AvailableAt:  retryAt,
		ErrorCode:    "scheduler_read_failed",
		ErrorMessage: "temporary scheduler read failure",
	}, testSchedulerAudit("test.retry_lowercase_error_code"))
	if !errors.Is(err, store.ErrConflict) {
		t.Fatalf("retry finish with lowercase error code error=%v, want ErrConflict", err)
	}
	reclaimed, err = seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-finish-evidence-next", now.Add(4*time.Second), 5*time.Second, 1, testSchedulerClaimAudit("worker-finish-evidence-next"))
	if err != nil || len(reclaimed) != 0 {
		t.Fatalf("lowercase finish error code cleared the active claim: claims=%#v err=%v", reclaimed, err)
	}

	if err := seed.FinishWorkflowScheduleJob(context.Background(), claims[0], store.WorkflowScheduleFinish{
		Status:       store.WorkflowScheduleJobRetry,
		AvailableAt:  retryAt,
		ErrorCode:    "SCHEDULER_READ_FAILED",
		ErrorMessage: "temporary scheduler read failure",
	}, testSchedulerFinishAudit(claims[0], store.WorkflowScheduleJobRetry, "failure", "SCHEDULER_READ_FAILED", "temporary scheduler read failure")); err != nil {
		t.Fatalf("retry finish with exact evidence returned error: %v", err)
	}
	reclaimed, err = seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-finish-evidence-next", retryAt, 5*time.Second, 1, testSchedulerClaimAudit("worker-finish-evidence-next"))
	if err != nil || len(reclaimed) != 1 || reclaimed[0].Attempt != 2 {
		t.Fatalf("valid retry finish did not release the job at explicit AvailableAt: claims=%#v err=%v", reclaimed, err)
	}
}

func TestWorkflowSchedulerResponseErrorNormalizesDurableFinishEvidence(t *testing.T) {
	rec := &schedulerResponseRecorder{}
	writeError(rec, httptest.NewRequest(http.MethodPost, "/scheduler", nil), http.StatusTooManyRequests,
		" scheduler-read-failed ", " temporary scheduler read failure\nretry pending ")

	code, message := schedulerResponseError(rec)
	if code != "SCHEDULER_READ_FAILED" || message != "temporary scheduler read failure retry pending" {
		t.Fatalf("normalized scheduler response error = %q/%q, want exact durable finish evidence", code, message)
	}
}

func TestWorkflowSchedulerStoreRejectsContradictoryFinishAuditBeforeMutation(t *testing.T) {
	seed := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, seed, "scheduler-finish-audit-requester", []string{rbac.RoleDNSAdmin})
	operatorToken := addAuthenticatedUser(t, seed, "scheduler-finish-audit-operator", []string{rbac.RoleDNSAdmin})
	srv := newWorkflowScheduleTestServer(seed, nil)
	cr := createApprovedWorkflowScheduleRequest(t, srv, requesterToken, operatorToken, "scheduler-finish-audit")
	now := time.Now().UTC()
	if _, err := seed.ScheduleChangeRequest(context.Background(), cr.ID, now.Add(-time.Minute), testSchedulerAudit("test.schedule")); err != nil {
		t.Fatalf("ScheduleChangeRequest returned error: %v", err)
	}
	claims, err := seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-finish-audit", now, 5*time.Second, 1, testSchedulerClaimAudit("worker-finish-audit"))
	if err != nil || len(claims) != 1 {
		t.Fatalf("initial claim: claims=%#v err=%v", claims, err)
	}

	retryAt := now.Add(30 * time.Second)
	finish := store.WorkflowScheduleFinish{
		Status:       store.WorkflowScheduleJobRetry,
		AvailableAt:  retryAt,
		ErrorCode:    "SCHEDULER_READ_FAILED",
		ErrorMessage: "temporary scheduler read failure",
	}
	err = seed.FinishWorkflowScheduleJob(context.Background(), claims[0], finish, testSchedulerAudit("test.retry_success_audit"))
	if !errors.Is(err, store.ErrConflict) {
		t.Fatalf("retry finish with success audit error=%v, want ErrConflict", err)
	}
	reclaimed, err := seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-finish-audit-next", now.Add(time.Second), 5*time.Second, 1, testSchedulerClaimAudit("worker-finish-audit-next"))
	if err != nil || len(reclaimed) != 0 {
		t.Fatalf("contradictory finish audit cleared the active claim: claims=%#v err=%v", reclaimed, err)
	}

	err = seed.FinishWorkflowScheduleJob(context.Background(), claims[0], finish, testSchedulerFailureAudit("test.retry_failure_audit", finish.ErrorCode, finish.ErrorMessage))
	if !errors.Is(err, store.ErrConflict) {
		t.Fatalf("retry finish with non-scheduler audit metadata error=%v, want ErrConflict", err)
	}
	reclaimed, err = seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-finish-audit-next", now.Add(2*time.Second), 5*time.Second, 1, testSchedulerClaimAudit("worker-finish-audit-next"))
	if err != nil || len(reclaimed) != 0 {
		t.Fatalf("non-scheduler finish audit cleared the active claim: claims=%#v err=%v", reclaimed, err)
	}

	humanAudit := testSchedulerFinishAudit(claims[0], store.WorkflowScheduleJobRetry, "failure", finish.ErrorCode, finish.ErrorMessage)
	humanAudit.ActorID = "operator-1"
	humanAudit.ActorType = "user"
	humanAudit.ActorDisplayName = "Operator One"
	err = seed.FinishWorkflowScheduleJob(context.Background(), claims[0], finish, humanAudit)
	if !errors.Is(err, store.ErrConflict) {
		t.Fatalf("retry finish with human scheduler audit actor error=%v, want ErrConflict", err)
	}
	reclaimed, err = seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-finish-audit-next", now.Add(3*time.Second), 5*time.Second, 1, testSchedulerClaimAudit("worker-finish-audit-next"))
	if err != nil || len(reclaimed) != 0 {
		t.Fatalf("human scheduler audit actor cleared the active claim: claims=%#v err=%v", reclaimed, err)
	}

	userPrincipalAudit := testSchedulerFinishAudit(claims[0], store.WorkflowScheduleJobRetry, "failure", finish.ErrorCode, finish.ErrorMessage)
	userPrincipalAudit.ActorUserID = "00000000-0000-0000-0000-000000000001"
	err = seed.FinishWorkflowScheduleJob(context.Background(), claims[0], finish, userPrincipalAudit)
	if !errors.Is(err, store.ErrConflict) {
		t.Fatalf("retry finish with scheduler audit user principal error=%v, want ErrConflict", err)
	}
	reclaimed, err = seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-finish-audit-next", now.Add(3500*time.Millisecond), 5*time.Second, 1, testSchedulerClaimAudit("worker-finish-audit-next"))
	if err != nil || len(reclaimed) != 0 {
		t.Fatalf("scheduler audit user principal cleared the active claim: claims=%#v err=%v", reclaimed, err)
	}

	staleAudit := testSchedulerFinishAudit(claims[0], store.WorkflowScheduleJobRetry, "failure", finish.ErrorCode, finish.ErrorMessage)
	staleAudit.CreatedAt = now.Add(-24 * time.Hour)
	err = seed.FinishWorkflowScheduleJob(context.Background(), claims[0], finish, staleAudit)
	if !errors.Is(err, store.ErrConflict) {
		t.Fatalf("retry finish with stale scheduler audit time error=%v, want ErrConflict", err)
	}
	reclaimed, err = seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-finish-audit-next", now.Add(4*time.Second), 5*time.Second, 1, testSchedulerClaimAudit("worker-finish-audit-next"))
	if err != nil || len(reclaimed) != 0 {
		t.Fatalf("stale scheduler audit time cleared the active claim: claims=%#v err=%v", reclaimed, err)
	}

	prehashedAudit := testSchedulerFinishAudit(claims[0], store.WorkflowScheduleJobRetry, "failure", finish.ErrorCode, finish.ErrorMessage)
	prehashedAudit.PreviousHash = "caller-previous-hash"
	prehashedAudit.EventHash = "caller-event-hash"
	prehashedAudit.HashAlgorithm = "caller-hash-algorithm"
	err = seed.FinishWorkflowScheduleJob(context.Background(), claims[0], finish, prehashedAudit)
	if !errors.Is(err, store.ErrConflict) {
		t.Fatalf("retry finish with caller-supplied audit hash material error=%v, want ErrConflict", err)
	}
	reclaimed, err = seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-finish-audit-next", now.Add(4500*time.Millisecond), 5*time.Second, 1, testSchedulerClaimAudit("worker-finish-audit-next"))
	if err != nil || len(reclaimed) != 0 {
		t.Fatalf("caller-supplied scheduler audit hash material cleared the active claim: claims=%#v err=%v", reclaimed, err)
	}

	projectionAudit := testSchedulerFinishAudit(claims[0], store.WorkflowScheduleJobRetry, "failure", finish.ErrorCode, finish.ErrorMessage)
	projectionAudit.BeforeValue = map[string]any{"status": "claimed", "operator": "operator-1"}
	projectionAudit.Diff = map[string]any{"status": "retry", "operator": "operator-1"}
	err = seed.FinishWorkflowScheduleJob(context.Background(), claims[0], finish, projectionAudit)
	if !errors.Is(err, store.ErrConflict) {
		t.Fatalf("retry finish with caller-supplied audit projection error=%v, want ErrConflict", err)
	}
	reclaimed, err = seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-finish-audit-next", now.Add(4750*time.Millisecond), 5*time.Second, 1, testSchedulerClaimAudit("worker-finish-audit-next"))
	if err != nil || len(reclaimed) != 0 {
		t.Fatalf("caller-supplied scheduler audit projection cleared the active claim: claims=%#v err=%v", reclaimed, err)
	}

	identifiedAudit := testSchedulerFinishAudit(claims[0], store.WorkflowScheduleJobRetry, "failure", finish.ErrorCode, finish.ErrorMessage)
	identifiedAudit.ID = "caller-scheduler-finish-audit-id"
	err = seed.FinishWorkflowScheduleJob(context.Background(), claims[0], finish, identifiedAudit)
	if !errors.Is(err, store.ErrConflict) {
		t.Fatalf("retry finish with caller-supplied audit ID error=%v, want ErrConflict", err)
	}
	reclaimed, err = seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-finish-audit-next", now.Add(4900*time.Millisecond), 5*time.Second, 1, testSchedulerClaimAudit("worker-finish-audit-next"))
	if err != nil || len(reclaimed) != 0 {
		t.Fatalf("caller-supplied scheduler audit ID cleared the active claim: claims=%#v err=%v", reclaimed, err)
	}

	err = seed.FinishWorkflowScheduleJob(context.Background(), claims[0], finish, testSchedulerFinishAudit(claims[0], store.WorkflowScheduleJobRetry, "failure", finish.ErrorCode, finish.ErrorMessage))
	if err != nil {
		t.Fatalf("retry finish with scheduler failure audit returned error: %v", err)
	}
	reclaimed, err = seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-finish-audit-next", retryAt, 5*time.Second, 1, testSchedulerClaimAudit("worker-finish-audit-next"))
	if err != nil || len(reclaimed) != 1 || reclaimed[0].Attempt != 2 {
		t.Fatalf("valid retry finish did not release the job at explicit AvailableAt: claims=%#v err=%v", reclaimed, err)
	}
}

func TestWorkflowSchedulerStoreRejectsTerminalFinishContradictionsBeforeMutation(t *testing.T) {
	seed := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, seed, "scheduler-terminal-finish-requester", []string{rbac.RoleDNSAdmin})
	operatorToken := addAuthenticatedUser(t, seed, "scheduler-terminal-finish-operator", []string{rbac.RoleDNSAdmin})
	srv := newWorkflowScheduleTestServer(seed, nil)
	cr := createApprovedWorkflowScheduleRequest(t, srv, requesterToken, operatorToken, "scheduler-terminal-finish")
	now := time.Now().UTC()
	if _, err := seed.ScheduleChangeRequest(context.Background(), cr.ID, now.Add(-time.Minute), testSchedulerAudit("test.schedule")); err != nil {
		t.Fatalf("ScheduleChangeRequest returned error: %v", err)
	}
	claims, err := seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-terminal-finish", now, 5*time.Second, 1, testSchedulerClaimAudit("worker-terminal-finish"))
	if err != nil || len(claims) != 1 {
		t.Fatalf("initial claim: claims=%#v err=%v", claims, err)
	}

	err = seed.FinishWorkflowScheduleJob(context.Background(), claims[0], store.WorkflowScheduleFinish{
		Status:       store.WorkflowScheduleJobCompleted,
		ErrorCode:    "SCHEDULER_READ_FAILED",
		ErrorMessage: "temporary scheduler read failure",
	}, testSchedulerAudit("test.complete_with_error"))
	if err == nil {
		t.Fatalf("completed finish with error evidence should fail closed before mutation")
	}
	reclaimed, err := seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-terminal-finish-next", now.Add(time.Second), 5*time.Second, 1, testSchedulerClaimAudit("worker-terminal-finish-next"))
	if err != nil || len(reclaimed) != 0 {
		t.Fatalf("contradictory completed finish cleared the active claim: claims=%#v err=%v", reclaimed, err)
	}

	err = seed.FinishWorkflowScheduleJob(context.Background(), claims[0], store.WorkflowScheduleFinish{
		Status:       store.WorkflowScheduleJobDead,
		AvailableAt:  now.Add(30 * time.Second),
		ErrorCode:    "SCHEDULER_READ_FAILED",
		ErrorMessage: "temporary scheduler read failure",
	}, testSchedulerAudit("test.dead_with_retry_time"))
	if err == nil {
		t.Fatalf("dead finish with retry availability should fail closed before mutation")
	}
	reclaimed, err = seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-terminal-finish-next", now.Add(2*time.Second), 5*time.Second, 1, testSchedulerClaimAudit("worker-terminal-finish-next"))
	if err != nil || len(reclaimed) != 0 {
		t.Fatalf("dead finish retry availability cleared the active claim: claims=%#v err=%v", reclaimed, err)
	}

	if err := seed.FinishWorkflowScheduleJob(context.Background(), claims[0], store.WorkflowScheduleFinish{Status: store.WorkflowScheduleJobCompleted}, testSchedulerFinishAudit(claims[0], store.WorkflowScheduleJobCompleted, "success", "", "")); err != nil {
		t.Fatalf("completed finish without contradictory evidence returned error: %v", err)
	}
	reclaimed, err = seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-terminal-finish-next", now.Add(6*time.Second), 5*time.Second, 1, testSchedulerClaimAudit("worker-terminal-finish-next"))
	if err != nil || len(reclaimed) != 0 {
		t.Fatalf("completed job was claimable after terminal finish: claims=%#v err=%v", reclaimed, err)
	}
}

func TestWorkflowSchedulerStoreRejectsMalformedFinishClaimBeforeMutation(t *testing.T) {
	seed := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, seed, "scheduler-finish-claim-requester", []string{rbac.RoleDNSAdmin})
	operatorToken := addAuthenticatedUser(t, seed, "scheduler-finish-claim-operator", []string{rbac.RoleDNSAdmin})
	srv := newWorkflowScheduleTestServer(seed, nil)
	cr := createApprovedWorkflowScheduleRequest(t, srv, requesterToken, operatorToken, "scheduler-finish-claim")
	now := time.Now().UTC()
	if _, err := seed.ScheduleChangeRequest(context.Background(), cr.ID, now.Add(-time.Minute), testSchedulerAudit("test.schedule")); err != nil {
		t.Fatalf("ScheduleChangeRequest returned error: %v", err)
	}
	claims, err := seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-finish-claim", now, 5*time.Second, 1, testSchedulerClaimAudit("worker-finish-claim"))
	if err != nil || len(claims) != 1 {
		t.Fatalf("initial claim: claims=%#v err=%v", claims, err)
	}

	malformedAttempt := claims[0]
	malformedAttempt.Attempt = 0
	err = seed.FinishWorkflowScheduleJob(context.Background(), malformedAttempt, store.WorkflowScheduleFinish{Status: store.WorkflowScheduleJobCompleted}, testSchedulerAudit("test.complete_zero_attempt"))
	if err == nil {
		t.Fatalf("finish claim with zero attempt should fail closed before mutation")
	}
	reclaimed, err := seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-finish-claim-next", now.Add(time.Second), 5*time.Second, 1, testSchedulerClaimAudit("worker-finish-claim-next"))
	if err != nil || len(reclaimed) != 0 {
		t.Fatalf("zero-attempt finish claim cleared the active claim: claims=%#v err=%v", reclaimed, err)
	}

	malformedID := claims[0]
	malformedID.ChangeRequestID = " " + malformedID.ChangeRequestID + " "
	err = seed.FinishWorkflowScheduleJob(context.Background(), malformedID, store.WorkflowScheduleFinish{Status: store.WorkflowScheduleJobCompleted}, testSchedulerAudit("test.complete_padded_change_request"))
	if !errors.Is(err, store.ErrConflict) {
		t.Fatalf("padded finish claim identity error=%v, want ErrConflict", err)
	}
	reclaimed, err = seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-finish-claim-next", now.Add(2*time.Second), 5*time.Second, 1, testSchedulerClaimAudit("worker-finish-claim-next"))
	if err != nil || len(reclaimed) != 0 {
		t.Fatalf("padded finish claim identity cleared the active claim: claims=%#v err=%v", reclaimed, err)
	}

	if err := seed.FinishWorkflowScheduleJob(context.Background(), claims[0], store.WorkflowScheduleFinish{Status: store.WorkflowScheduleJobCompleted}, testSchedulerFinishAudit(claims[0], store.WorkflowScheduleJobCompleted, "success", "", "")); err != nil {
		t.Fatalf("valid finish claim returned error: %v", err)
	}
	reclaimed, err = seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-finish-claim-next", now.Add(6*time.Second), 5*time.Second, 1, testSchedulerClaimAudit("worker-finish-claim-next"))
	if err != nil || len(reclaimed) != 0 {
		t.Fatalf("completed job was claimable after valid finish: claims=%#v err=%v", reclaimed, err)
	}
}

func TestWorkflowSchedulerStoreRejectsMismatchedFinishClaimBeforeMutation(t *testing.T) {
	seed := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, seed, "scheduler-finish-match-requester", []string{rbac.RoleDNSAdmin})
	operatorToken := addAuthenticatedUser(t, seed, "scheduler-finish-match-operator", []string{rbac.RoleDNSAdmin})
	srv := newWorkflowScheduleTestServer(seed, nil)
	cr := createApprovedWorkflowScheduleRequest(t, srv, requesterToken, operatorToken, "scheduler-finish-match")
	now := time.Now().UTC()
	if _, err := seed.ScheduleChangeRequest(context.Background(), cr.ID, now.Add(-time.Minute), testSchedulerAudit("test.schedule")); err != nil {
		t.Fatalf("ScheduleChangeRequest returned error: %v", err)
	}
	claims, err := seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-finish-match", now, 5*time.Second, 1, testSchedulerClaimAudit("worker-finish-match"))
	if err != nil || len(claims) != 1 {
		t.Fatalf("initial claim: claims=%#v err=%v", claims, err)
	}

	mismatchedAttempt := claims[0]
	mismatchedAttempt.Attempt++
	err = seed.FinishWorkflowScheduleJob(context.Background(), mismatchedAttempt, store.WorkflowScheduleFinish{Status: store.WorkflowScheduleJobCompleted}, testSchedulerAudit("test.complete_wrong_attempt"))
	if err == nil {
		t.Fatalf("finish claim with mismatched attempt should fail closed before mutation")
	}
	reclaimed, err := seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-finish-match-next", now.Add(time.Second), 5*time.Second, 1, testSchedulerClaimAudit("worker-finish-match-next"))
	if err != nil || len(reclaimed) != 0 {
		t.Fatalf("mismatched attempt finish claim cleared the active claim: claims=%#v err=%v", reclaimed, err)
	}

	mismatchedExecution := claims[0]
	mismatchedExecution.ExecutionKey += "-stale"
	err = seed.FinishWorkflowScheduleJob(context.Background(), mismatchedExecution, store.WorkflowScheduleFinish{Status: store.WorkflowScheduleJobCompleted}, testSchedulerAudit("test.complete_wrong_execution_key"))
	if err == nil {
		t.Fatalf("finish claim with mismatched execution key should fail closed before mutation")
	}
	reclaimed, err = seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-finish-match-next", now.Add(2*time.Second), 5*time.Second, 1, testSchedulerClaimAudit("worker-finish-match-next"))
	if err != nil || len(reclaimed) != 0 {
		t.Fatalf("mismatched execution key finish claim cleared the active claim: claims=%#v err=%v", reclaimed, err)
	}

	mismatchedSchedule := claims[0]
	mismatchedSchedule.ScheduledFor = mismatchedSchedule.ScheduledFor.Add(time.Second)
	err = seed.FinishWorkflowScheduleJob(context.Background(), mismatchedSchedule, store.WorkflowScheduleFinish{Status: store.WorkflowScheduleJobCompleted}, testSchedulerAudit("test.complete_wrong_schedule"))
	if err == nil {
		t.Fatalf("finish claim with mismatched schedule should fail closed before mutation")
	}
	reclaimed, err = seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-finish-match-next", now.Add(3*time.Second), 5*time.Second, 1, testSchedulerClaimAudit("worker-finish-match-next"))
	if err != nil || len(reclaimed) != 0 {
		t.Fatalf("mismatched schedule finish claim cleared the active claim: claims=%#v err=%v", reclaimed, err)
	}

	if err := seed.FinishWorkflowScheduleJob(context.Background(), claims[0], store.WorkflowScheduleFinish{Status: store.WorkflowScheduleJobCompleted}, testSchedulerFinishAudit(claims[0], store.WorkflowScheduleJobCompleted, "success", "", "")); err != nil {
		t.Fatalf("valid finish claim returned error: %v", err)
	}
	reclaimed, err = seed.ClaimDueWorkflowScheduleJobs(context.Background(), "worker-finish-match-next", now.Add(6*time.Second), 5*time.Second, 1, testSchedulerClaimAudit("worker-finish-match-next"))
	if err != nil || len(reclaimed) != 0 {
		t.Fatalf("completed job was claimable after valid finish: claims=%#v err=%v", reclaimed, err)
	}
}

func TestWorkflowSchedulerBackoffRemainsWithinFiveMinuteCapAfterJitter(t *testing.T) {
	for index := 0; index < 1000; index++ {
		backoff := workflowSchedulerBackoff(5*time.Minute, store.WorkflowScheduleClaim{
			JobID:   fmt.Sprintf("scheduler-backoff-%d", index),
			Attempt: 9,
		})
		if backoff > 5*time.Minute {
			t.Fatalf("jitter exceeded retry cap: job=%d backoff=%s", index, backoff)
		}
	}
}

func testWorkflowSchedulerConfig(workerID string) WorkflowSchedulerConfig {
	return WorkflowSchedulerConfig{
		WorkerID: workerID, PollInterval: 100 * time.Millisecond, ClaimTTL: 5 * time.Second,
		BatchSize: 4, RetryBase: time.Second,
	}
}

func testSchedulerAudit(action string) audit.Event {
	return audit.Event{
		EventType: "test", ActorID: "test", ActorType: "system", ActorDisplayName: "Test",
		Action: action, ObjectType: "change_request", Result: "success",
	}
}

func testSchedulerFailureAudit(action string, errorCode string, errorMessage string) audit.Event {
	event := testSchedulerAudit(action)
	event.Result = "failure"
	event.ErrorCode = errorCode
	event.ErrorMessage = errorMessage
	return event
}

func testSchedulerFinishAudit(claim store.WorkflowScheduleClaim, status store.WorkflowScheduleJobStatus, result string, errorCode string, errorMessage string) audit.Event {
	return audit.Event{
		CorrelationID:    claim.ExecutionKey,
		EventType:        "change_workflow.scheduler",
		ActorID:          "system",
		ActorType:        "system",
		ActorDisplayName: "System",
		SourceIP:         "internal",
		UserAgent:        "HexDNS-Workflow-Scheduler/1",
		Action:           "change_request.scheduler_job_" + string(status),
		ObjectType:       "change_request",
		ObjectID:         claim.ChangeRequestID,
		IdempotencyKey:   claim.ExecutionKey,
		Result:           result,
		ErrorCode:        errorCode,
		ErrorMessage:     errorMessage,
	}
}

func testSchedulerClaimAudit(workerID string) audit.Event {
	return audit.Event{
		CorrelationID:    workerID,
		EventType:        "change_workflow.scheduler",
		ActorID:          "system",
		ActorType:        "system",
		ActorDisplayName: "System",
		SourceIP:         "internal",
		UserAgent:        "HexDNS-Workflow-Scheduler/1",
		Action:           "change_request.scheduler_job_claimed",
		ObjectType:       "change_request",
		IdempotencyKey:   workerID,
		Result:           "success",
	}
}

func testSchedulerRecoveryAudit(workerID string) audit.Event {
	return audit.Event{
		CorrelationID:    workerID,
		EventType:        "change_workflow.scheduler",
		ActorID:          "system",
		ActorType:        "system",
		ActorDisplayName: "System",
		SourceIP:         "internal",
		UserAgent:        "HexDNS-Workflow-Scheduler/1",
		Action:           "change_request.scheduler_job_recovered",
		ObjectType:       "change_request",
		IdempotencyKey:   workerID,
		Result:           "success",
	}
}
