package store

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/dns"
	"hexdns.local/manager-api/internal/models"
)

func TestZoneProviderMutationLaneIsDurableAndValidated(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	baseline, err := st.GetZoneDesiredState(ctx, "z2")
	if err != nil {
		t.Fatalf("GetZoneDesiredState: %v", err)
	}
	start := ZoneProviderMutationStart{
		ZoneID: "z2", ZoneName: baseline.ZoneName, Provider: "mock",
		Operation: string(dns.OperationUpsertRecordSet), Lane: ZoneProviderMutationLaneACMEDNS01,
		Scope: ZoneProviderMutationScopeRRSet, RecordName: "_acme-challenge.api", RecordType: models.RecordTypeTXT,
		ManagerStateHash:        baseline.DesiredZoneHash,
		ManagerZoneMetadataHash: zoneProviderMutationMetadataHashForTest(t, baseline.ZoneName, models.ZoneTypePrimary),
		ExpectedStateHash:       strings.Repeat("f", 64), IdempotencyKey: "acme-lane-replay-0001",
	}
	attempt, err := st.BeginZoneProviderMutation(ctx, start, zoneProviderMutationTestEvent("zone.provider_mutation.started"))
	if err != nil || attempt.Lane != ZoneProviderMutationLaneACMEDNS01 || attempt.RecordType != models.RecordTypeTXT {
		t.Fatalf("ACME lane attempt/error=%#v/%v", attempt, err)
	}
	if attempt.ActorID != "zone-provider-mutation-test" || attempt.ActorType != "test" {
		t.Fatalf("ACME lane actor identity was not retained: %#v", attempt)
	}
	start.RecordType = models.RecordTypeTXT
	if _, err := st.FinishZoneProviderMutation(ctx, attempt.ID, ZoneProviderMutationFinish{
		Status: ZoneProviderMutationSucceeded, ObservedStateHash: start.ExpectedStateHash, ObservedSerial: 123,
	}, zoneProviderMutationTestEvent("zone.provider_mutation.succeeded")); err != nil {
		t.Fatalf("finish ACME lane attempt: %v", err)
	}
	replayed, err := st.BeginZoneProviderMutation(ctx, start, zoneProviderMutationTestEvent("zone.provider_mutation.started"))
	if err != nil || !replayed.Replayed || replayed.Lane != ZoneProviderMutationLaneACMEDNS01 {
		t.Fatalf("ACME lane replay/error=%#v/%v", replayed, err)
	}
	changedActorEvent := zoneProviderMutationTestEvent("zone.provider_mutation.started")
	changedActorEvent.ActorID = "different-zone-provider-mutation-test"
	if _, err := st.BeginZoneProviderMutation(ctx, start, changedActorEvent); !errors.Is(err, ErrConflict) {
		t.Fatalf("ACME lane cross-actor replay error=%v, want conflict", err)
	}

	changed := start
	changed.Lane = ZoneProviderMutationLaneHuman
	if _, err := st.BeginZoneProviderMutation(ctx, changed, zoneProviderMutationTestEvent("zone.provider_mutation.started")); !errors.Is(err, ErrConflict) {
		t.Fatalf("cross-lane replay error=%v, want conflict", err)
	}
	legacy := start
	legacy.Lane = ZoneProviderMutationLaneLegacy
	legacy.IdempotencyKey = "legacy-lane-new-start-0001"
	if _, err := st.BeginZoneProviderMutation(ctx, legacy, zoneProviderMutationTestEvent("zone.provider_mutation.started")); err == nil {
		t.Fatal("new provider mutation start accepted the read-only legacy lane")
	}
	invalid := start
	invalid.Lane = "provider-anywhere"
	invalid.IdempotencyKey = "acme-lane-invalid-0001"
	if _, err := st.BeginZoneProviderMutation(ctx, invalid, audit.Event{}); err == nil {
		t.Fatal("invalid provider mutation lane was accepted")
	}
	for _, test := range []struct {
		name string
		edit func(ZoneProviderMutationStart) ZoneProviderMutationStart
	}{
		{name: "padded operation", edit: func(input ZoneProviderMutationStart) ZoneProviderMutationStart {
			input.Operation = " " + input.Operation
			input.IdempotencyKey = "acme-lane-padded-operation"
			return input
		}},
		{name: "padded lane", edit: func(input ZoneProviderMutationStart) ZoneProviderMutationStart {
			input.Lane = " " + input.Lane
			input.IdempotencyKey = "acme-lane-padded-lane"
			return input
		}},
		{name: "mixed-case lane", edit: func(input ZoneProviderMutationStart) ZoneProviderMutationStart {
			input.Lane = "ACME_DNS01"
			input.IdempotencyKey = "acme-lane-mixed-case-lane"
			return input
		}},
		{name: "padded scope", edit: func(input ZoneProviderMutationStart) ZoneProviderMutationStart {
			input.Scope = input.Scope + " "
			input.IdempotencyKey = "acme-lane-padded-scope"
			return input
		}},
		{name: "padded record type", edit: func(input ZoneProviderMutationStart) ZoneProviderMutationStart {
			input.RecordType = models.RecordType(" TXT ")
			input.IdempotencyKey = "acme-lane-padded-record-type"
			return input
		}},
		{name: "lowercase record type", edit: func(input ZoneProviderMutationStart) ZoneProviderMutationStart {
			input.RecordType = models.RecordType("txt")
			input.IdempotencyKey = "acme-lane-lower-record-type"
			return input
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := st.BeginZoneProviderMutation(ctx, test.edit(start), zoneProviderMutationTestEvent("zone.provider_mutation.started")); err == nil {
				t.Fatal("noncanonical provider mutation dispatch identity was accepted")
			}
		})
	}
}

func TestSeedRecordExecutionFailureRequiresExecutingStatus(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	const changeRequestID = "stale-failure-change-request"
	now := nowString()
	st.mu.Lock()
	st.changeRequests = append(st.changeRequests, models.ChangeRequest{
		ID:                   changeRequestID,
		RequestNumber:        "CR-ST-F001",
		Title:                "stale workflow failure",
		Status:               models.ChangeRequestStatusApproved,
		RequesterActorID:     "workflow-failure-test",
		RequesterDisplayName: "Workflow Failure Test",
		CreatedAt:            now,
		UpdatedAt:            now,
	})
	st.workflowExecutionOutbox[changeRequestID] = WorkflowExecutionOutbox{
		ID:                  "workflow-outbox-stale-failure",
		WorkflowExecutionID: "workflow-execution-stale-failure",
		ChangeRequestID:     changeRequestID,
		Provider:            "mock",
		Status:              WorkflowExecutionOutboxPending,
		CreatedAt:           now,
		UpdatedAt:           now,
	}
	st.mu.Unlock()

	_, err := st.RecordExecutionFailure(ctx, changeRequestID, models.ExecutionResult{
		ChangeRequestID: changeRequestID,
		Type:            "execute",
		Status:          "failed",
		Provider:        "mock",
		Message:         "stale failure must not finalize",
	}, audit.Event{EventType: "workflow", Action: "workflow.execution.failed", ObjectType: "change_request", Result: "failure", ErrorCode: "STALE_EXECUTION_STATUS"})
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("RecordExecutionFailure stale status error=%v, want ErrConflict", err)
	}
	got, err := st.GetChangeRequest(ctx, changeRequestID)
	if err != nil {
		t.Fatalf("GetChangeRequest after stale failure: %v", err)
	}
	if got.Status != models.ChangeRequestStatusApproved || got.ExecutionResult != nil || got.ExecutedAt != "" {
		t.Fatalf("stale failure mutated change request: %#v", got)
	}
	outbox, err := st.GetWorkflowExecutionOutbox(ctx, changeRequestID)
	if err != nil {
		t.Fatalf("GetWorkflowExecutionOutbox after stale failure: %v", err)
	}
	if outbox.Status != WorkflowExecutionOutboxPending || outbox.CompletedAt != "" || outbox.LastErrorCode != "" || outbox.LastErrorMessage != "" {
		t.Fatalf("stale failure mutated outbox: %#v", outbox)
	}
}

func TestSeedRollbackFinalizationRequiresStartedRollback(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name     string
		finalize func(*SeedStore, string) (models.ChangeRequest, error)
	}{
		{
			name: "success",
			finalize: func(st *SeedStore, changeRequestID string) (models.ChangeRequest, error) {
				return st.RecordRollbackSuccess(ctx, changeRequestID, models.ExecutionResult{
					ChangeRequestID: changeRequestID,
					Type:            "rollback",
					Status:          "succeeded",
					Provider:        "mock",
				}, nil, audit.Event{EventType: "workflow", Action: "workflow.rollback.succeeded", ObjectType: "change_request", Result: "success"})
			},
		},
		{
			name: "failure",
			finalize: func(st *SeedStore, changeRequestID string) (models.ChangeRequest, error) {
				return st.RecordRollbackFailure(ctx, changeRequestID, models.ExecutionResult{
					ChangeRequestID: changeRequestID,
					Type:            "rollback",
					Status:          "failed",
					Provider:        "mock",
					Message:         "rollback failed without start",
				}, nil, audit.Event{EventType: "workflow", Action: "workflow.rollback.failed", ObjectType: "change_request", Result: "failure", ErrorCode: "ROLLBACK_NOT_STARTED"})
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := NewSeedStore()
			changeRequestID := "rollback-not-started-" + tc.name
			now := nowString()
			st.mu.Lock()
			st.changeRequests = append(st.changeRequests, models.ChangeRequest{
				ID:                   changeRequestID,
				RequestNumber:        "CR-RB-" + strings.ToUpper(tc.name),
				Title:                "rollback without start",
				Status:               models.ChangeRequestStatusSucceeded,
				RequesterActorID:     "rollback-finalization-test",
				RequesterDisplayName: "Rollback Finalization Test",
				CreatedAt:            now,
				UpdatedAt:            now,
			})
			st.mu.Unlock()

			_, err := tc.finalize(st, changeRequestID)
			if !errors.Is(err, ErrConflict) {
				t.Fatalf("rollback %s without start error=%v, want ErrConflict", tc.name, err)
			}
			got, err := st.GetChangeRequest(ctx, changeRequestID)
			if err != nil {
				t.Fatalf("GetChangeRequest after rollback %s without start: %v", tc.name, err)
			}
			if got.Status != models.ChangeRequestStatusSucceeded || got.RollbackResult != nil || got.RolledBackAt != "" {
				t.Fatalf("rollback %s without start mutated change request: %#v", tc.name, got)
			}
		})
	}
}

func TestSeedMarkWorkflowExecutionDispatchingRequiresExecutingRequest(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	const changeRequestID = "stale-dispatch-change-request"
	now := nowString()
	st.mu.Lock()
	st.changeRequests = append(st.changeRequests, models.ChangeRequest{
		ID:                   changeRequestID,
		RequestNumber:        "CR-ST-D001",
		Title:                "stale workflow dispatch",
		Status:               models.ChangeRequestStatusApproved,
		RequesterActorID:     "workflow-dispatch-test",
		RequesterDisplayName: "Workflow Dispatch Test",
		CreatedAt:            now,
		UpdatedAt:            now,
	})
	st.workflowExecutionOutbox[changeRequestID] = WorkflowExecutionOutbox{
		ID:                  "workflow-outbox-stale-dispatch",
		WorkflowExecutionID: "workflow-execution-stale-dispatch",
		ChangeRequestID:     changeRequestID,
		Provider:            "mock",
		Status:              WorkflowExecutionOutboxPending,
		CreatedAt:           now,
		UpdatedAt:           now,
	}
	st.mu.Unlock()

	if err := st.MarkWorkflowExecutionDispatching(ctx, changeRequestID); !errors.Is(err, ErrConflict) {
		t.Fatalf("MarkWorkflowExecutionDispatching stale request error=%v, want ErrConflict", err)
	}
	outbox, err := st.GetWorkflowExecutionOutbox(ctx, changeRequestID)
	if err != nil {
		t.Fatalf("GetWorkflowExecutionOutbox after stale dispatch: %v", err)
	}
	if outbox.Status != WorkflowExecutionOutboxPending || outbox.DispatchStartedAt != "" {
		t.Fatalf("stale dispatch mutated outbox: %#v", outbox)
	}
	attempts, err := st.ListWorkflowExecutionAttempts(ctx, changeRequestID)
	if err != nil {
		t.Fatalf("ListWorkflowExecutionAttempts after stale dispatch: %v", err)
	}
	if len(attempts) != 0 {
		t.Fatalf("stale dispatch created attempts: %#v", attempts)
	}
}

func TestZoneProviderMutationRejectsUnsupportedOperationScopePairs(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	baseline, err := st.GetZoneDesiredState(ctx, "z2")
	if err != nil {
		t.Fatalf("GetZoneDesiredState: %v", err)
	}
	base := ZoneProviderMutationStart{
		ZoneID: "z2", ZoneName: baseline.ZoneName, Provider: "mock",
		ManagerStateHash:        baseline.DesiredZoneHash,
		ManagerZoneMetadataHash: zoneProviderMutationMetadataHashForTest(t, baseline.ZoneName, models.ZoneTypePrimary),
		ExpectedStateHash:       strings.Repeat("f", 64),
	}
	invalid := []ZoneProviderMutationStart{
		{
			ZoneID: base.ZoneID, ZoneName: base.ZoneName, Provider: base.Provider,
			Operation: string(dns.OperationExportZone), Scope: ZoneProviderMutationScopeZone,
			ManagerStateHash: base.ManagerStateHash, ManagerZoneMetadataHash: base.ManagerZoneMetadataHash,
			ExpectedStateHash: base.ExpectedStateHash,
		},
		{
			ZoneID: base.ZoneID, ZoneName: base.ZoneName, Provider: base.Provider,
			Operation: string(dns.OperationUpsertRecordSet), Scope: ZoneProviderMutationScopeZone,
			ManagerStateHash: base.ManagerStateHash, ManagerZoneMetadataHash: base.ManagerZoneMetadataHash,
			ExpectedStateHash: base.ExpectedStateHash,
		},
		{
			ZoneID: base.ZoneID, ZoneName: base.ZoneName, Provider: base.Provider,
			Operation: string(dns.OperationEnableDNSSEC), Scope: ZoneProviderMutationScopeRRSet,
			RecordName: "api", RecordType: models.RecordTypeA,
			ManagerStateHash: base.ManagerStateHash, ManagerZoneMetadataHash: base.ManagerZoneMetadataHash,
			ExpectedStateHash: base.ExpectedStateHash,
		},
		{
			ZoneID: base.ZoneID, ZoneName: base.ZoneName, Provider: base.Provider,
			Operation: string(dns.OperationCreateZone), Scope: ZoneProviderMutationScopeRRSet,
			RecordName: "api", RecordType: models.RecordTypeA,
			ManagerStateHash: base.ManagerStateHash, ManagerZoneMetadataHash: base.ManagerZoneMetadataHash,
			ExpectedStateHash: base.ExpectedStateHash,
		},
		{
			ZoneID: base.ZoneID, ZoneName: base.ZoneName, Provider: base.Provider,
			Operation: string(dns.OperationUpsertRecordSet), Scope: ZoneProviderMutationScopeRRSet,
			RecordName: "api", RecordType: models.RecordType("HTTPS"),
			ManagerStateHash: base.ManagerStateHash, ManagerZoneMetadataHash: base.ManagerZoneMetadataHash,
			ExpectedStateHash: base.ExpectedStateHash,
		},
	}
	for index, input := range invalid {
		if _, err := st.BeginZoneProviderMutation(ctx, input, audit.Event{}); err == nil {
			t.Fatalf("invalid operation/scope pair %d was accepted: %#v", index, input)
		}
	}
	if attempts, err := st.ListUnresolvedZoneProviderMutations(ctx, "z2"); err != nil || len(attempts) != 0 {
		t.Fatalf("invalid operation/scope attempts leaked into ledger: attempts=%#v err=%v", attempts, err)
	}
}

func TestZoneProviderMutationRejectsNoncanonicalZoneIdentity(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	baseline, err := st.GetZoneDesiredState(ctx, "z2")
	if err != nil {
		t.Fatalf("GetZoneDesiredState: %v", err)
	}
	base := ZoneProviderMutationStart{
		ZoneID: "z2", ZoneName: baseline.ZoneName, Provider: "mock",
		Operation: string(dns.OperationUpsertRecordSet), Scope: ZoneProviderMutationScopeRRSet,
		RecordName: "api", RecordType: models.RecordTypeA,
		ManagerStateHash:        baseline.DesiredZoneHash,
		ManagerZoneMetadataHash: zoneProviderMutationMetadataHashForTest(t, baseline.ZoneName, models.ZoneTypePrimary),
		ExpectedStateHash:       strings.Repeat("a", 64),
	}
	for _, zoneID := range []string{" z2", "z2 ", "z2\n", "z2\t", string([]byte{'z', '2', 0xff})} {
		input := base
		input.ZoneID = zoneID
		if _, err := st.BeginZoneProviderMutation(ctx, input, zoneProviderMutationTestEvent("zone.provider_mutation.started")); err == nil {
			t.Fatalf("noncanonical provider mutation zone identity %q was accepted", zoneID)
		}
	}
	if attempts, err := st.ListUnresolvedZoneProviderMutations(ctx, "z2"); err != nil || len(attempts) != 0 {
		t.Fatalf("noncanonical zone identity leaked into ledger: attempts=%#v err=%v", attempts, err)
	}
}

func TestZoneProviderMutationRejectsNoncanonicalStateHashes(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	baseline, err := st.GetZoneDesiredState(ctx, "z2")
	if err != nil {
		t.Fatalf("GetZoneDesiredState: %v", err)
	}
	base := ZoneProviderMutationStart{
		ZoneID: "z2", ZoneName: baseline.ZoneName, Provider: "mock",
		Operation: string(dns.OperationUpsertRecordSet), Scope: ZoneProviderMutationScopeRRSet,
		RecordName: "api", RecordType: models.RecordTypeA,
		ManagerStateHash:        baseline.DesiredZoneHash,
		ManagerZoneMetadataHash: zoneProviderMutationMetadataHashForTest(t, baseline.ZoneName, models.ZoneTypePrimary),
		ExpectedStateHash:       strings.Repeat("a", 64),
	}
	for _, test := range []struct {
		name string
		edit func(ZoneProviderMutationStart) ZoneProviderMutationStart
	}{
		{name: "padded manager state hash", edit: func(input ZoneProviderMutationStart) ZoneProviderMutationStart {
			input.ManagerStateHash += " "
			return input
		}},
		{name: "uppercase manager metadata hash", edit: func(input ZoneProviderMutationStart) ZoneProviderMutationStart {
			input.ManagerZoneMetadataHash = strings.ToUpper(input.ManagerZoneMetadataHash)
			return input
		}},
		{name: "uppercase expected hash", edit: func(input ZoneProviderMutationStart) ZoneProviderMutationStart {
			input.ExpectedStateHash = strings.Repeat("A", 64)
			return input
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := st.BeginZoneProviderMutation(ctx, test.edit(base), zoneProviderMutationTestEvent("zone.provider_mutation.started")); err == nil {
				t.Fatal("noncanonical provider mutation hash evidence was accepted")
			}
		})
	}
	if attempts, err := st.ListUnresolvedZoneProviderMutations(ctx, "z2"); err != nil || len(attempts) != 0 {
		t.Fatalf("invalid hash evidence leaked into ledger: attempts=%#v err=%v", attempts, err)
	}
}

func TestZoneProviderMutationCanonicalizesAndValidatesRecordIdentity(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	baseline, err := st.GetZoneDesiredState(ctx, "z2")
	if err != nil {
		t.Fatalf("GetZoneDesiredState: %v", err)
	}
	start := ZoneProviderMutationStart{
		ZoneID: "z2", ZoneName: baseline.ZoneName, Provider: "mock",
		Operation: string(dns.OperationUpsertRecordSet), Scope: ZoneProviderMutationScopeRRSet,
		RecordName: "API." + baseline.ZoneName, RecordType: models.RecordTypeA,
		ManagerStateHash:        baseline.DesiredZoneHash,
		ManagerZoneMetadataHash: zoneProviderMutationMetadataHashForTest(t, baseline.ZoneName, models.ZoneTypePrimary),
		ExpectedStateHash:       strings.Repeat("a", 64), IdempotencyKey: "provider-record-name-replay-0001",
	}
	attempt, err := st.BeginZoneProviderMutation(ctx, start, zoneProviderMutationTestEvent("zone.provider_mutation.started"))
	if err != nil {
		t.Fatalf("BeginZoneProviderMutation absolute record name: %v", err)
	}
	if attempt.RecordName != "api" {
		t.Fatalf("provider mutation record name = %q, want api", attempt.RecordName)
	}
	start.RecordName = "api"
	if _, err := st.FinishZoneProviderMutation(ctx, attempt.ID, ZoneProviderMutationFinish{
		Status: ZoneProviderMutationSucceeded, ObservedStateHash: start.ExpectedStateHash, ObservedSerial: 124,
	}, zoneProviderMutationTestEvent("zone.provider_mutation.succeeded")); err != nil {
		t.Fatalf("finish provider mutation: %v", err)
	}
	replayed, err := st.BeginZoneProviderMutation(ctx, start, zoneProviderMutationTestEvent("zone.provider_mutation.started"))
	if err != nil || !replayed.Replayed || replayed.ID != attempt.ID {
		t.Fatalf("canonical provider mutation replay/error=%#v/%v", replayed, err)
	}
	for _, recordName := range []string{"bad..name", "-bad", "api.other.internal.", " api", "api ", "\tapi"} {
		invalid := start
		invalid.RecordName = recordName
		invalid.IdempotencyKey = "provider-record-name-invalid-" + strings.ReplaceAll(recordName, ".", "-")
		if _, err := st.BeginZoneProviderMutation(ctx, invalid, audit.Event{}); err == nil {
			t.Fatalf("invalid provider mutation record name %q was accepted", recordName)
		}
	}
}

func TestZoneProviderMutationValidatesCanonicalProviderIdentity(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	baseline, err := st.GetZoneDesiredState(ctx, "z2")
	if err != nil {
		t.Fatalf("GetZoneDesiredState: %v", err)
	}
	start := ZoneProviderMutationStart{
		ZoneID: "z2", ZoneName: baseline.ZoneName, Provider: "powerdns_1.test",
		Operation: string(dns.OperationUpsertRecordSet), Scope: ZoneProviderMutationScopeRRSet,
		RecordName: "api", RecordType: models.RecordTypeA,
		ManagerStateHash:        baseline.DesiredZoneHash,
		ManagerZoneMetadataHash: zoneProviderMutationMetadataHashForTest(t, baseline.ZoneName, models.ZoneTypePrimary),
		ExpectedStateHash:       strings.Repeat("b", 64), IdempotencyKey: "provider-identity-replay-0001",
	}
	attempt, err := st.BeginZoneProviderMutation(ctx, start, zoneProviderMutationTestEvent("zone.provider_mutation.started"))
	if err != nil {
		t.Fatalf("BeginZoneProviderMutation canonical provider: %v", err)
	}
	if attempt.Provider != "powerdns_1.test" {
		t.Fatalf("provider mutation provider = %q, want powerdns_1.test", attempt.Provider)
	}
	if _, err := st.FinishZoneProviderMutation(ctx, attempt.ID, ZoneProviderMutationFinish{
		Status: ZoneProviderMutationSucceeded, ObservedStateHash: start.ExpectedStateHash, ObservedSerial: 125,
	}, zoneProviderMutationTestEvent("zone.provider_mutation.succeeded")); err != nil {
		t.Fatalf("finish provider mutation: %v", err)
	}
	replayed, err := st.BeginZoneProviderMutation(ctx, start, zoneProviderMutationTestEvent("zone.provider_mutation.started"))
	if err != nil || !replayed.Replayed || replayed.ID != attempt.ID {
		t.Fatalf("canonical provider identity replay/error=%#v/%v", replayed, err)
	}
	for _, provider := range []string{"PowerDNS_1.Test", " powerdns_1.test", "powerdns_1.test ", "-powerdns", "power dns", "power\ndns", strings.Repeat("p", maxZoneProviderMutationProviderBytes+1)} {
		invalid := start
		invalid.Provider = provider
		invalid.IdempotencyKey = "provider-identity-invalid-0001"
		if _, err := st.BeginZoneProviderMutation(ctx, invalid, audit.Event{}); err == nil {
			t.Fatalf("invalid provider mutation provider %q was accepted", provider)
		}
	}
}

func TestZoneProviderMutationCanonicalizesAndValidatesZoneName(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	baseline, err := st.GetZoneDesiredState(ctx, "z2")
	if err != nil {
		t.Fatalf("GetZoneDesiredState: %v", err)
	}
	start := ZoneProviderMutationStart{
		ZoneID: "z2", ZoneName: " " + strings.ToUpper(strings.TrimSuffix(baseline.ZoneName, ".")) + " ", Provider: "mock",
		Operation: string(dns.OperationUpsertRecordSet), Scope: ZoneProviderMutationScopeRRSet,
		RecordName: "api", RecordType: models.RecordTypeA,
		ManagerStateHash:        baseline.DesiredZoneHash,
		ManagerZoneMetadataHash: zoneProviderMutationMetadataHashForTest(t, baseline.ZoneName, models.ZoneTypePrimary),
		ExpectedStateHash:       strings.Repeat("9", 64), IdempotencyKey: "provider-zone-name-replay-0001",
	}
	attempt, err := st.BeginZoneProviderMutation(ctx, start, zoneProviderMutationTestEvent("zone.provider_mutation.started"))
	if err != nil {
		t.Fatalf("BeginZoneProviderMutation mixed-case zone name: %v", err)
	}
	if attempt.ZoneName != baseline.ZoneName {
		t.Fatalf("provider mutation zone name = %q, want %q", attempt.ZoneName, baseline.ZoneName)
	}
	start.ZoneName = baseline.ZoneName
	if _, err := st.FinishZoneProviderMutation(ctx, attempt.ID, ZoneProviderMutationFinish{
		Status: ZoneProviderMutationSucceeded, ObservedStateHash: start.ExpectedStateHash, ObservedSerial: 126,
	}, zoneProviderMutationTestEvent("zone.provider_mutation.succeeded")); err != nil {
		t.Fatalf("finish provider mutation: %v", err)
	}
	replayed, err := st.BeginZoneProviderMutation(ctx, start, zoneProviderMutationTestEvent("zone.provider_mutation.started"))
	if err != nil || !replayed.Replayed || replayed.ID != attempt.ID {
		t.Fatalf("canonical zone name replay/error=%#v/%v", replayed, err)
	}
	for _, zoneName := range []string{"bad..internal.", "-bad.internal.", "bad_internal.", strings.Repeat("p", 64) + ".internal."} {
		invalid := start
		invalid.ZoneName = zoneName
		invalid.IdempotencyKey = "provider-zone-name-invalid-0001"
		if _, err := st.BeginZoneProviderMutation(ctx, invalid, audit.Event{}); err == nil {
			t.Fatalf("invalid provider mutation zone name %q was accepted", zoneName)
		}
	}
}

func TestSeedACMEDNS01ActivationRequiresVerifiedPendingIntent(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	validValue := "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	for _, ttl := range []int{0, -1, 29, 301} {
		if _, err := st.CreateACMEDNS01Record(ctx, "z2", RecordCreate{
			Name: "_acme-challenge.invalid-ttl", Type: models.RecordTypeTXT, TTL: ttl,
			Value: validValue, Status: models.RecordStatusPending,
			Owner: "securecomm_acme_dns01_writer",
		}, audit.Event{}); !errors.Is(err, ErrConflict) {
			t.Fatalf("CreateACMEDNS01Record ttl=%d error=%v, want ErrConflict", ttl, err)
		}
	}
	for _, test := range []struct {
		name   string
		create RecordCreate
	}{
		{
			name: "non TXT type",
			create: RecordCreate{
				Name: "_acme-challenge.invalid-type", Type: models.RecordTypeA, TTL: 60,
				Value: validValue, Status: models.RecordStatusPending,
				Owner: "securecomm_acme_dns01_writer",
			},
		},
		{
			name: "non challenge name",
			create: RecordCreate{
				Name: "api", Type: models.RecordTypeTXT, TTL: 60,
				Value: validValue, Status: models.RecordStatusPending,
				Owner: "securecomm_acme_dns01_writer",
			},
		},
		{
			name: "uppercase challenge label",
			create: RecordCreate{
				Name: "_acme-challenge.API", Type: models.RecordTypeTXT, TTL: 60,
				Value: validValue, Status: models.RecordStatusPending,
				Owner: "securecomm_acme_dns01_writer",
			},
		},
		{
			name: "slash challenge label",
			create: RecordCreate{
				Name: "_acme-challenge.api/evil", Type: models.RecordTypeTXT, TTL: 60,
				Value: validValue, Status: models.RecordStatusPending,
				Owner: "securecomm_acme_dns01_writer",
			},
		},
		{
			name: "leading hyphen challenge label",
			create: RecordCreate{
				Name: "_acme-challenge.-api", Type: models.RecordTypeTXT, TTL: 60,
				Value: validValue, Status: models.RecordStatusPending,
				Owner: "securecomm_acme_dns01_writer",
			},
		},
		{
			name: "trailing hyphen challenge label",
			create: RecordCreate{
				Name: "_acme-challenge.api-", Type: models.RecordTypeTXT, TTL: 60,
				Value: validValue, Status: models.RecordStatusPending,
				Owner: "securecomm_acme_dns01_writer",
			},
		},
		{
			name: "malformed underscore challenge label",
			create: RecordCreate{
				Name: "_acme-challenge._tcp-", Type: models.RecordTypeTXT, TTL: 60,
				Value: validValue, Status: models.RecordStatusPending,
				Owner: "securecomm_acme_dns01_writer",
			},
		},
		{
			name: "wildcard challenge name",
			create: RecordCreate{
				Name: "_acme-challenge.*.api", Type: models.RecordTypeTXT, TTL: 60,
				Value: validValue, Status: models.RecordStatusPending,
				Owner: "securecomm_acme_dns01_writer",
			},
		},
		{
			name: "manual owner",
			create: RecordCreate{
				Name: "_acme-challenge.invalid-owner", Type: models.RecordTypeTXT, TTL: 60,
				Value: validValue, Status: models.RecordStatusPending, Owner: "manual",
			},
		},
		{
			name: "padded owner",
			create: RecordCreate{
				Name: "_acme-challenge.padded-owner", Type: models.RecordTypeTXT, TTL: 60,
				Value: validValue, Status: models.RecordStatusPending, Owner: " securecomm_acme_dns01_writer",
			},
		},
		{
			name: "disabled status",
			create: RecordCreate{
				Name: "_acme-challenge.invalid-status", Type: models.RecordTypeTXT, TTL: 60,
				Value: validValue, Status: models.RecordStatusDisabled,
				Owner: "securecomm_acme_dns01_writer",
			},
		},
		{
			name: "short value",
			create: RecordCreate{
				Name: "_acme-challenge.invalid-short-value", Type: models.RecordTypeTXT, TTL: 60,
				Value: "short", Status: models.RecordStatusPending,
				Owner: "securecomm_acme_dns01_writer",
			},
		},
		{
			name: "padded value",
			create: RecordCreate{
				Name: "_acme-challenge.invalid-padded-value", Type: models.RecordTypeTXT, TTL: 60,
				Value: "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABC=", Status: models.RecordStatusPending,
				Owner: "securecomm_acme_dns01_writer",
			},
		},
		{
			name: "whitespace value",
			create: RecordCreate{
				Name: "_acme-challenge.invalid-whitespace-value", Type: models.RecordTypeTXT, TTL: 60,
				Value: " " + validValue, Status: models.RecordStatusPending,
				Owner: "securecomm_acme_dns01_writer",
			},
		},
	} {
		if _, err := st.CreateACMEDNS01Record(ctx, "z2", test.create, audit.Event{}); !errors.Is(err, ErrConflict) {
			t.Fatalf("CreateACMEDNS01Record %s error=%v, want ErrConflict", test.name, err)
		}
	}
	created, err := st.CreateACMEDNS01Record(ctx, "z2", RecordCreate{
		Name: "_acme-challenge.pending", Type: models.RecordTypeTXT, TTL: 60,
		Value: validValue, Status: models.RecordStatusPending,
		Owner: "securecomm_acme_dns01_writer",
	}, zoneProviderMutationTestEvent("acme_dns01.present"))
	if err != nil {
		t.Fatalf("CreateACMEDNS01Record: %v", err)
	}
	for _, ttl := range []int{0, -1, 29, 301} {
		if _, err := st.UpdateACMEDNS01PendingRecordTTL(ctx, created.ID, ttl, audit.Event{}); !errors.Is(err, ErrConflict) {
			t.Fatalf("UpdateACMEDNS01PendingRecordTTL ttl=%d error=%v, want ErrConflict", ttl, err)
		}
	}
	unchanged, err := st.GetRecord(ctx, created.ID)
	if err != nil || unchanged.TTL != 60 || unchanged.Status != models.RecordStatusPending {
		t.Fatalf("invalid pending TTL update changed record: record=%#v err=%v", unchanged, err)
	}
	updated, err := st.UpdateACMEDNS01PendingRecordTTL(ctx, created.ID, 120, zoneProviderMutationTestEvent("acme_dns01.present.pending_ttl_update"))
	if err != nil || updated.Status != models.RecordStatusPending || updated.TTL != 120 {
		t.Fatalf("UpdateACMEDNS01PendingRecordTTL result/error=%#v/%v, want pending ttl 120", updated, err)
	}
	activated, err := st.ActivateACMEDNS01Record(ctx, created.ID, zoneProviderMutationTestEvent("acme_dns01.present.activated"))
	if err != nil || activated.Status != models.RecordStatusActive {
		t.Fatalf("ActivateACMEDNS01Record result/error=%#v/%v", activated, err)
	}
	replayed, err := st.ActivateACMEDNS01Record(ctx, created.ID, audit.Event{})
	if err != nil || replayed.Status != models.RecordStatusActive {
		t.Fatalf("active activation replay result/error=%#v/%v", replayed, err)
	}
	deleted, err := st.SoftDeleteACMEDNS01Record(ctx, created.ID, zoneProviderMutationTestEvent("acme_dns01.cleanup"))
	if err != nil || deleted.Status != models.RecordStatusDisabled {
		t.Fatalf("SoftDeleteACMEDNS01Record result/error=%#v/%v", deleted, err)
	}
	if _, err := st.SoftDeleteACMEDNS01Record(ctx, created.ID, audit.Event{}); !errors.Is(err, ErrConflict) {
		t.Fatalf("disabled ACME soft delete error=%v, want ErrConflict", err)
	}
	if _, err := st.ActivateACMEDNS01Record(ctx, "missing-acme-record", audit.Event{}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing ACME activation error=%v, want ErrNotFound", err)
	}

	for _, test := range []struct {
		name   string
		create RecordCreate
	}{
		{
			name: "manual owner",
			create: RecordCreate{
				Name: "_acme-challenge.manual-transition", Type: models.RecordTypeTXT, TTL: 60,
				Value: validValue, Status: models.RecordStatusPending, Owner: "manual",
			},
		},
		{
			name: "padded owner",
			create: RecordCreate{
				Name: "_acme-challenge.padded-owner-transition", Type: models.RecordTypeTXT, TTL: 60,
				Value: validValue, Status: models.RecordStatusPending, Owner: " securecomm_acme_dns01_writer",
			},
		},
		{
			name: "case folded owner",
			create: RecordCreate{
				Name: "_acme-challenge.case-owner-transition", Type: models.RecordTypeTXT, TTL: 60,
				Value: validValue, Status: models.RecordStatusPending, Owner: "SECURECOMM_ACME_DNS01_WRITER",
			},
		},
		{
			name: "invalid name prefix",
			create: RecordCreate{
				Name: "_acme-challengeevil", Type: models.RecordTypeTXT, TTL: 60,
				Value: validValue, Status: models.RecordStatusPending, Owner: "securecomm_acme_dns01_writer",
			},
		},
		{
			name: "invalid value",
			create: RecordCreate{
				Name: "_acme-challenge.invalid-transition-value", Type: models.RecordTypeTXT, TTL: 60,
				Value: "short", Status: models.RecordStatusPending, Owner: "securecomm_acme_dns01_writer",
			},
		},
	} {
		record, err := st.CreateRecord(ctx, "z2", test.create, audit.Event{})
		if err != nil {
			t.Fatalf("CreateRecord %s pending: %v", test.name, err)
		}
		if _, err := st.ActivateACMEDNS01Record(ctx, record.ID, audit.Event{}); !errors.Is(err, ErrConflict) {
			t.Fatalf("%s activation error=%v, want ErrConflict", test.name, err)
		}
		if _, err := st.UpdateACMEDNS01PendingRecordTTL(ctx, record.ID, 120, audit.Event{}); !errors.Is(err, ErrConflict) {
			t.Fatalf("%s pending TTL update error=%v, want ErrConflict", test.name, err)
		}
		if _, err := st.SoftDeleteACMEDNS01Record(ctx, record.ID, audit.Event{}); !errors.Is(err, ErrConflict) {
			t.Fatalf("%s soft delete error=%v, want ErrConflict", test.name, err)
		}
	}
}

func TestSeedZoneProviderMutationFenceRejectsNonACMERRSetInACMELane(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	baseline, err := st.GetZoneDesiredState(ctx, "z2")
	if err != nil {
		t.Fatalf("GetZoneDesiredState: %v", err)
	}
	base := ZoneProviderMutationStart{
		ZoneID: "z2", ZoneName: baseline.ZoneName, Provider: "mock",
		Operation: string(dns.OperationUpsertRecordSet), Lane: ZoneProviderMutationLaneACMEDNS01, Scope: ZoneProviderMutationScopeRRSet,
		RecordName: "_acme-challenge.api", RecordType: models.RecordTypeTXT,
		ManagerStateHash: baseline.DesiredZoneHash, ManagerZoneMetadataHash: zoneProviderMutationMetadataHashForTest(t, baseline.ZoneName, models.ZoneTypePrimary),
		ExpectedStateHash: strings.Repeat("a", 64), IdempotencyKey: "provider-acme-lane-valid",
	}
	if _, err := st.BeginZoneProviderMutation(ctx, base, zoneProviderMutationTestEvent("zone.provider_mutation.started")); err != nil {
		t.Fatalf("valid ACME DNS-01 provider mutation was rejected: %v", err)
	}
	for _, test := range []struct {
		name string
		edit func(ZoneProviderMutationStart) ZoneProviderMutationStart
	}{
		{name: "A record", edit: func(input ZoneProviderMutationStart) ZoneProviderMutationStart {
			input.RecordType = models.RecordTypeA
			input.IdempotencyKey = "provider-acme-lane-a-record"
			return input
		}},
		{name: "non challenge TXT", edit: func(input ZoneProviderMutationStart) ZoneProviderMutationStart {
			input.RecordName = "api"
			input.IdempotencyKey = "provider-acme-lane-normal-txt"
			return input
		}},
		{name: "zone scope", edit: func(input ZoneProviderMutationStart) ZoneProviderMutationStart {
			input.Scope = ZoneProviderMutationScopeZone
			input.Operation = string(dns.OperationUpdateZone)
			input.RecordName = ""
			input.RecordType = ""
			input.IdempotencyKey = "provider-acme-lane-zone-scope"
			return input
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := st.BeginZoneProviderMutation(ctx, test.edit(base), zoneProviderMutationTestEvent("zone.provider_mutation.started")); err == nil {
				t.Fatal("ACME DNS-01 provider lane accepted a non-ACME mutation")
			}
		})
	}
}

func TestSeedZoneProviderMutationFenceBlocksFirstChangeSetOptIn(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	baseline, err := st.GetZoneDesiredState(ctx, "z2")
	if err != nil {
		t.Fatalf("GetZoneDesiredState: %v", err)
	}

	attempt, err := st.BeginZoneProviderMutation(ctx, ZoneProviderMutationStart{
		ZoneID: "z2", ZoneName: baseline.ZoneName, Provider: "mock",
		Operation: string(dns.OperationUpsertRecordSet), Scope: ZoneProviderMutationScopeRRSet,
		RecordName: "api", RecordType: models.RecordTypeA,
		ManagerStateHash: baseline.DesiredZoneHash, ManagerZoneMetadataHash: zoneProviderMutationMetadataHashForTest(t, baseline.ZoneName, models.ZoneTypePrimary),
		ExpectedStateHash: strings.Repeat("a", 64),
	}, zoneProviderMutationTestEvent("zone.provider_mutation.started"))
	if err != nil || attempt.Status != ZoneProviderMutationDispatching {
		t.Fatalf("BeginZoneProviderMutation attempt/error=%#v/%v", attempt, err)
	}

	_, err = st.ApplyZoneChangeSet(ctx, "z2", zoneProviderMutationChangeSet(baseline, "provider-fence-blocked"), audit.Event{})
	if !errors.Is(err, ErrZoneProviderMutationUnresolved) {
		t.Fatalf("ApplyZoneChangeSet error=%v, want ErrZoneProviderMutationUnresolved", err)
	}
	if _, err := st.BeginZoneProviderMutation(ctx, ZoneProviderMutationStart{
		ZoneID: "z2", ZoneName: baseline.ZoneName, Provider: "mock",
		Operation: string(dns.OperationUpdateZone), Scope: ZoneProviderMutationScopeZone,
		ManagerStateHash: baseline.DesiredZoneHash, ManagerZoneMetadataHash: zoneProviderMutationMetadataHashForTest(t, baseline.ZoneName, models.ZoneTypePrimary),
		ExpectedStateHash: strings.Repeat("b", 64),
	}, zoneProviderMutationTestEvent("zone.provider_mutation.started")); !errors.Is(err, ErrZoneProviderMutationUnresolved) {
		t.Fatalf("second BeginZoneProviderMutation error=%v, want unresolved fence", err)
	}

	activeRecovery, err := st.RecoverZoneProviderMutations(ctx, time.Now().UTC().Add(-time.Minute), zoneProviderMutationRecoveryTestEvent())
	if err != nil || activeRecovery != 0 {
		t.Fatalf("active recovery count/error=%d/%v, want 0/nil", activeRecovery, err)
	}
	invalidRecoveryEvent := zoneProviderMutationRecoveryTestEvent()
	invalidRecoveryEvent.ActorID = ""
	if _, err := st.RecoverZoneProviderMutations(ctx, time.Now().UTC().Add(time.Minute), invalidRecoveryEvent); err == nil {
		t.Fatal("provider recovery accepted an invalid actor")
	}
	retained, err := st.GetZoneProviderMutation(ctx, attempt.ID)
	if err != nil || retained.Status != ZoneProviderMutationDispatching || retained.ErrorCode != "" || retained.FinishedAt != "" {
		t.Fatalf("invalid-actor recovery mutated attempt/error=%#v/%v", retained, err)
	}
	invalidRecoveryEvent = zoneProviderMutationRecoveryTestEvent()
	invalidRecoveryEvent.IdempotencyKey = "short"
	if _, err := st.RecoverZoneProviderMutations(ctx, time.Now().UTC().Add(time.Minute), invalidRecoveryEvent); err == nil {
		t.Fatal("provider recovery accepted an invalid idempotency key")
	}
	retained, err = st.GetZoneProviderMutation(ctx, attempt.ID)
	if err != nil || retained.Status != ZoneProviderMutationDispatching || retained.ErrorCode != "" || retained.FinishedAt != "" {
		t.Fatalf("invalid-idempotency recovery mutated attempt/error=%#v/%v", retained, err)
	}
	recovered, err := st.RecoverZoneProviderMutations(ctx, time.Now().UTC().Add(time.Minute), zoneProviderMutationRecoveryTestEvent())
	if err != nil || recovered != 1 {
		t.Fatalf("stale recovery count/error=%d/%v, want 1/nil", recovered, err)
	}
	persisted, err := st.GetZoneProviderMutation(ctx, attempt.ID)
	if err != nil || persisted.Status != ZoneProviderMutationAmbiguous || persisted.ErrorCode != "PROVIDER_OUTCOME_REQUIRES_RECONCILIATION" {
		t.Fatalf("recovered attempt/error=%#v/%v", persisted, err)
	}
	if persisted.FinishedAt == "" || persisted.UpdatedAt != persisted.FinishedAt {
		t.Fatalf("recovered attempt timestamps finished=%q updated=%q, want updated to match terminal recovery", persisted.FinishedAt, persisted.UpdatedAt)
	}
	if _, err := st.ApplyZoneChangeSet(ctx, "z2", zoneProviderMutationChangeSet(baseline, "provider-fence-ambiguous"), audit.Event{}); !errors.Is(err, ErrZoneProviderMutationUnresolved) {
		t.Fatalf("ambiguous ApplyZoneChangeSet error=%v, want unresolved fence", err)
	}
}

func TestSeedZoneProviderMutationFenceTerminalAndChangeSetWinnerSemantics(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	baseline, err := st.GetZoneDesiredState(ctx, "z2")
	if err != nil {
		t.Fatalf("GetZoneDesiredState: %v", err)
	}
	attempt, err := st.BeginZoneProviderMutation(ctx, ZoneProviderMutationStart{
		ZoneID: "z2", ZoneName: baseline.ZoneName, Provider: "mock",
		Operation: string(dns.OperationUpsertRecordSet), Scope: ZoneProviderMutationScopeRRSet,
		RecordName: "api", RecordType: models.RecordTypeA,
		ManagerStateHash: baseline.DesiredZoneHash, ManagerZoneMetadataHash: zoneProviderMutationMetadataHashForTest(t, baseline.ZoneName, models.ZoneTypePrimary),
		ExpectedStateHash: strings.Repeat("c", 64),
	}, zoneProviderMutationTestEvent("zone.provider_mutation.started"))
	if err != nil {
		t.Fatalf("BeginZoneProviderMutation: %v", err)
	}
	changedActorEvent := zoneProviderMutationTestEvent("zone.provider_mutation.succeeded")
	changedActorEvent.ActorID = "different-zone-provider-mutation-test"
	if _, err := st.FinishZoneProviderMutation(ctx, attempt.ID, ZoneProviderMutationFinish{
		Status: ZoneProviderMutationSucceeded, ObservedStateHash: strings.Repeat("c", 64), ObservedSerial: 42,
	}, changedActorEvent); !errors.Is(err, ErrConflict) {
		t.Fatalf("cross-actor finish error=%v, want conflict", err)
	}
	retained, err := st.GetZoneProviderMutation(ctx, attempt.ID)
	if err != nil || retained.Status != ZoneProviderMutationDispatching || retained.FinishedAt != "" {
		t.Fatalf("cross-actor finish mutated attempt/error=%#v/%v", retained, err)
	}
	if _, err := st.FinishZoneProviderMutation(ctx, attempt.ID, ZoneProviderMutationFinish{
		Status: ZoneProviderMutationSucceeded, ObservedStateHash: strings.Repeat("C", 64), ObservedSerial: 42,
	}, zoneProviderMutationTestEvent("zone.provider_mutation.succeeded")); err == nil {
		t.Fatal("uppercase observed hash unexpectedly succeeded")
	}
	if _, err := st.FinishZoneProviderMutation(ctx, attempt.ID, ZoneProviderMutationFinish{
		Status: ZoneProviderMutationSucceeded, ObservedStateHash: " " + strings.Repeat("c", 64), ObservedSerial: 42,
	}, zoneProviderMutationTestEvent("zone.provider_mutation.succeeded")); err == nil {
		t.Fatal("padded observed hash unexpectedly succeeded")
	}
	if _, err := st.FinishZoneProviderMutation(ctx, attempt.ID, ZoneProviderMutationFinish{
		Status: ZoneProviderMutationFailed, ErrorCode: " TEST_ABORTED",
	}, zoneProviderMutationTestEvent("zone.provider_mutation.failed")); err == nil {
		t.Fatal("padded error code unexpectedly finalized provider mutation")
	}
	if _, err := st.FinishZoneProviderMutation(ctx, attempt.ID, ZoneProviderMutationFinish{
		Status: ZoneProviderMutationFailed, ObservedStateHash: strings.Repeat("c", 64), ObservedSerial: 42, ErrorCode: "TEST_ABORTED",
	}, zoneProviderMutationTestEvent("zone.provider_mutation.failed")); err == nil {
		t.Fatal("failed provider mutation unexpectedly retained observed serving-state evidence")
	}
	if _, err := st.FinishZoneProviderMutation(ctx, attempt.ID, ZoneProviderMutationFinish{
		Status: ZoneProviderMutationAmbiguous, ObservedStateHash: strings.Repeat("c", 64), ErrorCode: "TEST_OUTCOME_UNKNOWN",
	}, zoneProviderMutationTestEvent("zone.provider_mutation.ambiguous")); err == nil {
		t.Fatal("ambiguous provider mutation retained hash evidence without required serial evidence")
	}
	if _, err := st.FinishZoneProviderMutation(ctx, attempt.ID, ZoneProviderMutationFinish{
		Status: ZoneProviderMutationAmbiguous, ObservedSerial: 42, ErrorCode: "TEST_OUTCOME_UNKNOWN",
	}, zoneProviderMutationTestEvent("zone.provider_mutation.ambiguous")); err == nil {
		t.Fatal("ambiguous provider mutation retained serial evidence without hash evidence")
	}
	retained, err = st.GetZoneProviderMutation(ctx, attempt.ID)
	if err != nil || retained.Status != ZoneProviderMutationDispatching || retained.FinishedAt != "" || retained.ObservedStateHash != "" || retained.ObservedSerial != 0 {
		t.Fatalf("partial ambiguous evidence mutated attempt/error=%#v/%v", retained, err)
	}
	if _, err := st.FinishZoneProviderMutation(ctx, attempt.ID, ZoneProviderMutationFinish{
		Status: ZoneProviderMutationSucceeded, ObservedStateHash: strings.Repeat("c", 64),
	}, zoneProviderMutationTestEvent("zone.provider_mutation.succeeded")); err == nil {
		t.Fatal("zero-serial successful provider mutation unexpectedly finalized")
	}
	if _, err := st.FinishZoneProviderMutation(ctx, attempt.ID, ZoneProviderMutationFinish{
		Status: ZoneProviderMutationSucceeded, ObservedStateHash: strings.Repeat("c", 64), ObservedSerial: int64(math.MaxUint32) + 1,
	}, zoneProviderMutationTestEvent("zone.provider_mutation.succeeded")); err == nil {
		t.Fatal("oversized-serial successful provider mutation unexpectedly finalized")
	}
	retained, err = st.GetZoneProviderMutation(ctx, attempt.ID)
	if err != nil || retained.Status != ZoneProviderMutationDispatching || retained.FinishedAt != "" {
		t.Fatalf("invalid serial finish mutated attempt/error=%#v/%v", retained, err)
	}
	finished, err := st.FinishZoneProviderMutation(ctx, attempt.ID, ZoneProviderMutationFinish{
		Status: ZoneProviderMutationSucceeded, ObservedStateHash: strings.Repeat("c", 64), ObservedSerial: 42,
	}, zoneProviderMutationTestEvent("zone.provider_mutation.succeeded"))
	if err != nil || finished.Status != ZoneProviderMutationSucceeded || finished.ObservedSerial != 42 {
		t.Fatalf("FinishZoneProviderMutation attempt/error=%#v/%v", finished, err)
	}
	replayed, err := st.FinishZoneProviderMutation(ctx, attempt.ID, ZoneProviderMutationFinish{
		Status: ZoneProviderMutationSucceeded, ObservedStateHash: strings.Repeat("c", 64), ObservedSerial: 42,
	}, zoneProviderMutationTestEvent("zone.provider_mutation.succeeded"))
	if err != nil || replayed.ID != finished.ID || replayed.Status != finished.Status {
		t.Fatalf("terminal finish replay attempt/error=%#v/%v", replayed, err)
	}
	if _, err := st.FinishZoneProviderMutation(ctx, attempt.ID, ZoneProviderMutationFinish{
		Status: ZoneProviderMutationSucceeded, ObservedStateHash: strings.Repeat("c", 64), ObservedSerial: 42,
	}, changedActorEvent); !errors.Is(err, ErrConflict) {
		t.Fatalf("cross-actor terminal replay error=%v, want conflict", err)
	}
	if _, err := st.FinishZoneProviderMutation(ctx, attempt.ID, ZoneProviderMutationFinish{Status: ZoneProviderMutationFailed, ErrorCode: "DIFFERENT"}, zoneProviderMutationTestEvent("zone.provider_mutation.failed")); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed terminal finish error=%v, want conflict", err)
	}

	result, err := st.ApplyZoneChangeSet(ctx, "z2", zoneProviderMutationChangeSet(baseline, "provider-fence-winner"), zoneProviderMutationTestEvent("zone.change_set.apply"))
	if err != nil || result.ZoneGeneration != 1 {
		t.Fatalf("ApplyZoneChangeSet result/error=%#v/%v", result, err)
	}
	if _, err := st.BeginZoneProviderMutation(ctx, ZoneProviderMutationStart{
		ZoneID: "z2", ZoneName: baseline.ZoneName, Provider: "mock",
		Operation: string(dns.OperationUpdateZone), Scope: ZoneProviderMutationScopeZone,
		ManagerStateHash: baseline.DesiredZoneHash, ManagerZoneMetadataHash: zoneProviderMutationMetadataHashForTest(t, baseline.ZoneName, models.ZoneTypePrimary),
		ExpectedStateHash: strings.Repeat("d", 64),
	}, zoneProviderMutationTestEvent("zone.provider_mutation.started")); !errors.Is(err, ErrZoneChangeSetManaged) {
		t.Fatalf("BeginZoneProviderMutation after opt-in error=%v, want ErrZoneChangeSetManaged", err)
	}
}

func TestSeedZoneProviderMutationAuditTransitionEvidenceFailsClosed(t *testing.T) {
	ctx := context.Background()
	baselineStore := NewSeedStore()
	baseline, err := baselineStore.GetZoneDesiredState(ctx, "z2")
	if err != nil {
		t.Fatalf("GetZoneDesiredState: %v", err)
	}
	start := ZoneProviderMutationStart{
		ZoneID: "z2", ZoneName: baseline.ZoneName, Provider: "mock",
		Operation: string(dns.OperationUpsertRecordSet), Scope: ZoneProviderMutationScopeRRSet,
		RecordName: "api", RecordType: models.RecordTypeA,
		ManagerStateHash: baseline.DesiredZoneHash, ManagerZoneMetadataHash: zoneProviderMutationMetadataHashForTest(t, baseline.ZoneName, models.ZoneTypePrimary),
		ExpectedStateHash: strings.Repeat("d", 64),
	}

	invalidBeginStore := NewSeedStore()
	if _, err := invalidBeginStore.BeginZoneProviderMutation(ctx, start, zoneProviderMutationTestEvent("workflow.execution.started")); err == nil {
		t.Fatal("provider mutation begin accepted a mismatched audit action")
	}
	if events := invalidBeginStore.AuditEvents(); len(events) != 0 {
		t.Fatalf("invalid begin retained audit events: %#v", events)
	}

	st := NewSeedStore()
	attempt, err := st.BeginZoneProviderMutation(ctx, start, zoneProviderMutationTestEvent("zone.provider_mutation.started"))
	if err != nil {
		t.Fatalf("BeginZoneProviderMutation: %v", err)
	}
	success := ZoneProviderMutationFinish{
		Status: ZoneProviderMutationSucceeded, ObservedStateHash: start.ExpectedStateHash, ObservedSerial: 77,
	}
	if _, err := st.FinishZoneProviderMutation(ctx, attempt.ID, success, zoneProviderMutationTestEvent("zone.provider_mutation.failed")); err == nil {
		t.Fatal("provider mutation finish accepted a mismatched audit action")
	}
	invalidResult := zoneProviderMutationTestEvent("zone.provider_mutation.succeeded")
	invalidResult.Result = "failure"
	if _, err := st.FinishZoneProviderMutation(ctx, attempt.ID, success, invalidResult); err == nil {
		t.Fatal("provider mutation finish accepted a mismatched audit result")
	}
	retained, err := st.GetZoneProviderMutation(ctx, attempt.ID)
	if err != nil || retained.Status != ZoneProviderMutationDispatching || retained.FinishedAt != "" {
		t.Fatalf("invalid finish evidence mutated attempt/error=%#v/%v", retained, err)
	}

	invalidRecovery := zoneProviderMutationRecoveryTestEvent()
	invalidRecovery.Action = "workflow.execution.recovered"
	if _, err := st.RecoverZoneProviderMutations(ctx, time.Now().UTC().Add(time.Minute), invalidRecovery); err == nil {
		t.Fatal("provider mutation recovery accepted a mismatched audit action")
	}
	retained, err = st.GetZoneProviderMutation(ctx, attempt.ID)
	if err != nil || retained.Status != ZoneProviderMutationDispatching || retained.FinishedAt != "" {
		t.Fatalf("invalid recovery evidence mutated attempt/error=%#v/%v", retained, err)
	}

	if _, err := st.FinishZoneProviderMutation(ctx, attempt.ID, ZoneProviderMutationFinish{
		Status: ZoneProviderMutationAmbiguous, ErrorCode: "TEST_OUTCOME_UNKNOWN",
	}, zoneProviderMutationTestEvent("zone.provider_mutation.ambiguous")); err != nil {
		t.Fatalf("FinishZoneProviderMutation ambiguous: %v", err)
	}
	reconcile := ZoneProviderMutationReconciliation{
		Reason: "operator verified exact provider state", ObservedStateHash: start.ExpectedStateHash, ObservedSerial: 77,
	}
	invalidReconcile := zoneProviderMutationTestEvent("zone.provider_mutation.succeeded")
	invalidReconcile.IdempotencyKey = "provider-reconcile-wrong-action"
	if _, err := st.ReconcileZoneProviderMutation(ctx, "z2", attempt.ID, reconcile, invalidReconcile); !errors.Is(err, ErrConflict) {
		t.Fatalf("mismatched reconciliation audit action error=%v, want conflict", err)
	}
	invalidReconcile = zoneProviderMutationTestEvent("zone.provider_mutation.reconciled")
	invalidReconcile.IdempotencyKey = "provider-reconcile-wrong-result"
	invalidReconcile.Result = "failure"
	if _, err := st.ReconcileZoneProviderMutation(ctx, "z2", attempt.ID, reconcile, invalidReconcile); !errors.Is(err, ErrConflict) {
		t.Fatalf("mismatched reconciliation audit result error=%v, want conflict", err)
	}
	retained, err = st.GetZoneProviderMutation(ctx, attempt.ID)
	if err != nil || retained.Status != ZoneProviderMutationAmbiguous || retained.ErrorCode != "TEST_OUTCOME_UNKNOWN" {
		t.Fatalf("invalid reconciliation evidence changed attempt/error=%#v/%v", retained, err)
	}
}

func TestSeedZoneProviderMutationRequiresDeleteRRSetSerialEvidence(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	baseline, err := st.GetZoneDesiredState(ctx, "z2")
	if err != nil {
		t.Fatalf("GetZoneDesiredState: %v", err)
	}
	expectedHash, err := dns.CanonicalRecordSetStateHash(baseline.ZoneName, "api", models.RecordTypeA, nil)
	if err != nil {
		t.Fatalf("hash expected deletion state: %v", err)
	}
	attempt, err := st.BeginZoneProviderMutation(ctx, ZoneProviderMutationStart{
		ZoneID: "z2", ZoneName: baseline.ZoneName, Provider: "mock",
		Operation: string(dns.OperationDeleteRecordSet), Scope: ZoneProviderMutationScopeRRSet,
		RecordName: "api", RecordType: models.RecordTypeA,
		ManagerStateHash: baseline.DesiredZoneHash, ManagerZoneMetadataHash: zoneProviderMutationMetadataHashForTest(t, baseline.ZoneName, models.ZoneTypePrimary),
		ExpectedStateHash: expectedHash,
	}, zoneProviderMutationTestEvent("zone.provider_mutation.started"))
	if err != nil {
		t.Fatalf("BeginZoneProviderMutation: %v", err)
	}
	finished, err := st.FinishZoneProviderMutation(ctx, attempt.ID, ZoneProviderMutationFinish{
		Status: ZoneProviderMutationSucceeded, ObservedStateHash: expectedHash,
	}, zoneProviderMutationTestEvent("zone.provider_mutation.succeeded"))
	if err == nil {
		t.Fatalf("delete absence success without serial attempt=%#v, want error", finished)
	}
	retained, err := st.GetZoneProviderMutation(ctx, attempt.ID)
	if err != nil || retained.Status != ZoneProviderMutationDispatching || retained.FinishedAt != "" || retained.ObservedStateHash != "" || retained.ObservedSerial != 0 {
		t.Fatalf("zero-serial delete finish mutated attempt/error=%#v/%v", retained, err)
	}
	finished, err = st.FinishZoneProviderMutation(ctx, attempt.ID, ZoneProviderMutationFinish{
		Status: ZoneProviderMutationSucceeded, ObservedStateHash: expectedHash, ObservedSerial: 42,
	}, zoneProviderMutationTestEvent("zone.provider_mutation.succeeded"))
	if err != nil || finished.Status != ZoneProviderMutationSucceeded || finished.ObservedSerial != 42 {
		t.Fatalf("delete absence success with serial attempt/error=%#v/%v", finished, err)
	}
}

func TestSeedZoneProviderMutationSuccessfulIdempotencyReplayIsReadOnlyAndExact(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	baseline, err := st.GetZoneDesiredState(ctx, "z2")
	if err != nil {
		t.Fatalf("GetZoneDesiredState: %v", err)
	}
	start := ZoneProviderMutationStart{
		ZoneID: "z2", ZoneName: baseline.ZoneName, Provider: "mock",
		Operation: string(dns.OperationEnableDNSSEC), Scope: ZoneProviderMutationScopeZone,
		ManagerStateHash: baseline.DesiredZoneHash, ManagerZoneMetadataHash: zoneProviderMutationMetadataHashForTest(t, baseline.ZoneName, models.ZoneTypePrimary),
		ExpectedStateHash: strings.Repeat("6", 64), IdempotencyKey: "provider-mutation-replay-0001",
	}
	attempt, err := st.BeginZoneProviderMutation(ctx, start, zoneProviderMutationTestEvent("zone.provider_mutation.started"))
	if err != nil {
		t.Fatalf("BeginZoneProviderMutation: %v", err)
	}
	finished, err := st.FinishZoneProviderMutation(ctx, attempt.ID, ZoneProviderMutationFinish{
		Status: ZoneProviderMutationSucceeded, ObservedStateHash: start.ExpectedStateHash, ObservedSerial: 43,
	}, zoneProviderMutationTestEvent("zone.provider_mutation.succeeded"))
	if err != nil {
		t.Fatalf("FinishZoneProviderMutation: %v", err)
	}
	auditsAfterFinish := len(st.AuditEvents())
	replayed, err := st.BeginZoneProviderMutation(ctx, start, zoneProviderMutationTestEvent("zone.provider_mutation.started"))
	if err != nil || !replayed.Replayed || replayed.ID != finished.ID || replayed.UpdatedAt != finished.UpdatedAt || replayed.IdempotencyKey != start.IdempotencyKey {
		t.Fatalf("exact successful replay attempt/error=%#v/%v", replayed, err)
	}
	if replayed.ActorID != "zone-provider-mutation-test" || replayed.ActorType != "test" {
		t.Fatalf("provider mutation actor identity was not retained: %#v", replayed)
	}
	if len(st.AuditEvents()) != auditsAfterFinish {
		t.Fatalf("read-only replay appended audit events: before=%d after=%d", auditsAfterFinish, len(st.AuditEvents()))
	}
	changedActorEvent := zoneProviderMutationTestEvent("zone.provider_mutation.started")
	changedActorEvent.ActorID = "different-zone-provider-mutation-test"
	if _, err := st.BeginZoneProviderMutation(ctx, start, changedActorEvent); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed same-key replay actor error=%v, want conflict", err)
	}

	changed := start
	changed.ExpectedStateHash = strings.Repeat("7", 64)
	if _, err := st.BeginZoneProviderMutation(ctx, changed, zoneProviderMutationTestEvent("zone.provider_mutation.started")); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed same-key replay error=%v, want conflict", err)
	}
	changed = start
	changed.Operation = string(dns.OperationDisableDNSSEC)
	if _, err := st.BeginZoneProviderMutation(ctx, changed, zoneProviderMutationTestEvent("zone.provider_mutation.started")); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed operation same-key replay error=%v, want conflict", err)
	}
}

func TestSeedZoneProviderMutationFenceRejectsStaleManagerZoneMetadata(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	baseline, err := st.GetZoneDesiredState(ctx, "z2")
	if err != nil {
		t.Fatalf("GetZoneDesiredState baseline: %v", err)
	}
	metadataHash, err := dns.CanonicalZoneMetadataHash(dns.Zone{Name: baseline.ZoneName, Kind: models.ZoneTypePrimary})
	if err != nil {
		t.Fatalf("CanonicalZoneMetadataHash: %v", err)
	}
	secondary := models.ZoneTypeSecondary
	if _, err := st.UpdateZone(ctx, "z2", ZoneUpdate{Type: &secondary}, audit.Event{}); err != nil {
		t.Fatalf("UpdateZone kind: %v", err)
	}
	after, err := st.GetZoneDesiredState(ctx, "z2")
	if err != nil {
		t.Fatalf("GetZoneDesiredState after kind change: %v", err)
	}
	if after.DesiredZoneHash != baseline.DesiredZoneHash {
		t.Fatal("test precondition failed: provider-relevant kind unexpectedly changed the RRset/name desired hash")
	}

	_, err = st.BeginZoneProviderMutation(ctx, ZoneProviderMutationStart{
		ZoneID: "z2", ZoneName: baseline.ZoneName, Provider: "mock",
		Operation: string(dns.OperationUpsertRecordSet), Scope: ZoneProviderMutationScopeRRSet,
		RecordName: "api", RecordType: models.RecordTypeA,
		ManagerStateHash: baseline.DesiredZoneHash, ManagerZoneMetadataHash: metadataHash,
		ExpectedStateHash: strings.Repeat("e", 64),
	}, zoneProviderMutationTestEvent("zone.provider_mutation.started"))
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("BeginZoneProviderMutation with stale Manager zone metadata error=%v, want conflict", err)
	}
}

func TestSeedZoneProviderMutationReconciliationIsVerifiedIdempotentAndAudited(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	baseline, err := st.GetZoneDesiredState(ctx, "z2")
	if err != nil {
		t.Fatalf("GetZoneDesiredState: %v", err)
	}
	expectedHash := strings.Repeat("7", 64)
	attempt, err := st.BeginZoneProviderMutation(ctx, ZoneProviderMutationStart{
		ZoneID: "z2", ZoneName: baseline.ZoneName, Provider: "mock",
		Operation: string(dns.OperationUpsertRecordSet), Scope: ZoneProviderMutationScopeRRSet,
		RecordName: "api", RecordType: models.RecordTypeA,
		ManagerStateHash:        baseline.DesiredZoneHash,
		ManagerZoneMetadataHash: zoneProviderMutationMetadataHashForTest(t, baseline.ZoneName, models.ZoneTypePrimary),
		ExpectedStateHash:       expectedHash,
	}, zoneProviderMutationTestEvent("zone.provider_mutation.started"))
	if err != nil {
		t.Fatalf("BeginZoneProviderMutation: %v", err)
	}
	if _, err := st.FinishZoneProviderMutation(ctx, attempt.ID, ZoneProviderMutationFinish{
		Status: ZoneProviderMutationAmbiguous, ErrorCode: "TEST_OUTCOME_UNKNOWN",
	}, zoneProviderMutationTestEvent("zone.provider_mutation.ambiguous")); err != nil {
		t.Fatalf("FinishZoneProviderMutation ambiguous: %v", err)
	}

	unresolved, err := st.ListUnresolvedZoneProviderMutations(ctx, "z2")
	if err != nil || len(unresolved) != 1 || unresolved[0].ID != attempt.ID {
		t.Fatalf("ListUnresolvedZoneProviderMutations attempts/error=%#v/%v", unresolved, err)
	}
	if padded, err := st.ListUnresolvedZoneProviderMutations(ctx, " z2"); !errors.Is(err, ErrNotFound) || padded != nil {
		t.Fatalf("padded unresolved provider inventory attempts/error=%#v/%v, want not found", padded, err)
	}
	retained, err := st.GetZoneProviderMutation(ctx, attempt.ID)
	if err != nil || retained.Status != ZoneProviderMutationAmbiguous {
		t.Fatalf("padded unresolved inventory changed attempt/error=%#v/%v", retained, err)
	}
	input := ZoneProviderMutationReconciliation{
		Reason: "operator verified exact provider state", ObservedStateHash: expectedHash, ObservedSerial: 91,
	}
	event := zoneProviderMutationTestEvent("zone.provider_mutation.reconciled")
	event.IdempotencyKey = "provider-reconcile-seed-0001"
	if _, err := st.ReconcileZoneProviderMutation(ctx, " z2", attempt.ID, input, event); !errors.Is(err, ErrConflict) {
		t.Fatalf("padded reconciliation zone ID error=%v, want conflict", err)
	}
	if _, err := st.ReconcileZoneProviderMutation(ctx, "z2", attempt.ID+" ", input, event); !errors.Is(err, ErrConflict) {
		t.Fatalf("padded reconciliation attempt ID error=%v, want conflict", err)
	}
	reconciled, err := st.ReconcileZoneProviderMutation(ctx, "z2", attempt.ID, input, event)
	if err != nil || reconciled.Status != ZoneProviderMutationSucceeded || reconciled.ObservedStateHash != expectedHash || reconciled.ObservedSerial != 91 || reconciled.ErrorCode != "" {
		t.Fatalf("ReconcileZoneProviderMutation attempt/error=%#v/%v", reconciled, err)
	}
	replayed, err := st.ReconcileZoneProviderMutation(ctx, "z2", attempt.ID, input, event)
	if err != nil || replayed.ID != reconciled.ID || replayed.UpdatedAt != reconciled.UpdatedAt {
		t.Fatalf("exact reconciliation replay attempt/error=%#v/%v", replayed, err)
	}
	changedActorEvent := event
	changedActorEvent.ActorID = "different-zone-provider-mutation-test"
	if _, err := st.ReconcileZoneProviderMutation(ctx, "z2", attempt.ID, input, changedActorEvent); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed reconciliation replay actor error=%v, want conflict", err)
	}
	changed := input
	changed.Reason = "operator supplied a changed reconciliation reason"
	if _, err := st.ReconcileZoneProviderMutation(ctx, "z2", attempt.ID, changed, event); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed reconciliation replay error=%v, want conflict", err)
	}
	event.IdempotencyKey = "provider-reconcile-seed-0002"
	if _, err := st.ReconcileZoneProviderMutation(ctx, "z2", attempt.ID, input, event); !errors.Is(err, ErrConflict) {
		t.Fatalf("second reconciliation decision error=%v, want conflict", err)
	}
	for _, invalidKey := range []string{"short", " provider-reconcile-seed ", "provider-reconcile\nseed", "provider-reconcile\ufffdseed", strings.Repeat("r", maxZoneProviderMutationIdempotencyKeyRunes+1)} {
		invalidEvent := event
		invalidEvent.IdempotencyKey = invalidKey
		if _, err := st.ReconcileZoneProviderMutation(ctx, "z2", attempt.ID, input, invalidEvent); !errors.Is(err, ErrConflict) {
			t.Fatalf("invalid reconciliation idempotency key %q error=%v, want conflict", invalidKey, err)
		}
	}
	if unresolved, err := st.ListUnresolvedZoneProviderMutations(ctx, "z2"); err != nil || len(unresolved) != 0 {
		t.Fatalf("resolved inventory attempts/error=%#v/%v", unresolved, err)
	}

	result, err := st.ApplyZoneChangeSet(ctx, "z2", zoneProviderMutationChangeSet(baseline, "provider-reconcile-released"), zoneProviderMutationTestEvent("zone.change_set.apply"))
	if err != nil || result.ZoneGeneration != 1 {
		t.Fatalf("released change-set result/error=%#v/%v", result, err)
	}
	var reconciledAudits int
	for _, retained := range st.AuditEvents() {
		if retained.Action == "zone.provider_mutation.reconciled" {
			reconciledAudits++
		}
	}
	if reconciledAudits != 1 {
		t.Fatalf("reconciliation audit count=%d, want 1", reconciledAudits)
	}
}

func TestSeedZoneProviderMutationClearMarksAmbiguousFailedAndReleasesFence(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	baseline, err := st.GetZoneDesiredState(ctx, "z2")
	if err != nil {
		t.Fatalf("GetZoneDesiredState: %v", err)
	}
	attempt, err := st.BeginZoneProviderMutation(ctx, ZoneProviderMutationStart{
		ZoneID: "z2", ZoneName: baseline.ZoneName, Provider: "mock",
		Operation: string(dns.OperationUpsertRecordSet), Scope: ZoneProviderMutationScopeRRSet,
		RecordName: "api", RecordType: models.RecordTypeA,
		ManagerStateHash:        baseline.DesiredZoneHash,
		ManagerZoneMetadataHash: zoneProviderMutationMetadataHashForTest(t, baseline.ZoneName, models.ZoneTypePrimary),
		ExpectedStateHash:       strings.Repeat("8", 64),
	}, zoneProviderMutationTestEvent("zone.provider_mutation.started"))
	if err != nil {
		t.Fatalf("BeginZoneProviderMutation: %v", err)
	}
	if _, err := st.ClearZoneProviderMutation(ctx, "z2", attempt.ID, ZoneProviderMutationClear{
		Reason: "operator confirmed no safe provider success proof exists",
	}, zoneProviderMutationClearTestEvent("provider-clear-seed-early")); !errors.Is(err, ErrConflict) {
		t.Fatalf("dispatching clear error=%v, want conflict", err)
	}
	if _, err := st.FinishZoneProviderMutation(ctx, attempt.ID, ZoneProviderMutationFinish{
		Status: ZoneProviderMutationAmbiguous, ObservedStateHash: strings.Repeat("9", 64), ObservedSerial: 77, ErrorCode: "TEST_OUTCOME_UNKNOWN",
	}, zoneProviderMutationTestEvent("zone.provider_mutation.ambiguous")); err != nil {
		t.Fatalf("FinishZoneProviderMutation ambiguous: %v", err)
	}
	input := ZoneProviderMutationClear{Reason: "operator confirmed no safe provider success proof exists"}
	event := zoneProviderMutationClearTestEvent("provider-clear-seed-0001")
	if _, err := st.ClearZoneProviderMutation(ctx, " z2", attempt.ID, input, event); !errors.Is(err, ErrConflict) {
		t.Fatalf("padded clear zone ID error=%v, want conflict", err)
	}
	paddedReason := ZoneProviderMutationClear{Reason: " " + input.Reason}
	if _, err := st.ClearZoneProviderMutation(ctx, "z2", attempt.ID, paddedReason, zoneProviderMutationClearTestEvent("provider-clear-seed-padded-reason")); !errors.Is(err, ErrConflict) {
		t.Fatalf("padded clear reason error=%v, want conflict", err)
	}
	retainedAfterPaddedReason, err := st.GetZoneProviderMutation(ctx, attempt.ID)
	if err != nil || retainedAfterPaddedReason.Status != ZoneProviderMutationAmbiguous ||
		retainedAfterPaddedReason.ErrorCode != "TEST_OUTCOME_UNKNOWN" ||
		retainedAfterPaddedReason.ObservedStateHash != strings.Repeat("9", 64) ||
		retainedAfterPaddedReason.ObservedSerial != 77 {
		t.Fatalf("padded clear reason mutated attempt/error=%#v/%v", retainedAfterPaddedReason, err)
	}
	cleared, err := st.ClearZoneProviderMutation(ctx, "z2", attempt.ID, input, event)
	if err != nil || cleared.Status != ZoneProviderMutationFailed || cleared.ErrorCode != zoneProviderMutationOperatorClearCode ||
		cleared.ObservedStateHash != "" || cleared.ObservedSerial != 0 || cleared.FinishedAt == "" {
		t.Fatalf("ClearZoneProviderMutation attempt/error=%#v/%v", cleared, err)
	}
	replayed, err := st.ClearZoneProviderMutation(ctx, "z2", attempt.ID, input, event)
	if err != nil || replayed.ID != cleared.ID || replayed.UpdatedAt != cleared.UpdatedAt {
		t.Fatalf("exact clear replay attempt/error=%#v/%v", replayed, err)
	}
	changed := input
	changed.Reason = "operator supplied a changed clear decision reason"
	if _, err := st.ClearZoneProviderMutation(ctx, "z2", attempt.ID, changed, event); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed clear replay error=%v, want conflict", err)
	}
	event.IdempotencyKey = "provider-clear-seed-0002"
	if _, err := st.ClearZoneProviderMutation(ctx, "z2", attempt.ID, input, event); !errors.Is(err, ErrConflict) {
		t.Fatalf("second clear decision error=%v, want conflict", err)
	}
	if unresolved, err := st.ListUnresolvedZoneProviderMutations(ctx, "z2"); err != nil || len(unresolved) != 0 {
		t.Fatalf("cleared inventory attempts/error=%#v/%v", unresolved, err)
	}
	if result, err := st.ApplyZoneChangeSet(ctx, "z2", zoneProviderMutationChangeSet(baseline, "provider-clear-released"), zoneProviderMutationTestEvent("zone.change_set.apply")); err != nil || result.ZoneGeneration != 1 {
		t.Fatalf("cleared fence did not release newer change-set result/error=%#v/%v", result, err)
	}
	var clearedAudits int
	for _, retained := range st.AuditEvents() {
		if retained.Action == "zone.provider_mutation.cleared" {
			clearedAudits++
			if strings.Contains(fmt.Sprintf("%#v", retained), strings.Repeat("9", 64)) {
				t.Fatalf("clear audit retained ambiguous observed state hash: %#v", retained)
			}
		}
	}
	if clearedAudits != 1 {
		t.Fatalf("clear audit count=%d, want 1", clearedAudits)
	}
}

func TestSeedZoneProviderMutationReconciliationRequiresSerialEvidence(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name          string
		operation     string
		expectedHash  func(models.ZoneDesiredState) string
		idempotencyID string
	}{
		{
			name:      "upsert",
			operation: string(dns.OperationUpsertRecordSet),
			expectedHash: func(models.ZoneDesiredState) string {
				return strings.Repeat("8", 64)
			},
			idempotencyID: "provider-reconcile-zero-serial-upsert",
		},
		{
			name:      "delete rrset",
			operation: string(dns.OperationDeleteRecordSet),
			expectedHash: func(state models.ZoneDesiredState) string {
				hash, err := dns.CanonicalRecordSetStateHash(state.ZoneName, "api", models.RecordTypeA, nil)
				if err != nil {
					t.Fatalf("CanonicalRecordSetStateHash: %v", err)
				}
				return hash
			},
			idempotencyID: "provider-reconcile-zero-serial-delete-rrset",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := NewSeedStore()
			baseline, err := st.GetZoneDesiredState(ctx, "z2")
			if err != nil {
				t.Fatalf("GetZoneDesiredState: %v", err)
			}
			expectedHash := tc.expectedHash(baseline)
			attempt, err := st.BeginZoneProviderMutation(ctx, ZoneProviderMutationStart{
				ZoneID: "z2", ZoneName: baseline.ZoneName, Provider: "mock",
				Operation: tc.operation, Scope: ZoneProviderMutationScopeRRSet,
				RecordName: "api", RecordType: models.RecordTypeA,
				ManagerStateHash:        baseline.DesiredZoneHash,
				ManagerZoneMetadataHash: zoneProviderMutationMetadataHashForTest(t, baseline.ZoneName, models.ZoneTypePrimary),
				ExpectedStateHash:       expectedHash,
			}, zoneProviderMutationTestEvent("zone.provider_mutation.started"))
			if err != nil {
				t.Fatalf("BeginZoneProviderMutation: %v", err)
			}
			if _, err := st.FinishZoneProviderMutation(ctx, attempt.ID, ZoneProviderMutationFinish{
				Status: ZoneProviderMutationAmbiguous, ErrorCode: "TEST_OUTCOME_UNKNOWN",
			}, zoneProviderMutationTestEvent("zone.provider_mutation.ambiguous")); err != nil {
				t.Fatalf("FinishZoneProviderMutation ambiguous: %v", err)
			}

			event := zoneProviderMutationTestEvent("zone.provider_mutation.reconciled")
			event.IdempotencyKey = tc.idempotencyID
			if _, err := st.ReconcileZoneProviderMutation(ctx, "z2", attempt.ID, ZoneProviderMutationReconciliation{
				Reason:            "operator observed matching provider state without serial evidence",
				ObservedStateHash: expectedHash,
				ObservedSerial:    0,
			}, event); !errors.Is(err, ErrConflict) {
				t.Fatalf("zero-serial reconciliation error=%v, want conflict", err)
			}
			retained, err := st.GetZoneProviderMutation(ctx, attempt.ID)
			if err != nil || retained.Status != ZoneProviderMutationAmbiguous || retained.ObservedStateHash != "" || retained.ObservedSerial != 0 || retained.ErrorCode != "TEST_OUTCOME_UNKNOWN" {
				t.Fatalf("zero-serial reconciliation mutated attempt/error=%#v/%v", retained, err)
			}
		})
	}
}

func TestZoneProviderMutationReconciliationValidationFailsClosed(t *testing.T) {
	valid := ZoneProviderMutationReconciliation{
		Reason:            "operator verified exact provider state",
		ObservedStateHash: strings.Repeat("a", 64),
		ObservedSerial:    0,
	}
	if err := ValidateZoneProviderMutationReconciliation(valid); err != nil {
		t.Fatalf("valid reconciliation rejected: %v", err)
	}
	invalid := []ZoneProviderMutationReconciliation{
		{Reason: "short", ObservedStateHash: valid.ObservedStateHash},
		{Reason: " operator verified exact provider state", ObservedStateHash: valid.ObservedStateHash},
		{Reason: "operator verified\nexact provider state", ObservedStateHash: valid.ObservedStateHash},
		{Reason: string([]byte{'o', 'p', 'e', 'r', 'a', 't', 'o', 'r', ' ', 0xff}), ObservedStateHash: valid.ObservedStateHash},
		{Reason: "operator verified \ufffd provider state", ObservedStateHash: valid.ObservedStateHash},
		{Reason: valid.Reason, ObservedStateHash: "not-a-hash"},
		{Reason: valid.Reason, ObservedStateHash: strings.Repeat("A", 64)},
		{Reason: valid.Reason, ObservedStateHash: " " + valid.ObservedStateHash},
		{Reason: valid.Reason, ObservedStateHash: valid.ObservedStateHash, ObservedSerial: -1},
		{Reason: valid.Reason, ObservedStateHash: valid.ObservedStateHash, ObservedSerial: int64(math.MaxUint32) + 1},
	}
	for index, candidate := range invalid {
		if err := ValidateZoneProviderMutationReconciliation(candidate); err == nil {
			t.Fatalf("invalid reconciliation %d accepted: %#v", index, candidate)
		}
	}
}

func TestZoneProviderMutationFinishErrorCodeValidationFailsClosed(t *testing.T) {
	if !validZoneProviderMutationErrorCode("PROVIDER_OUTCOME_REQUIRES_RECONCILIATION") {
		t.Fatal("valid provider mutation error code rejected")
	}
	for _, invalid := range []string{"", " TEST_ABORTED", "TEST_ABORTED ", "provider_outcome_unknown", "PROVIDER-OUTCOME", "PROVIDER OUTCOME", "PROVIDER\nOUTCOME", strings.Repeat("A", 129)} {
		if validZoneProviderMutationErrorCode(invalid) {
			t.Fatalf("invalid provider mutation error code accepted: %q", invalid)
		}
	}
}

func TestZoneProviderMutationActorIdentityValidationFailsClosed(t *testing.T) {
	if err := validateZoneProviderMutationActorIdentity("zone-provider-mutation-test", "test"); err != nil {
		t.Fatalf("valid provider mutation actor identity rejected: %v", err)
	}
	for _, invalid := range []audit.Event{
		{ActorID: "", ActorType: "test"},
		{ActorID: " zone-provider-mutation-test", ActorType: "test"},
		{ActorID: "zone-provider-mutation-test\n", ActorType: "test"},
		{ActorID: strings.Repeat("a", maxZoneProviderMutationActorIdentityRunes+1), ActorType: "test"},
		{ActorID: string([]byte{0xff}), ActorType: "test"},
		{ActorID: "zone-provider-mutation-test\ufffd", ActorType: "test"},
		{ActorID: "zone-provider-mutation-test", ActorType: ""},
		{ActorID: "zone-provider-mutation-test", ActorType: " test"},
		{ActorID: "zone-provider-mutation-test", ActorType: "te\nst"},
		{ActorID: "zone-provider-mutation-test", ActorType: strings.Repeat("t", maxZoneProviderMutationActorIdentityRunes+1)},
		{ActorID: "zone-provider-mutation-test", ActorType: string([]byte{0xff})},
		{ActorID: "zone-provider-mutation-test", ActorType: "test\ufffd"},
	} {
		if err := validateZoneProviderMutationActorIdentity(invalid.ActorID, invalid.ActorType); err == nil {
			t.Fatalf("invalid provider mutation actor identity accepted: actorID=%q actorType=%q", invalid.ActorID, invalid.ActorType)
		}
	}
}

func zoneProviderMutationChangeSet(state models.ZoneDesiredState, key string) ZoneChangeSetApply {
	return ZoneChangeSetApply{
		SchemaVersion: models.ZoneChangeSetSchemaVersion, CanonicalizerVersion: dns.CanonicalizerVersion,
		ExpectedZoneGeneration: state.ZoneGeneration, ExpectedDesiredZoneHash: state.DesiredZoneHash,
		Operations: []models.ZoneChangeSetOperation{{
			Action: models.ZoneChangeSetReplace, Name: "provider-fence", Type: models.RecordTypeA,
			TTL: 300, Values: []string{"10.20.30.40"},
		}},
		IdempotencyKey: key, RequestHash: strings.Repeat("f", 64),
	}
}

func zoneProviderMutationTestEvent(action string) audit.Event {
	result := "success"
	switch action {
	case "zone.provider_mutation.failed", "zone.provider_mutation.ambiguous", "zone.provider_mutation.recovered":
		result = "failure"
	}
	return audit.Event{
		EventType: "test", Action: action, ObjectType: "zone", Result: result,
		ActorID: "zone-provider-mutation-test", ActorType: "test",
	}
}

func zoneProviderMutationRecoveryTestEvent() audit.Event {
	event := zoneProviderMutationTestEvent("zone.provider_mutation.recovered")
	event.IdempotencyKey = "zone-provider-recovery-test-0001"
	return event
}

func zoneProviderMutationClearTestEvent(idempotencyKey string) audit.Event {
	event := zoneProviderMutationTestEvent("zone.provider_mutation.cleared")
	event.IdempotencyKey = idempotencyKey
	return event
}

func zoneProviderMutationMetadataHashForTest(t *testing.T, zoneName string, kind models.ZoneType) string {
	t.Helper()
	hash, err := dns.CanonicalZoneMetadataHash(dns.Zone{Name: zoneName, Kind: kind})
	if err != nil {
		t.Fatalf("CanonicalZoneMetadataHash: %v", err)
	}
	return hash
}
