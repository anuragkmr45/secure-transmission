package store

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/dns"
	"hexdns.local/manager-api/internal/migrate"
	"hexdns.local/manager-api/internal/models"
)

func TestPostgresACMEDNS01ActivationRequiresVerifiedPendingIntent(t *testing.T) {
	databaseURL := os.Getenv("HEXDNS_POSTGRES_INTEGRATION_URL")
	if databaseURL == "" {
		t.Skip("HEXDNS_POSTGRES_INTEGRATION_URL is not set")
	}
	migrationsDir := os.Getenv("HEXDNS_MIGRATIONS_DIR")
	if migrationsDir == "" {
		migrationsDir = "migrations"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	st, err := OpenPostgres(ctx, databaseURL)
	if err != nil {
		t.Fatalf("OpenPostgres: %v", err)
	}
	defer st.Close()
	if _, err := migrate.Up(ctx, st.DB(), migrationsDir); err != nil {
		t.Fatalf("apply migrations: %v", err)
	}
	zone, _ := createProviderFencePostgresZone(t, ctx, st, fmt.Sprintf("qa-acme-pending-%d.internal.", time.Now().UnixNano()))
	manual, err := st.CreateRecord(ctx, zone.ID, RecordCreate{
		Name: "_acme-challenge.pending", Type: models.RecordTypeTXT, TTL: 300,
		Value: "manual-active-value", Status: models.RecordStatusActive, Owner: "manual",
	}, postgresProviderMutationEvent("record.create"))
	if err != nil {
		t.Fatalf("CreateRecord ACME sibling: %v", err)
	}
	validValue := "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ABCDE"
	if _, err := st.CreateACMEDNS01Record(ctx, zone.ID, RecordCreate{
		Name: "_acme-challenge.pending", Type: models.RecordTypeTXT, TTL: 301,
		Value: validValue, Status: models.RecordStatusPending,
		Owner: "securecomm_acme_dns01_writer",
	}, postgresProviderMutationEvent("acme_dns01.present")); !errors.Is(err, ErrConflict) {
		t.Fatalf("CreateACMEDNS01Record ttl=301 error=%v, want ErrConflict", err)
	}
	if _, err := st.CreateACMEDNS01Record(ctx, zone.ID, RecordCreate{
		Name: "_acme-challenge.invalid-owner", Type: models.RecordTypeTXT, TTL: 60,
		Value: validValue, Status: models.RecordStatusPending, Owner: "manual",
	}, postgresProviderMutationEvent("acme_dns01.present")); !errors.Is(err, ErrConflict) {
		t.Fatalf("CreateACMEDNS01Record invalid owner error=%v, want ErrConflict", err)
	}
	if _, err := st.CreateACMEDNS01Record(ctx, zone.ID, RecordCreate{
		Name: "_acme-challenge.invalid-value", Type: models.RecordTypeTXT, TTL: 60,
		Value: "short", Status: models.RecordStatusPending, Owner: "securecomm_acme_dns01_writer",
	}, postgresProviderMutationEvent("acme_dns01.present")); !errors.Is(err, ErrConflict) {
		t.Fatalf("CreateACMEDNS01Record invalid value error=%v, want ErrConflict", err)
	}
	record, err := st.CreateACMEDNS01Record(ctx, zone.ID, RecordCreate{
		Name: "_acme-challenge.pending", Type: models.RecordTypeTXT, TTL: 60,
		Value: validValue, Status: models.RecordStatusPending,
		Owner: "securecomm_acme_dns01_writer",
	}, postgresProviderMutationEvent("acme_dns01.present"))
	if err != nil {
		t.Fatalf("CreateACMEDNS01Record: %v", err)
	}
	if record.Status != models.RecordStatusPending {
		t.Fatalf("CreateACMEDNS01Record status = %s, want pending", record.Status)
	}
	records, err := st.SearchRecords(ctx, RecordSearchFilter{ZoneID: zone.ID, Type: models.RecordTypeTXT})
	if err != nil {
		t.Fatalf("SearchRecords before ACME activation: %v", err)
	}
	if statusByValue(records, manual.Value) != models.RecordStatusActive || statusByValue(records, record.Value) != models.RecordStatusPending {
		t.Fatalf("ACME sibling statuses before activation = %#v", records)
	}
	if ttlByValue(records, manual.Value) != 300 || ttlByValue(records, record.Value) != 60 {
		t.Fatalf("ACME sibling TTLs before activation = %#v", records)
	}
	for _, ttl := range []int{0, 29, 301} {
		if _, err := st.UpdateACMEDNS01PendingRecordTTL(ctx, record.ID, ttl, postgresProviderMutationEvent("acme_dns01.present.pending_ttl_update")); !errors.Is(err, ErrConflict) {
			t.Fatalf("UpdateACMEDNS01PendingRecordTTL ttl=%d error=%v, want ErrConflict", ttl, err)
		}
	}
	records, err = st.SearchRecords(ctx, RecordSearchFilter{ZoneID: zone.ID, Type: models.RecordTypeTXT})
	if err != nil {
		t.Fatalf("SearchRecords after invalid ACME pending TTL update: %v", err)
	}
	if ttlByValue(records, manual.Value) != 300 || ttlByValue(records, record.Value) != 60 {
		t.Fatalf("invalid ACME pending TTL update changed sibling TTLs = %#v", records)
	}
	updated, err := st.UpdateACMEDNS01PendingRecordTTL(ctx, record.ID, 120, postgresProviderMutationEvent("acme_dns01.present.pending_ttl_update"))
	if err != nil || updated.Status != models.RecordStatusPending || updated.TTL != 120 {
		t.Fatalf("UpdateACMEDNS01PendingRecordTTL result/error=%#v/%v, want pending ttl 120", updated, err)
	}
	records, err = st.SearchRecords(ctx, RecordSearchFilter{ZoneID: zone.ID, Type: models.RecordTypeTXT})
	if err != nil {
		t.Fatalf("SearchRecords after ACME pending TTL update: %v", err)
	}
	if statusByValue(records, manual.Value) != models.RecordStatusActive || statusByValue(records, record.Value) != models.RecordStatusPending {
		t.Fatalf("ACME sibling statuses after TTL update = %#v", records)
	}
	if ttlByValue(records, manual.Value) != 300 || ttlByValue(records, record.Value) != 120 {
		t.Fatalf("ACME sibling TTLs after TTL update = %#v", records)
	}
	activated, err := st.ActivateACMEDNS01Record(ctx, record.ID, postgresProviderMutationEvent("acme_dns01.present.activated"))
	if err != nil || activated.Status != models.RecordStatusActive {
		t.Fatalf("ActivateACMEDNS01Record result/error=%#v/%v", activated, err)
	}
	replayed, err := st.ActivateACMEDNS01Record(ctx, record.ID, audit.Event{})
	if err != nil || replayed.Status != models.RecordStatusActive {
		t.Fatalf("active activation replay result/error=%#v/%v", replayed, err)
	}
}

func statusByValue(records []models.DNSRecord, value string) models.RecordStatus {
	for _, record := range records {
		if record.Value == value {
			return record.Status
		}
	}
	return ""
}

func ttlByValue(records []models.DNSRecord, value string) int {
	for _, record := range records {
		if record.Value == value {
			return record.TTL
		}
	}
	return 0
}

func assertPostgresExecutionFailureRejectsStaleChangeRequest(t *testing.T, ctx context.Context, st *PostgresStore) {
	t.Helper()
	changeItem := models.ChangeRequestItem{
		Operation: models.ChangeOperationCreateZone,
		ZoneName:  "qa-workflow-stale-failure.internal.",
		Zone: &models.ZoneChangePayload{
			Name: "qa-workflow-stale-failure.internal.", Type: models.ZoneTypePrimary, DefaultTTL: 300, Owner: "workflow-failure-qa",
		},
	}
	changeRequest, err := st.CreateChangeRequest(ctx, ChangeRequestCreate{
		Title: "PostgreSQL stale workflow failure", Reason: "provider atomicity integration QA",
		ZoneName: changeItem.ZoneName, RequesterActorID: "workflow-failure-requester", RequesterPrincipalID: "workflow-failure-requester",
		RequesterDisplayName: "Workflow Failure Requester", Items: []models.ChangeRequestItem{changeItem},
	}, postgresProviderMutationEvent("change_request.created"))
	if err != nil {
		t.Fatalf("CreateChangeRequest for stale workflow failure: %v", err)
	}
	if _, err := st.SubmitChangeRequest(ctx, changeRequest.ID, ChangeRequestSubmit{
		Status: models.ChangeRequestStatusApproved, Risk: models.RiskLow,
		ValidationResult: models.ValidationResult{Valid: true},
		ApprovalSummary:  models.ApprovalSummary{RequiredApprovals: 1, ReceivedApprovals: 1, QuorumSatisfied: true},
	}, postgresProviderMutationEvent("change_request.submitted")); err != nil {
		t.Fatalf("SubmitChangeRequest for stale workflow failure: %v", err)
	}
	if _, err := st.RecordExecutionStart(ctx, changeRequest.ID, ExecutionStartCondition{ExpectedStatus: models.ChangeRequestStatusApproved}, models.ExecutionResult{
		ChangeRequestID: changeRequest.ID, Type: "execute", Status: "started", Provider: "powerdns",
	}, []DesiredStateMutation{{
		Operation: models.ChangeOperationCreateZone,
		Zone: &ZoneCreate{
			Name: changeItem.Zone.Name, Type: changeItem.Zone.Type, Status: models.ZoneStatusActive,
			DefaultTTL: changeItem.Zone.DefaultTTL, Owner: changeItem.Zone.Owner,
		},
	}}, postgresProviderMutationEvent("change_request.execution_started")); err != nil {
		t.Fatalf("RecordExecutionStart for stale workflow failure: %v", err)
	}
	if _, err := st.DB().ExecContext(ctx, `UPDATE change_requests SET status = 'approved' WHERE id = $1`, changeRequest.ID); err != nil {
		t.Fatalf("tamper stale workflow failure status: %v", err)
	}
	_, err = st.RecordExecutionFailure(ctx, changeRequest.ID, models.ExecutionResult{
		ChangeRequestID: changeRequest.ID,
		Type:            "execute",
		Status:          "failed",
		Provider:        "powerdns",
		Message:         "stale failure must not finalize",
	}, postgresProviderMutationEvent("change_request.execution_failed"))
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("RecordExecutionFailure stale PostgreSQL status error=%v, want ErrConflict", err)
	}
	got, err := st.GetChangeRequest(ctx, changeRequest.ID)
	if err != nil {
		t.Fatalf("GetChangeRequest after stale PostgreSQL failure: %v", err)
	}
	if got.Status != models.ChangeRequestStatusApproved || got.ExecutionResult == nil || got.ExecutionResult.Status != "started" || got.ExecutedAt != "" {
		t.Fatalf("stale PostgreSQL failure mutated change request: %#v", got)
	}
	outbox, err := st.GetWorkflowExecutionOutbox(ctx, changeRequest.ID)
	if err != nil {
		t.Fatalf("GetWorkflowExecutionOutbox after stale PostgreSQL failure: %v", err)
	}
	if outbox.Status != WorkflowExecutionOutboxPending || outbox.CompletedAt != "" || outbox.LastErrorCode != "" || outbox.LastErrorMessage != "" {
		t.Fatalf("stale PostgreSQL failure mutated outbox: %#v", outbox)
	}
	var workflowStatus string
	if err := st.DB().QueryRowContext(ctx, `SELECT status FROM workflow_executions WHERE change_request_id = $1`, changeRequest.ID).Scan(&workflowStatus); err != nil {
		t.Fatalf("query stale PostgreSQL workflow status: %v", err)
	}
	if workflowStatus != "started" {
		t.Fatalf("stale PostgreSQL failure mutated workflow status = %q, want started", workflowStatus)
	}
}

func assertPostgresDispatchRejectsStaleChangeRequest(t *testing.T, ctx context.Context, st *PostgresStore) {
	t.Helper()
	changeItem := models.ChangeRequestItem{
		Operation: models.ChangeOperationCreateZone,
		ZoneName:  "qa-workflow-stale-dispatch.internal.",
		Zone: &models.ZoneChangePayload{
			Name: "qa-workflow-stale-dispatch.internal.", Type: models.ZoneTypePrimary, DefaultTTL: 300, Owner: "workflow-dispatch-qa",
		},
	}
	changeRequest, err := st.CreateChangeRequest(ctx, ChangeRequestCreate{
		Title: "PostgreSQL stale workflow dispatch", Reason: "provider atomicity integration QA",
		ZoneName: changeItem.ZoneName, RequesterActorID: "workflow-dispatch-requester", RequesterPrincipalID: "workflow-dispatch-requester",
		RequesterDisplayName: "Workflow Dispatch Requester", Items: []models.ChangeRequestItem{changeItem},
	}, postgresProviderMutationEvent("change_request.created"))
	if err != nil {
		t.Fatalf("CreateChangeRequest for stale workflow dispatch: %v", err)
	}
	if _, err := st.SubmitChangeRequest(ctx, changeRequest.ID, ChangeRequestSubmit{
		Status: models.ChangeRequestStatusApproved, Risk: models.RiskLow,
		ValidationResult: models.ValidationResult{Valid: true},
		ApprovalSummary:  models.ApprovalSummary{RequiredApprovals: 1, ReceivedApprovals: 1, QuorumSatisfied: true},
	}, postgresProviderMutationEvent("change_request.submitted")); err != nil {
		t.Fatalf("SubmitChangeRequest for stale workflow dispatch: %v", err)
	}
	if _, err := st.RecordExecutionStart(ctx, changeRequest.ID, ExecutionStartCondition{ExpectedStatus: models.ChangeRequestStatusApproved}, models.ExecutionResult{
		ChangeRequestID: changeRequest.ID, Type: "execute", Status: "started", Provider: "powerdns",
	}, []DesiredStateMutation{{
		Operation: models.ChangeOperationCreateZone,
		Zone: &ZoneCreate{
			Name: changeItem.Zone.Name, Type: changeItem.Zone.Type, Status: models.ZoneStatusActive,
			DefaultTTL: changeItem.Zone.DefaultTTL, Owner: changeItem.Zone.Owner,
		},
	}}, postgresProviderMutationEvent("change_request.execution_started")); err != nil {
		t.Fatalf("RecordExecutionStart for stale workflow dispatch: %v", err)
	}
	if _, err := st.DB().ExecContext(ctx, `UPDATE change_requests SET status = 'approved' WHERE id = $1`, changeRequest.ID); err != nil {
		t.Fatalf("tamper stale workflow dispatch status: %v", err)
	}
	if err := st.MarkWorkflowExecutionDispatching(ctx, changeRequest.ID); !errors.Is(err, ErrConflict) {
		t.Fatalf("MarkWorkflowExecutionDispatching stale PostgreSQL status error=%v, want ErrConflict", err)
	}
	outbox, err := st.GetWorkflowExecutionOutbox(ctx, changeRequest.ID)
	if err != nil {
		t.Fatalf("GetWorkflowExecutionOutbox after stale PostgreSQL dispatch: %v", err)
	}
	if outbox.Status != WorkflowExecutionOutboxPending || outbox.DispatchStartedAt != "" {
		t.Fatalf("stale PostgreSQL dispatch mutated outbox: %#v", outbox)
	}
	attempts, err := st.ListWorkflowExecutionAttempts(ctx, changeRequest.ID)
	if err != nil {
		t.Fatalf("ListWorkflowExecutionAttempts after stale PostgreSQL dispatch: %v", err)
	}
	if len(attempts) != 0 {
		t.Fatalf("stale PostgreSQL dispatch created attempts: %#v", attempts)
	}
}

func assertPostgresRollbackFinalizationRequiresStartedRollback(t *testing.T, ctx context.Context, st *PostgresStore) {
	t.Helper()
	for _, tc := range []struct {
		name     string
		finalize func(string) error
	}{
		{
			name: "success",
			finalize: func(changeRequestID string) error {
				_, err := st.RecordRollbackSuccess(ctx, changeRequestID, models.ExecutionResult{
					ChangeRequestID: changeRequestID,
					Type:            "rollback",
					Status:          "succeeded",
					Provider:        "powerdns",
				}, nil, postgresProviderMutationEvent("change_request.rollback_succeeded"))
				return err
			},
		},
		{
			name: "failure",
			finalize: func(changeRequestID string) error {
				_, err := st.RecordRollbackFailure(ctx, changeRequestID, models.ExecutionResult{
					ChangeRequestID: changeRequestID,
					Type:            "rollback",
					Status:          "failed",
					Provider:        "powerdns",
					Message:         "rollback failed without start",
				}, nil, postgresProviderMutationEvent("change_request.rollback_failed"))
				return err
			},
		},
	} {
		changeItem := models.ChangeRequestItem{
			Operation: models.ChangeOperationCreateZone,
			ZoneName:  "qa-rollback-not-started-" + tc.name + ".internal.",
			Zone: &models.ZoneChangePayload{
				Name: "qa-rollback-not-started-" + tc.name + ".internal.", Type: models.ZoneTypePrimary, DefaultTTL: 300, Owner: "rollback-finalization-qa",
			},
		}
		changeRequest, err := st.CreateChangeRequest(ctx, ChangeRequestCreate{
			Title:    "PostgreSQL rollback without start " + tc.name,
			Reason:   "provider atomicity integration QA",
			ZoneName: changeItem.ZoneName, RequesterActorID: "rollback-finalization-requester", RequesterPrincipalID: "rollback-finalization-requester",
			RequesterDisplayName: "Rollback Finalization Requester", Items: []models.ChangeRequestItem{changeItem},
		}, postgresProviderMutationEvent("change_request.created"))
		if err != nil {
			t.Fatalf("CreateChangeRequest for rollback %s without start: %v", tc.name, err)
		}
		if _, err := st.SubmitChangeRequest(ctx, changeRequest.ID, ChangeRequestSubmit{
			Status: models.ChangeRequestStatusApproved, Risk: models.RiskLow,
			ValidationResult: models.ValidationResult{Valid: true},
			ApprovalSummary:  models.ApprovalSummary{RequiredApprovals: 1, ReceivedApprovals: 1, QuorumSatisfied: true},
		}, postgresProviderMutationEvent("change_request.submitted")); err != nil {
			t.Fatalf("SubmitChangeRequest for rollback %s without start: %v", tc.name, err)
		}
		if _, err := st.DB().ExecContext(ctx, `UPDATE change_requests SET status = 'succeeded', rollback_result = NULL, rolled_back_at = NULL WHERE id = $1`, changeRequest.ID); err != nil {
			t.Fatalf("prepare rollback %s without start status: %v", tc.name, err)
		}
		if err := tc.finalize(changeRequest.ID); !errors.Is(err, ErrConflict) {
			t.Fatalf("rollback %s without start error=%v, want ErrConflict", tc.name, err)
		}
		got, err := st.GetChangeRequest(ctx, changeRequest.ID)
		if err != nil {
			t.Fatalf("GetChangeRequest after rollback %s without start: %v", tc.name, err)
		}
		if got.Status != models.ChangeRequestStatusSucceeded || got.RollbackResult != nil || got.RolledBackAt != "" {
			t.Fatalf("rollback %s without start mutated PostgreSQL change request: %#v", tc.name, got)
		}
	}
}

func TestPostgresZoneProviderMutationFenceContract(t *testing.T) {
	databaseURL := os.Getenv("HEXDNS_POSTGRES_INTEGRATION_URL")
	if databaseURL == "" {
		t.Skip("HEXDNS_POSTGRES_INTEGRATION_URL is not set")
	}
	migrationsDir := os.Getenv("HEXDNS_MIGRATIONS_DIR")
	if migrationsDir == "" {
		migrationsDir = "migrations"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	st, err := OpenPostgres(ctx, databaseURL)
	if err != nil {
		t.Fatalf("OpenPostgres: %v", err)
	}
	defer st.Close()
	if _, err := migrate.Up(ctx, st.DB(), migrationsDir); err != nil {
		t.Fatalf("apply migrations: %v", err)
	}
	assertPostgresExecutionFailureRejectsStaleChangeRequest(t, ctx, st)
	assertPostgresDispatchRejectsStaleChangeRequest(t, ctx, st)
	assertPostgresRollbackFinalizationRequiresStartedRollback(t, ctx, st)

	createItem := models.ChangeRequestItem{
		Operation: models.ChangeOperationCreateZone,
		ZoneName:  "qa-workflow-create-fence.internal.",
		Zone: &models.ZoneChangePayload{
			Name: "qa-workflow-create-fence.internal.", Type: models.ZoneTypePrimary, DefaultTTL: 300, Owner: "provider-fence-qa",
		},
	}
	createRequest, err := st.CreateChangeRequest(ctx, ChangeRequestCreate{
		Title: "PostgreSQL create-zone identity fence", Reason: "provider fence integration QA",
		ZoneName: createItem.ZoneName, RequesterActorID: "provider-fence-requester", RequesterPrincipalID: "provider-fence-requester",
		RequesterDisplayName: "Provider Fence Requester", Items: []models.ChangeRequestItem{createItem},
	}, postgresProviderMutationEvent("change_request.created"))
	if err != nil {
		t.Fatalf("CreateChangeRequest for create-zone identity fence: %v", err)
	}
	approved, err := st.SubmitChangeRequest(ctx, createRequest.ID, ChangeRequestSubmit{
		Status: models.ChangeRequestStatusApproved, Risk: models.RiskLow,
		ValidationResult: models.ValidationResult{Valid: true},
		ApprovalSummary:  models.ApprovalSummary{RequiredApprovals: 1, ReceivedApprovals: 1, QuorumSatisfied: true},
	}, postgresProviderMutationEvent("change_request.submitted"))
	if err != nil || approved.Status != models.ChangeRequestStatusApproved {
		t.Fatalf("SubmitChangeRequest for create-zone identity fence result/error=%#v/%v", approved, err)
	}
	if _, err := st.RecordExecutionStart(ctx, createRequest.ID, ExecutionStartCondition{ExpectedStatus: models.ChangeRequestStatusApproved}, models.ExecutionResult{
		ChangeRequestID: createRequest.ID, Type: "execute", Status: "started", Provider: "powerdns",
	}, []DesiredStateMutation{{
		Operation: models.ChangeOperationCreateZone,
		Zone: &ZoneCreate{
			Name: createItem.Zone.Name, Type: createItem.Zone.Type, Status: models.ZoneStatusActive,
			DefaultTTL: createItem.Zone.DefaultTTL, Owner: createItem.Zone.Owner,
		},
	}}, postgresProviderMutationEvent("change_request.execution_started")); err != nil {
		t.Fatalf("RecordExecutionStart create-zone identity fence: %v", err)
	}
	createOutbox, err := st.GetWorkflowExecutionOutbox(ctx, createRequest.ID)
	if err != nil || len(createOutbox.DesiredState) != 1 || createOutbox.DesiredState[0].ZoneID == "" {
		t.Fatalf("PostgreSQL outbox did not retain generated create-zone identity: outbox=%#v err=%v", createOutbox, err)
	}
	createdZone, err := st.GetZone(ctx, createOutbox.DesiredState[0].ZoneID)
	if err != nil || dns.CanonicalZoneName(createdZone.Name) != createItem.ZoneName {
		t.Fatalf("PostgreSQL outbox identity does not resolve to committed Manager zone: zone=%#v err=%v", createdZone, err)
	}

	zone, baseline := createProviderFencePostgresZone(t, ctx, st, "qa-provider-fence.internal.")
	start := ZoneProviderMutationStart{
		ZoneID: zone.ID, ZoneName: baseline.ZoneName, Provider: "powerdns",
		Operation: string(dns.OperationUpsertRecordSet), Scope: ZoneProviderMutationScopeRRSet,
		RecordName: "API." + baseline.ZoneName, RecordType: models.RecordTypeA,
		ManagerStateHash: baseline.DesiredZoneHash, ManagerZoneMetadataHash: zoneProviderMutationMetadataHashForTest(t, baseline.ZoneName, models.ZoneTypePrimary),
		ExpectedStateHash: strings.Repeat("a", 64),
	}
	attempt, err := st.BeginZoneProviderMutation(ctx, start, postgresProviderMutationEvent("zone.provider_mutation.started"))
	if err != nil || attempt.Status != ZoneProviderMutationDispatching || attempt.Lane != ZoneProviderMutationLaneHuman || attempt.RecordName != "api" || attempt.ManagerStateHash != baseline.DesiredZoneHash || attempt.ManagerZoneMetadataHash != start.ManagerZoneMetadataHash {
		t.Fatalf("BeginZoneProviderMutation attempt/error=%#v/%v", attempt, err)
	}
	changedFinishActorEvent := postgresProviderMutationEvent("zone.provider_mutation.succeeded")
	changedFinishActorEvent.ActorID = "different-provider-fence-qa"
	if _, err := st.FinishZoneProviderMutation(ctx, attempt.ID, ZoneProviderMutationFinish{
		Status: ZoneProviderMutationSucceeded, ObservedStateHash: start.ExpectedStateHash, ObservedSerial: 88,
	}, changedFinishActorEvent); !errors.Is(err, ErrConflict) {
		t.Fatalf("cross-actor PostgreSQL FinishZoneProviderMutation error=%v, want conflict", err)
	}
	retainedAttempt, err := st.GetZoneProviderMutation(ctx, attempt.ID)
	if err != nil || retainedAttempt.Status != ZoneProviderMutationDispatching || retainedAttempt.FinishedAt != "" {
		t.Fatalf("cross-actor PostgreSQL finish mutated attempt/error=%#v/%v", retainedAttempt, err)
	}
	blockedChange := postgresZoneChangeSetInput(baseline, "provider-fence-change-blocked", "b", []models.ZoneChangeSetOperation{{
		Action: models.ZoneChangeSetReplace, Name: "api", Type: models.RecordTypeA, TTL: 300, Values: []string{"192.0.2.10"},
	}})
	if _, err := st.ApplyZoneChangeSet(ctx, zone.ID, blockedChange, postgresZoneChangeSetEvent("zone.change_set.apply", "zone", blockedChange.IdempotencyKey)); !errors.Is(err, ErrZoneProviderMutationUnresolved) {
		t.Fatalf("ApplyZoneChangeSet during dispatch error=%v, want unresolved fence", err)
	}
	if _, err := st.CreateRecord(ctx, zone.ID, RecordCreate{
		Name: "blocked", Type: models.RecordTypeTXT, TTL: 60, Value: "must-not-persist", Status: models.RecordStatusActive,
	}, postgresProviderMutationEvent("zone.provider_mutation.started")); !errors.Is(err, ErrZoneProviderMutationUnresolved) {
		t.Fatalf("legacy CreateRecord during dispatch error=%v, want unresolved fence", err)
	}
	finished, err := st.FinishZoneProviderMutation(ctx, attempt.ID, ZoneProviderMutationFinish{
		Status: ZoneProviderMutationSucceeded, ObservedStateHash: start.ExpectedStateHash, ObservedSerial: 88,
	}, postgresProviderMutationEvent("zone.provider_mutation.succeeded"))
	if err != nil || finished.Status != ZoneProviderMutationSucceeded || finished.ObservedSerial != 88 {
		t.Fatalf("FinishZoneProviderMutation attempt/error=%#v/%v", finished, err)
	}
	if _, err := st.ApplyZoneChangeSet(ctx, zone.ID, blockedChange, postgresZoneChangeSetEvent("zone.change_set.apply", "zone", blockedChange.IdempotencyKey)); err != nil {
		t.Fatalf("terminal provider attempt did not release change-set path: %v", err)
	}
	if _, err := st.BeginZoneProviderMutation(ctx, start, postgresProviderMutationEvent("zone.provider_mutation.started")); !errors.Is(err, ErrZoneChangeSetManaged) {
		t.Fatalf("provider begin after change-set opt-in error=%v, want managed fence", err)
	}
	assertPostgresZoneChangeSetScalar(t, st.DB(), `
		SELECT (SELECT count(*) FROM zone_provider_mutation_attempts WHERE zone_id = $1) || '|' ||
			(SELECT count(*) FROM record_values WHERE content = 'must-not-persist') || '|' ||
			(SELECT count(*) FROM audit_events WHERE object_id = $1::text AND action = 'zone.provider_mutation.started')`,
		zone.ID, "1|0|1", "provider fence ledger/no-side-effect/audit")
	identityZone, identityBaseline := createProviderFencePostgresZone(t, ctx, st, "qa-provider-identity-boundary.internal.")
	identityStart := ZoneProviderMutationStart{
		ZoneID: identityZone.ID, ZoneName: identityBaseline.ZoneName, Provider: "powerdns",
		Operation: string(dns.OperationUpsertRecordSet), Scope: ZoneProviderMutationScopeRRSet,
		RecordName: "api", RecordType: models.RecordTypeA,
		ManagerStateHash: identityBaseline.DesiredZoneHash, ManagerZoneMetadataHash: zoneProviderMutationMetadataHashForTest(t, identityBaseline.ZoneName, models.ZoneTypePrimary),
		ExpectedStateHash: strings.Repeat("8", 64),
	}
	for _, zoneID := range []string{" " + identityZone.ID, identityZone.ID + "\n", identityZone.ID + string([]byte{0xff})} {
		invalid := identityStart
		invalid.ZoneID = zoneID
		if _, err := st.BeginZoneProviderMutation(ctx, invalid, postgresProviderMutationEvent("zone.provider_mutation.started")); err == nil {
			t.Fatalf("PostgreSQL BeginZoneProviderMutation accepted malformed zone ID %q", zoneID)
		}
	}
	assertPostgresZoneChangeSetScalar(t, st.DB(), `
		SELECT (SELECT count(*) FROM zone_provider_mutation_attempts WHERE zone_id = $1) || '|' ||
			(SELECT count(*) FROM audit_events WHERE object_id = $1::text AND action = 'zone.provider_mutation.started')`,
		identityZone.ID, "0|0", "invalid provider mutation zone identity has no ledger/audit side effect")
	for _, invalid := range []ZoneProviderMutationStart{
		{
			ZoneID: zone.ID, ZoneName: baseline.ZoneName, Provider: "powerdns",
			Operation: string(dns.OperationExportZone), Scope: ZoneProviderMutationScopeZone,
			ManagerStateHash: baseline.DesiredZoneHash, ManagerZoneMetadataHash: start.ManagerZoneMetadataHash,
			ExpectedStateHash: strings.Repeat("0", 64),
		},
		{
			ZoneID: zone.ID, ZoneName: baseline.ZoneName, Provider: "powerdns",
			Operation: string(dns.OperationEnableDNSSEC), Scope: ZoneProviderMutationScopeRRSet,
			RecordName: "api", RecordType: models.RecordTypeA,
			ManagerStateHash: baseline.DesiredZoneHash, ManagerZoneMetadataHash: start.ManagerZoneMetadataHash,
			ExpectedStateHash: strings.Repeat("0", 64),
		},
		{
			ZoneID: zone.ID, ZoneName: baseline.ZoneName, Provider: "powerdns",
			Operation: string(dns.OperationUpsertRecordSet), Scope: ZoneProviderMutationScopeRRSet,
			RecordName: "api", RecordType: models.RecordType("HTTPS"),
			ManagerStateHash: baseline.DesiredZoneHash, ManagerZoneMetadataHash: start.ManagerZoneMetadataHash,
			ExpectedStateHash: strings.Repeat("0", 64),
		},
		{
			ZoneID: zone.ID, ZoneName: baseline.ZoneName, Provider: "powerdns",
			Operation: string(dns.OperationUpsertRecordSet), Scope: ZoneProviderMutationScopeRRSet,
			RecordName: "bad..name", RecordType: models.RecordTypeA,
			ManagerStateHash: baseline.DesiredZoneHash, ManagerZoneMetadataHash: start.ManagerZoneMetadataHash,
			ExpectedStateHash: strings.Repeat("0", 64),
		},
		{
			ZoneID: zone.ID, ZoneName: baseline.ZoneName, Provider: "powerdns",
			Operation: string(dns.OperationUpsertRecordSet), Scope: ZoneProviderMutationScopeRRSet,
			RecordName: " api", RecordType: models.RecordTypeA,
			ManagerStateHash: baseline.DesiredZoneHash, ManagerZoneMetadataHash: start.ManagerZoneMetadataHash,
			ExpectedStateHash: strings.Repeat("0", 64),
		},
		{
			ZoneID: zone.ID, ZoneName: baseline.ZoneName, Provider: "bad provider",
			Operation: string(dns.OperationUpsertRecordSet), Scope: ZoneProviderMutationScopeRRSet,
			RecordName: "api", RecordType: models.RecordTypeA,
			ManagerStateHash: baseline.DesiredZoneHash, ManagerZoneMetadataHash: start.ManagerZoneMetadataHash,
			ExpectedStateHash: strings.Repeat("0", 64),
		},
		{
			ZoneID: zone.ID, ZoneName: "bad..internal.", Provider: "powerdns",
			Operation: string(dns.OperationUpsertRecordSet), Scope: ZoneProviderMutationScopeRRSet,
			RecordName: "api", RecordType: models.RecordTypeA,
			ManagerStateHash: baseline.DesiredZoneHash, ManagerZoneMetadataHash: start.ManagerZoneMetadataHash,
			ExpectedStateHash: strings.Repeat("0", 64),
		},
	} {
		if _, err := st.BeginZoneProviderMutation(ctx, invalid, audit.Event{}); err == nil {
			t.Fatalf("PostgreSQL store accepted invalid operation/scope pair: %#v", invalid)
		}
	}
	for _, invalid := range []struct {
		operation  string
		scope      string
		recordName string
		recordType string
	}{
		{operation: string(dns.OperationExportZone), scope: ZoneProviderMutationScopeZone},
		{operation: string(dns.OperationEnableDNSSEC), scope: ZoneProviderMutationScopeRRSet, recordName: "api", recordType: string(models.RecordTypeA)},
		{operation: string(dns.OperationUpsertRecordSet), scope: ZoneProviderMutationScopeRRSet, recordName: "api", recordType: "HTTPS"},
		{operation: string(dns.OperationUpsertRecordSet), scope: ZoneProviderMutationScopeRRSet, recordName: "Bad.Name", recordType: string(models.RecordTypeA)},
		{operation: string(dns.OperationUpsertRecordSet), scope: ZoneProviderMutationScopeRRSet, recordName: "bad..name", recordType: string(models.RecordTypeA)},
	} {
		if _, err := st.DB().ExecContext(ctx, `
				INSERT INTO zone_provider_mutation_attempts (
					zone_id, zone_name, provider, actor_id, actor_type, operation, scope, record_name, record_type,
					manager_state_hash, manager_zone_metadata_hash, expected_state_hash, status
				) VALUES ($1, $2, 'powerdns', 'provider-fence-qa', 'test', $3, $4, NULLIF($5, ''), NULLIF($6, ''), $7, $8, $9, 'dispatching')`,
			zone.ID, baseline.ZoneName, invalid.operation, invalid.scope, invalid.recordName, invalid.recordType,
			baseline.DesiredZoneHash, start.ManagerZoneMetadataHash, strings.Repeat("0", 64)); err == nil {
			t.Fatalf("provider mutation table accepted invalid operation/scope pair: %#v", invalid)
		}
	}
	for _, invalidProvider := range []string{"PowerDNS", " powerdns", "bad provider", "bad\nprovider", strings.Repeat("p", maxZoneProviderMutationProviderBytes+1)} {
		if _, err := st.DB().ExecContext(ctx, `
				INSERT INTO zone_provider_mutation_attempts (
					zone_id, zone_name, provider, actor_id, actor_type, operation, scope, record_name, record_type,
					manager_state_hash, manager_zone_metadata_hash, expected_state_hash, status
				) VALUES ($1, $2, $3, 'provider-fence-qa', 'test', 'upsert_record_set', 'rrset', 'api', 'A', $4, $5, $6, 'dispatching')`,
			zone.ID, baseline.ZoneName, invalidProvider,
			baseline.DesiredZoneHash, start.ManagerZoneMetadataHash, strings.Repeat("0", 64)); err == nil {
			t.Fatalf("provider mutation table accepted invalid provider identity %q", invalidProvider)
		}
	}
	for _, invalidZoneName := range []string{"Bad.Internal.", " bad.internal.", "bad.internal", "bad..internal.", "-bad.internal.", "bad_internal."} {
		if _, err := st.DB().ExecContext(ctx, `
				INSERT INTO zone_provider_mutation_attempts (
					zone_id, zone_name, provider, actor_id, actor_type, operation, scope, record_name, record_type,
					manager_state_hash, manager_zone_metadata_hash, expected_state_hash, status
				) VALUES ($1, $2, 'powerdns', 'provider-fence-qa', 'test', 'upsert_record_set', 'rrset', 'api', 'A', $3, $4, $5, 'dispatching')`,
			zone.ID, invalidZoneName,
			baseline.DesiredZoneHash, start.ManagerZoneMetadataHash, strings.Repeat("0", 64)); err == nil {
			t.Fatalf("provider mutation table accepted invalid zone name identity %q", invalidZoneName)
		}
	}
	for _, invalid := range []audit.Event{
		{ActorID: "", ActorType: "test"},
		{ActorID: " provider-fence-qa", ActorType: "test"},
		{ActorID: "provider-fence-qa\n", ActorType: "test"},
		{ActorID: strings.Repeat("a", maxZoneProviderMutationActorIdentityRunes+1), ActorType: "test"},
		{ActorID: "provider-fence-qa", ActorType: ""},
		{ActorID: "provider-fence-qa", ActorType: " test"},
		{ActorID: "provider-fence-qa", ActorType: "te\nst"},
		{ActorID: "provider-fence-qa", ActorType: strings.Repeat("t", maxZoneProviderMutationActorIdentityRunes+1)},
	} {
		if _, err := st.DB().ExecContext(ctx, `
				INSERT INTO zone_provider_mutation_attempts (
					zone_id, zone_name, provider, actor_id, actor_type, operation, scope, record_name, record_type,
					manager_state_hash, manager_zone_metadata_hash, expected_state_hash, status
				) VALUES ($1, $2, 'powerdns', $3, $4, 'upsert_record_set', 'rrset', 'api', 'A', $5, $6, $7, 'dispatching')`,
			zone.ID, baseline.ZoneName, invalid.ActorID, invalid.ActorType,
			baseline.DesiredZoneHash, start.ManagerZoneMetadataHash, strings.Repeat("0", 64)); err == nil {
			t.Fatalf("provider mutation table accepted invalid actor identity: actorID=%q actorType=%q", invalid.ActorID, invalid.ActorType)
		}
	}
	if _, err := st.DB().ExecContext(ctx, `
			INSERT INTO zone_provider_mutation_attempts (
				zone_id, zone_name, provider, actor_id, actor_type, operation, scope, record_name, record_type,
				manager_state_hash, manager_zone_metadata_hash, expected_state_hash, status
			) VALUES ($1, 'other-zone.internal.', 'powerdns', 'provider-fence-qa', 'test', 'upsert_record_set', 'rrset', 'api', 'A', $2, $3, $4, 'dispatching')`,
		zone.ID, baseline.DesiredZoneHash, start.ManagerZoneMetadataHash, strings.Repeat("0", 64)); err == nil {
		t.Fatal("provider mutation table accepted mismatched zone_id/zone_name identity")
	}
	if _, err := st.DB().ExecContext(ctx, `
			INSERT INTO zone_provider_mutation_attempts (
				zone_id, zone_name, provider, actor_id, actor_type, operation, scope, record_name, record_type,
				manager_state_hash, manager_zone_metadata_hash, expected_state_hash,
				observed_state_hash, observed_serial, status, finished_at
			) VALUES ($1, $2, 'powerdns', 'provider-fence-qa', 'test', 'upsert_record_set', 'rrset', 'api', 'A', $3, $4, $5, $5, -1, 'succeeded', now())`,
		zone.ID, baseline.ZoneName, baseline.DesiredZoneHash, start.ManagerZoneMetadataHash, strings.Repeat("0", 64)); err == nil {
		t.Fatal("provider mutation table accepted negative observed serial evidence")
	}
	if _, err := st.DB().ExecContext(ctx, `
			INSERT INTO zone_provider_mutation_attempts (
				zone_id, zone_name, provider, actor_id, actor_type, operation, scope, record_name, record_type,
				manager_state_hash, manager_zone_metadata_hash, expected_state_hash,
				observed_state_hash, observed_serial, status, finished_at
			) VALUES ($1, $2, 'powerdns', 'provider-fence-qa', 'test', 'upsert_record_set', 'rrset', 'api', 'A', $3, $4, $5, $5, $6, 'succeeded', now())`,
		zone.ID, baseline.ZoneName, baseline.DesiredZoneHash, start.ManagerZoneMetadataHash, strings.Repeat("0", 64), int64(math.MaxUint32)+1); err == nil {
		t.Fatal("provider mutation table accepted oversized observed serial evidence")
	}
	if _, err := st.DB().ExecContext(ctx, `
			INSERT INTO zone_provider_mutation_attempts (
				zone_id, zone_name, provider, actor_id, actor_type, operation, scope, record_name, record_type,
				manager_state_hash, manager_zone_metadata_hash, expected_state_hash,
				observed_state_hash, observed_serial, status, finished_at
			) VALUES ($1, $2, 'powerdns', 'provider-fence-qa', 'test', 'upsert_record_set', 'rrset', 'api', 'A', $3, $4, $5, $5, 1, 'succeeded', now())`,
		zone.ID, baseline.ZoneName, baseline.DesiredZoneHash, start.ManagerZoneMetadataHash, strings.Repeat("0", 64)); err == nil {
		t.Fatal("provider mutation table accepted direct terminal insert")
	}
	for _, invalidErrorCode := range []string{"provider_outcome_unknown", "PROVIDER-OUTCOME", "PROVIDER OUTCOME", "PROVIDER\nOUTCOME", strings.Repeat("A", 129)} {
		if _, err := st.DB().ExecContext(ctx, `
				INSERT INTO zone_provider_mutation_attempts (
					zone_id, zone_name, provider, actor_id, actor_type, operation, scope, record_name, record_type,
					manager_state_hash, manager_zone_metadata_hash, expected_state_hash,
					error_code, status, finished_at
				) VALUES ($1, $2, 'powerdns', 'provider-fence-qa', 'test', 'upsert_record_set', 'rrset', 'api', 'A', $3, $4, $5, $6, 'failed', now())`,
			zone.ID, baseline.ZoneName, baseline.DesiredZoneHash, start.ManagerZoneMetadataHash, strings.Repeat("0", 64), invalidErrorCode); err == nil {
			t.Fatalf("provider mutation table accepted invalid error code %q", invalidErrorCode)
		}
	}

	metadataZone, metadataBaseline := createProviderFencePostgresZone(t, ctx, st, "qa-provider-metadata.internal.")
	staleMetadataHash := zoneProviderMutationMetadataHashForTest(t, metadataBaseline.ZoneName, models.ZoneTypePrimary)
	secondary := models.ZoneTypeSecondary
	if _, err := st.UpdateZone(ctx, metadataZone.ID, ZoneUpdate{Type: &secondary}, postgresProviderMutationEvent("zone.update")); err != nil {
		t.Fatalf("UpdateZone provider metadata: %v", err)
	}
	metadataAfter, err := st.GetZoneDesiredState(ctx, metadataZone.ID)
	if err != nil || metadataAfter.DesiredZoneHash != metadataBaseline.DesiredZoneHash {
		t.Fatalf("provider metadata test precondition state/error=%#v/%v", metadataAfter, err)
	}
	if _, err := st.BeginZoneProviderMutation(ctx, ZoneProviderMutationStart{
		ZoneID: metadataZone.ID, ZoneName: metadataBaseline.ZoneName, Provider: "powerdns",
		Operation: string(dns.OperationUpsertRecordSet), Scope: ZoneProviderMutationScopeRRSet,
		RecordName: "api", RecordType: models.RecordTypeA,
		ManagerStateHash: metadataBaseline.DesiredZoneHash, ManagerZoneMetadataHash: staleMetadataHash,
		ExpectedStateHash: strings.Repeat("9", 64),
	}, postgresProviderMutationEvent("zone.provider_mutation.started")); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale Manager zone metadata reservation error=%v, want conflict", err)
	}
	assertPostgresZoneChangeSetScalar(t, st.DB(), `SELECT count(*) FROM zone_provider_mutation_attempts WHERE zone_id = $1`,
		metadataZone.ID, "0", "stale Manager zone metadata has no ledger side effect")

	recoveryZone, recoveryBaseline := createProviderFencePostgresZone(t, ctx, st, "qa-provider-recovery.internal.")
	recoveryAttempt, err := st.BeginZoneProviderMutation(ctx, ZoneProviderMutationStart{
		ZoneID: recoveryZone.ID, ZoneName: recoveryBaseline.ZoneName, Provider: "powerdns",
		Operation: string(dns.OperationUpdateZone), Scope: ZoneProviderMutationScopeZone,
		ManagerStateHash: recoveryBaseline.DesiredZoneHash, ManagerZoneMetadataHash: zoneProviderMutationMetadataHashForTest(t, recoveryBaseline.ZoneName, models.ZoneTypePrimary),
		ExpectedStateHash: strings.Repeat("c", 64),
	}, postgresProviderMutationEvent("zone.provider_mutation.started"))
	if err != nil {
		t.Fatalf("begin recovery attempt: %v", err)
	}
	if _, err := st.DB().ExecContext(ctx, `
		UPDATE zone_provider_mutation_attempts
		SET expected_state_hash = $2
		WHERE id = $1`, recoveryAttempt.ID, strings.Repeat("b", 64)); err == nil {
		t.Fatal("dispatching provider attempt accepted direct evidence tamper")
	}
	if _, err := st.DB().ExecContext(ctx, `
		UPDATE zone_provider_mutation_attempts
		SET status = 'failed', error_code = 'DIRECT_SQL_TERMINAL', finished_at = now()
		WHERE id = $1`, recoveryAttempt.ID); err == nil {
		t.Fatal("dispatching provider attempt accepted terminal update without audit")
	}
	if count, err := st.RecoverZoneProviderMutations(ctx, time.Now().UTC().Add(-time.Minute), postgresProviderMutationRecoveryEvent()); err != nil || count != 0 {
		t.Fatalf("active recovery count/error=%d/%v, want 0/nil", count, err)
	}
	invalidRecoveryEvent := postgresProviderMutationRecoveryEvent()
	invalidRecoveryEvent.ActorID = ""
	if _, err := st.RecoverZoneProviderMutations(ctx, time.Now().UTC().Add(time.Minute), invalidRecoveryEvent); err == nil {
		t.Fatal("PostgreSQL provider recovery accepted an invalid actor")
	}
	retainedRecovery, err := st.GetZoneProviderMutation(ctx, recoveryAttempt.ID)
	if err != nil || retainedRecovery.Status != ZoneProviderMutationDispatching || retainedRecovery.ErrorCode != "" || retainedRecovery.FinishedAt != "" {
		t.Fatalf("invalid-actor PostgreSQL recovery mutated attempt/error=%#v/%v", retainedRecovery, err)
	}
	invalidRecoveryEvent = postgresProviderMutationRecoveryEvent()
	invalidRecoveryEvent.IdempotencyKey = "short"
	if _, err := st.RecoverZoneProviderMutations(ctx, time.Now().UTC().Add(time.Minute), invalidRecoveryEvent); err == nil {
		t.Fatal("PostgreSQL provider recovery accepted an invalid idempotency key")
	}
	retainedRecovery, err = st.GetZoneProviderMutation(ctx, recoveryAttempt.ID)
	if err != nil || retainedRecovery.Status != ZoneProviderMutationDispatching || retainedRecovery.ErrorCode != "" || retainedRecovery.FinishedAt != "" {
		t.Fatalf("invalid-idempotency PostgreSQL recovery mutated attempt/error=%#v/%v", retainedRecovery, err)
	}
	if count, err := st.RecoverZoneProviderMutations(ctx, time.Now().UTC().Add(time.Minute), postgresProviderMutationRecoveryEvent()); err != nil || count != 1 {
		t.Fatalf("stale recovery count/error=%d/%v, want 1/nil", count, err)
	}
	recovered, err := st.GetZoneProviderMutation(ctx, recoveryAttempt.ID)
	if err != nil || recovered.Status != ZoneProviderMutationAmbiguous || recovered.ErrorCode != zoneProviderMutationRecoveryCode {
		t.Fatalf("recovered attempt/error=%#v/%v", recovered, err)
	}
	if recovered.FinishedAt == "" || recovered.UpdatedAt != recovered.FinishedAt {
		t.Fatalf("recovered PostgreSQL attempt timestamps finished=%q updated=%q, want updated to match terminal recovery", recovered.FinishedAt, recovered.UpdatedAt)
	}
	if _, err := st.BeginZoneProviderMutation(ctx, ZoneProviderMutationStart{
		ZoneID: recoveryZone.ID, ZoneName: recoveryBaseline.ZoneName, Provider: "powerdns",
		Operation: string(dns.OperationUpdateZone), Scope: ZoneProviderMutationScopeZone,
		ManagerStateHash: recoveryBaseline.DesiredZoneHash, ManagerZoneMetadataHash: zoneProviderMutationMetadataHashForTest(t, recoveryBaseline.ZoneName, models.ZoneTypePrimary),
		ExpectedStateHash: strings.Repeat("d", 64),
	}, postgresProviderMutationEvent("zone.provider_mutation.started")); !errors.Is(err, ErrZoneProviderMutationUnresolved) {
		t.Fatalf("ambiguous attempt did not quarantine later dispatch: %v", err)
	}
	unresolved, err := st.ListUnresolvedZoneProviderMutations(ctx, recoveryZone.ID)
	if err != nil || len(unresolved) != 1 || unresolved[0].ID != recoveryAttempt.ID {
		t.Fatalf("unresolved provider inventory attempts/error=%#v/%v", unresolved, err)
	}
	if padded, err := st.ListUnresolvedZoneProviderMutations(ctx, " "+recoveryZone.ID); !errors.Is(err, ErrNotFound) || padded != nil {
		t.Fatalf("padded PostgreSQL unresolved provider inventory attempts/error=%#v/%v, want not found", padded, err)
	}
	retainedRecovery, err = st.GetZoneProviderMutation(ctx, recoveryAttempt.ID)
	if err != nil || retainedRecovery.Status != ZoneProviderMutationAmbiguous {
		t.Fatalf("padded PostgreSQL unresolved inventory changed attempt/error=%#v/%v", retainedRecovery, err)
	}
	if _, err := st.DB().ExecContext(ctx, `DELETE FROM zone_provider_mutation_attempts WHERE id = $1`, recoveryAttempt.ID); err == nil {
		t.Fatal("unresolved provider attempt accepted direct delete")
	}
	if _, err := st.DB().ExecContext(ctx, `
		UPDATE zone_provider_mutation_attempts
		SET status = 'succeeded', observed_state_hash = expected_state_hash,
			observed_serial = 94, error_code = NULL, finished_at = now()
		WHERE id = $1`, recoveryAttempt.ID); err == nil {
		t.Fatal("ambiguous provider attempt accepted succeeded update without reconciliation ledger")
	}
	reconcileEvent := postgresProviderMutationEvent("zone.provider_mutation.reconciled")
	reconcileEvent.IdempotencyKey = "provider-reconcile-postgres-0001"
	if _, err := st.ReconcileZoneProviderMutation(ctx, recoveryZone.ID, recoveryAttempt.ID, ZoneProviderMutationReconciliation{
		Reason: "operator observed a mismatched provider state", ObservedStateHash: strings.Repeat("d", 64), ObservedSerial: 92,
	}, reconcileEvent); !errors.Is(err, ErrConflict) {
		t.Fatalf("mismatched provider reconciliation error=%v, want conflict", err)
	}
	stillAmbiguous, err := st.GetZoneProviderMutation(ctx, recoveryAttempt.ID)
	if err != nil || stillAmbiguous.Status != ZoneProviderMutationAmbiguous {
		t.Fatalf("mismatched provider reconciliation changed state/error=%#v/%v", stillAmbiguous, err)
	}
	if _, err := st.ReconcileZoneProviderMutation(ctx, recoveryZone.ID, recoveryAttempt.ID, ZoneProviderMutationReconciliation{
		Reason:            "operator observed matching provider state without serial evidence",
		ObservedStateHash: recoveryAttempt.ExpectedStateHash,
		ObservedSerial:    0,
	}, reconcileEvent); !errors.Is(err, ErrConflict) {
		t.Fatalf("zero-serial provider reconciliation error=%v, want conflict", err)
	}
	stillAmbiguous, err = st.GetZoneProviderMutation(ctx, recoveryAttempt.ID)
	if err != nil || stillAmbiguous.Status != ZoneProviderMutationAmbiguous || stillAmbiguous.ObservedStateHash != "" || stillAmbiguous.ObservedSerial != 0 {
		t.Fatalf("zero-serial provider reconciliation changed state/error=%#v/%v", stillAmbiguous, err)
	}
	reconcileInput := ZoneProviderMutationReconciliation{
		Reason: "operator verified exact provider state", ObservedStateHash: recoveryAttempt.ExpectedStateHash, ObservedSerial: 93,
	}
	if _, err := st.ClearZoneProviderMutation(ctx, recoveryZone.ID, recoveryAttempt.ID, ZoneProviderMutationClear{
		Reason: " operator confirmed no safe provider success proof exists",
	}, postgresProviderMutationEvent("zone.provider_mutation.cleared")); !errors.Is(err, ErrConflict) {
		t.Fatalf("padded PostgreSQL provider clear reason error=%v, want conflict", err)
	}
	stillAmbiguous, err = st.GetZoneProviderMutation(ctx, recoveryAttempt.ID)
	if err != nil || stillAmbiguous.Status != ZoneProviderMutationAmbiguous || stillAmbiguous.ObservedStateHash != "" || stillAmbiguous.ObservedSerial != 0 {
		t.Fatalf("padded PostgreSQL provider clear reason changed state/error=%#v/%v", stillAmbiguous, err)
	}
	if _, err := st.ReconcileZoneProviderMutation(ctx, " "+recoveryZone.ID, recoveryAttempt.ID, reconcileInput, reconcileEvent); !errors.Is(err, ErrConflict) {
		t.Fatalf("padded PostgreSQL provider reconciliation zone ID error=%v, want conflict", err)
	}
	if _, err := st.ReconcileZoneProviderMutation(ctx, recoveryZone.ID, recoveryAttempt.ID+" ", reconcileInput, reconcileEvent); !errors.Is(err, ErrConflict) {
		t.Fatalf("padded PostgreSQL provider reconciliation attempt ID error=%v, want conflict", err)
	}
	stillAmbiguous, err = st.GetZoneProviderMutation(ctx, recoveryAttempt.ID)
	if err != nil || stillAmbiguous.Status != ZoneProviderMutationAmbiguous || stillAmbiguous.ObservedStateHash != "" || stillAmbiguous.ObservedSerial != 0 {
		t.Fatalf("padded provider reconciliation changed state/error=%#v/%v", stillAmbiguous, err)
	}
	reconciled, err := st.ReconcileZoneProviderMutation(ctx, recoveryZone.ID, recoveryAttempt.ID, reconcileInput, reconcileEvent)
	if err != nil || reconciled.Status != ZoneProviderMutationSucceeded || reconciled.ObservedStateHash != recoveryAttempt.ExpectedStateHash || reconciled.ObservedSerial != 93 || reconciled.ErrorCode != "" {
		t.Fatalf("verified provider reconciliation attempt/error=%#v/%v", reconciled, err)
	}
	replayed, err := st.ReconcileZoneProviderMutation(ctx, recoveryZone.ID, recoveryAttempt.ID, reconcileInput, reconcileEvent)
	if err != nil || replayed.UpdatedAt != reconciled.UpdatedAt {
		t.Fatalf("provider reconciliation exact replay attempt/error=%#v/%v", replayed, err)
	}
	changedActorEvent := reconcileEvent
	changedActorEvent.ActorID = "different-provider-fence-qa"
	if _, err := st.ReconcileZoneProviderMutation(ctx, recoveryZone.ID, recoveryAttempt.ID, reconcileInput, changedActorEvent); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed provider reconciliation replay actor error=%v, want conflict", err)
	}
	changedReplay := reconcileInput
	changedReplay.Reason = "operator changed the retained reconciliation reason"
	if _, err := st.ReconcileZoneProviderMutation(ctx, recoveryZone.ID, recoveryAttempt.ID, changedReplay, reconcileEvent); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed provider reconciliation replay error=%v, want conflict", err)
	}
	reconcileEvent.IdempotencyKey = "provider-reconcile-postgres-0002"
	if _, err := st.ReconcileZoneProviderMutation(ctx, recoveryZone.ID, recoveryAttempt.ID, reconcileInput, reconcileEvent); !errors.Is(err, ErrConflict) {
		t.Fatalf("second provider reconciliation decision error=%v, want conflict", err)
	}
	if unresolved, err := st.ListUnresolvedZoneProviderMutations(ctx, recoveryZone.ID); err != nil || len(unresolved) != 0 {
		t.Fatalf("resolved provider inventory attempts/error=%#v/%v", unresolved, err)
	}
	releasedAttempt, err := st.BeginZoneProviderMutation(ctx, ZoneProviderMutationStart{
		ZoneID: recoveryZone.ID, ZoneName: recoveryBaseline.ZoneName, Provider: "powerdns",
		Operation: string(dns.OperationUpdateZone), Scope: ZoneProviderMutationScopeZone,
		ManagerStateHash: recoveryBaseline.DesiredZoneHash, ManagerZoneMetadataHash: zoneProviderMutationMetadataHashForTest(t, recoveryBaseline.ZoneName, models.ZoneTypePrimary),
		ExpectedStateHash: strings.Repeat("d", 64),
	}, postgresProviderMutationEvent("zone.provider_mutation.started"))
	if err != nil {
		t.Fatalf("verified reconciliation did not release provider fence: %v", err)
	}
	if _, err := st.FinishZoneProviderMutation(ctx, releasedAttempt.ID, ZoneProviderMutationFinish{
		Status: ZoneProviderMutationFailed, ErrorCode: "TEST_ABORTED",
	}, postgresProviderMutationEvent("zone.provider_mutation.failed")); err != nil {
		t.Fatalf("finish released provider attempt: %v", err)
	}
	for _, invalidKey := range []string{"short", " provider-reconcile-postgres ", "provider-reconcile\npostgres", strings.Repeat("r", maxZoneProviderMutationIdempotencyKeyRunes+1)} {
		if _, err := st.DB().ExecContext(ctx, `
			INSERT INTO zone_provider_mutation_reconciliations (
				attempt_id, zone_id, action, reason, previous_status, resulting_status,
				observed_state_hash, observed_serial, actor_id, actor_type, idempotency_key
			) VALUES ($1, $2, 'verified_success', 'invalid direct reconciliation replay key', 'ambiguous', 'succeeded', $3, 93, 'provider-fence-qa', 'test', $4)`,
			releasedAttempt.ID, recoveryZone.ID, releasedAttempt.ExpectedStateHash, invalidKey); err == nil {
			t.Fatalf("provider reconciliation ledger accepted invalid idempotency key %q", invalidKey)
		}
	}
	for _, invalid := range []audit.Event{
		{ActorID: "", ActorType: "test"},
		{ActorID: " provider-fence-qa", ActorType: "test"},
		{ActorID: "provider-fence-qa\n", ActorType: "test"},
		{ActorID: strings.Repeat("a", maxZoneProviderMutationActorIdentityRunes+1), ActorType: "test"},
		{ActorID: "provider-fence-qa", ActorType: ""},
		{ActorID: "provider-fence-qa", ActorType: " test"},
		{ActorID: "provider-fence-qa", ActorType: "te\nst"},
		{ActorID: "provider-fence-qa", ActorType: strings.Repeat("t", maxZoneProviderMutationActorIdentityRunes+1)},
	} {
		if _, err := st.DB().ExecContext(ctx, `
			INSERT INTO zone_provider_mutation_reconciliations (
				attempt_id, zone_id, action, reason, previous_status, resulting_status,
				observed_state_hash, observed_serial, actor_id, actor_type, idempotency_key
			) VALUES ($1, $2, 'verified_success', 'invalid direct reconciliation actor identity', 'ambiguous', 'succeeded', $3, 93, $4, $5, 'provider-reconcile-postgres-direct-actor')`,
			releasedAttempt.ID, recoveryZone.ID, releasedAttempt.ExpectedStateHash, invalid.ActorID, invalid.ActorType); err == nil {
			t.Fatalf("provider reconciliation ledger accepted invalid actor identity: actorID=%q actorType=%q", invalid.ActorID, invalid.ActorType)
		}
	}
	if _, err := st.DB().ExecContext(ctx, `
		INSERT INTO zone_provider_mutation_reconciliations (
			attempt_id, zone_id, action, reason, previous_status, resulting_status,
			observed_state_hash, observed_serial, actor_id, actor_type, idempotency_key
		) VALUES ($1, $2, 'verified_success', 'mismatched direct reconciliation attempt evidence', 'ambiguous', 'succeeded', $3, 93, 'provider-fence-qa', 'test', 'provider-reconcile-postgres-direct-evidence')`,
		releasedAttempt.ID, recoveryZone.ID, releasedAttempt.ExpectedStateHash); err == nil {
		t.Fatal("provider reconciliation ledger accepted mismatched attempt evidence")
	}
	assertPostgresZoneChangeSetScalar(t, st.DB(), `
		SELECT (SELECT count(*) FROM zone_provider_mutation_reconciliations WHERE zone_id = $1) || '|' ||
			(SELECT count(*) FROM audit_events WHERE object_id = $1::text AND action = 'zone.provider_mutation.reconciled')`,
		recoveryZone.ID, "1|1", "provider reconciliation ledger/audit")
	if _, err := st.DB().ExecContext(ctx, `
		INSERT INTO zone_provider_mutation_reconciliations (
			attempt_id, zone_id, action, reason, previous_status, resulting_status,
			observed_state_hash, observed_serial, actor_id, actor_type, idempotency_key
		) VALUES ($1, $2, 'verified_success', 'duplicate direct reconciliation decision', 'ambiguous', 'succeeded', $3, 93, 'provider-fence-qa', 'test', 'provider-reconcile-postgres-direct-duplicate')`,
		recoveryAttempt.ID, recoveryZone.ID, recoveryAttempt.ExpectedStateHash); err == nil {
		t.Fatal("provider reconciliation ledger accepted a second decision for one attempt")
	}
	if _, err := st.DB().ExecContext(ctx, `UPDATE zone_provider_mutation_reconciliations SET reason = reason WHERE attempt_id = $1`, recoveryAttempt.ID); err == nil {
		t.Fatal("provider reconciliation ledger accepted update")
	}
	if _, err := st.DB().ExecContext(ctx, `DELETE FROM zone_provider_mutation_reconciliations WHERE attempt_id = $1`, recoveryAttempt.ID); err == nil {
		t.Fatal("provider reconciliation ledger accepted delete")
	}
	if _, err := st.DB().ExecContext(ctx, `UPDATE zone_provider_mutation_attempts SET status = 'failed' WHERE id = $1`, recoveryAttempt.ID); err == nil {
		t.Fatal("reconciled provider attempt accepted direct status tamper")
	}
	if _, err := st.DB().ExecContext(ctx, `DELETE FROM zone_provider_mutation_attempts WHERE id = $1`, releasedAttempt.ID); err == nil {
		t.Fatal("terminal provider attempt accepted direct delete")
	}
	if _, err := st.DB().ExecContext(ctx, `UPDATE zone_provider_mutation_attempts SET error_code = 'CHANGED' WHERE id = $1`, releasedAttempt.ID); err == nil {
		t.Fatal("terminal provider attempt accepted direct update")
	}

	runProviderFencePostgresRace(t, ctx, st)
	runProviderReconciliationPostgresRace(t, ctx, st)
	runProviderMutationIdempotencyPostgres(t, ctx, st)
	runProviderMutationIdempotencyRacePostgres(t, ctx, st)
}

func runProviderMutationIdempotencyPostgres(t *testing.T, ctx context.Context, st *PostgresStore) {
	t.Helper()
	zone, baseline := createProviderFencePostgresZone(t, ctx, st, "qa-provider-idempotency.internal.")
	start := ZoneProviderMutationStart{
		ZoneID: zone.ID, ZoneName: baseline.ZoneName, Provider: "powerdns",
		Operation: string(dns.OperationEnableDNSSEC), Scope: ZoneProviderMutationScopeZone,
		ManagerStateHash: baseline.DesiredZoneHash, ManagerZoneMetadataHash: zoneProviderMutationMetadataHashForTest(t, baseline.ZoneName, models.ZoneTypePrimary),
		ExpectedStateHash: strings.Repeat("5", 64), IdempotencyKey: "provider-mutation-postgres-replay-0001",
	}
	attempt, err := st.BeginZoneProviderMutation(ctx, start, postgresProviderMutationEvent("zone.provider_mutation.started"))
	if err != nil {
		t.Fatalf("begin idempotent provider mutation: %v", err)
	}
	if _, err := st.FinishZoneProviderMutation(ctx, attempt.ID, ZoneProviderMutationFinish{
		Status: ZoneProviderMutationFailed, ObservedStateHash: start.ExpectedStateHash, ObservedSerial: 102, ErrorCode: "TEST_ABORTED",
	}, postgresProviderMutationEvent("zone.provider_mutation.failed")); err == nil {
		t.Fatal("PostgreSQL failed provider mutation unexpectedly retained observed serving-state evidence")
	}
	finished, err := st.FinishZoneProviderMutation(ctx, attempt.ID, ZoneProviderMutationFinish{
		Status: ZoneProviderMutationSucceeded, ObservedStateHash: start.ExpectedStateHash, ObservedSerial: 102,
	}, postgresProviderMutationEvent("zone.provider_mutation.succeeded"))
	if err != nil {
		t.Fatalf("finish idempotent provider mutation: %v", err)
	}
	replayed, err := st.BeginZoneProviderMutation(ctx, start, postgresProviderMutationEvent("zone.provider_mutation.started"))
	if err != nil || !replayed.Replayed || replayed.ID != finished.ID || replayed.UpdatedAt != finished.UpdatedAt || replayed.IdempotencyKey != start.IdempotencyKey {
		t.Fatalf("PostgreSQL exact successful replay attempt/error=%#v/%v", replayed, err)
	}
	if replayed.ActorID != "provider-fence-qa" || replayed.ActorType != "test" {
		t.Fatalf("PostgreSQL provider mutation actor identity was not retained: %#v", replayed)
	}
	changedActorEvent := postgresProviderMutationEvent("zone.provider_mutation.started")
	changedActorEvent.ActorID = "different-provider-fence-qa"
	if _, err := st.BeginZoneProviderMutation(ctx, start, changedActorEvent); !errors.Is(err, ErrConflict) {
		t.Fatalf("PostgreSQL changed same-key replay actor error=%v, want conflict", err)
	}
	changed := start
	changed.Operation = string(dns.OperationDisableDNSSEC)
	if _, err := st.BeginZoneProviderMutation(ctx, changed, postgresProviderMutationEvent("zone.provider_mutation.started")); !errors.Is(err, ErrConflict) {
		t.Fatalf("PostgreSQL changed same-key replay error=%v, want conflict", err)
	}
	legacy := start
	legacy.Lane = ZoneProviderMutationLaneLegacy
	legacy.IdempotencyKey = "provider-mutation-postgres-legacy-0001"
	if _, err := st.BeginZoneProviderMutation(ctx, legacy, postgresProviderMutationEvent("zone.provider_mutation.started")); err == nil {
		t.Fatal("PostgreSQL accepted a new provider mutation start in the read-only legacy lane")
	}
	assertPostgresZoneChangeSetScalar(t, st.DB(), `
		SELECT count(*) || '|' || count(DISTINCT idempotency_key) || '|' ||
			(SELECT count(*) FROM audit_events WHERE object_id = ($1::uuid)::text AND action = 'zone.provider_mutation.started')
		FROM zone_provider_mutation_attempts
		WHERE zone_id = $1::uuid`, zone.ID, "1|1|1", "provider idempotency ledger/read-only replay")
	if _, err := st.DB().ExecContext(ctx, `
		INSERT INTO zone_provider_mutation_attempts (
			zone_id, zone_name, provider, actor_id, actor_type, operation, scope, manager_state_hash,
			manager_zone_metadata_hash, expected_state_hash, status, idempotency_key
		) VALUES ($1, $2, 'powerdns', 'provider-fence-qa', 'test', 'enable_dnssec', 'zone', $3, $4, $5, 'dispatching', $6)`,
		zone.ID, baseline.ZoneName, baseline.DesiredZoneHash, start.ManagerZoneMetadataHash,
		strings.Repeat("4", 64), start.IdempotencyKey); err == nil {
		t.Fatal("provider mutation ledger accepted duplicate zone/idempotency key")
	}
	for _, invalidKey := range []string{"short", " surrounding-space-key ", "provider-key\ncontrol", strings.Repeat("k", 513)} {
		if _, err := st.DB().ExecContext(ctx, `
				INSERT INTO zone_provider_mutation_attempts (
					zone_id, zone_name, provider, actor_id, actor_type, operation, scope, manager_state_hash,
					manager_zone_metadata_hash, expected_state_hash, status, idempotency_key
				) VALUES ($1, $2, 'powerdns', 'provider-fence-qa', 'test', 'enable_dnssec', 'zone', $3, $4, $5, 'dispatching', $6)`,
			zone.ID, baseline.ZoneName, baseline.DesiredZoneHash, start.ManagerZoneMetadataHash,
			strings.Repeat("3", 64), invalidKey); err == nil {
			t.Fatalf("provider mutation ledger accepted invalid idempotency key of length %d", len(invalidKey))
		}
	}
}

func runProviderMutationIdempotencyRacePostgres(t *testing.T, ctx context.Context, st *PostgresStore) {
	t.Helper()
	zone, baseline := createProviderFencePostgresZone(t, ctx, st, "qa-provider-idempotency-race.internal.")
	start := ZoneProviderMutationStart{
		ZoneID: zone.ID, ZoneName: baseline.ZoneName, Provider: "powerdns",
		Operation: string(dns.OperationEnableDNSSEC), Scope: ZoneProviderMutationScopeZone,
		ManagerStateHash: baseline.DesiredZoneHash, ManagerZoneMetadataHash: zoneProviderMutationMetadataHashForTest(t, baseline.ZoneName, models.ZoneTypePrimary),
		ExpectedStateHash: strings.Repeat("2", 64), IdempotencyKey: "provider-mutation-postgres-race-0001",
	}
	startGate := make(chan struct{})
	attempts := make([]ZoneProviderMutationAttempt, 2)
	errs := make([]error, 2)
	var wg sync.WaitGroup
	for index := range attempts {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			<-startGate
			attempts[index], errs[index] = st.BeginZoneProviderMutation(ctx, start, postgresProviderMutationEvent("zone.provider_mutation.started"))
		}(index)
	}
	close(startGate)
	wg.Wait()
	var winner ZoneProviderMutationAttempt
	var successes, unresolved int
	for index, beginErr := range errs {
		switch {
		case beginErr == nil:
			successes++
			winner = attempts[index]
		case errors.Is(beginErr, ErrZoneProviderMutationUnresolved):
			unresolved++
		default:
			t.Fatalf("unexpected provider idempotency race error: %v", beginErr)
		}
	}
	if successes != 1 || unresolved != 1 {
		t.Fatalf("provider idempotency race success/unresolved=%d/%d, want 1/1", successes, unresolved)
	}
	if _, err := st.FinishZoneProviderMutation(ctx, winner.ID, ZoneProviderMutationFinish{
		Status: ZoneProviderMutationSucceeded, ObservedStateHash: start.ExpectedStateHash, ObservedSerial: 103,
	}, postgresProviderMutationEvent("zone.provider_mutation.succeeded")); err != nil {
		t.Fatalf("finish provider idempotency race winner: %v", err)
	}
	assertPostgresZoneChangeSetScalar(t, st.DB(), `SELECT count(*) FROM zone_provider_mutation_attempts WHERE zone_id = $1`,
		zone.ID, "1", "provider idempotency race single ledger row")
}

func runProviderReconciliationPostgresRace(t *testing.T, ctx context.Context, st *PostgresStore) {
	t.Helper()
	zone, baseline := createProviderFencePostgresZone(t, ctx, st, "qa-provider-reconciliation-race.internal.")
	start := ZoneProviderMutationStart{
		ZoneID: zone.ID, ZoneName: baseline.ZoneName, Provider: "powerdns",
		Operation: string(dns.OperationUpdateZone), Scope: ZoneProviderMutationScopeZone,
		ManagerStateHash: baseline.DesiredZoneHash, ManagerZoneMetadataHash: zoneProviderMutationMetadataHashForTest(t, baseline.ZoneName, models.ZoneTypePrimary),
		ExpectedStateHash: strings.Repeat("8", 64),
	}
	attempt, err := st.BeginZoneProviderMutation(ctx, start, postgresProviderMutationEvent("zone.provider_mutation.started"))
	if err != nil {
		t.Fatalf("begin reconciliation race attempt: %v", err)
	}
	if _, err := st.FinishZoneProviderMutation(ctx, attempt.ID, ZoneProviderMutationFinish{
		Status: ZoneProviderMutationAmbiguous, ErrorCode: "TEST_OUTCOME_UNKNOWN",
	}, postgresProviderMutationEvent("zone.provider_mutation.ambiguous")); err != nil {
		t.Fatalf("quarantine reconciliation race attempt: %v", err)
	}
	assertPostgresZoneChangeSetScalar(t, st.DB(), `
		SELECT observed_state_hash IS NULL AND observed_serial IS NULL
		FROM zone_provider_mutation_attempts
		WHERE id = $1`, attempt.ID, "true", "ambiguous provider mutation absent evidence remains SQL-null")
	input := ZoneProviderMutationReconciliation{
		Reason: "operator verified exact provider state", ObservedStateHash: start.ExpectedStateHash, ObservedSerial: 101,
	}
	startGate := make(chan struct{})
	errs := make([]error, 2)
	var wg sync.WaitGroup
	for index := range errs {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			<-startGate
			event := postgresProviderMutationEvent("zone.provider_mutation.reconciled")
			event.IdempotencyKey = "provider-reconcile-race-000" + string(rune('1'+index))
			_, errs[index] = st.ReconcileZoneProviderMutation(ctx, zone.ID, attempt.ID, input, event)
		}(index)
	}
	close(startGate)
	wg.Wait()
	var successes, conflicts int
	for _, reconcileErr := range errs {
		switch {
		case reconcileErr == nil:
			successes++
		case errors.Is(reconcileErr, ErrConflict):
			conflicts++
		default:
			t.Fatalf("unexpected reconciliation race error: %v", reconcileErr)
		}
	}
	if successes != 1 || conflicts != 1 {
		t.Fatalf("reconciliation race success/conflict=%d/%d, want 1/1", successes, conflicts)
	}
	assertPostgresZoneChangeSetScalar(t, st.DB(), `SELECT count(*) FROM zone_provider_mutation_reconciliations WHERE zone_id = $1`,
		zone.ID, "1", "provider reconciliation race ledger")
}

func runProviderFencePostgresRace(t *testing.T, ctx context.Context, st *PostgresStore) {
	t.Helper()
	zone, baseline := createProviderFencePostgresZone(t, ctx, st, "qa-provider-race.internal.")
	start := ZoneProviderMutationStart{
		ZoneID: zone.ID, ZoneName: baseline.ZoneName, Provider: "powerdns",
		Operation: string(dns.OperationUpdateZone), Scope: ZoneProviderMutationScopeZone,
		ManagerStateHash: baseline.DesiredZoneHash, ManagerZoneMetadataHash: zoneProviderMutationMetadataHashForTest(t, baseline.ZoneName, models.ZoneTypePrimary),
		ExpectedStateHash: strings.Repeat("e", 64),
	}
	change := postgresZoneChangeSetInput(baseline, "provider-fence-race-change", "f", []models.ZoneChangeSetOperation{{
		Action: models.ZoneChangeSetReplace, Name: "race", Type: models.RecordTypeA, TTL: 300, Values: []string{"192.0.2.20"},
	}})
	blocker, err := st.DB().BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin provider race blocker: %v", err)
	}
	if _, err := blocker.ExecContext(ctx, `SELECT id FROM zones WHERE id = $1 FOR UPDATE`, zone.ID); err != nil {
		_ = blocker.Rollback()
		t.Fatalf("lock provider race blocker: %v", err)
	}
	startGate := make(chan struct{})
	var attempt ZoneProviderMutationAttempt
	var beginErr, changeErr error
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-startGate
		attempt, beginErr = st.BeginZoneProviderMutation(ctx, start, postgresProviderMutationEvent("zone.provider_mutation.started"))
	}()
	go func() {
		defer wg.Done()
		<-startGate
		_, changeErr = st.ApplyZoneChangeSet(ctx, zone.ID, change, postgresZoneChangeSetEvent("zone.change_set.apply", "zone", change.IdempotencyKey))
	}()
	close(startGate)
	time.Sleep(100 * time.Millisecond)
	if err := blocker.Commit(); err != nil {
		t.Fatalf("release provider race blocker: %v", err)
	}
	wg.Wait()
	switch {
	case beginErr == nil && errors.Is(changeErr, ErrZoneProviderMutationUnresolved):
		if _, err := st.FinishZoneProviderMutation(ctx, attempt.ID, ZoneProviderMutationFinish{
			Status: ZoneProviderMutationFailed, ErrorCode: "TEST_ABORTED",
		}, postgresProviderMutationEvent("zone.provider_mutation.failed")); err != nil {
			t.Fatalf("finish provider race winner: %v", err)
		}
	case changeErr == nil && errors.Is(beginErr, ErrZoneChangeSetManaged):
		// The change set won the same zone-row fence.
	default:
		t.Fatalf("provider/change-set race exposed invalid results: begin=%v change=%v", beginErr, changeErr)
	}
}

func createProviderFencePostgresZone(t *testing.T, ctx context.Context, st *PostgresStore, name string) (models.Zone, models.ZoneDesiredState) {
	t.Helper()
	zone, err := st.CreateZone(ctx, ZoneCreate{
		Name: name, Type: models.ZoneTypePrimary, Status: models.ZoneStatusActive,
		DefaultTTL: 300, Owner: "provider-fence-qa",
	}, postgresProviderMutationEvent("zone.create"))
	if err != nil {
		t.Fatalf("CreateZone %s: %v", name, err)
	}
	state, err := st.GetZoneDesiredState(ctx, zone.ID)
	if err != nil {
		t.Fatalf("GetZoneDesiredState %s: %v", name, err)
	}
	return zone, state
}

func postgresProviderMutationEvent(action string) audit.Event {
	result := "success"
	switch action {
	case "zone.provider_mutation.failed", "zone.provider_mutation.ambiguous", "zone.provider_mutation.recovered":
		result = "failure"
	}
	return audit.Event{
		EventType: "qa", Action: action, ObjectType: "zone", Result: result,
		ActorID: "provider-fence-qa", ActorType: "test",
	}
}

func postgresProviderMutationRecoveryEvent() audit.Event {
	event := postgresProviderMutationEvent("zone.provider_mutation.recovered")
	event.IdempotencyKey = "provider-recovery-postgres-0001"
	return event
}
