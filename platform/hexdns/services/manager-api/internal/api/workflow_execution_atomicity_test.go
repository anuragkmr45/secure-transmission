package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/auth"
	"hexdns.local/manager-api/internal/dns"
	"hexdns.local/manager-api/internal/models"
	"hexdns.local/manager-api/internal/rbac"
	"hexdns.local/manager-api/internal/store"
)

type desiredStateObservingProvider struct {
	dns.Provider
	beforeUpsert         func() error
	failAfterObservation bool
	unknownAfterApply    bool
}

type workflowReadbackProvider struct {
	dns.Provider
	readZone func(context.Context, string) (dns.Zone, error)
	calls    int
}

type workflowCreateZoneFenceProvider struct {
	dns.Provider
	beforeCreate         func(dns.Zone, dns.ApplyOptions) error
	failAfterObservation bool
}

type rollbackProviderKeyObserver struct {
	dns.Provider
	deleteKeys []string
}

func TestZoneProviderMutationEventKeepsSystemActorOutOfUserUUID(t *testing.T) {
	srv := &Server{}
	tests := []struct {
		name            string
		actor           auth.Actor
		wantActorUserID string
	}{
		{name: "system", actor: auth.SystemActor(), wantActorUserID: ""},
		{name: "api token owner", actor: auth.Actor{
			ID: "token-id", Type: auth.ActorTypeAPIToken, PrincipalID: "owner-user-id", DisplayName: "Automation token",
		}, wantActorUserID: "owner-user-id"},
		{name: "user", actor: auth.Actor{
			ID: "user-id", Type: auth.ActorTypeUser, PrincipalID: "user-id", DisplayName: "User",
		}, wantActorUserID: "user-id"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			event := srv.zoneProviderMutationEvent(
				auth.WithActor(context.Background(), test.actor),
				dns.ApplyOptions{IdempotencyKey: "provider-actor-boundary"},
				"zone.provider_mutation.started",
				"zone-id",
				"success",
				"",
			)
			if event.ActorUserID != test.wantActorUserID {
				t.Fatalf("actor_user_id=%q, want %q", event.ActorUserID, test.wantActorUserID)
			}
			if event.ActorID != test.actor.ID || event.ActorType != test.actor.Type || event.ActorDisplayName != test.actor.DisplayName {
				t.Fatalf("actor attribution was not preserved: %#v", event)
			}
		})
	}
}

func (p workflowCreateZoneFenceProvider) CreateZone(ctx context.Context, zone dns.Zone, opts dns.ApplyOptions) (dns.ApplyResult, error) {
	if p.beforeCreate != nil {
		if err := p.beforeCreate(zone, opts); err != nil {
			return dns.ApplyResult{}, err
		}
	}
	if p.failAfterObservation {
		return dns.ApplyResult{}, errors.New("provider create unavailable after dispatch")
	}
	return p.Provider.CreateZone(ctx, zone, opts)
}

func (p *workflowReadbackProvider) ReadZone(ctx context.Context, zoneName string) (dns.Zone, error) {
	p.calls++
	if p.readZone != nil {
		return p.readZone(ctx, zoneName)
	}
	return p.Provider.ReadZone(ctx, zoneName)
}

func (p *rollbackProviderKeyObserver) DeleteRecordSet(ctx context.Context, zoneName string, name string, recordType models.RecordType, opts dns.ApplyOptions) (dns.ApplyResult, error) {
	p.deleteKeys = append(p.deleteKeys, opts.IdempotencyKey)
	return p.Provider.DeleteRecordSet(ctx, zoneName, name, recordType, opts)
}

func TestWorkflowProviderMutationIdempotencyKeyIsStableScopedAndBounded(t *testing.T) {
	first := workflowProviderMutationIdempotencyKey("workflow-execute-key", "item-1", 0)
	if first != workflowProviderMutationIdempotencyKey("workflow-execute-key", "item-1", 99) {
		t.Fatal("persisted item identity did not make the provider key stable across item ordering")
	}
	if first == workflowProviderMutationIdempotencyKey("workflow-execute-key", "item-2", 0) {
		t.Fatal("different workflow items share a provider mutation idempotency key")
	}
	if first == workflowProviderMutationIdempotencyKey(" workflow-execute-key", "item-1", 0) ||
		first == workflowProviderMutationIdempotencyKey("workflow-execute-key ", "item-1", 0) {
		t.Fatal("space-padded workflow key aliased a valid provider mutation idempotency key")
	}
	bounded := workflowProviderMutationIdempotencyKey(strings.Repeat("k", 512), "item-1", 0)
	if len(bounded) > maxZoneProviderMutationIdempotencyKeyLength || bounded != workflowProviderMutationIdempotencyKey(strings.Repeat("k", 512), "item-1", 0) {
		t.Fatalf("maximum workflow key did not derive a stable bounded provider key: %q", bounded)
	}
}

func TestWorkflowRollbackUsesItemScopedProviderIdempotencyKey(t *testing.T) {
	st := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, st, "rollback-provider-key-requester", []string{rbac.RoleDNSAdmin})
	approverToken := addAuthenticatedUser(t, st, "rollback-provider-key-approver", []string{rbac.RoleDNSAdmin})
	provider := &rollbackProviderKeyObserver{
		Provider: dns.NewMockProvider([]dns.Zone{{Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300}}),
	}
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{
		EnableWorkflowDNSExecution: true,
		EnableWorkflowRollback:     true,
	})

	cr := createWorkflowRecordRequest(t, srv, requesterToken, "z1", "rollback-provider-key", "10.20.4.190")
	if len(cr.Items) != 1 || strings.TrimSpace(cr.Items[0].ID) == "" {
		t.Fatalf("test change request did not receive stable item identity: %#v", cr.Items)
	}
	submitWorkflowRequest(t, srv, requesterToken, cr.ID)
	approveWorkflowRequest(t, srv, approverToken, cr.ID)
	executeWorkflowRequest(t, srv, approverToken, cr.ID, "rollback-provider-key-execute")

	const rollbackKey = "rollback-provider-key-shared"
	req := httptest.NewRequest(http.MethodPost, "/api/v1/change-requests/"+cr.ID+"/rollback", nil)
	req.Header.Set("Idempotency-Key", rollbackKey)
	authorize(req, approverToken)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("rollback status=%d body=%s", rec.Code, rec.Body.String())
	}
	want := workflowProviderMutationIdempotencyKey(rollbackKey, cr.Items[0].ID, 0)
	if len(provider.deleteKeys) != 1 || provider.deleteKeys[0] != want {
		t.Fatalf("rollback provider keys=%#v, want [%q]", provider.deleteKeys, want)
	}
	if provider.deleteKeys[0] == rollbackKey {
		t.Fatal("rollback provider call used the broad rollback request key")
	}
}

func TestWorkflowCreateZoneCommitsIdentityAndFenceBeforeProviderMutation(t *testing.T) {
	st := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, st, "create-zone-fence-requester", []string{rbac.RoleDNSAdmin})
	approverToken := addAuthenticatedUser(t, st, "create-zone-fence-approver", []string{rbac.RoleDNSAdmin})
	base := dns.NewMockProvider(nil)
	var changeRequestID string
	var zoneID string
	var attemptID string
	provider := workflowCreateZoneFenceProvider{
		Provider: base,
		beforeCreate: func(zone dns.Zone, opts dns.ApplyOptions) error {
			zones, err := st.ListZones(context.Background())
			if err != nil {
				return err
			}
			for _, candidate := range zones {
				if dns.CanonicalZoneName(candidate.Name) == dns.CanonicalZoneName(zone.Name) {
					zoneID = candidate.ID
					break
				}
			}
			if zoneID == "" {
				return errors.New("Manager zone identity was not committed before provider create")
			}
			outbox, err := st.GetWorkflowExecutionOutbox(context.Background(), changeRequestID)
			if err != nil {
				return err
			}
			if outbox.Status != store.WorkflowExecutionOutboxDispatching || len(outbox.DesiredState) != 1 || outbox.DesiredState[0].ZoneID != zoneID {
				return errors.New("durable desired state does not bind provider create to the Manager zone identity")
			}
			attempts, err := st.ListUnresolvedZoneProviderMutations(context.Background(), zoneID)
			if err != nil {
				return err
			}
			expectedProviderKey := providerZoneMutationIdempotencyKey(dns.OperationCreateZone, opts.IdempotencyKey)
			if len(attempts) != 1 || attempts[0].Status != store.ZoneProviderMutationDispatching || attempts[0].Operation != string(dns.OperationCreateZone) || attempts[0].IdempotencyKey != expectedProviderKey {
				return errors.New("provider create was not protected by the durable per-zone mutation fence")
			}
			attemptID = attempts[0].ID
			return nil
		},
	}
	srv := newTestServerWithConfig(st, provider, false, true)

	cr := createWorkflowZoneRequest(t, srv, requesterToken, "fenced-create.internal.")
	changeRequestID = cr.ID
	submitWorkflowRequest(t, srv, requesterToken, cr.ID)
	approveWorkflowRequest(t, srv, approverToken, cr.ID)

	rec := executeWorkflowRequestRecorder(srv, approverToken, cr.ID, "fenced-create-zone-execute")
	if rec.Code != http.StatusOK {
		t.Fatalf("fenced create-zone execution status=%d body=%s", rec.Code, rec.Body.String())
	}
	if zoneID == "" || attemptID == "" {
		t.Fatal("provider observation did not retain Manager zone and mutation-attempt identities")
	}
	attempt, err := st.GetZoneProviderMutation(context.Background(), attemptID)
	if err != nil {
		t.Fatalf("GetZoneProviderMutation: %v", err)
	}
	if attempt.Status != store.ZoneProviderMutationSucceeded || attempt.ObservedStateHash == "" || attempt.ObservedStateHash != attempt.ExpectedStateHash {
		t.Fatalf("successful create-zone fence lacks exact read-back evidence: %#v", attempt)
	}
	if unresolved, err := st.ListUnresolvedZoneProviderMutations(context.Background(), zoneID); err != nil || len(unresolved) != 0 {
		t.Fatalf("successful create-zone fence remained unresolved: attempts=%#v err=%v", unresolved, err)
	}
}

func TestWorkflowCreateZoneProviderFailureQuarantinesZone(t *testing.T) {
	st := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, st, "create-zone-quarantine-requester", []string{rbac.RoleDNSAdmin})
	approverToken := addAuthenticatedUser(t, st, "create-zone-quarantine-approver", []string{rbac.RoleDNSAdmin})
	var zoneID string
	var attemptID string
	provider := workflowCreateZoneFenceProvider{
		Provider: dns.NewMockProvider(nil),
		beforeCreate: func(zone dns.Zone, _ dns.ApplyOptions) error {
			zones, err := st.ListZones(context.Background())
			if err != nil {
				return err
			}
			for _, candidate := range zones {
				if dns.CanonicalZoneName(candidate.Name) == dns.CanonicalZoneName(zone.Name) {
					zoneID = candidate.ID
					break
				}
			}
			if zoneID == "" {
				return errors.New("Manager zone identity is missing")
			}
			attempts, err := st.ListUnresolvedZoneProviderMutations(context.Background(), zoneID)
			if err != nil {
				return err
			}
			if len(attempts) != 1 {
				return errors.New("provider mutation fence is missing")
			}
			attemptID = attempts[0].ID
			return nil
		},
		failAfterObservation: true,
	}
	srv := newTestServerWithConfig(st, provider, false, true)

	cr := createWorkflowZoneRequest(t, srv, requesterToken, "quarantined-create.internal.")
	submitWorkflowRequest(t, srv, requesterToken, cr.ID)
	approveWorkflowRequest(t, srv, approverToken, cr.ID)
	rec := executeWorkflowRequestRecorder(srv, approverToken, cr.ID, "quarantined-create-zone-execute")
	if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), `"code":"DNS_APPLY_OUTCOME_UNKNOWN"`) {
		t.Fatalf("provider failure was not represented as ambiguous: status=%d body=%s", rec.Code, rec.Body.String())
	}
	attempt, err := st.GetZoneProviderMutation(context.Background(), attemptID)
	if err != nil || attempt.Status != store.ZoneProviderMutationAmbiguous || attempt.ErrorCode != "DNS_PROVIDER_DISPATCH_OUTCOME_UNKNOWN" {
		t.Fatalf("provider failure was not quarantined per zone: attempt=%#v err=%v", attempt, err)
	}
	owner := "must-not-write"
	if _, err := st.UpdateZone(context.Background(), zoneID, store.ZoneUpdate{Owner: &owner}, audit.Event{}); !errors.Is(err, store.ErrZoneProviderMutationUnresolved) {
		t.Fatalf("legacy mutation during ambiguous create error=%v, want ErrZoneProviderMutationUnresolved", err)
	}
}

func TestWorkflowCreateZoneZeroSerialReadbackIsAmbiguous(t *testing.T) {
	st := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, st, "create-zone-zero-serial-requester", []string{rbac.RoleDNSAdmin})
	approverToken := addAuthenticatedUser(t, st, "create-zone-zero-serial-approver", []string{rbac.RoleDNSAdmin})
	base := dns.NewMockProvider(nil)
	provider := &workflowReadbackProvider{Provider: base}
	provider.readZone = func(ctx context.Context, zoneName string) (dns.Zone, error) {
		zone, err := base.ReadZone(ctx, zoneName)
		if err != nil {
			return dns.Zone{}, err
		}
		zone.Serial = 0
		return zone, nil
	}
	srv := newTestServerWithConfig(st, provider, false, true)

	cr := createWorkflowZoneRequest(t, srv, requesterToken, "zero-serial-create.internal.")
	submitWorkflowRequest(t, srv, requesterToken, cr.ID)
	approveWorkflowRequest(t, srv, approverToken, cr.ID)

	rec := executeWorkflowRequestRecorder(srv, approverToken, cr.ID, "zero-serial-create-zone-execute")
	assertWorkflowReadbackAmbiguous(t, st, cr.ID, rec, "mismatch")
	persisted, err := st.GetChangeRequest(context.Background(), cr.ID)
	if err != nil {
		t.Fatalf("GetChangeRequest returned error: %v", err)
	}
	readback := persisted.ExecutionResult.ItemResults[0].Readback
	if readback.ObservedSerial != 0 || readback.ObservedHash == "" || readback.ObservedHash != readback.ExpectedHash || readback.ObservedAt == "" {
		t.Fatalf("zero-serial zone read-back evidence was not retained exactly: %#v", readback)
	}
	zoneID := workflowZoneIDByName(t, st, "zero-serial-create.internal.")
	providerAttempts, err := st.ListUnresolvedZoneProviderMutations(context.Background(), zoneID)
	if err != nil || len(providerAttempts) != 1 || providerAttempts[0].Status != store.ZoneProviderMutationAmbiguous || providerAttempts[0].ErrorCode != "DNS_APPLY_OUTCOME_UNKNOWN" {
		t.Fatalf("zero-serial zone read-back did not quarantine provider attempt: attempts=%#v err=%v", providerAttempts, err)
	}
}

func createWorkflowZoneRequest(t *testing.T, srv *Server, token string, zoneName string) models.ChangeRequest {
	t.Helper()
	body := `{
		"title":"Create governed zone",
		"description":"test workflow create-zone request",
		"reason":"test",
		"zoneName":"` + zoneName + `",
		"items":[{
			"operation":"create_zone",
			"zoneName":"` + zoneName + `",
			"zone":{"name":"` + zoneName + `","type":"primary","defaultTtl":300,"owner":"qa"}
		}]
	}`
	return createWorkflowRequestFromBody(t, srv, token, body, "zone-"+strings.TrimSuffix(zoneName, "."))
}

func (p desiredStateObservingProvider) UpsertRecordSet(ctx context.Context, zoneName string, recordSet dns.RecordSet, opts dns.ApplyOptions) (dns.ApplyResult, error) {
	if p.beforeUpsert != nil {
		if err := p.beforeUpsert(); err != nil {
			return dns.ApplyResult{}, err
		}
	}
	if p.failAfterObservation {
		return dns.ApplyResult{}, errors.New("provider apply unavailable")
	}
	result, err := p.Provider.UpsertRecordSet(ctx, zoneName, recordSet, opts)
	if err == nil && p.unknownAfterApply {
		return dns.ApplyResult{}, dns.MutationOutcomeUnknownError{Cause: errors.New("provider response lost after apply")}
	}
	return result, err
}

type executionFinalizeFailureStore struct {
	store.Store
}

func (s executionFinalizeFailureStore) RecordExecutionSuccess(context.Context, string, models.ExecutionResult, audit.Event) (models.ChangeRequest, error) {
	return models.ChangeRequest{}, errors.New("execution result database write unavailable")
}

func TestWorkflowExecutionCommitsDesiredStateBeforeProviderMutation(t *testing.T) {
	st := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, st, "atomicity-requester", []string{rbac.RoleDNSAdmin})
	approverToken := addAuthenticatedUser(t, st, "atomicity-approver", []string{rbac.RoleDNSAdmin})
	var changeRequestID string
	provider := desiredStateObservingProvider{
		Provider: dns.NewMockProvider([]dns.Zone{{Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300, Serial: 41}}),
		beforeUpsert: func() error {
			records, err := st.SearchRecords(context.Background(), store.RecordSearchFilter{
				Query:  "atomicity-before-provider",
				ZoneID: "z1",
			})
			if err != nil {
				return err
			}
			if len(records) != 1 || records[0].Value != "10.20.4.90" {
				return errors.New("desired state was not committed before provider mutation")
			}
			outbox, err := st.GetWorkflowExecutionOutbox(context.Background(), changeRequestID)
			if err != nil {
				return err
			}
			if outbox.Status != store.WorkflowExecutionOutboxDispatching || len(outbox.DesiredState) != 1 {
				return errors.New("durable provider dispatch was not recorded before provider mutation")
			}
			return nil
		},
	}
	srv := newTestServerWithConfig(st, provider, false, true)

	cr := createWorkflowRecordRequest(t, srv, requesterToken, "z1", "atomicity-before-provider", "10.20.4.90")
	changeRequestID = cr.ID
	submitWorkflowRequest(t, srv, requesterToken, cr.ID)
	approveWorkflowRequest(t, srv, approverToken, cr.ID)

	rec := executeWorkflowRequestRecorder(srv, approverToken, cr.ID, "atomicity-before-provider-execute")
	if rec.Code != http.StatusOK {
		t.Fatalf("desired state was not durable before provider mutation: status=%d body=%s", rec.Code, rec.Body.String())
	}
	outbox, err := st.GetWorkflowExecutionOutbox(context.Background(), cr.ID)
	if err != nil {
		t.Fatalf("GetWorkflowExecutionOutbox returned error: %v", err)
	}
	if outbox.Status != store.WorkflowExecutionOutboxSucceeded || outbox.CompletedAt == "" {
		t.Fatalf("successful provider dispatch did not finalize the durable outbox: %#v", outbox)
	}
	attempts, err := st.ListWorkflowExecutionAttempts(context.Background(), cr.ID)
	if err != nil || len(attempts) != 1 || attempts[0].Status != store.WorkflowExecutionAttemptSucceeded || attempts[0].Attempt != 1 {
		t.Fatalf("successful provider attempt was not retained exactly once: attempts=%#v err=%v", attempts, err)
	}
	persisted, err := st.GetChangeRequest(context.Background(), cr.ID)
	if err != nil {
		t.Fatalf("GetChangeRequest returned error: %v", err)
	}
	if persisted.ExecutionResult == nil || len(persisted.ExecutionResult.ItemResults) != 1 {
		t.Fatalf("successful execution did not retain one item result: %#v", persisted.ExecutionResult)
	}
	readback := persisted.ExecutionResult.ItemResults[0].Readback
	if readback == nil || readback.Status != "verified" || readback.Scope != "rrset" {
		t.Fatalf("successful execution lacks verified RRset read-back: %#v", readback)
	}
	if readback.ZoneName != "corp.internal." || readback.RecordName != "atomicity-before-provider" || readback.RecordType != models.RecordTypeA {
		t.Fatalf("read-back scope is not bound to the intended RRset: %#v", readback)
	}
	if readback.ExpectedHash == "" || readback.ExpectedHash != readback.ObservedHash || readback.ObservedSerial != 41 || readback.ObservedAt == "" {
		t.Fatalf("read-back hashes/time do not prove exact equality: %#v", readback)
	}
}

func TestWorkflowProviderReadbackMismatchIsAmbiguous(t *testing.T) {
	st := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, st, "readback-mismatch-requester", []string{rbac.RoleDNSAdmin})
	approverToken := addAuthenticatedUser(t, st, "readback-mismatch-approver", []string{rbac.RoleDNSAdmin})
	base := dns.NewMockProvider([]dns.Zone{{Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300, Serial: 42}})
	provider := &workflowReadbackProvider{Provider: base}
	provider.readZone = func(ctx context.Context, zoneName string) (dns.Zone, error) {
		zone, err := base.ReadZone(ctx, zoneName)
		if err != nil {
			return dns.Zone{}, err
		}
		for index := range zone.Records {
			if dns.RecordSetKey(zone.Records[index].Name, zone.Records[index].Type) == dns.RecordSetKey("readback-mismatch", models.RecordTypeA) {
				zone.Records[index].Values = append(zone.Records[index].Values, "192.0.2.200")
			}
		}
		return zone, nil
	}
	srv := newTestServerWithConfig(st, provider, false, true)

	cr := createWorkflowRecordRequest(t, srv, requesterToken, "z1", "readback-mismatch", "10.20.4.97")
	submitWorkflowRequest(t, srv, requesterToken, cr.ID)
	approveWorkflowRequest(t, srv, approverToken, cr.ID)

	rec := executeWorkflowRequestRecorder(srv, approverToken, cr.ID, "readback-mismatch-execute")
	assertWorkflowReadbackAmbiguous(t, st, cr.ID, rec, "mismatch")
	if provider.calls != 1 {
		t.Fatalf("provider read-back calls = %d, want exactly 1", provider.calls)
	}
	if strings.Contains(rec.Body.String(), "10.20.4.97") || strings.Contains(rec.Body.String(), "192.0.2.200") {
		t.Fatalf("ambiguous response leaked desired or observed record content: %s", rec.Body.String())
	}
	exported, err := base.ExportZone(context.Background(), "corp.internal.")
	if err != nil || !strings.Contains(exported.Content, "readback-mismatch") {
		t.Fatalf("provider mutation precondition was not retained: export=%q err=%v", exported.Content, err)
	}
}

func TestWorkflowProviderDuplicateReadbackRetainsConflictHash(t *testing.T) {
	st := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, st, "readback-duplicate-requester", []string{rbac.RoleDNSAdmin})
	approverToken := addAuthenticatedUser(t, st, "readback-duplicate-approver", []string{rbac.RoleDNSAdmin})
	base := dns.NewMockProvider([]dns.Zone{{Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300, Serial: 44}})
	provider := &workflowReadbackProvider{Provider: base}
	provider.readZone = func(ctx context.Context, zoneName string) (dns.Zone, error) {
		zone, err := base.ReadZone(ctx, zoneName)
		if err != nil {
			return dns.Zone{}, err
		}
		zone.Records = append(zone.Records, dns.RecordSet{
			Name:   "readback-duplicate",
			Type:   models.RecordTypeA,
			TTL:    60,
			Values: []string{"192.0.2.201"},
		})
		return zone, nil
	}
	srv := newTestServerWithConfig(st, provider, false, true)

	cr := createWorkflowRecordRequest(t, srv, requesterToken, "z1", "readback-duplicate", "10.20.4.99")
	submitWorkflowRequest(t, srv, requesterToken, cr.ID)
	approveWorkflowRequest(t, srv, approverToken, cr.ID)

	rec := executeWorkflowRequestRecorder(srv, approverToken, cr.ID, "readback-duplicate-execute")
	assertWorkflowReadbackAmbiguous(t, st, cr.ID, rec, "mismatch")
	persisted, err := st.GetChangeRequest(context.Background(), cr.ID)
	if err != nil {
		t.Fatalf("GetChangeRequest returned error: %v", err)
	}
	readback := persisted.ExecutionResult.ItemResults[0].Readback
	wantHash, err := dns.CanonicalRecordSetConflictHash("corp.internal.", "readback-duplicate", models.RecordTypeA, []dns.RecordSet{
		{Name: "readback-duplicate", Type: models.RecordTypeA, TTL: 300, Values: []string{"10.20.4.99"}},
		{Name: "readback-duplicate", Type: models.RecordTypeA, TTL: 60, Values: []string{"192.0.2.201"}},
	})
	if err != nil {
		t.Fatalf("CanonicalRecordSetConflictHash returned error: %v", err)
	}
	if readback.ObservedHash != wantHash {
		t.Fatalf("duplicate read-back observed hash=%s, want conflict hash %s", readback.ObservedHash, wantHash)
	}
	if provider.calls != 1 {
		t.Fatalf("provider read-back calls = %d, want exactly 1", provider.calls)
	}
}

func TestWorkflowProviderReadbackUnavailableIsAmbiguous(t *testing.T) {
	st := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, st, "readback-unavailable-requester", []string{rbac.RoleDNSAdmin})
	approverToken := addAuthenticatedUser(t, st, "readback-unavailable-approver", []string{rbac.RoleDNSAdmin})
	base := dns.NewMockProvider([]dns.Zone{{Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300, Serial: 43}})
	provider := &workflowReadbackProvider{
		Provider: base,
		readZone: func(context.Context, string) (dns.Zone, error) {
			return dns.Zone{}, errors.New("provider read-back transport unavailable")
		},
	}
	srv := newTestServerWithConfig(st, provider, false, true)

	cr := createWorkflowRecordRequest(t, srv, requesterToken, "z1", "readback-unavailable", "10.20.4.98")
	submitWorkflowRequest(t, srv, requesterToken, cr.ID)
	approveWorkflowRequest(t, srv, approverToken, cr.ID)

	rec := executeWorkflowRequestRecorder(srv, approverToken, cr.ID, "readback-unavailable-execute")
	assertWorkflowReadbackAmbiguous(t, st, cr.ID, rec, "unavailable")
	if provider.calls != 1 {
		t.Fatalf("provider read-back calls = %d, want exactly 1", provider.calls)
	}
	exported, err := base.ExportZone(context.Background(), "corp.internal.")
	if err != nil || !strings.Contains(exported.Content, "readback-unavailable") {
		t.Fatalf("provider mutation precondition was not retained: export=%q err=%v", exported.Content, err)
	}
}

func TestWorkflowProviderZeroSerialReadbackIsAmbiguous(t *testing.T) {
	st := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, st, "readback-zero-serial-requester", []string{rbac.RoleDNSAdmin})
	approverToken := addAuthenticatedUser(t, st, "readback-zero-serial-approver", []string{rbac.RoleDNSAdmin})
	base := dns.NewMockProvider([]dns.Zone{{Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300, Serial: 45}})
	provider := &workflowReadbackProvider{Provider: base}
	provider.readZone = func(ctx context.Context, zoneName string) (dns.Zone, error) {
		zone, err := base.ReadZone(ctx, zoneName)
		if err != nil {
			return dns.Zone{}, err
		}
		zone.Serial = 0
		return zone, nil
	}
	srv := newTestServerWithConfig(st, provider, false, true)

	cr := createWorkflowRecordRequest(t, srv, requesterToken, "z1", "readback-zero-serial", "10.20.4.100")
	submitWorkflowRequest(t, srv, requesterToken, cr.ID)
	approveWorkflowRequest(t, srv, approverToken, cr.ID)

	rec := executeWorkflowRequestRecorder(srv, approverToken, cr.ID, "readback-zero-serial-execute")
	assertWorkflowReadbackAmbiguous(t, st, cr.ID, rec, "mismatch")
	persisted, err := st.GetChangeRequest(context.Background(), cr.ID)
	if err != nil {
		t.Fatalf("GetChangeRequest returned error: %v", err)
	}
	readback := persisted.ExecutionResult.ItemResults[0].Readback
	if readback.ObservedSerial != 0 || readback.ObservedHash != "" || readback.ObservedAt == "" {
		t.Fatalf("zero-serial RRset read-back invented usable evidence: %#v", readback)
	}
	providerAttempts, err := st.ListUnresolvedZoneProviderMutations(context.Background(), "z1")
	if err != nil || len(providerAttempts) != 1 || providerAttempts[0].Status != store.ZoneProviderMutationAmbiguous || providerAttempts[0].ErrorCode != "DNS_APPLY_OUTCOME_UNKNOWN" {
		t.Fatalf("zero-serial RRset read-back did not quarantine provider attempt: attempts=%#v err=%v", providerAttempts, err)
	}
}

func TestWorkflowProviderAliasedZoneReadbackIsAmbiguous(t *testing.T) {
	st := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, st, "readback-aliased-zone-requester", []string{rbac.RoleDNSAdmin})
	approverToken := addAuthenticatedUser(t, st, "readback-aliased-zone-approver", []string{rbac.RoleDNSAdmin})
	base := dns.NewMockProvider([]dns.Zone{{Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300, Serial: 46}})
	provider := &workflowReadbackProvider{Provider: base}
	provider.readZone = func(ctx context.Context, zoneName string) (dns.Zone, error) {
		zone, err := base.ReadZone(ctx, zoneName)
		if err != nil {
			return dns.Zone{}, err
		}
		zone.Name = "Corp.Internal."
		return zone, nil
	}
	srv := newTestServerWithConfig(st, provider, false, true)

	cr := createWorkflowRecordRequest(t, srv, requesterToken, "z1", "readback-aliased-zone", "10.20.4.101")
	submitWorkflowRequest(t, srv, requesterToken, cr.ID)
	approveWorkflowRequest(t, srv, approverToken, cr.ID)

	rec := executeWorkflowRequestRecorder(srv, approverToken, cr.ID, "readback-aliased-zone-execute")
	assertWorkflowReadbackAmbiguous(t, st, cr.ID, rec, "mismatch")
	persisted, err := st.GetChangeRequest(context.Background(), cr.ID)
	if err != nil {
		t.Fatalf("GetChangeRequest returned error: %v", err)
	}
	readback := persisted.ExecutionResult.ItemResults[0].Readback
	if readback.ObservedSerial <= 0 || readback.ObservedHash == "" || readback.ObservedAt == "" {
		t.Fatalf("aliased-zone RRset read-back did not retain mismatch evidence: %#v", readback)
	}
	providerAttempts, err := st.ListUnresolvedZoneProviderMutations(context.Background(), "z1")
	if err != nil || len(providerAttempts) != 1 || providerAttempts[0].Status != store.ZoneProviderMutationAmbiguous || providerAttempts[0].ErrorCode != "DNS_APPLY_OUTCOME_UNKNOWN" {
		t.Fatalf("aliased-zone RRset read-back did not quarantine provider attempt: attempts=%#v err=%v", providerAttempts, err)
	}
}

func TestWorkflowProviderFailurePreservesCommittedDesiredState(t *testing.T) {
	st := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, st, "atomicity-failure-requester", []string{rbac.RoleDNSAdmin})
	approverToken := addAuthenticatedUser(t, st, "atomicity-failure-approver", []string{rbac.RoleDNSAdmin})
	provider := desiredStateObservingProvider{
		Provider:             dns.NewMockProvider([]dns.Zone{{Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300}}),
		failAfterObservation: true,
	}
	srv := newTestServerWithConfig(st, provider, false, true)

	cr := createWorkflowRecordRequest(t, srv, requesterToken, "z1", "atomicity-provider-failure", "10.20.4.91")
	submitWorkflowRequest(t, srv, requesterToken, cr.ID)
	approveWorkflowRequest(t, srv, approverToken, cr.ID)

	rec := executeWorkflowRequestRecorder(srv, approverToken, cr.ID, "atomicity-provider-failure-execute")
	if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), `"code":"DNS_APPLY_OUTCOME_UNKNOWN"`) {
		t.Fatalf("expected provider failure, got status=%d body=%s", rec.Code, rec.Body.String())
	}
	records, err := st.SearchRecords(context.Background(), store.RecordSearchFilter{
		Query:  "atomicity-provider-failure",
		ZoneID: "z1",
	})
	if err != nil {
		t.Fatalf("SearchRecords returned error: %v", err)
	}
	if len(records) != 1 || records[0].Value != "10.20.4.91" {
		t.Fatalf("provider failure discarded authoritative desired state: %#v", records)
	}
	persisted, err := st.GetChangeRequest(context.Background(), cr.ID)
	if err != nil {
		t.Fatalf("GetChangeRequest returned error: %v", err)
	}
	if persisted.Status != models.ChangeRequestStatusFailed || persisted.ExecutionResult == nil || persisted.ExecutionResult.Status != "unknown" {
		t.Fatalf("provider failure was not recorded truthfully: %#v", persisted)
	}
	outbox, err := st.GetWorkflowExecutionOutbox(context.Background(), cr.ID)
	if err != nil {
		t.Fatalf("GetWorkflowExecutionOutbox returned error: %v", err)
	}
	if outbox.Status != store.WorkflowExecutionOutboxAmbiguous || outbox.LastErrorCode != "DNS_APPLY_OUTCOME_UNKNOWN" || outbox.LastErrorMessage == "" {
		t.Fatalf("provider failure did not finalize the durable outbox truthfully: %#v", outbox)
	}
	attempts, err := st.ListWorkflowExecutionAttempts(context.Background(), cr.ID)
	if err != nil || len(attempts) != 1 || attempts[0].Status != store.WorkflowExecutionAttemptAmbiguous || attempts[0].Attempt != 1 {
		t.Fatalf("ambiguous provider attempt was not retained exactly once: attempts=%#v err=%v", attempts, err)
	}
}

func TestWorkflowExecutionStartSurvivesCrashBeforeProviderDispatch(t *testing.T) {
	st := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, st, "atomicity-crash-requester", []string{rbac.RoleDNSAdmin})
	approverToken := addAuthenticatedUser(t, st, "atomicity-crash-approver", []string{rbac.RoleDNSAdmin})
	srv := newTestServerWithConfig(st, dns.NewMockProvider(nil), false, true)

	cr := createWorkflowRecordRequest(t, srv, requesterToken, "z1", "atomicity-crash-pending", "10.20.4.92")
	submitWorkflowRequest(t, srv, requesterToken, cr.ID)
	approveWorkflowRequest(t, srv, approverToken, cr.ID)

	start := models.ExecutionResult{
		ChangeRequestID: cr.ID,
		Type:            "execute",
		Status:          "started",
		Provider:        "mock",
	}
	desiredState := []store.DesiredStateMutation{{
		Operation: models.ChangeOperationUpsertRecord,
		ZoneID:    "z1",
		Record: &store.RecordCreate{
			Name: "atomicity-crash-pending", Type: models.RecordTypeA, TTL: 300,
			Value: "10.20.4.92", Status: models.RecordStatusActive,
		},
	}}
	if _, err := st.RecordExecutionStart(context.Background(), cr.ID, store.ExecutionStartCondition{
		ExpectedStatus: models.ChangeRequestStatusApproved,
	}, start, desiredState, workflowAuditForTest("atomicity-crash-start")); err != nil {
		t.Fatalf("RecordExecutionStart returned error: %v", err)
	}

	outbox, err := st.GetWorkflowExecutionOutbox(context.Background(), cr.ID)
	if err != nil {
		t.Fatalf("GetWorkflowExecutionOutbox returned error: %v", err)
	}
	if outbox.Status != store.WorkflowExecutionOutboxPending || len(outbox.DesiredState) != 1 {
		t.Fatalf("crash-before-dispatch intent was not retained: %#v", outbox)
	}
	records, err := st.SearchRecords(context.Background(), store.RecordSearchFilter{Query: "atomicity-crash-pending", ZoneID: "z1"})
	if err != nil || len(records) != 1 {
		t.Fatalf("crash-before-dispatch desired state was not retained: records=%#v err=%v", records, err)
	}
}

func TestWorkflowUnknownProviderOutcomeRequiresReconciliation(t *testing.T) {
	st := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, st, "atomicity-unknown-requester", []string{rbac.RoleDNSAdmin})
	approverToken := addAuthenticatedUser(t, st, "atomicity-unknown-approver", []string{rbac.RoleDNSAdmin})
	provider := desiredStateObservingProvider{
		Provider:          dns.NewMockProvider([]dns.Zone{{Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300}}),
		unknownAfterApply: true,
	}
	srv := newTestServerWithConfig(st, provider, false, true)

	cr := createWorkflowRecordRequest(t, srv, requesterToken, "z1", "atomicity-provider-unknown", "10.20.4.93")
	submitWorkflowRequest(t, srv, requesterToken, cr.ID)
	approveWorkflowRequest(t, srv, approverToken, cr.ID)

	rec := executeWorkflowRequestRecorder(srv, approverToken, cr.ID, "atomicity-provider-unknown-execute")
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("expected unknown provider outcome response, got status=%d body=%s", rec.Code, rec.Body.String())
	}
	outbox, err := st.GetWorkflowExecutionOutbox(context.Background(), cr.ID)
	if err != nil {
		t.Fatalf("GetWorkflowExecutionOutbox returned error: %v", err)
	}
	if outbox.Status != store.WorkflowExecutionOutboxAmbiguous || outbox.LastErrorCode != "DNS_APPLY_OUTCOME_UNKNOWN" {
		t.Fatalf("unknown provider outcome was not retained for reconciliation: %#v", outbox)
	}
	attempts, err := st.ListWorkflowExecutionAttempts(context.Background(), cr.ID)
	if err != nil || len(attempts) != 1 || attempts[0].Status != store.WorkflowExecutionAttemptAmbiguous || attempts[0].ErrorCode != "DNS_APPLY_OUTCOME_UNKNOWN" {
		t.Fatalf("unknown provider attempt was not retained for reconciliation: attempts=%#v err=%v", attempts, err)
	}
	persisted, err := st.GetChangeRequest(context.Background(), cr.ID)
	if err != nil {
		t.Fatalf("GetChangeRequest returned error: %v", err)
	}
	if persisted.Status != models.ChangeRequestStatusFailed || persisted.ExecutionResult == nil || persisted.ExecutionResult.Status != "unknown" {
		t.Fatalf("unknown provider outcome was represented as a known result: %#v", persisted)
	}
}

func TestWorkflowProviderSuccessFinalizationFailureRequiresReconciliation(t *testing.T) {
	base := store.NewSeedStore()
	st := executionFinalizeFailureStore{Store: base}
	requesterToken := addAuthenticatedUser(t, base, "atomicity-finalize-requester", []string{rbac.RoleDNSAdmin})
	approverToken := addAuthenticatedUser(t, base, "atomicity-finalize-approver", []string{rbac.RoleDNSAdmin})
	provider := dns.NewMockProvider([]dns.Zone{{Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300}})
	srv := newTestServerWithConfig(st, provider, false, true)

	cr := createWorkflowRecordRequest(t, srv, requesterToken, "z1", "atomicity-finalize-unknown", "10.20.4.94")
	submitWorkflowRequest(t, srv, requesterToken, cr.ID)
	approveWorkflowRequest(t, srv, approverToken, cr.ID)

	rec := executeWorkflowRequestRecorder(srv, approverToken, cr.ID, "atomicity-finalize-unknown-execute")
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected execution finalization failure, got status=%d body=%s", rec.Code, rec.Body.String())
	}
	outbox, err := base.GetWorkflowExecutionOutbox(context.Background(), cr.ID)
	if err != nil {
		t.Fatalf("GetWorkflowExecutionOutbox returned error: %v", err)
	}
	if outbox.Status != store.WorkflowExecutionOutboxAmbiguous || outbox.LastErrorCode != "EXECUTION_FINALIZE_FAILED" {
		t.Fatalf("post-provider finalization failure was not retained for reconciliation: %#v", outbox)
	}
	attempts, err := base.ListWorkflowExecutionAttempts(context.Background(), cr.ID)
	if err != nil || len(attempts) != 1 || attempts[0].Status != store.WorkflowExecutionAttemptAmbiguous || attempts[0].ErrorCode != "EXECUTION_FINALIZE_FAILED" {
		t.Fatalf("post-provider finalization failure did not quarantine the provider attempt: attempts=%#v err=%v", attempts, err)
	}
	persisted, err := base.GetChangeRequest(context.Background(), cr.ID)
	if err != nil {
		t.Fatalf("GetChangeRequest returned error: %v", err)
	}
	if persisted.Status != models.ChangeRequestStatusFailed || persisted.ExecutionResult == nil || persisted.ExecutionResult.Status != "unknown" {
		t.Fatalf("post-provider finalization failure was represented as a known result: %#v", persisted)
	}
	exported, err := provider.ExportZone(context.Background(), "corp.internal.")
	if err != nil || !strings.Contains(exported.Content, "atomicity-finalize-unknown") {
		t.Fatalf("provider success precondition was not retained: export=%q err=%v", exported.Content, err)
	}
}

func TestWorkflowStartupRecoveryFailsClosedWithoutProviderReplay(t *testing.T) {
	st := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, st, "atomicity-recovery-requester", []string{rbac.RoleDNSAdmin})
	approverToken := addAuthenticatedUser(t, st, "atomicity-recovery-approver", []string{rbac.RoleDNSAdmin})
	srv := newTestServerWithConfig(st, dns.NewMockProvider(nil), false, true)

	startRequest := func(name string, key string, dispatching bool) models.ChangeRequest {
		cr := createWorkflowRecordRequest(t, srv, requesterToken, "z1", name, "10.20.4.96")
		submitWorkflowRequest(t, srv, requesterToken, cr.ID)
		approveWorkflowRequest(t, srv, approverToken, cr.ID)
		start := models.ExecutionResult{
			ChangeRequestID: cr.ID, Type: "execute", Status: "started", Provider: "mock",
		}
		desiredState := []store.DesiredStateMutation{{
			Operation: models.ChangeOperationUpsertRecord, ZoneID: "z1",
			Record: &store.RecordCreate{Name: name, Type: models.RecordTypeA, TTL: 300, Value: "10.20.4.96", Status: models.RecordStatusActive},
		}}
		if _, err := st.RecordExecutionStart(context.Background(), cr.ID, store.ExecutionStartCondition{
			ExpectedStatus: models.ChangeRequestStatusApproved,
		}, start, desiredState, workflowAuditForTest(key)); err != nil {
			t.Fatalf("RecordExecutionStart returned error: %v", err)
		}
		if dispatching {
			if err := st.MarkWorkflowExecutionDispatching(context.Background(), cr.ID); err != nil {
				t.Fatalf("MarkWorkflowExecutionDispatching returned error: %v", err)
			}
		}
		return cr
	}
	pending := startRequest("atomicity-recovery-pending", "atomicity-recovery-pending", false)
	dispatching := startRequest("atomicity-recovery-dispatching", "atomicity-recovery-dispatching", true)

	active, err := st.RecoverWorkflowExecutionOutbox(context.Background(), time.Now().UTC().Add(-time.Minute), workflowAuditForTest("atomicity-recovery-active"))
	if err != nil || active.Total() != 0 {
		t.Fatalf("recovery touched active provider work: recovered=%#v err=%v", active, err)
	}
	recovered, err := st.RecoverWorkflowExecutionOutbox(context.Background(), time.Now().UTC().Add(time.Minute), workflowAuditForTest("atomicity-recovery-stale"))
	if err != nil {
		t.Fatalf("RecoverWorkflowExecutionOutbox returned error: %v", err)
	}
	if recovered.PendingFailed != 1 || recovered.Ambiguous != 1 || recovered.Total() != 2 {
		t.Fatalf("stale recovery classification was not exact: %#v", recovered)
	}

	pendingOutbox, err := st.GetWorkflowExecutionOutbox(context.Background(), pending.ID)
	if err != nil || pendingOutbox.Status != store.WorkflowExecutionOutboxFailed || pendingOutbox.LastErrorCode != "PROVIDER_DISPATCH_NOT_STARTED" {
		t.Fatalf("stale pending dispatch was not failed closed: outbox=%#v err=%v", pendingOutbox, err)
	}
	dispatchingOutbox, err := st.GetWorkflowExecutionOutbox(context.Background(), dispatching.ID)
	if err != nil || dispatchingOutbox.Status != store.WorkflowExecutionOutboxAmbiguous || dispatchingOutbox.LastErrorCode != "PROVIDER_OUTCOME_REQUIRES_RECONCILIATION" {
		t.Fatalf("stale dispatch was not marked ambiguous: outbox=%#v err=%v", dispatchingOutbox, err)
	}
	pendingCR, _ := st.GetChangeRequest(context.Background(), pending.ID)
	dispatchingCR, _ := st.GetChangeRequest(context.Background(), dispatching.ID)
	if pendingCR.ExecutionResult == nil || pendingCR.ExecutionResult.Status != "failed" ||
		dispatchingCR.ExecutionResult == nil || dispatchingCR.ExecutionResult.Status != "unknown" {
		t.Fatalf("recovered request results are not truthful: pending=%#v dispatching=%#v", pendingCR, dispatchingCR)
	}
	pendingAttempts, err := st.ListWorkflowExecutionAttempts(context.Background(), pending.ID)
	if err != nil || len(pendingAttempts) != 0 {
		t.Fatalf("pre-dispatch recovery invented a provider attempt: attempts=%#v err=%v", pendingAttempts, err)
	}
	dispatchingAttempts, err := st.ListWorkflowExecutionAttempts(context.Background(), dispatching.ID)
	if err != nil || len(dispatchingAttempts) != 1 || dispatchingAttempts[0].Status != store.WorkflowExecutionAttemptAmbiguous || dispatchingAttempts[0].ErrorCode != "PROVIDER_OUTCOME_REQUIRES_RECONCILIATION" {
		t.Fatalf("in-flight recovery did not quarantine the provider attempt: attempts=%#v err=%v", dispatchingAttempts, err)
	}
}

func executeWorkflowRequestRecorder(srv *Server, token string, id string, key string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/api/v1/change-requests/"+id+"/execute", nil)
	req.Header.Set("Idempotency-Key", key)
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func workflowZoneIDByName(t *testing.T, st store.Store, zoneName string) string {
	t.Helper()
	zones, err := st.ListZones(context.Background())
	if err != nil {
		t.Fatalf("ListZones returned error: %v", err)
	}
	for _, zone := range zones {
		if dns.CanonicalZoneName(zone.Name) == dns.CanonicalZoneName(zoneName) {
			return zone.ID
		}
	}
	t.Fatalf("zone %s was not retained in Manager state: %#v", zoneName, zones)
	return ""
}

func assertWorkflowReadbackAmbiguous(t *testing.T, st store.Store, changeRequestID string, rec *httptest.ResponseRecorder, expectedReadbackStatus string) {
	t.Helper()
	if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), `"code":"DNS_APPLY_OUTCOME_UNKNOWN"`) {
		t.Fatalf("expected ambiguous provider outcome, got status=%d body=%s", rec.Code, rec.Body.String())
	}
	outbox, err := st.GetWorkflowExecutionOutbox(context.Background(), changeRequestID)
	if err != nil {
		t.Fatalf("GetWorkflowExecutionOutbox returned error: %v", err)
	}
	if outbox.Status != store.WorkflowExecutionOutboxAmbiguous || outbox.LastErrorCode != "DNS_APPLY_OUTCOME_UNKNOWN" {
		t.Fatalf("read-back ambiguity was not retained for reconciliation: %#v", outbox)
	}
	attempts, err := st.ListWorkflowExecutionAttempts(context.Background(), changeRequestID)
	if err != nil || len(attempts) != 1 || attempts[0].Status != store.WorkflowExecutionAttemptAmbiguous || attempts[0].ErrorCode != "DNS_APPLY_OUTCOME_UNKNOWN" {
		t.Fatalf("read-back ambiguity did not quarantine the attempt: attempts=%#v err=%v", attempts, err)
	}
	persisted, err := st.GetChangeRequest(context.Background(), changeRequestID)
	if err != nil {
		t.Fatalf("GetChangeRequest returned error: %v", err)
	}
	if persisted.Status != models.ChangeRequestStatusFailed || persisted.ExecutionResult == nil || persisted.ExecutionResult.Status != "unknown" {
		t.Fatalf("read-back ambiguity was represented as a known result: %#v", persisted)
	}
	if len(persisted.ExecutionResult.ItemResults) != 1 || persisted.ExecutionResult.ItemResults[0].Readback == nil || persisted.ExecutionResult.ItemResults[0].Readback.Status != expectedReadbackStatus {
		t.Fatalf("read-back ambiguity lacks durable %s evidence: %#v", expectedReadbackStatus, persisted.ExecutionResult.ItemResults)
	}
	readback := persisted.ExecutionResult.ItemResults[0].Readback
	if readback.ExpectedHash == "" {
		t.Fatalf("read-back ambiguity lacks the pre-mutation expected hash: %#v", readback)
	}
	if expectedReadbackStatus == "mismatch" && readback.ObservedSerial > 0 && (readback.ObservedHash == "" || readback.ObservedHash == readback.ExpectedHash || readback.ObservedAt == "") {
		t.Fatalf("mismatch evidence does not retain distinct observed state: %#v", readback)
	}
	if expectedReadbackStatus == "mismatch" && readback.ObservedSerial <= 0 && readback.ObservedAt == "" {
		t.Fatalf("serial-less mismatch evidence lacks read-back time: %#v", readback)
	}
	if expectedReadbackStatus == "unavailable" && (readback.ObservedHash != "" || readback.ObservedAt != "") {
		t.Fatalf("unavailable read-back invented observed state: %#v", readback)
	}
}

func workflowAuditForTest(key string) audit.Event {
	return audit.Event{
		EventType:      "change_workflow",
		Action:         "change_request.execution_started",
		Result:         "success",
		IdempotencyKey: key,
	}
}
