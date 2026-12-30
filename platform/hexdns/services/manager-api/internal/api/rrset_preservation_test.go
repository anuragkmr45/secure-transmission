package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/dns"
	"hexdns.local/manager-api/internal/models"
	"hexdns.local/manager-api/internal/rbac"
	"hexdns.local/manager-api/internal/store"
)

func TestProviderZoneGroupsCompleteRRSetSiblings(t *testing.T) {
	st := store.NewSeedStore()
	srv := newTestServerWithStore(st, false)

	zone, err := srv.providerZone(context.Background(), "z2")
	if err != nil {
		t.Fatalf("providerZone returned error: %v", err)
	}

	var matching []dns.RecordSet
	for _, recordSet := range zone.Records {
		if dns.RecordSetKey(recordSet.Name, recordSet.Type) == dns.RecordSetKey("api", models.RecordTypeA) {
			matching = append(matching, recordSet)
		}
	}
	if len(matching) != 1 {
		t.Fatalf("expected one canonical api A RRset, got %#v", matching)
	}
	if want := []string{"10.30.10.21", "10.30.10.22"}; !reflect.DeepEqual(matching[0].Values, want) {
		t.Fatalf("provider zone lost or reordered RRset siblings: got %#v want %#v", matching[0].Values, want)
	}
}

func TestProviderRecordSetsAreCanonicalDeterministicAndFailClosed(t *testing.T) {
	recordSets, err := providerRecordSets([]models.DNSRecord{
		{Name: "API.", Type: models.RecordTypeA, TTL: 60, Value: "10.30.10.22", Status: models.RecordStatusActive},
		{Name: "api", Type: models.RecordTypeAAAA, TTL: 60, Value: "fd00:c0:30::21", Status: models.RecordStatusActive},
		{Name: "api", Type: models.RecordTypeA, TTL: 60, Value: "10.30.10.21", Status: models.RecordStatusActive},
		{Name: "api", Type: models.RecordTypeA, TTL: 60, Value: "10.30.10.21", Status: models.RecordStatusActive},
		{Name: "api", Type: models.RecordTypeA, TTL: 60, Value: "10.30.10.99", Status: models.RecordStatusDisabled},
	})
	if err != nil {
		t.Fatalf("providerRecordSets returned error: %v", err)
	}
	want := []dns.RecordSet{
		{Name: "api", Type: models.RecordTypeA, TTL: 60, Values: []string{"10.30.10.21", "10.30.10.22"}},
		{Name: "api", Type: models.RecordTypeAAAA, TTL: 60, Values: []string{"fd00:c0:30::21"}},
	}
	if !reflect.DeepEqual(recordSets, want) {
		t.Fatalf("canonical RRsets differ: got %#v want %#v", recordSets, want)
	}

	_, err = providerRecordSets([]models.DNSRecord{
		{Name: "api", Type: models.RecordTypeA, TTL: 60, Value: "10.30.10.21", Status: models.RecordStatusActive},
		{Name: "api", Type: models.RecordTypeA, TTL: 300, Value: "10.30.10.22", Status: models.RecordStatusActive},
	})
	if err == nil || !strings.Contains(err.Error(), "inconsistent TTLs") {
		t.Fatalf("inconsistent sibling TTLs must fail closed, got %v", err)
	}
	if strings.Contains(err.Error(), "10.30.10") {
		t.Fatalf("RRset validation error leaked record content: %v", err)
	}
}

func TestProjectedRRSetMutationNeverIncludesAnotherZone(t *testing.T) {
	st := store.NewSeedStore()
	srv := newTestServerWithStore(st, false)
	desired := store.RecordCreate{
		Name:   "api",
		Type:   models.RecordTypeA,
		TTL:    60,
		Value:  "10.30.10.23",
		Status: models.RecordStatusActive,
	}
	prior := []store.DesiredStateMutation{{
		Operation: models.ChangeOperationUpsertRecord,
		ZoneID:    "z1",
		Record: &store.RecordCreate{
			Name:   "api",
			Type:   models.RecordTypeA,
			TTL:    60,
			Value:  "192.0.2.99",
			Status: models.RecordStatusActive,
		},
	}}

	_, recordSet, err := srv.providerRecordSetAfterMutation(context.Background(), "z2", "", &desired, prior)
	if err != nil {
		t.Fatalf("providerRecordSetAfterMutation returned error: %v", err)
	}
	if recordSet == nil {
		t.Fatal("expected projected api A RRset")
	}
	want := []string{"10.30.10.21", "10.30.10.22", "10.30.10.23"}
	if !reflect.DeepEqual(recordSet.Values, want) {
		t.Fatalf("cross-zone projection contaminated RRset: got %#v want %#v", recordSet.Values, want)
	}
}

func TestApplyDNSActionPreservesCompleteRRSetSiblings(t *testing.T) {
	st := store.NewSeedStore()
	token := addAuthenticatedUser(t, st, "rrset-admin", []string{rbac.RolePlatformAdmin})
	record := findSeedRecord(t, st, "z2", "api", models.RecordTypeA, "10.30.10.21")
	provider := seededProdProvider()
	srv := newTestServerWithConfig(st, provider, true, false)
	body := fmt.Sprintf(`{"operation":"upsert_record_set","recordId":%q,"reason":"RRset sibling regression"}`, record.ID)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/dns/apply", strings.NewReader(body))
	req.Header.Set("Idempotency-Key", "rrset-sibling-apply-0001")
	authorize(req, token)
	rec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("unexpected apply status: %d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data dns.ApplyResult `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode apply response: %v", err)
	}
	if !envelope.Data.Applied {
		t.Fatalf("expected applied provider result, got %#v", envelope.Data)
	}
	assertVerifiedRRSetReadback(t, envelope.Data.Readback, "prod.corp.internal.", "api", models.RecordTypeA)

	assertProviderRRSetValues(t, provider, "prod.corp.internal.", "api", models.RecordTypeA, []string{"10.30.10.21", "10.30.10.22"})
}

func TestDirectDNSApplyReasonCannotSelectACMEDNS01ProviderLane(t *testing.T) {
	st := store.NewSeedStore()
	token := addAuthenticatedUser(t, st, "lane-admin", []string{rbac.RolePlatformAdmin})
	record := findSeedRecord(t, st, "z2", "api", models.RecordTypeA, "10.30.10.21")
	provider := seededProdProvider()
	srv := newTestServerWithConfig(st, provider, true, false)
	body := fmt.Sprintf(`{"operation":"upsert_record_set","recordId":%q,"reason":"acme dns-01 automation"}`, record.ID)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/dns/apply", strings.NewReader(body))
	req.Header.Set("Idempotency-Key", "direct-apply-acme-reason-0001")
	authorize(req, token)
	rec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("unexpected direct apply status: %d body=%s", rec.Code, rec.Body.String())
	}
	var providerEvents []audit.Event
	for _, event := range st.AuditEvents() {
		if event.Action == "zone.provider_mutation.succeeded" {
			providerEvents = append(providerEvents, event)
		}
	}
	if len(providerEvents) != 1 {
		t.Fatalf("direct apply provider mutation events = %d, want 1: %#v", len(providerEvents), providerEvents)
	}
	if providerEvents[0].EventType != "dns_provider_mutation" {
		t.Fatalf("direct apply provider mutation event type=%q, want dns_provider_mutation", providerEvents[0].EventType)
	}
	after, ok := providerEvents[0].AfterValue.(map[string]any)
	if !ok {
		t.Fatalf("direct apply provider mutation audit payload type=%T, want map", providerEvents[0].AfterValue)
	}
	if lane, _ := after["lane"].(string); lane != store.ZoneProviderMutationLaneHuman {
		t.Fatalf("direct apply provider mutation lane=%q, want %q", lane, store.ZoneProviderMutationLaneHuman)
	}
}

func TestDirectDNSApplyCatalogZoneRejectionFinishesProviderMutationFailed(t *testing.T) {
	st := store.NewSeedStore()
	token := addAuthenticatedUser(t, st, "catalog-reject-admin", []string{rbac.RolePlatformAdmin})
	record := findSeedRecord(t, st, "z2", "api", models.RecordTypeA, "10.30.10.21")
	provider := &catalogRejectingRecordMutationProvider{
		Provider: seededProdProvider(),
	}
	srv := newTestServerWithConfig(st, provider, true, false)
	body := fmt.Sprintf(`{"operation":"upsert_record_set","recordId":%q,"reason":"Catalog member guard"}`, record.ID)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/dns/apply", strings.NewReader(body))
	req.Header.Set("Idempotency-Key", "direct-catalog-zone-reject-0001")
	authorize(req, token)
	rec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusConflict || responseErrorCode(t, rec) != "DNS_CATALOG_ZONE_DISABLED" {
		t.Fatalf("catalog direct apply status/code=%d/%s body=%s", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	if provider.applyUpsertCalls != 1 {
		t.Fatalf("catalog rejecting provider apply upsert calls=%d, want 1", provider.applyUpsertCalls)
	}
	if strings.Contains(rec.Body.String(), "catalog.internal") {
		t.Fatalf("catalog rejection response leaked catalog identity: %s", rec.Body.String())
	}

	assertCatalogProviderMutationFailed(t, st, "z2")
}

func TestWorkflowDNSApplyCatalogZoneRejectionFinishesProviderMutationFailed(t *testing.T) {
	st := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, st, "workflow-catalog-reject-requester", []string{rbac.RoleDNSAdmin})
	approverToken := addAuthenticatedUser(t, st, "workflow-catalog-reject-approver", []string{rbac.RoleDNSAdmin})
	provider := &catalogRejectingRecordMutationProvider{
		Provider: seededProdProvider(),
	}
	srv := newTestServerWithConfig(st, provider, false, true)

	cr := createWorkflowRecordRequest(t, srv, requesterToken, "z2", "catalog-workflow", "10.30.10.60")
	submitWorkflowRequest(t, srv, requesterToken, cr.ID)
	approveWorkflowRequest(t, srv, approverToken, cr.ID)
	rec := executeWorkflowRequestRecorder(srv, approverToken, cr.ID, "workflow-catalog-zone-reject-0001")

	if rec.Code != http.StatusConflict || responseErrorCode(t, rec) != "DNS_CATALOG_ZONE_DISABLED" {
		t.Fatalf("catalog workflow execute status/code=%d/%s body=%s", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	if provider.applyUpsertCalls != 1 {
		t.Fatalf("catalog rejecting provider workflow apply upsert calls=%d, want 1", provider.applyUpsertCalls)
	}
	if strings.Contains(rec.Body.String(), "catalog.internal") {
		t.Fatalf("catalog workflow rejection response leaked catalog identity: %s", rec.Body.String())
	}

	assertCatalogProviderMutationFailed(t, st, "z2")
	got, err := st.GetChangeRequest(context.Background(), cr.ID)
	if err != nil {
		t.Fatalf("GetChangeRequest(%q): %v", cr.ID, err)
	}
	if got.Status != models.ChangeRequestStatusFailed ||
		got.ExecutionResult == nil ||
		got.ExecutionResult.Status != "failed" ||
		len(got.ExecutionResult.ItemResults) != 1 ||
		got.ExecutionResult.ItemResults[0].Status != "failed" ||
		got.ExecutionResult.ItemResults[0].Applied {
		t.Fatalf("catalog workflow rejection did not retain failed execution state: %#v", got)
	}
}

func assertCatalogProviderMutationFailed(t *testing.T, st *store.SeedStore, zoneID string) {
	t.Helper()
	var failedEvents []audit.Event
	for _, event := range st.AuditEvents() {
		switch event.Action {
		case "zone.provider_mutation.succeeded", "zone.provider_mutation.ambiguous":
			t.Fatalf("catalog rejection emitted non-terminal-safe provider event: %#v", event)
		case "zone.provider_mutation.failed":
			failedEvents = append(failedEvents, event)
		}
	}
	if len(failedEvents) != 1 || failedEvents[0].ErrorCode != "DNS_CATALOG_ZONE_DISABLED" {
		t.Fatalf("catalog rejection failed events=%#v, want one DNS_CATALOG_ZONE_DISABLED event", failedEvents)
	}
	after, ok := failedEvents[0].AfterValue.(map[string]any)
	if !ok {
		t.Fatalf("catalog rejection audit payload type=%T, want map", failedEvents[0].AfterValue)
	}
	attemptID, _ := after["attemptId"].(string)
	if strings.TrimSpace(attemptID) == "" {
		t.Fatalf("catalog rejection audit omitted attempt id: %#v", after)
	}
	persisted, err := st.GetZoneProviderMutation(context.Background(), attemptID)
	if err != nil {
		t.Fatalf("GetZoneProviderMutation(%q): %v", attemptID, err)
	}
	if persisted.Status != store.ZoneProviderMutationFailed ||
		persisted.ErrorCode != "DNS_CATALOG_ZONE_DISABLED" ||
		persisted.ObservedStateHash != "" ||
		persisted.ObservedSerial != 0 {
		t.Fatalf("catalog rejection retained unsafe provider evidence: %#v", persisted)
	}
	unresolved, err := st.ListUnresolvedZoneProviderMutations(context.Background(), "z2")
	if err != nil {
		t.Fatalf("ListUnresolvedZoneProviderMutations: %v", err)
	}
	if len(unresolved) != 0 {
		t.Fatalf("catalog rejection left unresolved provider mutations: %#v", unresolved)
	}
}

type catalogRejectingRecordMutationProvider struct {
	dns.Provider
	applyUpsertCalls int
}

func (p *catalogRejectingRecordMutationProvider) UpsertRecordSet(ctx context.Context, zoneName string, recordSet dns.RecordSet, opts dns.ApplyOptions) (dns.ApplyResult, error) {
	if opts.DryRun {
		return p.Provider.UpsertRecordSet(ctx, zoneName, recordSet, opts)
	}
	p.applyUpsertCalls++
	return dns.Result(p.Name(), dns.OperationUpsertRecordSet, zoneName, opts, "failed", "catalog-managed record upsert blocked", dns.UpsertDiff(p.Name(), zoneName, nil, recordSet)), dns.CatalogZoneMutationError{
		ZoneName: zoneName, Catalog: "catalog.internal.", ProviderType: "Consumer",
	}
}

func TestDirectTXTApplyAcceptsQuotedProviderReadback(t *testing.T) {
	st := store.NewSeedStore()
	token := addAuthenticatedUser(t, st, "txt-readback-admin", []string{rbac.RolePlatformAdmin})
	record, err := st.CreateRecord(context.Background(), "z1", store.RecordCreate{
		Name:   "quoted-proof",
		Type:   models.RecordTypeTXT,
		TTL:    60,
		Value:  "dns01-token-quoted-readback",
		Status: models.RecordStatusActive,
	}, audit.Event{})
	if err != nil {
		t.Fatalf("CreateRecord TXT returned error: %v", err)
	}
	base := dns.NewMockProvider([]dns.Zone{{
		Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300, Serial: 45,
	}})
	provider := &workflowReadbackProvider{Provider: base}
	provider.readZone = func(ctx context.Context, zoneName string) (dns.Zone, error) {
		zone, err := base.ReadZone(ctx, zoneName)
		if err != nil {
			return dns.Zone{}, err
		}
		for index := range zone.Records {
			if dns.RecordSetKey(zone.Records[index].Name, zone.Records[index].Type) == dns.RecordSetKey("quoted-proof", models.RecordTypeTXT) {
				zone.Records[index].Values = []string{`"dns01-token-quoted-readback"`}
			}
		}
		return zone, nil
	}
	srv := newTestServerWithConfig(st, provider, true, false)
	body := fmt.Sprintf(`{"operation":"upsert_record_set","recordId":%q,"reason":"Quoted TXT readback"}`, record.ID)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/dns/apply", strings.NewReader(body))
	req.Header.Set("Idempotency-Key", "quoted-txt-readback-0001")
	authorize(req, token)
	rec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("quoted TXT readback status=%d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data dns.ApplyResult `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode apply response: %v", err)
	}
	assertVerifiedRRSetReadback(t, envelope.Data.Readback, "corp.internal.", "quoted-proof", models.RecordTypeTXT)
	if provider.calls != 1 {
		t.Fatalf("provider read-back calls=%d, want 1", provider.calls)
	}
}

func TestDirectZoneUpdateUsesDurableFenceAndVerifiedReadback(t *testing.T) {
	st := store.NewSeedStore()
	token := addAuthenticatedUser(t, st, "zone-fence-admin", []string{rbac.RolePlatformAdmin})
	provider := seededProdProvider()
	srv := newTestServerWithConfig(st, provider, true, false)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/dns/apply", strings.NewReader(`{"operation":"update_zone","zoneId":"z2","reason":"zone fence readback"}`))
	req.Header.Set("Idempotency-Key", "zone-fence-update-0001")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("zone update status=%d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data dns.ApplyResult `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode zone update: %v", err)
	}
	if envelope.Data.Readback == nil || envelope.Data.Readback.Status != "verified" || envelope.Data.Readback.Scope != "zone" ||
		envelope.Data.Readback.ExpectedHash == "" || envelope.Data.Readback.ExpectedHash != envelope.Data.Readback.ObservedHash {
		t.Fatalf("zone update lacks exact fenced readback: %#v", envelope.Data.Readback)
	}
	started, succeeded := false, false
	for _, event := range st.AuditEvents() {
		started = started || event.Action == "zone.provider_mutation.started"
		succeeded = succeeded || event.Action == "zone.provider_mutation.succeeded"
	}
	if !started || !succeeded {
		t.Fatalf("zone provider fence audit incomplete: started=%t succeeded=%t", started, succeeded)
	}
}

func TestDeleteDNSActionPreservesRemainingRRSetSiblings(t *testing.T) {
	st := store.NewSeedStore()
	token := addAuthenticatedUser(t, st, "rrset-delete-admin", []string{rbac.RolePlatformAdmin})
	record := findSeedRecord(t, st, "z2", "api", models.RecordTypeA, "10.30.10.21")
	provider := seededProdProvider()
	srv := newTestServerWithConfig(st, provider, true, false)
	body := fmt.Sprintf(`{"operation":"delete_record_set","recordId":%q,"reason":"RRset sibling regression"}`, record.ID)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/dns/apply", strings.NewReader(body))
	req.Header.Set("Idempotency-Key", "rrset-sibling-delete-0001")
	authorize(req, token)
	rec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("unexpected delete status: %d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data dns.ApplyResult `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode delete response: %v", err)
	}
	assertVerifiedRRSetReadback(t, envelope.Data.Readback, "prod.corp.internal.", "api", models.RecordTypeA)
	assertProviderRRSetValues(t, provider, "prod.corp.internal.", "api", models.RecordTypeA, []string{"10.30.10.22"})
}

func TestDirectApplyProviderReadbackMismatchIsAmbiguous(t *testing.T) {
	st := store.NewSeedStore()
	token := addAuthenticatedUser(t, st, "rrset-readback-admin", []string{rbac.RolePlatformAdmin})
	record := findSeedRecord(t, st, "z2", "api", models.RecordTypeA, "10.30.10.21")
	base := dns.NewMockProvider([]dns.Zone{{
		Name: "prod.corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300, Serial: 45,
		Records: []dns.RecordSet{{Name: "api", Type: models.RecordTypeA, TTL: 60, Values: []string{"10.30.10.22"}}},
	}})
	provider := &workflowReadbackProvider{Provider: base}
	provider.readZone = func(ctx context.Context, zoneName string) (dns.Zone, error) {
		zone, err := base.ReadZone(ctx, zoneName)
		if err != nil {
			return dns.Zone{}, err
		}
		for index := range zone.Records {
			if dns.RecordSetKey(zone.Records[index].Name, zone.Records[index].Type) == dns.RecordSetKey("api", models.RecordTypeA) {
				zone.Records[index].Values = append(zone.Records[index].Values, "192.0.2.200")
			}
		}
		return zone, nil
	}
	srv := newTestServerWithConfig(st, provider, true, false)
	body := fmt.Sprintf(`{"operation":"upsert_record_set","recordId":%q,"reason":"Exact direct apply read-back"}`, record.ID)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/dns/apply", strings.NewReader(body))
	req.Header.Set("Idempotency-Key", "rrset-readback-mismatch-0001")
	authorize(req, token)
	rec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), `"code":"DNS_APPLY_OUTCOME_UNKNOWN"`) {
		t.Fatalf("expected ambiguous direct apply, got status=%d body=%s", rec.Code, rec.Body.String())
	}
	if provider.calls != 1 {
		t.Fatalf("direct apply provider read-back calls = %d, want exactly 1", provider.calls)
	}
	if strings.Contains(rec.Body.String(), "10.30.10.21") || strings.Contains(rec.Body.String(), "10.30.10.22") || strings.Contains(rec.Body.String(), "192.0.2.200") {
		t.Fatalf("ambiguous direct apply response leaked expected or observed record content: %s", rec.Body.String())
	}
	auditJSON, err := json.Marshal(st.AuditEvents())
	if err != nil {
		t.Fatalf("marshal direct apply audit: %v", err)
	}
	if strings.Contains(string(auditJSON), "192.0.2.200") {
		t.Fatalf("ambiguous direct apply audit leaked observed record content: %s", auditJSON)
	}
	for _, event := range st.AuditEvents() {
		if event.Action == "dns.engine.applied" {
			t.Fatalf("ambiguous direct apply emitted success audit: %#v", event)
		}
	}
	assertProviderRRSetValues(t, base, "prod.corp.internal.", "api", models.RecordTypeA, []string{"10.30.10.21", "10.30.10.22"})

	retry := httptest.NewRequest(http.MethodPost, "/api/v1/dns/apply", strings.NewReader(body))
	retry.Header.Set("Idempotency-Key", "rrset-readback-mismatch-0002")
	authorize(retry, token)
	retryRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(retryRec, retry)
	if retryRec.Code != http.StatusConflict || !strings.Contains(retryRec.Body.String(), `"code":"ZONE_PROVIDER_MUTATION_UNRESOLVED"`) {
		t.Fatalf("ambiguous retry was not fenced: status=%d body=%s", retryRec.Code, retryRec.Body.String())
	}
	if provider.calls != 1 {
		t.Fatalf("ambiguous retry reached provider read-back: calls=%d, want 1", provider.calls)
	}
}

func TestProviderDispatchReservationBlocksConcurrentFirstChangeSetOptIn(t *testing.T) {
	st := store.NewSeedStore()
	token := addAuthenticatedUser(t, st, "provider-fence-admin", []string{rbac.RolePlatformAdmin})
	record := findSeedRecord(t, st, "z2", "api", models.RecordTypeA, "10.30.10.21")
	base := seededProdProvider()
	provider := &blockingRecordMutationProvider{
		Provider: base,
		started:  make(chan struct{}),
		release:  make(chan struct{}),
	}
	srv := newTestServerWithConfig(st, provider, true, false)
	baseline, err := st.GetZoneDesiredState(context.Background(), "z2")
	if err != nil {
		t.Fatalf("GetZoneDesiredState: %v", err)
	}
	body := fmt.Sprintf(`{"operation":"upsert_record_set","recordId":%q,"reason":"provider fence race"}`, record.ID)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/dns/apply", strings.NewReader(body))
	req.Header.Set("Idempotency-Key", "provider-fence-race-0001")
	authorize(req, token)
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.Handler().ServeHTTP(rec, req)
	}()

	select {
	case <-provider.started:
	case <-time.After(5 * time.Second):
		t.Fatal("provider mutation did not reach the blocking dispatch")
	}
	_, err = st.ApplyZoneChangeSet(context.Background(), "z2", store.ZoneChangeSetApply{
		SchemaVersion: models.ZoneChangeSetSchemaVersion, CanonicalizerVersion: dns.CanonicalizerVersion,
		ExpectedZoneGeneration: baseline.ZoneGeneration, ExpectedDesiredZoneHash: baseline.DesiredZoneHash,
		Operations: []models.ZoneChangeSetOperation{{
			Action: models.ZoneChangeSetReplace, Name: "provider-fence", Type: models.RecordTypeA,
			TTL: 300, Values: []string{"10.20.30.40"},
		}},
		IdempotencyKey: "provider-fence-change-set", RequestHash: strings.Repeat("e", 64),
	}, audit.Event{EventType: "test", Action: "zone.change_set.apply", ObjectType: "zone", Result: "success"})
	if !errors.Is(err, store.ErrZoneProviderMutationUnresolved) {
		close(provider.release)
		<-done
		t.Fatalf("concurrent change-set error=%v, want ErrZoneProviderMutationUnresolved", err)
	}
	close(provider.release)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("provider mutation did not finish after release")
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("fenced provider mutation status=%d body=%s", rec.Code, rec.Body.String())
	}
	if provider.realCalls != 1 {
		t.Fatalf("real provider calls=%d, want 1", provider.realCalls)
	}
}

type blockingRecordMutationProvider struct {
	dns.Provider
	started   chan struct{}
	release   chan struct{}
	realCalls int
}

func (p *blockingRecordMutationProvider) UpsertRecordSet(ctx context.Context, zoneName string, recordSet dns.RecordSet, opts dns.ApplyOptions) (dns.ApplyResult, error) {
	if opts.DryRun {
		return p.Provider.UpsertRecordSet(ctx, zoneName, recordSet, opts)
	}
	p.realCalls++
	close(p.started)
	select {
	case <-ctx.Done():
		return dns.ApplyResult{}, ctx.Err()
	case <-p.release:
		return p.Provider.UpsertRecordSet(ctx, zoneName, recordSet, opts)
	}
}

func TestDirectRecordPlanDoesNotReadBackOrMutateProvider(t *testing.T) {
	st := store.NewSeedStore()
	token := addAuthenticatedUser(t, st, "rrset-plan-admin", []string{rbac.RolePlatformAdmin})
	record := findSeedRecord(t, st, "z2", "api", models.RecordTypeA, "10.30.10.21")
	base := seededProdProvider()
	provider := &workflowReadbackProvider{Provider: base}
	srv := newTestServerWithConfig(st, provider, true, false)
	body := fmt.Sprintf(`{"operation":"upsert_record_set","recordId":%q,"reason":"Exact direct apply plan"}`, record.ID)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/dns/plan", strings.NewReader(body))
	authorize(req, token)
	rec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("unexpected direct plan status: %d body=%s", rec.Code, rec.Body.String())
	}
	if provider.calls != 0 {
		t.Fatalf("dry-run direct plan performed %d provider read-backs", provider.calls)
	}
	assertProviderRRSetValues(t, base, "prod.corp.internal.", "api", models.RecordTypeA, []string{"10.30.10.21", "10.30.10.22"})
}

func TestWorkflowRecordAddPreservesCompleteRRSetSiblings(t *testing.T) {
	st := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, st, "rrset-requester", []string{rbac.RoleDNSAdmin})
	approverToken := addAuthenticatedUser(t, st, "rrset-approver", []string{rbac.RoleDNSAdmin})
	provider := seededProdProvider()
	srv := newTestServerWithConfig(st, provider, false, true)

	cr := createWorkflowRecordRequest(t, srv, requesterToken, "z2", "api", "10.30.10.23")
	submitWorkflowRequest(t, srv, requesterToken, cr.ID)
	approveWorkflowRequest(t, srv, approverToken, cr.ID)
	executed := executeWorkflowRequest(t, srv, approverToken, cr.ID, "rrset-workflow-add-0001")
	if executed.Status != models.ChangeRequestStatusSucceeded {
		t.Fatalf("expected successful workflow execution, got %#v", executed)
	}

	assertProviderRRSetValues(t, provider, "prod.corp.internal.", "api", models.RecordTypeA, []string{"10.30.10.21", "10.30.10.22", "10.30.10.23"})
}

func TestMultiItemWorkflowProjectsEarlierRRSetSiblingMutations(t *testing.T) {
	st := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, st, "rrset-multi-requester", []string{rbac.RoleDNSAdmin})
	approverToken := addAuthenticatedUser(t, st, "rrset-multi-approver", []string{rbac.RoleDNSAdmin})
	provider := seededProdProvider()
	srv := newTestServerWithConfig(st, provider, false, true)
	body := `{
		"title":"Add two API addresses",
		"reason":"RRset sibling regression",
		"zoneId":"z2",
		"items":[
			{"operation":"upsert_record","zoneId":"z2","record":{"name":"api","type":"A","ttl":60,"value":"10.30.10.23","owner":"qa"}},
			{"operation":"upsert_record","zoneId":"z2","record":{"name":"api","type":"A","ttl":60,"value":"10.30.10.24","owner":"qa"}}
		]
	}`

	cr := createWorkflowRequestFromBody(t, srv, requesterToken, body, "rrset-multi-add")
	submitWorkflowRequest(t, srv, requesterToken, cr.ID)
	approveWorkflowRequest(t, srv, approverToken, cr.ID)
	executed := executeWorkflowRequest(t, srv, approverToken, cr.ID, "rrset-workflow-multi-add-0001")
	if executed.Status != models.ChangeRequestStatusSucceeded {
		t.Fatalf("expected successful workflow execution, got %#v", executed)
	}

	assertProviderRRSetValues(t, provider, "prod.corp.internal.", "api", models.RecordTypeA, []string{"10.30.10.21", "10.30.10.22", "10.30.10.23", "10.30.10.24"})
}

func TestWorkflowRecordDeletePreservesRemainingRRSetSiblings(t *testing.T) {
	st := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, st, "rrset-delete-requester", []string{rbac.RoleDNSAdmin})
	approverToken := addAuthenticatedUser(t, st, "rrset-delete-approver", []string{rbac.RoleDNSAdmin})
	record := findSeedRecord(t, st, "z2", "api", models.RecordTypeA, "10.30.10.21")
	provider := seededProdProvider()
	srv := newTestServerWithConfig(st, provider, false, true)
	body := fmt.Sprintf(`{
		"title":"Remove one API address",
		"reason":"RRset sibling regression",
		"zoneId":"z2",
		"items":[{"operation":"delete_record","zoneId":"z2","recordId":%q}]
	}`, record.ID)

	cr := createWorkflowRequestFromBody(t, srv, requesterToken, body, "rrset-delete")
	submitWorkflowRequest(t, srv, requesterToken, cr.ID)
	approveWorkflowRequest(t, srv, approverToken, cr.ID)
	executed := executeWorkflowRequest(t, srv, approverToken, cr.ID, "rrset-workflow-delete-0001")
	if executed.Status != models.ChangeRequestStatusSucceeded {
		t.Fatalf("expected successful workflow execution, got %#v", executed)
	}

	assertProviderRRSetValues(t, provider, "prod.corp.internal.", "api", models.RecordTypeA, []string{"10.30.10.22"})
}

func TestWorkflowRecordDeleteVerifiesExactRRSetAbsence(t *testing.T) {
	st := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, st, "rrset-absence-requester", []string{rbac.RoleDNSAdmin})
	approverToken := addAuthenticatedUser(t, st, "rrset-absence-approver", []string{rbac.RoleDNSAdmin})
	record := findSeedRecord(t, st, "z1", "repo", models.RecordTypeA, "10.20.4.11")
	provider := dns.NewMockProvider([]dns.Zone{{
		Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300, Serial: 44,
		Records: []dns.RecordSet{{Name: "repo", Type: models.RecordTypeA, TTL: 300, Values: []string{"10.20.4.11"}}},
	}})
	srv := newTestServerWithConfig(st, provider, false, true)
	body := fmt.Sprintf(`{
		"title":"Remove final repository address",
		"reason":"Exact RRset absence regression",
		"zoneId":"z1",
		"items":[{"operation":"delete_record","zoneId":"z1","recordId":%q}]
	}`, record.ID)

	cr := createWorkflowRequestFromBody(t, srv, requesterToken, body, "rrset-exact-absence")
	submitWorkflowRequest(t, srv, requesterToken, cr.ID)
	approveWorkflowRequest(t, srv, approverToken, cr.ID)
	executed := executeWorkflowRequest(t, srv, approverToken, cr.ID, "rrset-workflow-exact-absence-0001")
	if executed.Status != models.ChangeRequestStatusSucceeded || executed.ExecutionResult == nil || len(executed.ExecutionResult.ItemResults) != 1 {
		t.Fatalf("expected one successful delete execution, got %#v", executed)
	}
	readback := executed.ExecutionResult.ItemResults[0].Readback
	if readback == nil || readback.Status != "verified" || readback.Scope != "rrset" || readback.ObservedSerial != 44 || readback.ExpectedHash == "" || readback.ExpectedHash != readback.ObservedHash {
		t.Fatalf("final-value deletion lacks exact absence evidence: %#v", readback)
	}
	zone, err := provider.ReadZone(context.Background(), "corp.internal.")
	if err != nil {
		t.Fatalf("ReadZone returned error: %v", err)
	}
	for _, recordSet := range zone.Records {
		if dns.RecordSetKey(recordSet.Name, recordSet.Type) == dns.RecordSetKey("repo", models.RecordTypeA) {
			t.Fatalf("provider still contains deleted RRset: %#v", recordSet)
		}
	}
}

func findSeedRecord(t *testing.T, st *store.SeedStore, zoneID string, name string, recordType models.RecordType, value string) models.DNSRecord {
	t.Helper()
	records, err := st.ListRecords(context.Background(), zoneID)
	if err != nil {
		t.Fatalf("ListRecords returned error: %v", err)
	}
	for _, record := range records {
		if record.Name == name && record.Type == recordType && record.Value == value {
			return record
		}
	}
	t.Fatalf("seed record not found: zone=%s name=%s type=%s", zoneID, name, recordType)
	return models.DNSRecord{}
}

func seededProdProvider() *dns.MockProvider {
	return dns.NewMockProvider([]dns.Zone{{
		Name:       "prod.corp.internal",
		Kind:       models.ZoneTypePrimary,
		DefaultTTL: 300,
		Records: []dns.RecordSet{{
			Name:   "api",
			Type:   models.RecordTypeA,
			TTL:    60,
			Values: []string{"10.30.10.21", "10.30.10.22"},
		}},
	}})
}

func assertProviderRRSetValues(t *testing.T, provider *dns.MockProvider, zoneName string, name string, recordType models.RecordType, want []string) {
	t.Helper()
	zones, err := provider.ListZones(context.Background())
	if err != nil {
		t.Fatalf("ListZones returned error: %v", err)
	}
	for _, zone := range zones {
		if zone.Name != zoneName {
			continue
		}
		for _, recordSet := range zone.Records {
			if dns.RecordSetKey(recordSet.Name, recordSet.Type) != dns.RecordSetKey(name, recordType) {
				continue
			}
			if !reflect.DeepEqual(recordSet.Values, want) {
				t.Fatalf("provider RRset values differ: got %#v want %#v", recordSet.Values, want)
			}
			return
		}
	}
	t.Fatalf("provider does not contain RRset: zone=%s name=%s type=%s", zoneName, name, recordType)
}

func assertVerifiedRRSetReadback(t *testing.T, readback *models.ProviderReadbackEvidence, zoneName string, name string, recordType models.RecordType) {
	t.Helper()
	if readback == nil || readback.Status != "verified" || readback.Scope != "rrset" ||
		dns.CanonicalZoneName(readback.ZoneName) != dns.CanonicalZoneName(zoneName) ||
		dns.RecordSetKey(readback.RecordName, readback.RecordType) != dns.RecordSetKey(name, recordType) ||
		readback.ExpectedHash == "" || readback.ExpectedHash != readback.ObservedHash || readback.ObservedAt == "" {
		t.Fatalf("RRset mutation lacks exact provider read-back evidence: %#v", readback)
	}
}
