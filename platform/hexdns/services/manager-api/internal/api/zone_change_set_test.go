package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/auth"
	"hexdns.local/manager-api/internal/dns"
	"hexdns.local/manager-api/internal/models"
	"hexdns.local/manager-api/internal/rbac"
	"hexdns.local/manager-api/internal/store"
)

func TestZoneDesiredStateBaselineGroupsCompleteRRsetsDeterministically(t *testing.T) {
	srv, token, _ := newZoneChangeSetTestServer(t, false)

	first := getZoneDesiredState(t, srv, token, "z2")
	second := getZoneDesiredState(t, srv, token, "z2")
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("baseline desired state is not deterministic:\nfirst=%#v\nsecond=%#v", first, second)
	}
	if first.ZoneGeneration != 0 || first.Managed {
		t.Fatalf("baseline state generation/managed=%d/%v, want 0/false", first.ZoneGeneration, first.Managed)
	}
	if first.SchemaVersion != models.ZoneChangeSetSchemaVersion || first.CanonicalizerVersion != dns.CanonicalizerVersion {
		t.Fatalf("unexpected versions: %#v", first)
	}
	if len(first.DesiredZoneHash) != 64 {
		t.Fatalf("desired zone hash=%q, want lowercase SHA-256", first.DesiredZoneHash)
	}
	recordSet := desiredRecordSet(t, first, "api", models.RecordTypeA)
	if recordSet.TTL != 60 || !reflect.DeepEqual(recordSet.Values, []string{"10.30.10.21", "10.30.10.22"}) {
		t.Fatalf("api A baseline lost siblings: %#v", recordSet)
	}
	if len(recordSet.RecordSetHash) != 64 {
		t.Fatalf("record-set hash=%q, want lowercase SHA-256", recordSet.RecordSetHash)
	}
}

func TestZoneChangeSetsAreMutationDisabledByDefault(t *testing.T) {
	srv, token, st := newZoneChangeSetTestServer(t, false)
	baseline := getZoneDesiredState(t, srv, token, "z2")
	beforeAudit := auditCount(t, st)

	rec := applyZoneChangeSetRequest(t, srv, token, "z2", "zone-change-disabled-1", baseline, []models.ZoneChangeSetOperation{{
		Action: models.ZoneChangeSetReplace,
		Name:   "api",
		Type:   models.RecordTypeA,
		TTL:    300,
		Values: []string{"10.20.30.40"},
	}})
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "ZONE_CHANGE_SETS_DISABLED") {
		t.Fatalf("disabled change set status/body=%d/%s", rec.Code, rec.Body.String())
	}
	after := getZoneDesiredState(t, srv, token, "z2")
	if !reflect.DeepEqual(after, baseline) || auditCount(t, st) != beforeAudit {
		t.Fatalf("disabled mutation changed state or audit: before=%#v after=%#v", baseline, after)
	}
}

func TestZoneChangeSetAuthorizationPrecedesDecodeAndMutation(t *testing.T) {
	st := store.NewSeedStore()
	admin := addAuthenticatedUser(t, st, "zone-change-auth-admin", []string{rbac.RolePlatformAdmin})
	reader := addAuthenticatedUser(t, st, "zone-change-auth-reader", []string{rbac.RoleAuditor})
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{EnableZoneChangeSets: true})
	baseline := getZoneDesiredState(t, srv, reader, "z2")
	beforeAudit := auditCount(t, st)

	for _, testCase := range []struct {
		name       string
		token      string
		wantStatus int
		wantCode   string
	}{
		{name: "unauthenticated", wantStatus: http.StatusUnauthorized, wantCode: "UNAUTHENTICATED"},
		{name: "read only", token: reader, wantStatus: http.StatusForbidden, wantCode: "FORBIDDEN"},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/api/v1/zones/z2/change-sets", bytes.NewBufferString(`{"schemaVersion":`))
			req.Header.Set("Idempotency-Key", "zone-change-auth-"+strings.ReplaceAll(testCase.name, " ", "-"))
			if testCase.token != "" {
				authorize(req, testCase.token)
			}
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != testCase.wantStatus || !strings.Contains(rec.Body.String(), testCase.wantCode) {
				t.Fatalf("status/body=%d/%s, want %d/%s", rec.Code, rec.Body.String(), testCase.wantStatus, testCase.wantCode)
			}
		})
	}

	if got := getZoneDesiredState(t, srv, admin, "z2"); !reflect.DeepEqual(got, baseline) {
		t.Fatalf("authorization negatives mutated desired state: got=%#v want=%#v", got, baseline)
	}
	if auditCount(t, st) < beforeAudit+2 {
		t.Fatal("authorization denials did not retain denied audit evidence")
	}
}

func TestZoneChangeSetRejectsMachinePrincipalBeforeDesiredStateMutation(t *testing.T) {
	srv, humanToken, st := newZoneChangeSetTestServer(t, true)
	baseline := getZoneDesiredState(t, srv, humanToken, "z2")
	_ = addAuthenticatedUser(t, st, "zone-change-machine-owner", []string{rbac.RolePlatformAdmin})
	owner, err := st.GetUserByUsername(context.Background(), "zone-change-machine-owner")
	if err != nil {
		t.Fatalf("GetUserByUsername: %v", err)
	}
	rawToken, tokenHash, tokenPrefix, err := auth.NewAPIToken()
	if err != nil {
		t.Fatalf("NewAPIToken: %v", err)
	}
	machine, err := st.CreateAPIToken(context.Background(), store.APITokenCreate{
		TokenHash:   tokenHash,
		TokenPrefix: tokenPrefix,
		DisplayName: "machine zone change administrator",
		OwnerUserID: owner.ID,
		Scopes:      []string{string(rbac.PermissionRecordsWrite)},
	}, audit.Event{EventType: "test", Action: "test.api_token", ObjectType: "api_token", Result: "success"})
	if err != nil {
		t.Fatalf("CreateAPIToken: %v", err)
	}
	auditsBefore := len(st.AuditEvents())

	rec := applyZoneChangeSetRequest(t, srv, rawToken, "z2", "zone-change-machine-denial", baseline, []models.ZoneChangeSetOperation{{
		Action: models.ZoneChangeSetReplace,
		Name:   "api",
		Type:   models.RecordTypeA,
		TTL:    300,
		Values: []string{"10.20.30.99"},
	}})

	if rec.Code != http.StatusForbidden || responseErrorCode(t, rec) != "FORBIDDEN" {
		t.Fatalf("machine zone change status/code=%d/%s body=%s, want generic forbidden", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	for _, forbidden := range []string{rawToken, tokenHash, "machine zone change", "10.20.30.99"} {
		if strings.Contains(rec.Body.String(), forbidden) {
			t.Fatalf("machine zone change denial exposed forbidden marker %q: %s", forbidden, rec.Body.String())
		}
	}
	if got := getZoneDesiredState(t, srv, humanToken, "z2"); !reflect.DeepEqual(got, baseline) {
		t.Fatalf("machine zone change mutated desired state: got=%#v want=%#v", got, baseline)
	}
	newEvents := st.AuditEvents()[auditsBefore:]
	if len(newEvents) != 1 || newEvents[0].Action != "authz.human_principal_required" ||
		newEvents[0].Result != "denied" || newEvents[0].ActorType != auth.ActorTypeAPIToken ||
		newEvents[0].ActorID != machine.ID {
		t.Fatalf("denial audit = %#v, want one machine-principal denial", newEvents)
	}
}

func TestZoneChangeSetReplacesCompleteRRsetAndFencesLegacyCRUD(t *testing.T) {
	srv, token, st := newZoneChangeSetTestServer(t, true)
	baseline := getZoneDesiredState(t, srv, token, "z2")

	rec := applyZoneChangeSetRequest(t, srv, token, "z2", "zone-change-replace-1", baseline, []models.ZoneChangeSetOperation{{
		Action: models.ZoneChangeSetReplace,
		Name:   "api",
		Type:   models.RecordTypeA,
		TTL:    300,
		Values: []string{"10.20.30.40", "10.20.30.41"},
	}})
	if rec.Code != http.StatusCreated {
		t.Fatalf("change-set status=%d body=%s", rec.Code, rec.Body.String())
	}
	result := decodeZoneChangeSetResult(t, rec)
	if result.ChangeSetID == "" || result.NoOp || result.Replayed || result.ZoneGeneration != 1 || !result.Managed {
		t.Fatalf("unexpected change-set result: %#v", result)
	}
	if result.DesiredZoneHash == baseline.DesiredZoneHash {
		t.Fatal("content change retained the baseline desired-zone hash")
	}
	recordSet := desiredRecordSet(t, result.ZoneDesiredState, "api", models.RecordTypeA)
	if recordSet.TTL != 300 || !reflect.DeepEqual(recordSet.Values, []string{"10.20.30.40", "10.20.30.41"}) {
		t.Fatalf("complete replacement mismatch: %#v", recordSet)
	}
	records, err := st.ListRecords(context.Background(), "z2")
	if err != nil {
		t.Fatalf("ListRecords returned error: %v", err)
	}
	var apiValues []string
	for _, record := range records {
		if record.Name == "api" && record.Type == models.RecordTypeA {
			apiValues = append(apiValues, record.Value)
			if record.TTL != 300 {
				t.Fatalf("stored api TTL=%d, want 300", record.TTL)
			}
		}
	}
	if !reflect.DeepEqual(apiValues, []string{"10.20.30.40", "10.20.30.41"}) {
		t.Fatalf("stored api values=%v, want exact replacement", apiValues)
	}

	legacy := httptest.NewRequest(http.MethodPost, "/api/v1/zones/z2/records", bytes.NewBufferString(`{"name":"api","type":"A","ttl":300,"value":"10.20.30.42"}`))
	legacy.Header.Set("Idempotency-Key", "legacy-after-change-set")
	authorize(legacy, token)
	legacyRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(legacyRec, legacy)
	if legacyRec.Code != http.StatusConflict || !strings.Contains(legacyRec.Body.String(), "ZONE_CHANGE_SET_REQUIRED") {
		t.Fatalf("legacy mutation status/body=%d/%s", legacyRec.Code, legacyRec.Body.String())
	}

	srv.allowDirectDNSApply = true
	direct := httptest.NewRequest(http.MethodPost, "/api/v1/dns/apply", bytes.NewBufferString(`{"operation":"update_zone","zoneId":"z2","reason":"must be fenced"}`))
	direct.Header.Set("Idempotency-Key", "direct-after-change-set")
	authorize(direct, token)
	directRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(directRec, direct)
	if directRec.Code != http.StatusConflict || !strings.Contains(directRec.Body.String(), "ZONE_CHANGE_SET_REQUIRED") {
		t.Fatalf("direct provider mutation status/body=%d/%s", directRec.Code, directRec.Body.String())
	}
}

func TestZoneChangeSetRejectsStalePairWithoutMutationOrValueExposure(t *testing.T) {
	srv, token, st := newZoneChangeSetTestServer(t, true)
	baseline := getZoneDesiredState(t, srv, token, "z2")
	first := applyZoneChangeSetRequest(t, srv, token, "z2", "zone-change-stale-base", baseline, []models.ZoneChangeSetOperation{{
		Action: models.ZoneChangeSetReplace, Name: "api", Type: models.RecordTypeA, TTL: 300, Values: []string{"10.20.30.40"},
	}})
	if first.Code != http.StatusCreated {
		t.Fatalf("initial change-set status=%d body=%s", first.Code, first.Body.String())
	}
	current := decodeZoneChangeSetResult(t, first).ZoneDesiredState
	beforeAudit := auditCount(t, st)
	const sensitiveValue = "stale-request-value-must-not-be-returned-7f142f7c"

	stale := applyZoneChangeSetRequest(t, srv, token, "z2", "zone-change-stale-try", baseline, []models.ZoneChangeSetOperation{{
		Action: models.ZoneChangeSetReplace, Name: "proof", Type: models.RecordTypeTXT, TTL: 300, Values: []string{sensitiveValue},
	}})
	if stale.Code != http.StatusConflict || !strings.Contains(stale.Body.String(), "ZONE_DESIRED_STATE_STALE") {
		t.Fatalf("stale status/body=%d/%s", stale.Code, stale.Body.String())
	}
	if strings.Contains(stale.Body.String(), sensitiveValue) {
		t.Fatalf("stale response exposed request value: %s", stale.Body.String())
	}
	var envelope struct {
		Data models.ZoneDesiredState `json:"data"`
	}
	if err := json.Unmarshal(stale.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode stale response: %v", err)
	}
	if envelope.Data.ZoneGeneration != current.ZoneGeneration || envelope.Data.DesiredZoneHash != current.DesiredZoneHash {
		t.Fatalf("stale response did not return current concurrency pair: %#v", envelope.Data)
	}
	if got := getZoneDesiredState(t, srv, token, "z2"); !reflect.DeepEqual(got, current) {
		t.Fatalf("stale request mutated desired state: got=%#v want=%#v", got, current)
	}
	if auditCount(t, st) != beforeAudit {
		t.Fatal("stale request appended a success audit")
	}
}

func TestZoneChangeSetNoOpAndIdempotentReplayDoNotAllocateGeneration(t *testing.T) {
	srv, token, st := newZoneChangeSetTestServer(t, true)
	baseline := getZoneDesiredState(t, srv, token, "z2")
	currentRec := applyZoneChangeSetRequest(t, srv, token, "z2", "zone-change-noop-base", baseline, []models.ZoneChangeSetOperation{{
		Action: models.ZoneChangeSetReplace, Name: "api", Type: models.RecordTypeA, TTL: 300, Values: []string{"10.20.30.40", "10.20.30.41"},
	}})
	if currentRec.Code != http.StatusCreated {
		t.Fatalf("initial status=%d body=%s", currentRec.Code, currentRec.Body.String())
	}
	current := decodeZoneChangeSetResult(t, currentRec).ZoneDesiredState
	operations := []models.ZoneChangeSetOperation{{
		Action: models.ZoneChangeSetReplace, Name: "api", Type: models.RecordTypeA, TTL: 300, Values: []string{"10.20.30.41", "10.20.30.40"},
	}}

	noOpRec := applyZoneChangeSetRequest(t, srv, token, "z2", "zone-change-noop-exact", current, operations)
	if noOpRec.Code != http.StatusOK {
		t.Fatalf("no-op status=%d body=%s", noOpRec.Code, noOpRec.Body.String())
	}
	noOp := decodeZoneChangeSetResult(t, noOpRec)
	if !noOp.NoOp || noOp.Replayed || noOp.ZoneGeneration != current.ZoneGeneration || noOp.DesiredZoneHash != current.DesiredZoneHash {
		t.Fatalf("unexpected no-op result: %#v", noOp)
	}
	afterNoOpAudit := auditCount(t, st)

	replayRec := applyZoneChangeSetRequest(t, srv, token, "z2", "zone-change-noop-exact", current, operations)
	if replayRec.Code != http.StatusOK {
		t.Fatalf("replay status=%d body=%s", replayRec.Code, replayRec.Body.String())
	}
	replay := decodeZoneChangeSetResult(t, replayRec)
	if !replay.NoOp || !replay.Replayed || replay.ChangeSetID != noOp.ChangeSetID || replay.ZoneGeneration != current.ZoneGeneration {
		t.Fatalf("unexpected retained replay: %#v", replay)
	}
	if auditCount(t, st) != afterNoOpAudit {
		t.Fatal("exact idempotent replay appended another audit")
	}

	changedReuse := applyZoneChangeSetRequest(t, srv, token, "z2", "zone-change-noop-exact", current, []models.ZoneChangeSetOperation{{
		Action: models.ZoneChangeSetDelete, Name: "api", Type: models.RecordTypeA,
	}})
	if changedReuse.Code != http.StatusConflict || !strings.Contains(changedReuse.Body.String(), "ZONE_CHANGE_SET_IDEMPOTENCY_CONFLICT") {
		t.Fatalf("changed idempotency reuse status/body=%d/%s", changedReuse.Code, changedReuse.Body.String())
	}
	if got := getZoneDesiredState(t, srv, token, "z2"); got.ZoneGeneration != current.ZoneGeneration || got.DesiredZoneHash != current.DesiredZoneHash {
		t.Fatalf("no-op/replay allocated state: %#v", got)
	}
}

func TestZoneChangeSetRejectsInvalidResultBeforeMutation(t *testing.T) {
	srv, token, st := newZoneChangeSetTestServer(t, true)
	baseline := getZoneDesiredState(t, srv, token, "z2")
	beforeAudit := auditCount(t, st)

	rec := applyZoneChangeSetRequest(t, srv, token, "z2", "zone-change-cname-conflict", baseline, []models.ZoneChangeSetOperation{{
		Action: models.ZoneChangeSetReplace, Name: "api", Type: models.RecordTypeCNAME, TTL: 300, Values: []string{"target.prod.corp.internal."},
	}})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "ZONE_CHANGE_SET_INVALID") {
		t.Fatalf("invalid result status/body=%d/%s", rec.Code, rec.Body.String())
	}
	if got := getZoneDesiredState(t, srv, token, "z2"); !reflect.DeepEqual(got, baseline) {
		t.Fatalf("invalid result mutated desired state: %#v", got)
	}
	if auditCount(t, st) != beforeAudit {
		t.Fatal("invalid result appended audit evidence")
	}
}

func TestZoneChangeSetRejectsUnsupportedQueryBeforeZoneReadOrMutation(t *testing.T) {
	for _, variant := range []struct {
		name               string
		includeIdempotency bool
	}{
		{name: "with idempotency key", includeIdempotency: true},
		{name: "without idempotency key", includeIdempotency: false},
	} {
		t.Run("valid mutation body "+variant.name, func(t *testing.T) {
			srv, token, st := newZoneChangeSetTestServer(t, true)
			baseline := getZoneDesiredState(t, srv, token, "z2")
			beforeAudit := auditCount(t, st)
			payload := models.ZoneChangeSetRequest{
				SchemaVersion:           models.ZoneChangeSetSchemaVersion,
				CanonicalizerVersion:    dns.CanonicalizerVersion,
				ExpectedZoneGeneration:  &baseline.ZoneGeneration,
				ExpectedDesiredZoneHash: baseline.DesiredZoneHash,
				Operations: []models.ZoneChangeSetOperation{{
					Action: models.ZoneChangeSetReplace,
					Name:   "api",
					Type:   models.RecordTypeA,
					TTL:    300,
					Values: []string{"10.20.30.50"},
				}},
			}
			body, err := json.Marshal(payload)
			if err != nil {
				t.Fatalf("marshal change set: %v", err)
			}
			req := httptest.NewRequest(http.MethodPost, "/api/v1/zones/z2/change-sets?operation=query-change-set-secret", bytes.NewReader(body))
			if variant.includeIdempotency {
				req.Header.Set("Idempotency-Key", "zone-change-query-valid-body-"+strings.ReplaceAll(variant.name, " ", "-"))
			}
			authorize(req, token)
			rec := httptest.NewRecorder()

			srv.Handler().ServeHTTP(rec, req)

			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_QUERY_PARAMETER" {
				t.Fatalf("query-bearing change-set %s status/code=%d/%s body=%s, want query rejection", variant.name, rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
			for _, forbidden := range []string{"IDEMPOTENCY_KEY_REQUIRED", "query-change-set-secret", "10.20.30.50"} {
				if strings.Contains(rec.Body.String(), forbidden) {
					t.Fatalf("query-bearing change-set %s reflected forbidden marker %q: %s", variant.name, forbidden, rec.Body.String())
				}
			}
			if got := getZoneDesiredState(t, srv, token, "z2"); !reflect.DeepEqual(got, baseline) {
				t.Fatalf("query-bearing change-set %s mutated desired state: got=%#v want=%#v", variant.name, got, baseline)
			}
			if auditCount(t, st) != beforeAudit {
				t.Fatalf("query-bearing change-set %s appended audit evidence: before=%d after=%d", variant.name, beforeAudit, auditCount(t, st))
			}
		})

		t.Run("missing zone path "+variant.name, func(t *testing.T) {
			srv, token, st := newZoneChangeSetTestServer(t, true)
			beforeAudit := auditCount(t, st)
			req := httptest.NewRequest(http.MethodPost, "/api/v1/zones/missing-zone-secret/change-sets?operation=query-change-set-secret", bytes.NewBufferString(`{`))
			if variant.includeIdempotency {
				req.Header.Set("Idempotency-Key", "zone-change-query-missing-zone-"+strings.ReplaceAll(variant.name, " ", "-"))
			}
			authorize(req, token)
			rec := httptest.NewRecorder()

			srv.Handler().ServeHTTP(rec, req)

			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_QUERY_PARAMETER" {
				t.Fatalf("query-bearing missing-zone change-set %s status/code=%d/%s body=%s, want query rejection", variant.name, rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
			for _, forbidden := range []string{"IDEMPOTENCY_KEY_REQUIRED", "query-change-set-secret", "missing-zone-secret"} {
				if strings.Contains(rec.Body.String(), forbidden) {
					t.Fatalf("query-bearing missing-zone change-set %s reflected forbidden marker %q: %s", variant.name, forbidden, rec.Body.String())
				}
			}
			if auditCount(t, st) != beforeAudit {
				t.Fatalf("query-bearing missing-zone change-set %s appended audit evidence: before=%d after=%d", variant.name, beforeAudit, auditCount(t, st))
			}
		})
	}
}

func newZoneChangeSetTestServer(t *testing.T, enabled bool) (*Server, string, *store.SeedStore) {
	t.Helper()
	st := store.NewSeedStore()
	token := addAuthenticatedUser(t, st, "zone-admin", []string{rbac.RolePlatformAdmin})
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{EnableZoneChangeSets: enabled})
	return srv, token, st
}

func getZoneDesiredState(t *testing.T, srv *Server, token string, zoneID string) models.ZoneDesiredState {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/zones/"+zoneID+"/desired-state", nil)
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("desired-state status=%d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data models.ZoneDesiredState `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode desired state: %v", err)
	}
	return envelope.Data
}

func applyZoneChangeSetRequest(t *testing.T, srv *Server, token string, zoneID string, idempotencyKey string, expected models.ZoneDesiredState, operations []models.ZoneChangeSetOperation) *httptest.ResponseRecorder {
	t.Helper()
	payload := models.ZoneChangeSetRequest{
		SchemaVersion:           models.ZoneChangeSetSchemaVersion,
		CanonicalizerVersion:    dns.CanonicalizerVersion,
		ExpectedZoneGeneration:  &expected.ZoneGeneration,
		ExpectedDesiredZoneHash: expected.DesiredZoneHash,
		Operations:              operations,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal change set: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/zones/"+zoneID+"/change-sets", bytes.NewReader(body))
	req.Header.Set("Idempotency-Key", idempotencyKey)
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func decodeZoneChangeSetResult(t *testing.T, rec *httptest.ResponseRecorder) models.ZoneChangeSetResult {
	t.Helper()
	var envelope struct {
		Data models.ZoneChangeSetResult `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode change-set result: %v", err)
	}
	return envelope.Data
}

func desiredRecordSet(t *testing.T, state models.ZoneDesiredState, name string, recordType models.RecordType) models.ZoneDesiredRecordSet {
	t.Helper()
	for _, recordSet := range state.RecordSets {
		if recordSet.Name == name && recordSet.Type == recordType {
			return recordSet
		}
	}
	t.Fatalf("record set %s|%s not found in %#v", name, recordType, state.RecordSets)
	return models.ZoneDesiredRecordSet{}
}

func auditCount(t *testing.T, st *store.SeedStore) int {
	t.Helper()
	events, err := st.ListAuditEvents(context.Background(), 1000)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("ListAuditEvents returned error: %v", err)
	}
	return len(events)
}
