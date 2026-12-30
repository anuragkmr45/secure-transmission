package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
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

type workflowScheduleFailureStore struct {
	store.Store
	scheduleErr   error
	unscheduleErr error
	listErr       error
	getErr        error
	getErrID      string
}

type workflowScheduleSnapshotRaceStore struct {
	store.Store
	afterList func()
}

type workflowScheduleExecutionStartRaceStore struct {
	store.Store
	beforeStart func()
}

func (s *workflowScheduleExecutionStartRaceStore) RecordExecutionStart(ctx context.Context, id string, condition store.ExecutionStartCondition, result models.ExecutionResult, desiredState []store.DesiredStateMutation, event audit.Event) (models.ChangeRequest, error) {
	if s.beforeStart != nil {
		beforeStart := s.beforeStart
		s.beforeStart = nil
		beforeStart()
	}
	return s.Store.RecordExecutionStart(ctx, id, condition, result, desiredState, event)
}

func (s *workflowScheduleSnapshotRaceStore) ListScheduledChangeRequests(ctx context.Context, dueOnly bool) ([]models.ChangeRequest, error) {
	requests, err := s.Store.ListScheduledChangeRequests(ctx, dueOnly)
	if err == nil && s.afterList != nil {
		afterList := s.afterList
		s.afterList = nil
		afterList()
	}
	return requests, err
}

func (s *workflowScheduleFailureStore) ScheduleChangeRequest(ctx context.Context, id string, scheduledFor time.Time, event audit.Event) (models.ChangeRequest, error) {
	if s.scheduleErr != nil {
		return models.ChangeRequest{}, s.scheduleErr
	}
	return s.Store.ScheduleChangeRequest(ctx, id, scheduledFor, event)
}

func (s *workflowScheduleFailureStore) UnscheduleChangeRequest(ctx context.Context, id string, event audit.Event) (models.ChangeRequest, error) {
	if s.unscheduleErr != nil {
		return models.ChangeRequest{}, s.unscheduleErr
	}
	return s.Store.UnscheduleChangeRequest(ctx, id, event)
}

func (s *workflowScheduleFailureStore) ListScheduledChangeRequests(ctx context.Context, dueOnly bool) ([]models.ChangeRequest, error) {
	if s.listErr != nil {
		return nil, s.listErr
	}
	return s.Store.ListScheduledChangeRequests(ctx, dueOnly)
}

func (s *workflowScheduleFailureStore) GetChangeRequest(ctx context.Context, id string) (models.ChangeRequest, error) {
	if s.getErr != nil && (s.getErrID == "" || s.getErrID == id) {
		return models.ChangeRequest{}, s.getErr
	}
	return s.Store.GetChangeRequest(ctx, id)
}

func TestWorkflowScheduleStrictBodyContract(t *testing.T) {
	seed := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, seed, "schedule-body-requester", []string{rbac.RoleDNSAdmin})
	operatorToken := addAuthenticatedUser(t, seed, "schedule-body-operator", []string{rbac.RoleDNSAdmin})
	srv := newWorkflowScheduleTestServer(seed, nil)

	scheduledFor := time.Now().UTC().Add(2 * time.Hour).Format(time.RFC3339)
	validBody := `{"scheduledFor":"` + scheduledFor + `"}`
	exactLimitBody := validBody + strings.Repeat(" ", int(maxChangeRequestScheduleBodyBytes)-len(validBody))
	overLimitBody := validBody + strings.Repeat(" ", int(maxChangeRequestScheduleBodyBytes)-len(validBody)+1)

	cases := []struct {
		name       string
		body       string
		omitBody   bool
		wantStatus int
		wantCode   string
	}{
		{name: "valid object", body: validBody, wantStatus: http.StatusOK},
		{name: "exact 32 KiB body", body: exactLimitBody, wantStatus: http.StatusOK},
		{name: "omitted body", omitBody: true, wantStatus: http.StatusBadRequest, wantCode: "INVALID_JSON"},
		{name: "empty zero-byte body", body: "", wantStatus: http.StatusBadRequest, wantCode: "INVALID_JSON"},
		{name: "empty object", body: `{}`, wantStatus: http.StatusBadRequest, wantCode: "SCHEDULE_TIME_INVALID"},
		{name: "empty scheduledFor", body: `{"scheduledFor":""}`, wantStatus: http.StatusBadRequest, wantCode: "SCHEDULE_TIME_INVALID"},
		{name: "whitespace scheduledFor", body: `{"scheduledFor":" "}`, wantStatus: http.StatusBadRequest, wantCode: "SCHEDULE_TIME_INVALID"},
		{name: "leading whitespace in scheduledFor", body: `{"scheduledFor":" ` + scheduledFor + `"}`, wantStatus: http.StatusBadRequest, wantCode: "SCHEDULE_TIME_INVALID"},
		{name: "trailing whitespace in scheduledFor", body: `{"scheduledFor":"` + scheduledFor + ` "}`, wantStatus: http.StatusBadRequest, wantCode: "SCHEDULE_TIME_INVALID"},
		{name: "whitespace-only body", body: " \n\t", wantStatus: http.StatusBadRequest, wantCode: "INVALID_JSON"},
		{name: "malformed object", body: `{"scheduledFor":`, wantStatus: http.StatusBadRequest, wantCode: "INVALID_JSON"},
		{name: "trailing object", body: validBody + `{}`, wantStatus: http.StatusBadRequest, wantCode: "INVALID_JSON"},
		{name: "trailing garbage", body: validBody + `garbage`, wantStatus: http.StatusBadRequest, wantCode: "INVALID_JSON"},
		{name: "duplicate scheduledFor", body: `{"scheduledFor":"` + scheduledFor + `","scheduledFor":"` + scheduledFor + `"}`, wantStatus: http.StatusBadRequest, wantCode: "INVALID_JSON"},
		{name: "top-level null", body: `null`, wantStatus: http.StatusBadRequest, wantCode: "INVALID_JSON"},
		{name: "top-level string", body: `"` + scheduledFor + `"`, wantStatus: http.StatusBadRequest, wantCode: "INVALID_JSON"},
		{name: "top-level number", body: `7`, wantStatus: http.StatusBadRequest, wantCode: "INVALID_JSON"},
		{name: "top-level boolean", body: `true`, wantStatus: http.StatusBadRequest, wantCode: "INVALID_JSON"},
		{name: "top-level array", body: `[]`, wantStatus: http.StatusBadRequest, wantCode: "INVALID_JSON"},
		{name: "null scheduledFor", body: `{"scheduledFor":null}`, wantStatus: http.StatusBadRequest, wantCode: "INVALID_JSON"},
		{name: "numeric scheduledFor", body: `{"scheduledFor":7}`, wantStatus: http.StatusBadRequest, wantCode: "INVALID_JSON"},
		{name: "boolean scheduledFor", body: `{"scheduledFor":true}`, wantStatus: http.StatusBadRequest, wantCode: "INVALID_JSON"},
		{name: "array scheduledFor", body: `{"scheduledFor":[]}`, wantStatus: http.StatusBadRequest, wantCode: "INVALID_JSON"},
		{name: "object scheduledFor", body: `{"scheduledFor":{}}`, wantStatus: http.StatusBadRequest, wantCode: "INVALID_JSON"},
		{name: "unknown field", body: `{"scheduledFor":"` + scheduledFor + `","unknown":true}`, wantStatus: http.StatusBadRequest, wantCode: "INVALID_JSON"},
		{name: "legacy scheduleAt field", body: `{"scheduleAt":"` + scheduledFor + `"}`, wantStatus: http.StatusBadRequest, wantCode: "INVALID_JSON"},
		{name: "body above 32 KiB", body: overLimitBody, wantStatus: http.StatusRequestEntityTooLarge, wantCode: "REQUEST_BODY_TOO_LARGE"},
	}

	for index, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			cr := createApprovedWorkflowScheduleRequest(
				t,
				srv,
				requesterToken,
				operatorToken,
				fmt.Sprintf("schedule-body-%02d", index),
			)
			auditsBefore := len(seed.AuditEvents())

			var req *http.Request
			if testCase.omitBody {
				req = httptest.NewRequest(http.MethodPost, "/api/v1/change-requests/"+cr.ID+"/schedule", nil)
			} else {
				req = httptest.NewRequest(http.MethodPost, "/api/v1/change-requests/"+cr.ID+"/schedule", strings.NewReader(testCase.body))
			}
			req.Header.Set("Idempotency-Key", fmt.Sprintf("schedule-body-%02d", index))
			authorize(req, operatorToken)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)

			if rec.Code != testCase.wantStatus {
				t.Fatalf("unexpected status: got %d want %d body=%s", rec.Code, testCase.wantStatus, rec.Body.String())
			}
			persisted, err := seed.GetChangeRequest(context.Background(), cr.ID)
			if err != nil {
				t.Fatalf("GetChangeRequest returned error: %v", err)
			}
			if testCase.wantStatus == http.StatusOK {
				if persisted.Status != models.ChangeRequestStatusScheduled || persisted.ScheduledFor == "" {
					t.Fatalf("valid schedule body did not persist scheduling state: %#v", persisted)
				}
				if got := len(seed.AuditEvents()); got != auditsBefore+1 {
					t.Fatalf("successful schedule audit count: got %d want %d", got, auditsBefore+1)
				}
				return
			}

			assertWorkflowScheduleError(t, rec, testCase.wantStatus, testCase.wantCode)
			if persisted.Status != models.ChangeRequestStatusApproved || persisted.ScheduledFor != "" {
				t.Fatalf("invalid schedule body mutated request: %#v", persisted)
			}
			if got := len(seed.AuditEvents()); got != auditsBefore {
				t.Fatalf("invalid schedule body changed audit count: got %d want %d events=%#v", got, auditsBefore, seed.AuditEvents()[auditsBefore:])
			}
		})
	}
}

func TestWorkflowScheduleBodylessMutationsRejectSuppliedBody(t *testing.T) {
	tests := []struct {
		name     string
		endpoint string
		body     string
	}{
		{name: "unschedule empty object", endpoint: "unschedule", body: `{}`},
		{name: "unschedule whitespace", endpoint: "unschedule", body: " \n"},
		{name: "execute empty object", endpoint: "execute", body: `{}`},
		{name: "execute whitespace", endpoint: "execute", body: " \n"},
		{name: "rollback empty object", endpoint: "rollback", body: `{}`},
		{name: "rollback whitespace", endpoint: "rollback", body: " \n"},
		{name: "run-due empty object", endpoint: "run-due", body: `{}`},
		{name: "run-due whitespace", endpoint: "run-due", body: " \n"},
		{name: "unschedule null", endpoint: "unschedule", body: `null`},
		{name: "execute malformed", endpoint: "execute", body: `{`},
		{name: "rollback malformed", endpoint: "rollback", body: `{`},
		{name: "run-due oversized", endpoint: "run-due", body: strings.Repeat("x", 64*1024)},
	}

	for index, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			seed := store.NewSeedStore()
			requesterToken := addAuthenticatedUser(t, seed, "bodyless-requester", []string{rbac.RoleDNSAdmin})
			operatorToken := addAuthenticatedUser(t, seed, "bodyless-operator", []string{rbac.RoleDNSAdmin})
			srv := newWorkflowScheduleTestServer(seed, nil)
			cr := createApprovedWorkflowScheduleRequest(t, srv, requesterToken, operatorToken, fmt.Sprintf("bodyless-%02d", index))

			path := "/api/v1/change-requests/run-due"
			if testCase.endpoint != "run-due" {
				path = "/api/v1/change-requests/" + cr.ID + "/" + testCase.endpoint
			}
			if testCase.endpoint == "unschedule" {
				if _, err := seed.ScheduleChangeRequest(context.Background(), cr.ID, time.Now().UTC().Add(time.Hour), audit.Event{
					EventType: "test", Action: "test.schedule", ObjectType: "change_request", Result: "success",
				}); err != nil {
					t.Fatalf("ScheduleChangeRequest returned error: %v", err)
				}
			}
			before, err := seed.GetChangeRequest(context.Background(), cr.ID)
			if err != nil {
				t.Fatalf("GetChangeRequest returned error: %v", err)
			}
			auditsBefore := len(seed.AuditEvents())

			req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(testCase.body))
			req.Header.Set("Idempotency-Key", fmt.Sprintf("bodyless-%s-%02d", testCase.endpoint, index))
			authorize(req, operatorToken)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)

			assertWorkflowScheduleError(t, rec, http.StatusBadRequest, "REQUEST_BODY_NOT_ALLOWED")
			after, err := seed.GetChangeRequest(context.Background(), cr.ID)
			if err != nil {
				t.Fatalf("GetChangeRequest returned error: %v", err)
			}
			if !reflect.DeepEqual(after, before) {
				t.Fatalf("rejected body mutated request:\nbefore=%#v\nafter=%#v", before, after)
			}
			if got := len(seed.AuditEvents()); got != auditsBefore {
				t.Fatalf("rejected body changed audit count: got %d want %d events=%#v", got, auditsBefore, seed.AuditEvents()[auditsBefore:])
			}
		})
	}
}

func TestWorkflowMutationRoutesRejectUnsupportedQueryBeforeMutation(t *testing.T) {
	tests := []struct {
		name     string
		endpoint string
		query    string
		body     string
	}{
		{name: "schedule unsupported", endpoint: "schedule", query: "?mode=preview", body: `{"scheduledFor":"` + time.Now().UTC().Add(2*time.Hour).Format(time.RFC3339) + `"}`},
		{name: "schedule malformed", endpoint: "schedule", query: "?mode=%zz", body: `{"scheduledFor":"` + time.Now().UTC().Add(2*time.Hour).Format(time.RFC3339) + `"}`},
		{name: "unschedule unsupported", endpoint: "unschedule", query: "?confirm=true"},
		{name: "execute unsupported", endpoint: "execute", query: "?dryRun=true"},
		{name: "rollback unsupported", endpoint: "rollback", query: "?dryRun=true"},
		{name: "run-due unsupported", endpoint: "run-due", query: "?due=true"},
	}

	for index, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			seed := store.NewSeedStore()
			requesterToken := addAuthenticatedUser(t, seed, "query-requester", []string{rbac.RoleDNSAdmin})
			operatorToken := addAuthenticatedUser(t, seed, "query-operator", []string{rbac.RoleDNSAdmin})
			srv := newWorkflowScheduleTestServer(seed, nil)
			cr := createApprovedWorkflowScheduleRequest(t, srv, requesterToken, operatorToken, fmt.Sprintf("query-%02d", index))
			if testCase.endpoint == "unschedule" {
				if _, err := seed.ScheduleChangeRequest(context.Background(), cr.ID, time.Now().UTC().Add(time.Hour), audit.Event{
					EventType: "test", Action: "test.schedule", ObjectType: "change_request", Result: "success",
				}); err != nil {
					t.Fatalf("ScheduleChangeRequest returned error: %v", err)
				}
			}

			before, err := seed.GetChangeRequest(context.Background(), cr.ID)
			if err != nil {
				t.Fatalf("GetChangeRequest returned error: %v", err)
			}
			auditsBefore := len(seed.AuditEvents())
			path := "/api/v1/change-requests/run-due"
			if testCase.endpoint != "run-due" {
				path = "/api/v1/change-requests/" + cr.ID + "/" + testCase.endpoint
			}
			for _, variant := range []struct {
				name               string
				includeIdempotency bool
			}{
				{name: "with idempotency key", includeIdempotency: true},
				{name: "without idempotency key", includeIdempotency: false},
			} {
				t.Run(variant.name, func(t *testing.T) {
					req := httptest.NewRequest(http.MethodPost, path+testCase.query, strings.NewReader(testCase.body))
					if variant.includeIdempotency {
						req.Header.Set("Idempotency-Key", fmt.Sprintf("query-%s-%02d-%s", testCase.endpoint, index, strings.ReplaceAll(variant.name, " ", "-")))
					}
					authorize(req, operatorToken)
					rec := httptest.NewRecorder()
					srv.Handler().ServeHTTP(rec, req)

					assertWorkflowScheduleError(t, rec, http.StatusBadRequest, "INVALID_QUERY_PARAMETER")
					if strings.Contains(rec.Body.String(), "IDEMPOTENCY_KEY_REQUIRED") {
						t.Fatalf("query-bearing %s %s reported idempotency before invalid query: %s", testCase.endpoint, variant.name, rec.Body.String())
					}
					after, err := seed.GetChangeRequest(context.Background(), cr.ID)
					if err != nil {
						t.Fatalf("GetChangeRequest returned error: %v", err)
					}
					if !reflect.DeepEqual(after, before) {
						t.Fatalf("rejected query mutated request:\nbefore=%#v\nafter=%#v", before, after)
					}
					if got := len(seed.AuditEvents()); got != auditsBefore {
						t.Fatalf("rejected query changed audit count: got %d want %d events=%#v", got, auditsBefore, seed.AuditEvents()[auditsBefore:])
					}
				})
			}
		})
	}
}

func TestWorkflowScheduleDueQueryIsStrictAndTruthful(t *testing.T) {
	seed := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, seed, "due-query-requester", []string{rbac.RoleDNSAdmin})
	operatorToken := addAuthenticatedUser(t, seed, "due-query-operator", []string{rbac.RoleDNSAdmin})
	srv := newWorkflowScheduleTestServer(seed, nil)

	future := createApprovedWorkflowScheduleRequest(t, srv, requesterToken, operatorToken, "due-query-future")
	past := createApprovedWorkflowScheduleRequest(t, srv, requesterToken, operatorToken, "due-query-past")
	for id, when := range map[string]time.Time{
		future.ID: time.Now().UTC().Add(time.Hour),
		past.ID:   time.Now().UTC().Add(-time.Hour),
	} {
		if _, err := seed.ScheduleChangeRequest(context.Background(), id, when, audit.Event{
			EventType: "test", Action: "test.schedule", ObjectType: "change_request", Result: "success",
		}); err != nil {
			t.Fatalf("ScheduleChangeRequest(%s) returned error: %v", id, err)
		}
	}

	tests := []struct {
		name       string
		query      string
		wantStatus int
		wantCount  int
	}{
		{name: "omitted", wantStatus: http.StatusOK, wantCount: 2},
		{name: "false", query: "?due=false", wantStatus: http.StatusOK, wantCount: 2},
		{name: "true", query: "?due=true", wantStatus: http.StatusOK, wantCount: 1},
		{name: "empty", query: "?due=", wantStatus: http.StatusBadRequest},
		{name: "bare", query: "?due", wantStatus: http.StatusBadRequest},
		{name: "uppercase", query: "?due=True", wantStatus: http.StatusBadRequest},
		{name: "numeric", query: "?due=1", wantStatus: http.StatusBadRequest},
		{name: "leading whitespace", query: "?due=%20true", wantStatus: http.StatusBadRequest},
		{name: "repeated", query: "?due=true&due=false", wantStatus: http.StatusBadRequest},
		{name: "malformed raw query", query: "?due=true;other=x", wantStatus: http.StatusBadRequest},
	}

	auditsBefore := len(seed.AuditEvents())
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/api/v1/change-requests/scheduled"+testCase.query, nil)
			authorize(req, operatorToken)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)

			if testCase.wantStatus != http.StatusOK {
				assertWorkflowScheduleError(t, rec, testCase.wantStatus, "INVALID_QUERY_PARAMETER")
				if !strings.Contains(rec.Body.String(), `"field":"due"`) {
					t.Fatalf("invalid due query did not identify due field: %s", rec.Body.String())
				}
				return
			}
			if rec.Code != http.StatusOK {
				t.Fatalf("unexpected status: got %d want 200 body=%s", rec.Code, rec.Body.String())
			}
			var envelope struct {
				Data []models.ChangeRequest `json:"data"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
				t.Fatalf("decode scheduled response: %v", err)
			}
			if len(envelope.Data) != testCase.wantCount {
				t.Fatalf("scheduled result count: got %d want %d body=%s", len(envelope.Data), testCase.wantCount, rec.Body.String())
			}
		})
	}
	if got := len(seed.AuditEvents()); got != auditsBefore {
		t.Fatalf("scheduled-list query changed audit count: got %d want %d", got, auditsBefore)
	}
}

func TestWorkflowScheduleEmptyListUsesArrayContract(t *testing.T) {
	seed := store.NewSeedStore()
	token := addAuthenticatedUser(t, seed, "empty-schedule-list", []string{rbac.RoleDNSAdmin})
	srv := newWorkflowScheduleTestServer(seed, nil)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/change-requests/scheduled", nil)
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("unexpected status: got %d want 200 body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode scheduled response: %v", err)
	}
	if string(envelope.Data) != "[]" {
		t.Fatalf("empty scheduled list must be an array, got %s", envelope.Data)
	}
}

func TestWorkflowScheduleAuthenticationAndRBACPrecedeBodyValidation(t *testing.T) {
	seed := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, seed, "schedule-precedence-requester", []string{rbac.RoleDNSAdmin})
	operatorToken := addAuthenticatedUser(t, seed, "schedule-precedence-operator", []string{rbac.RoleDNSAdmin})
	deniedToken := addAuthenticatedUser(t, seed, "schedule-precedence-denied", []string{rbac.RoleDNSOperator})
	srv := newWorkflowScheduleTestServer(seed, nil)
	cr := createApprovedWorkflowScheduleRequest(t, srv, requesterToken, operatorToken, "schedule-precedence")

	const invalidBearer = "invalid-workflow-schedule-bearer-secret"
	const bodySentinel = "workflow-schedule-body-secret-sentinel"
	oversizedBody := `{"scheduledFor":"` + strings.Repeat(bodySentinel, 1100) + `"}`
	endpoints := []struct {
		name string
		path string
	}{
		{name: "schedule", path: "/api/v1/change-requests/" + cr.ID + "/schedule"},
		{name: "unschedule", path: "/api/v1/change-requests/" + cr.ID + "/unschedule"},
		{name: "execute", path: "/api/v1/change-requests/" + cr.ID + "/execute"},
		{name: "rollback", path: "/api/v1/change-requests/" + cr.ID + "/rollback"},
		{name: "run-due", path: "/api/v1/change-requests/run-due"},
	}

	request := func(path string, body string, token string, key string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		if token != "" {
			authorize(req, token)
		}
		if key != "" {
			req.Header.Set("Idempotency-Key", key)
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	before, err := seed.GetChangeRequest(context.Background(), cr.ID)
	if err != nil {
		t.Fatalf("GetChangeRequest returned error: %v", err)
	}
	for index, endpoint := range endpoints {
		t.Run(endpoint.name, func(t *testing.T) {
			assertWorkflowScheduleError(t, request(endpoint.path, oversizedBody, "", ""), http.StatusUnauthorized, "UNAUTHENTICATED")
			invalid := request(endpoint.path, oversizedBody, invalidBearer, "precedence-invalid-bearer")
			assertWorkflowScheduleError(t, invalid, http.StatusUnauthorized, "UNAUTHENTICATED")
			if strings.Contains(invalid.Body.String(), invalidBearer) {
				t.Fatalf("invalid bearer was reflected: %s", invalid.Body.String())
			}
			assertWorkflowScheduleError(
				t,
				request(endpoint.path, oversizedBody, deniedToken, fmt.Sprintf("precedence-denied-%02d", index)),
				http.StatusForbidden,
				"FORBIDDEN",
			)
			assertWorkflowScheduleError(t, request(endpoint.path, oversizedBody, operatorToken, ""), http.StatusBadRequest, "IDEMPOTENCY_KEY_REQUIRED")
		})
	}

	after, err := seed.GetChangeRequest(context.Background(), cr.ID)
	if err != nil {
		t.Fatalf("GetChangeRequest returned error: %v", err)
	}
	if !reflect.DeepEqual(after, before) {
		t.Fatalf("authorization or header failure mutated request:\nbefore=%#v\nafter=%#v", before, after)
	}
	encodedAudits, err := json.Marshal(seed.AuditEvents())
	if err != nil {
		t.Fatalf("marshal audit events: %v", err)
	}
	for _, forbidden := range []string{invalidBearer, bodySentinel} {
		if bytes.Contains(encodedAudits, []byte(forbidden)) {
			t.Fatalf("authorization audit exposed request secret %q: %s", forbidden, encodedAudits)
		}
	}
}

func TestWorkflowScheduleStateConflictsAreTruthfulAndNonMutating(t *testing.T) {
	t.Run("schedule requires approved state", func(t *testing.T) {
		seed := store.NewSeedStore()
		requesterToken := addAuthenticatedUser(t, seed, "schedule-state-requester", []string{rbac.RoleDNSAdmin})
		operatorToken := addAuthenticatedUser(t, seed, "schedule-state-operator", []string{rbac.RoleDNSAdmin})
		srv := newWorkflowScheduleTestServer(seed, nil)
		cr := createWorkflowRecordRequest(t, srv, requesterToken, "z1", "schedule-state-pending", "10.20.8.10")
		submitWorkflowRequest(t, srv, requesterToken, cr.ID)
		assertWorkflowScheduleStateConflict(
			t,
			seed,
			srv,
			operatorToken,
			cr.ID,
			"schedule",
			`{"scheduledFor":"`+time.Now().UTC().Add(time.Hour).Format(time.RFC3339)+`"}`,
		)
	})

	t.Run("unschedule requires scheduled state", func(t *testing.T) {
		seed := store.NewSeedStore()
		requesterToken := addAuthenticatedUser(t, seed, "unschedule-state-requester", []string{rbac.RoleDNSAdmin})
		operatorToken := addAuthenticatedUser(t, seed, "unschedule-state-operator", []string{rbac.RoleDNSAdmin})
		srv := newWorkflowScheduleTestServer(seed, nil)
		cr := createApprovedWorkflowScheduleRequest(t, srv, requesterToken, operatorToken, "unschedule-state-approved")
		assertWorkflowScheduleStateConflict(t, seed, srv, operatorToken, cr.ID, "unschedule", "")
	})
}

func TestWorkflowScheduleStoreFailuresAreRedactedAndNonMutating(t *testing.T) {
	const rawSecret = "workflow-schedule-secret-sentinel-1234567890"
	failure := fmt.Errorf("database timeout with Authorization: Bearer %s: %w", rawSecret, context.DeadlineExceeded)
	tests := []struct {
		name      string
		endpoint  string
		wantCode  string
		configure func(*workflowScheduleFailureStore)
	}{
		{
			name:      "schedule write",
			endpoint:  "schedule",
			wantCode:  "CHANGE_REQUEST_SCHEDULE_FAILED",
			configure: func(st *workflowScheduleFailureStore) { st.scheduleErr = failure },
		},
		{
			name:      "unschedule write",
			endpoint:  "unschedule",
			wantCode:  "CHANGE_REQUEST_UNSCHEDULE_FAILED",
			configure: func(st *workflowScheduleFailureStore) { st.unscheduleErr = failure },
		},
		{
			name:     "execute read",
			endpoint: "execute",
			wantCode: "CHANGE_REQUEST_GET_FAILED",
			configure: func(st *workflowScheduleFailureStore) {
				st.getErr = failure
			},
		},
		{
			name:      "run-due list",
			endpoint:  "run-due",
			wantCode:  "CHANGE_REQUEST_SCHEDULED_LIST_FAILED",
			configure: func(st *workflowScheduleFailureStore) { st.listErr = failure },
		},
	}

	for index, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			seed := store.NewSeedStore()
			requesterToken := addAuthenticatedUser(t, seed, "failure-requester", []string{rbac.RoleDNSAdmin})
			operatorToken := addAuthenticatedUser(t, seed, "failure-operator", []string{rbac.RoleDNSAdmin})
			baseServer := newWorkflowScheduleTestServer(seed, nil)
			cr := createApprovedWorkflowScheduleRequest(t, baseServer, requesterToken, operatorToken, fmt.Sprintf("failure-%02d", index))
			if testCase.endpoint == "unschedule" {
				if _, err := seed.ScheduleChangeRequest(context.Background(), cr.ID, time.Now().UTC().Add(time.Hour), audit.Event{
					EventType: "test", Action: "test.schedule", ObjectType: "change_request", Result: "success",
				}); err != nil {
					t.Fatalf("ScheduleChangeRequest returned error: %v", err)
				}
			}

			failureStore := &workflowScheduleFailureStore{Store: seed, getErrID: cr.ID}
			testCase.configure(failureStore)
			var logs bytes.Buffer
			srv := newWorkflowScheduleTestServer(failureStore, &logs)
			before, err := seed.GetChangeRequest(context.Background(), cr.ID)
			if err != nil {
				t.Fatalf("GetChangeRequest returned error: %v", err)
			}
			auditsBefore := len(seed.AuditEvents())

			path := "/api/v1/change-requests/run-due"
			body := ""
			if testCase.endpoint != "run-due" {
				path = "/api/v1/change-requests/" + cr.ID + "/" + testCase.endpoint
			}
			if testCase.endpoint == "schedule" {
				body = `{"scheduledFor":"` + time.Now().UTC().Add(time.Hour).Format(time.RFC3339) + `"}`
			}
			req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
			req.Header.Set("Idempotency-Key", fmt.Sprintf("schedule-failure-%02d", index))
			authorize(req, operatorToken)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)

			assertWorkflowScheduleError(t, rec, http.StatusInternalServerError, testCase.wantCode)
			combined := rec.Body.String() + "\n" + logs.String()
			for _, forbidden := range []string{rawSecret, "Authorization: Bearer"} {
				if strings.Contains(combined, forbidden) {
					t.Fatalf("store failure exposed sensitive text %q: %s", forbidden, combined)
				}
			}
			if !strings.Contains(logs.String(), "<redacted>") {
				t.Fatalf("store failure log did not preserve a redaction marker: %s", logs.String())
			}
			after, err := seed.GetChangeRequest(context.Background(), cr.ID)
			if err != nil {
				t.Fatalf("GetChangeRequest returned error: %v", err)
			}
			if !reflect.DeepEqual(after, before) {
				t.Fatalf("store failure mutated request:\nbefore=%#v\nafter=%#v", before, after)
			}
			if got := len(seed.AuditEvents()); got != auditsBefore {
				t.Fatalf("store failure changed audit count: got %d want %d events=%#v", got, auditsBefore, seed.AuditEvents()[auditsBefore:])
			}
		})
	}
}

func TestWorkflowScheduleRunDueReturnsPerRequestPartialResults(t *testing.T) {
	seed := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, seed, "run-due-partial-requester", []string{rbac.RoleDNSAdmin})
	operatorToken := addAuthenticatedUser(t, seed, "run-due-partial-operator", []string{rbac.RoleDNSAdmin})
	baseServer := newWorkflowScheduleTestServer(seed, nil)
	successRequest := createApprovedWorkflowScheduleRequest(t, baseServer, requesterToken, operatorToken, "run-due-partial-success")
	failureRequest := createApprovedWorkflowScheduleRequest(t, baseServer, requesterToken, operatorToken, "run-due-partial-failure")
	for _, id := range []string{successRequest.ID, failureRequest.ID} {
		if _, err := seed.ScheduleChangeRequest(context.Background(), id, time.Now().UTC().Add(-time.Minute), audit.Event{
			EventType: "test", Action: "test.schedule", ObjectType: "change_request", Result: "success",
		}); err != nil {
			t.Fatalf("ScheduleChangeRequest(%s) returned error: %v", id, err)
		}
	}

	const rawSecret = "run-due-partial-secret-sentinel-1234567890"
	failureStore := &workflowScheduleFailureStore{
		Store:    seed,
		getErr:   fmt.Errorf("database timeout with Authorization: Bearer %s", rawSecret),
		getErrID: failureRequest.ID,
	}
	var logs bytes.Buffer
	srv := newWorkflowScheduleTestServer(failureStore, &logs)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/change-requests/run-due", nil)
	req.Header.Set("Idempotency-Key", "run-due-partial-results")
	authorize(req, operatorToken)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("unexpected run-due status: %d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data struct {
			Count   int `json:"count"`
			Results []struct {
				ChangeRequestID string `json:"changeRequestId"`
				Success         bool   `json:"success"`
				StatusCode      int    `json:"statusCode"`
			} `json:"results"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode run-due response: %v", err)
	}
	if envelope.Data.Count != 2 || len(envelope.Data.Results) != 2 {
		t.Fatalf("unexpected run-due result count: %#v", envelope.Data)
	}
	results := map[string]struct {
		success bool
		status  int
	}{}
	for _, result := range envelope.Data.Results {
		results[result.ChangeRequestID] = struct {
			success bool
			status  int
		}{success: result.Success, status: result.StatusCode}
	}
	if got := results[successRequest.ID]; !got.success || got.status != http.StatusOK {
		t.Fatalf("successful due request result is not truthful: %#v", got)
	}
	if got := results[failureRequest.ID]; got.success || got.status != http.StatusInternalServerError {
		t.Fatalf("failed due request result is not truthful: %#v", got)
	}
	if strings.Contains(rec.Body.String()+logs.String(), rawSecret) || !strings.Contains(logs.String(), "<redacted>") {
		t.Fatalf("partial failure was not redacted: response=%s logs=%s", rec.Body.String(), logs.String())
	}

	succeeded, err := seed.GetChangeRequest(context.Background(), successRequest.ID)
	if err != nil {
		t.Fatalf("GetChangeRequest(success) returned error: %v", err)
	}
	failed, err := seed.GetChangeRequest(context.Background(), failureRequest.ID)
	if err != nil {
		t.Fatalf("GetChangeRequest(failure) returned error: %v", err)
	}
	if succeeded.Status != models.ChangeRequestStatusSucceeded {
		t.Fatalf("successful due request did not execute: %#v", succeeded)
	}
	if failed.Status != models.ChangeRequestStatusScheduled || failed.ScheduledFor == "" {
		t.Fatalf("failed due request did not remain scheduled: %#v", failed)
	}
	var completion *audit.Event
	for index := range seed.AuditEvents() {
		event := seed.AuditEvents()[index]
		if event.Action == "change_request.scheduler_run_completed" {
			completion = &event
		}
	}
	if completion == nil || completion.Result != "failure" || completion.ErrorCode != "SCHEDULED_EXECUTION_PARTIAL_FAILURE" {
		t.Fatalf("partial run-due completion audit is not truthful: %#v", completion)
	}
}

func TestWorkflowScheduleRunDueRevalidatesSnapshotBeforeExecution(t *testing.T) {
	tests := []struct {
		name       string
		mutate     func(t *testing.T, seed *store.SeedStore, id string)
		wantStatus models.ChangeRequestStatus
	}{
		{
			name: "concurrent unschedule",
			mutate: func(t *testing.T, seed *store.SeedStore, id string) {
				t.Helper()
				if _, err := seed.UnscheduleChangeRequest(context.Background(), id, audit.Event{
					EventType: "test", Action: "test.unschedule", ObjectType: "change_request", Result: "success",
				}); err != nil {
					t.Fatalf("UnscheduleChangeRequest returned error: %v", err)
				}
			},
			wantStatus: models.ChangeRequestStatusApproved,
		},
		{
			name: "concurrent future reschedule",
			mutate: func(t *testing.T, seed *store.SeedStore, id string) {
				t.Helper()
				if _, err := seed.UnscheduleChangeRequest(context.Background(), id, audit.Event{
					EventType: "test", Action: "test.unschedule", ObjectType: "change_request", Result: "success",
				}); err != nil {
					t.Fatalf("UnscheduleChangeRequest returned error: %v", err)
				}
				if _, err := seed.ScheduleChangeRequest(context.Background(), id, time.Now().UTC().Add(time.Hour), audit.Event{
					EventType: "test", Action: "test.reschedule", ObjectType: "change_request", Result: "success",
				}); err != nil {
					t.Fatalf("ScheduleChangeRequest returned error: %v", err)
				}
			},
			wantStatus: models.ChangeRequestStatusScheduled,
		},
	}

	for index, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			seed := store.NewSeedStore()
			requesterToken := addAuthenticatedUser(t, seed, "snapshot-requester", []string{rbac.RoleDNSAdmin})
			operatorToken := addAuthenticatedUser(t, seed, "snapshot-operator", []string{rbac.RoleDNSAdmin})
			baseServer := newWorkflowScheduleTestServer(seed, nil)
			name := fmt.Sprintf("snapshot-race-%02d", index)
			cr := createApprovedWorkflowScheduleRequest(t, baseServer, requesterToken, operatorToken, name)
			if _, err := seed.ScheduleChangeRequest(context.Background(), cr.ID, time.Now().UTC().Add(-time.Minute), audit.Event{
				EventType: "test", Action: "test.schedule", ObjectType: "change_request", Result: "success",
			}); err != nil {
				t.Fatalf("ScheduleChangeRequest returned error: %v", err)
			}

			raceStore := &workflowScheduleSnapshotRaceStore{Store: seed}
			raceStore.afterList = func() { testCase.mutate(t, seed, cr.ID) }
			srv := newWorkflowScheduleTestServer(raceStore, nil)
			req := httptest.NewRequest(http.MethodPost, "/api/v1/change-requests/run-due", nil)
			req.Header.Set("Idempotency-Key", fmt.Sprintf("snapshot-race-%02d", index))
			authorize(req, operatorToken)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("unexpected run-due status: %d body=%s", rec.Code, rec.Body.String())
			}
			var envelope struct {
				Data struct {
					Count   int `json:"count"`
					Results []struct {
						ChangeRequestID string `json:"changeRequestId"`
						Success         bool   `json:"success"`
						StatusCode      int    `json:"statusCode"`
					} `json:"results"`
				} `json:"data"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
				t.Fatalf("decode run-due response: %v", err)
			}
			if envelope.Data.Count != 1 || len(envelope.Data.Results) != 1 {
				t.Fatalf("unexpected run-due results: %#v", envelope.Data)
			}
			result := envelope.Data.Results[0]
			if result.ChangeRequestID != cr.ID || result.Success || result.StatusCode != http.StatusConflict {
				t.Fatalf("snapshot race did not fail closed: %#v", result)
			}

			persisted, err := seed.GetChangeRequest(context.Background(), cr.ID)
			if err != nil {
				t.Fatalf("GetChangeRequest returned error: %v", err)
			}
			if persisted.Status != testCase.wantStatus || persisted.ExecutionResult != nil {
				t.Fatalf("snapshot race executed or changed lifecycle unexpectedly: %#v", persisted)
			}
			records, err := seed.SearchRecords(context.Background(), store.RecordSearchFilter{Query: name, ZoneID: "z1"})
			if err != nil {
				t.Fatalf("SearchRecords returned error: %v", err)
			}
			if len(records) != 0 {
				t.Fatalf("snapshot race applied DNS record: %#v", records)
			}
		})
	}
}

func TestWorkflowScheduleRunDueAtomicallyGuardsExecutionStart(t *testing.T) {
	tests := []struct {
		name       string
		mutate     func(t *testing.T, seed *store.SeedStore, id string)
		wantStatus models.ChangeRequestStatus
	}{
		{
			name: "unscheduled immediately before start",
			mutate: func(t *testing.T, seed *store.SeedStore, id string) {
				t.Helper()
				if _, err := seed.UnscheduleChangeRequest(context.Background(), id, audit.Event{
					EventType: "test", Action: "test.unschedule", ObjectType: "change_request", Result: "success",
				}); err != nil {
					t.Fatalf("UnscheduleChangeRequest returned error: %v", err)
				}
			},
			wantStatus: models.ChangeRequestStatusApproved,
		},
		{
			name: "future rescheduled immediately before start",
			mutate: func(t *testing.T, seed *store.SeedStore, id string) {
				t.Helper()
				if _, err := seed.UnscheduleChangeRequest(context.Background(), id, audit.Event{
					EventType: "test", Action: "test.unschedule", ObjectType: "change_request", Result: "success",
				}); err != nil {
					t.Fatalf("UnscheduleChangeRequest returned error: %v", err)
				}
				if _, err := seed.ScheduleChangeRequest(context.Background(), id, time.Now().UTC().Add(time.Hour), audit.Event{
					EventType: "test", Action: "test.reschedule", ObjectType: "change_request", Result: "success",
				}); err != nil {
					t.Fatalf("ScheduleChangeRequest returned error: %v", err)
				}
			},
			wantStatus: models.ChangeRequestStatusScheduled,
		},
	}

	for index, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			seed := store.NewSeedStore()
			requesterToken := addAuthenticatedUser(t, seed, "start-race-requester", []string{rbac.RoleDNSAdmin})
			operatorToken := addAuthenticatedUser(t, seed, "start-race-operator", []string{rbac.RoleDNSAdmin})
			baseServer := newWorkflowScheduleTestServer(seed, nil)
			name := fmt.Sprintf("start-race-%02d", index)
			cr := createApprovedWorkflowScheduleRequest(t, baseServer, requesterToken, operatorToken, name)
			if _, err := seed.ScheduleChangeRequest(context.Background(), cr.ID, time.Now().UTC().Add(-time.Minute), audit.Event{
				EventType: "test", Action: "test.schedule", ObjectType: "change_request", Result: "success",
			}); err != nil {
				t.Fatalf("ScheduleChangeRequest returned error: %v", err)
			}

			raceStore := &workflowScheduleExecutionStartRaceStore{Store: seed}
			raceStore.beforeStart = func() { testCase.mutate(t, seed, cr.ID) }
			srv := newWorkflowScheduleTestServer(raceStore, nil)
			req := httptest.NewRequest(http.MethodPost, "/api/v1/change-requests/run-due", nil)
			req.Header.Set("Idempotency-Key", fmt.Sprintf("start-race-%02d", index))
			authorize(req, operatorToken)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("unexpected run-due status: %d body=%s", rec.Code, rec.Body.String())
			}
			var envelope struct {
				Data struct {
					Results []struct {
						Success    bool `json:"success"`
						StatusCode int  `json:"statusCode"`
					} `json:"results"`
				} `json:"data"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
				t.Fatalf("decode run-due response: %v", err)
			}
			if len(envelope.Data.Results) != 1 || envelope.Data.Results[0].Success || envelope.Data.Results[0].StatusCode != http.StatusConflict {
				t.Fatalf("execution-start race did not fail closed: %#v", envelope.Data.Results)
			}

			persisted, err := seed.GetChangeRequest(context.Background(), cr.ID)
			if err != nil {
				t.Fatalf("GetChangeRequest returned error: %v", err)
			}
			if persisted.Status != testCase.wantStatus || persisted.ExecutionResult != nil {
				t.Fatalf("execution-start race mutated lifecycle: %#v", persisted)
			}
			records, err := seed.SearchRecords(context.Background(), store.RecordSearchFilter{Query: name, ZoneID: "z1"})
			if err != nil {
				t.Fatalf("SearchRecords returned error: %v", err)
			}
			if len(records) != 0 {
				t.Fatalf("execution-start race applied DNS record: %#v", records)
			}
		})
	}
}

func TestWorkflowScheduleDirectExecuteAtomicallyGuardsApprovedState(t *testing.T) {
	seed := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, seed, "direct-start-race-requester", []string{rbac.RoleDNSAdmin})
	operatorToken := addAuthenticatedUser(t, seed, "direct-start-race-operator", []string{rbac.RoleDNSAdmin})
	baseServer := newWorkflowScheduleTestServer(seed, nil)
	name := "direct-start-race"
	cr := createApprovedWorkflowScheduleRequest(t, baseServer, requesterToken, operatorToken, name)

	raceStore := &workflowScheduleExecutionStartRaceStore{Store: seed}
	raceStore.beforeStart = func() {
		if _, err := seed.ScheduleChangeRequest(context.Background(), cr.ID, time.Now().UTC().Add(time.Hour), audit.Event{
			EventType: "test", Action: "test.schedule", ObjectType: "change_request", Result: "success",
		}); err != nil {
			t.Fatalf("ScheduleChangeRequest returned error: %v", err)
		}
	}
	srv := newWorkflowScheduleTestServer(raceStore, nil)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/change-requests/"+cr.ID+"/execute", nil)
	req.Header.Set("Idempotency-Key", "direct-start-race")
	authorize(req, operatorToken)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	assertWorkflowScheduleError(t, rec, http.StatusConflict, "CHANGE_REQUEST_EXECUTION_CONFLICT")
	persisted, err := seed.GetChangeRequest(context.Background(), cr.ID)
	if err != nil {
		t.Fatalf("GetChangeRequest returned error: %v", err)
	}
	if persisted.Status != models.ChangeRequestStatusScheduled || persisted.ExecutionResult != nil {
		t.Fatalf("direct execution-start race did not preserve the newer schedule: %#v", persisted)
	}
	records, err := seed.SearchRecords(context.Background(), store.RecordSearchFilter{Query: name, ZoneID: "z1"})
	if err != nil {
		t.Fatalf("SearchRecords returned error: %v", err)
	}
	if len(records) != 0 {
		t.Fatalf("direct execution-start race applied DNS record: %#v", records)
	}
}

func TestWorkflowScheduleExecutionIdempotencyConflictIsTruthfulAndNonMutating(t *testing.T) {
	seed := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, seed, "execution-key-requester", []string{rbac.RoleDNSAdmin})
	operatorToken := addAuthenticatedUser(t, seed, "execution-key-operator", []string{rbac.RoleDNSAdmin})
	srv := newWorkflowScheduleTestServer(seed, nil)
	firstName := "execution-key-first"
	secondName := "execution-key-second"
	firstRequest := createApprovedWorkflowScheduleRequest(t, srv, requesterToken, operatorToken, firstName)
	secondRequest := createApprovedWorkflowScheduleRequest(t, srv, requesterToken, operatorToken, secondName)
	const sharedKey = "execution-key-shared-sentinel"

	execute := func(id string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/change-requests/"+id+"/execute", nil)
		req.Header.Set("Idempotency-Key", sharedKey)
		authorize(req, operatorToken)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	first := execute(firstRequest.ID)
	if first.Code != http.StatusOK {
		t.Fatalf("first execution did not reserve the key: status=%d body=%s", first.Code, first.Body.String())
	}
	auditsBeforeConflict := len(seed.AuditEvents())
	second := execute(secondRequest.ID)
	assertWorkflowScheduleError(t, second, http.StatusConflict, "CHANGE_REQUEST_EXECUTION_IDEMPOTENCY_CONFLICT")
	if !strings.Contains(second.Body.String(), `"message":"Idempotency-Key was already used for a workflow execution"`) {
		t.Fatalf("execution idempotency conflict message is not truthful: %s", second.Body.String())
	}
	if strings.Contains(second.Body.String(), sharedKey) {
		t.Fatalf("execution idempotency conflict reflected the supplied key: %s", second.Body.String())
	}

	persisted, err := seed.GetChangeRequest(context.Background(), secondRequest.ID)
	if err != nil {
		t.Fatalf("GetChangeRequest returned error: %v", err)
	}
	if persisted.Status != models.ChangeRequestStatusApproved || persisted.ExecutionResult != nil {
		t.Fatalf("reused execution key mutated the second request: %#v", persisted)
	}
	records, err := seed.SearchRecords(context.Background(), store.RecordSearchFilter{Query: secondName, ZoneID: "z1"})
	if err != nil {
		t.Fatalf("SearchRecords returned error: %v", err)
	}
	if len(records) != 0 {
		t.Fatalf("reused execution key applied the second DNS record: %#v", records)
	}

	events := seed.AuditEvents()
	if len(events) != auditsBeforeConflict+1 {
		t.Fatalf("execution idempotency conflict audit count: got %d want %d", len(events), auditsBeforeConflict+1)
	}
	conflict := events[len(events)-1]
	if conflict.Action != "change_request.execution_failed" || conflict.ObjectID != secondRequest.ID ||
		conflict.Result != "denied" || conflict.ErrorCode != "CHANGE_REQUEST_EXECUTION_IDEMPOTENCY_CONFLICT" ||
		conflict.IdempotencyKey != sharedKey {
		t.Fatalf("execution idempotency conflict audit is not truthful: %#v", conflict)
	}
}

func TestWorkflowExecutionSuccessfulIdempotencyReplayReturnsRetainedResponse(t *testing.T) {
	seed := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, seed, "execution-replay-requester", []string{rbac.RoleDNSAdmin})
	operatorToken := addAuthenticatedUser(t, seed, "execution-replay-operator", []string{rbac.RoleDNSAdmin})
	srv := newWorkflowScheduleTestServer(seed, nil)
	cr := createApprovedWorkflowScheduleRequest(t, srv, requesterToken, operatorToken, "execution-replay")
	const key = "execution-replay-key-0001"

	execute := func() *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/change-requests/"+cr.ID+"/execute", nil)
		req.Header.Set("Idempotency-Key", key)
		authorize(req, operatorToken)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	first := execute()
	if first.Code != http.StatusOK {
		t.Fatalf("first execution status=%d body=%s", first.Code, first.Body.String())
	}
	auditsAfterFirst := len(seed.AuditEvents())
	second := execute()
	if second.Code != http.StatusOK {
		t.Fatalf("successful execution replay status=%d body=%s", second.Code, second.Body.String())
	}
	var firstEnvelope, secondEnvelope struct {
		Data models.ChangeRequest `json:"data"`
	}
	if err := json.Unmarshal(first.Body.Bytes(), &firstEnvelope); err != nil {
		t.Fatalf("decode first execution response: %v", err)
	}
	if err := json.Unmarshal(second.Body.Bytes(), &secondEnvelope); err != nil {
		t.Fatalf("decode replayed execution response: %v", err)
	}
	if !reflect.DeepEqual(secondEnvelope.Data, firstEnvelope.Data) {
		t.Fatalf("successful execution replay changed the retained response data:\nfirst=%#v\nsecond=%#v", firstEnvelope.Data, secondEnvelope.Data)
	}
	if got := len(seed.AuditEvents()); got != auditsAfterFirst {
		t.Fatalf("successful execution replay appended audit events: got %d want %d", got, auditsAfterFirst)
	}
}

func newWorkflowScheduleTestServer(st store.Store, logs *bytes.Buffer) *Server {
	logger := slog.New(slog.NewTextHandler(testDiscard{}, nil))
	if logs != nil {
		logger = slog.New(slog.NewTextHandler(logs, nil))
	}
	return NewServer(ServerConfig{
		Version:                    "test",
		Store:                      st,
		DNSProvider:                dns.NewMockProvider([]dns.Zone{{Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300}}),
		Logger:                     logger,
		EnableWorkflowDNSExecution: true,
		EnableWorkflowScheduler:    true,
	})
}

func createApprovedWorkflowScheduleRequest(t *testing.T, srv *Server, requesterToken string, operatorToken string, name string) models.ChangeRequest {
	t.Helper()
	cr := createWorkflowRecordRequest(t, srv, requesterToken, "z1", name, "10.20.8.20")
	submitWorkflowRequest(t, srv, requesterToken, cr.ID)
	return approveWorkflowRequest(t, srv, operatorToken, cr.ID)
}

func assertWorkflowScheduleError(t *testing.T, rec *httptest.ResponseRecorder, wantStatus int, wantCode string) {
	t.Helper()
	if rec.Code != wantStatus || !strings.Contains(rec.Body.String(), `"code":"`+wantCode+`"`) {
		t.Fatalf("expected %d %s, got %d body=%s", wantStatus, wantCode, rec.Code, rec.Body.String())
	}
}

func assertWorkflowScheduleStateConflict(t *testing.T, seed *store.SeedStore, srv *Server, token string, id string, endpoint string, body string) {
	t.Helper()
	before, err := seed.GetChangeRequest(context.Background(), id)
	if err != nil {
		t.Fatalf("GetChangeRequest returned error: %v", err)
	}
	auditsBefore := len(seed.AuditEvents())
	req := httptest.NewRequest(http.MethodPost, "/api/v1/change-requests/"+id+"/"+endpoint, strings.NewReader(body))
	req.Header.Set("Idempotency-Key", "schedule-state-"+endpoint)
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	assertWorkflowScheduleError(t, rec, http.StatusConflict, "INVALID_CHANGE_REQUEST_STATE")
	if strings.Contains(rec.Body.String(), "DNS_RECORD_CONFLICT") || strings.Contains(rec.Body.String(), "record conflicts with existing DNS data") {
		t.Fatalf("workflow state conflict was mislabeled as a DNS record conflict: %s", rec.Body.String())
	}
	after, err := seed.GetChangeRequest(context.Background(), id)
	if err != nil {
		t.Fatalf("GetChangeRequest returned error: %v", err)
	}
	if !reflect.DeepEqual(after, before) {
		t.Fatalf("state conflict mutated request:\nbefore=%#v\nafter=%#v", before, after)
	}
	if got := len(seed.AuditEvents()); got != auditsBefore {
		t.Fatalf("state conflict changed audit count: got %d want %d events=%#v", got, auditsBefore, seed.AuditEvents()[auditsBefore:])
	}
}
