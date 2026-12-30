package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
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

type workflowDecisionFailureStore struct {
	store.Store
	getErr     error
	approveErr error
	rejectErr  error
}

func (s *workflowDecisionFailureStore) GetChangeRequest(ctx context.Context, id string) (models.ChangeRequest, error) {
	if s.getErr != nil {
		return models.ChangeRequest{}, s.getErr
	}
	return s.Store.GetChangeRequest(ctx, id)
}

func (s *workflowDecisionFailureStore) AddApproval(ctx context.Context, id string, input store.ApprovalCreate, event audit.Event) (models.ChangeRequest, error) {
	if s.approveErr != nil {
		return models.ChangeRequest{}, s.approveErr
	}
	return s.Store.AddApproval(ctx, id, input, event)
}

func (s *workflowDecisionFailureStore) RejectChangeRequest(ctx context.Context, id string, input store.ApprovalCreate, event audit.Event) (models.ChangeRequest, error) {
	if s.rejectErr != nil {
		return models.ChangeRequest{}, s.rejectErr
	}
	return s.Store.RejectChangeRequest(ctx, id, input, event)
}

func TestChangeRequestDecisionStoreFailureIsRedactedAndNonMutating(t *testing.T) {
	const rawSecret = "workflow-secret-sentinel-1234567890"
	failure := fmt.Errorf("database timeout with Authorization: Bearer %s: %w", rawSecret, context.DeadlineExceeded)
	cases := []struct {
		name      string
		action    string
		configure func(*workflowDecisionFailureStore)
		wantCode  string
	}{
		{
			name:      "get before approve",
			action:    "approve",
			configure: func(st *workflowDecisionFailureStore) { st.getErr = failure },
			wantCode:  "CHANGE_REQUEST_GET_FAILED",
		},
		{
			name:      "approve write",
			action:    "approve",
			configure: func(st *workflowDecisionFailureStore) { st.approveErr = failure },
			wantCode:  "CHANGE_REQUEST_APPROVE_FAILED",
		},
		{
			name:      "get before reject",
			action:    "reject",
			configure: func(st *workflowDecisionFailureStore) { st.getErr = failure },
			wantCode:  "CHANGE_REQUEST_GET_FAILED",
		},
		{
			name:      "reject write",
			action:    "reject",
			configure: func(st *workflowDecisionFailureStore) { st.rejectErr = failure },
			wantCode:  "CHANGE_REQUEST_REJECT_FAILED",
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			seed := store.NewSeedStore()
			requesterToken := addAuthenticatedUser(t, seed, "failure-requester-"+strings.ReplaceAll(testCase.name, " ", "-"), []string{rbac.RoleDNSAdmin})
			approverToken := addAuthenticatedUser(t, seed, "failure-approver-"+strings.ReplaceAll(testCase.name, " ", "-"), []string{rbac.RoleDNSAdmin})
			baseServer := newTestServerWithStore(seed, false)
			cr := createWorkflowRecordRequest(t, baseServer, requesterToken, "z1", "failure-"+strings.ReplaceAll(testCase.name, " ", "-"), "10.20.7.10")
			submitWorkflowRequest(t, baseServer, requesterToken, cr.ID)

			failureStore := &workflowDecisionFailureStore{Store: seed}
			testCase.configure(failureStore)
			var logs bytes.Buffer
			srv := NewServer(ServerConfig{
				Version:     "test",
				Store:       failureStore,
				DNSProvider: dns.NewMockProvider(nil),
				Logger:      slog.New(slog.NewTextHandler(&logs, nil)),
			})
			auditsBefore := len(seed.AuditEvents())

			req := httptest.NewRequest(
				http.MethodPost,
				"/api/v1/change-requests/"+cr.ID+"/"+testCase.action,
				strings.NewReader(`{"note":"safe note"}`),
			)
			req.Header.Set("Idempotency-Key", "decision-store-failure-"+testCase.action)
			authorize(req, approverToken)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)

			if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), `"code":"`+testCase.wantCode+`"`) {
				t.Fatalf("unexpected controlled failure: status=%d body=%s", rec.Code, rec.Body.String())
			}
			combined := rec.Body.String() + "\n" + logs.String()
			for _, forbidden := range []string{rawSecret, "Authorization: Bearer"} {
				if strings.Contains(combined, forbidden) {
					t.Fatalf("decision failure exposed sensitive store text %q: %s", forbidden, combined)
				}
			}
			if !strings.Contains(logs.String(), "<redacted>") {
				t.Fatalf("decision failure log did not preserve a redaction marker: %s", logs.String())
			}
			persisted, err := seed.GetChangeRequest(context.Background(), cr.ID)
			if err != nil {
				t.Fatalf("GetChangeRequest returned error: %v", err)
			}
			if persisted.Status != models.ChangeRequestStatusPendingApproval || len(persisted.Approvals) != 0 {
				t.Fatalf("store failure mutated request: %#v", persisted)
			}
			if got := len(seed.AuditEvents()); got != auditsBefore {
				t.Fatalf("store failure appended audit: got %d want %d", got, auditsBefore)
			}
		})
	}
}

func TestChangeRequestDecisionAuthorizationAndHeaderContract(t *testing.T) {
	seed := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, seed, "decision-auth-requester", []string{rbac.RoleDNSAdmin})
	approverToken := addAuthenticatedUser(t, seed, "decision-auth-approver", []string{rbac.RoleDNSAdmin})
	deniedTokens := []string{
		addAuthenticatedUser(t, seed, "decision-auth-operator", []string{rbac.RoleDNSOperator}),
		addAuthenticatedUser(t, seed, "decision-auth-auditor", []string{rbac.RoleAuditor}),
		addAuthenticatedUser(t, seed, "decision-auth-owner", []string{rbac.RoleAppOwner}),
	}
	srv := newTestServerWithStore(seed, false)
	cr := createWorkflowRecordRequest(t, srv, requesterToken, "z1", "decision-auth", "10.20.7.20")
	submitWorkflowRequest(t, srv, requesterToken, cr.ID)

	request := func(action string, body string, token string, key string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/change-requests/"+cr.ID+"/"+action, strings.NewReader(body))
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
	assertStatus := func(rec *httptest.ResponseRecorder, status int, code string) {
		t.Helper()
		if rec.Code != status || !strings.Contains(rec.Body.String(), `"code":"`+code+`"`) {
			t.Fatalf("expected %d %s, got %d body=%s", status, code, rec.Code, rec.Body.String())
		}
	}

	for _, action := range []string{"approve", "reject"} {
		assertStatus(request(action, `{"note":`, "", ""), http.StatusUnauthorized, "UNAUTHENTICATED")
		invalidToken := "invalid-workflow-bearer-secret"
		invalid := request(action, `{"note":"not decoded"}`, invalidToken, "decision-auth-invalid-token")
		assertStatus(invalid, http.StatusUnauthorized, "UNAUTHENTICATED")
		if strings.Contains(invalid.Body.String(), invalidToken) {
			t.Fatalf("invalid bearer was reflected by %s: %s", action, invalid.Body.String())
		}

		for index, token := range deniedTokens {
			// RBAC executes before the body decoder, including its size bound.
			body := `{"note":"` + strings.Repeat("x", int(maxChangeRequestDecisionBodyBytes)+1) + `"}`
			assertStatus(
				request(action, body, token, fmt.Sprintf("decision-auth-denied-%s-%d", action, index)),
				http.StatusForbidden,
				"FORBIDDEN",
			)
		}

		auditsBeforeKeyFailure := len(seed.AuditEvents())
		assertStatus(request(action, `{}`, approverToken, ""), http.StatusBadRequest, "IDEMPOTENCY_KEY_REQUIRED")
		assertStatus(request(action, `{}`, approverToken, "short"), http.StatusBadRequest, "IDEMPOTENCY_KEY_REQUIRED")
		if got := len(seed.AuditEvents()); got != auditsBeforeKeyFailure {
			t.Fatalf("invalid %s idempotency header changed audit count: got %d want %d", action, got, auditsBeforeKeyFailure)
		}
	}

	persisted, err := seed.GetChangeRequest(context.Background(), cr.ID)
	if err != nil {
		t.Fatalf("GetChangeRequest returned error: %v", err)
	}
	if persisted.Status != models.ChangeRequestStatusPendingApproval || len(persisted.Approvals) != 0 {
		t.Fatalf("unauthorized or invalid-header decision mutated request: %#v", persisted)
	}
	assertNoDecisionSuccessAudit(t, seed.AuditEvents())
}

func TestChangeRequestDecisionRequesterSeparationContract(t *testing.T) {
	seed := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, seed, "decision-self-requester", []string{rbac.RoleDNSAdmin})
	requester, err := seed.GetUserByUsername(context.Background(), "decision-self-requester")
	if err != nil {
		t.Fatalf("GetUserByUsername returned error: %v", err)
	}
	rawAPIToken, tokenHash, tokenPrefix, err := auth.NewAPIToken()
	if err != nil {
		t.Fatalf("NewAPIToken returned error: %v", err)
	}
	if _, err := seed.CreateAPIToken(context.Background(), store.APITokenCreate{
		TokenHash:   tokenHash,
		TokenPrefix: tokenPrefix,
		DisplayName: "decision self API token",
		OwnerUserID: requester.ID,
		Scopes:      []string{string(rbac.PermissionApprovalsApprove)},
		ExpiresAt:   ptrTime(time.Now().UTC().Add(time.Hour)),
	}, audit.Event{EventType: "test", Action: "test.token", ObjectType: "api_token", Result: "success"}); err != nil {
		t.Fatalf("CreateAPIToken returned error: %v", err)
	}

	srv := newTestServerWithStore(seed, false)
	cr := createWorkflowRecordRequest(t, srv, requesterToken, "z1", "decision-self", "10.20.7.30")
	submitWorkflowRequest(t, srv, requesterToken, cr.ID)
	auditsBefore := len(seed.AuditEvents())

	for tokenIndex, token := range []string{requesterToken, rawAPIToken} {
		for _, action := range []string{"approve", "reject"} {
			note := "self-decision-note-must-not-leak"
			req := httptest.NewRequest(
				http.MethodPost,
				"/api/v1/change-requests/"+cr.ID+"/"+action,
				strings.NewReader(`{"note":"`+note+`"}`),
			)
			key := fmt.Sprintf("decision-self-%s-%d", action, tokenIndex)
			req.Header.Set("Idempotency-Key", key)
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)

			if tokenIndex == 1 {
				if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"code":"FORBIDDEN"`) {
					t.Fatalf("API-token self %s did not fail with generic human-principal denial: status=%d body=%s", action, rec.Code, rec.Body.String())
				}
				if strings.Contains(rec.Body.String(), note) || strings.Contains(rec.Body.String(), token) {
					t.Fatalf("API-token self %s response exposed note or bearer: %s", action, rec.Body.String())
				}
				continue
			}

			wantCode := "APPROVAL_DENIED"
			wantMessage := "requester cannot approve their own change request"
			if action == "reject" {
				wantCode = "REJECTION_DENIED"
				wantMessage = "requester cannot reject their own change request"
			}
			if rec.Code != http.StatusForbidden ||
				!strings.Contains(rec.Body.String(), `"code":"`+wantCode+`"`) ||
				!strings.Contains(rec.Body.String(), wantMessage) {
				t.Fatalf("self %s did not fail truthfully: status=%d body=%s", action, rec.Code, rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), note) || strings.Contains(rec.Body.String(), token) {
				t.Fatalf("self %s response exposed note or bearer: %s", action, rec.Body.String())
			}
		}
	}

	persisted, err := seed.GetChangeRequest(context.Background(), cr.ID)
	if err != nil {
		t.Fatalf("GetChangeRequest returned error: %v", err)
	}
	if persisted.Status != models.ChangeRequestStatusPendingApproval || len(persisted.Approvals) != 0 {
		t.Fatalf("self decision mutated request: %#v", persisted)
	}
	deniedEvents := seed.AuditEvents()[auditsBefore:]
	if len(deniedEvents) != 4 {
		t.Fatalf("expected four denied decision audits, got %#v", deniedEvents)
	}
	encoded, err := json.Marshal(deniedEvents)
	if err != nil {
		t.Fatalf("marshal denied audits: %v", err)
	}
	for _, forbidden := range []string{"self-decision-note-must-not-leak", requesterToken, rawAPIToken} {
		if bytes.Contains(encoded, []byte(forbidden)) {
			t.Fatalf("denied decision audit exposed sensitive value %q: %s", forbidden, encoded)
		}
	}
	for _, event := range deniedEvents {
		if event.Result != "denied" || event.ActorID == "" || event.ErrorCode == "" {
			t.Fatalf("denied decision audit lacks actor/error binding: %#v", event)
		}
		if event.Action != "authz.human_principal_required" && event.IdempotencyKey == "" {
			t.Fatalf("denied decision audit lacks idempotency binding: %#v", event)
		}
	}
	humanPrincipalDenials := 0
	selfDecisionDenials := 0
	for _, event := range deniedEvents {
		switch event.Action {
		case "authz.human_principal_required":
			humanPrincipalDenials++
		case "change_request.approved", "change_request.rejected":
			selfDecisionDenials++
		}
	}
	if humanPrincipalDenials != 2 || selfDecisionDenials != 2 {
		t.Fatalf("denial audit actions do not match human/self split: %#v", deniedEvents)
	}
}

func TestChangeRequestDecisionTerminalStateConflictIsNonMutating(t *testing.T) {
	seed := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, seed, "decision-conflict-requester", []string{rbac.RoleDNSAdmin})
	approverToken := addAuthenticatedUser(t, seed, "decision-conflict-approver", []string{rbac.RoleDNSAdmin})
	srv := newTestServerWithStore(seed, false)
	cr := createWorkflowRecordRequest(t, srv, requesterToken, "z1", "decision-conflict", "10.20.7.40")
	submitWorkflowRequest(t, srv, requesterToken, cr.ID)

	decision := func(action string, key string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/change-requests/"+cr.ID+"/"+action, strings.NewReader(`{}`))
		req.Header.Set("Idempotency-Key", key)
		authorize(req, approverToken)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	first := decision("reject", "decision-conflict-first")
	if first.Code != http.StatusOK {
		t.Fatalf("initial rejection failed: status=%d body=%s", first.Code, first.Body.String())
	}
	auditsAfterFirst := len(seed.AuditEvents())
	for index, action := range []string{"reject", "approve"} {
		rec := decision(action, fmt.Sprintf("decision-conflict-fresh-%d", index))
		if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `"code":"CHANGE_REQUEST_DECISION_CONFLICT"`) {
			t.Fatalf("%s after rejection must conflict truthfully: status=%d body=%s", action, rec.Code, rec.Body.String())
		}
		persisted, err := seed.GetChangeRequest(context.Background(), cr.ID)
		if err != nil {
			t.Fatalf("GetChangeRequest returned error: %v", err)
		}
		if persisted.Status != models.ChangeRequestStatusRejected || len(persisted.Approvals) != 1 {
			t.Fatalf("terminal conflict mutated request: %#v", persisted)
		}
		if got := len(seed.AuditEvents()); got != auditsAfterFirst {
			t.Fatalf("terminal conflict appended audit: got %d want %d", got, auditsAfterFirst)
		}
	}
}

func assertNoDecisionSuccessAudit(t *testing.T, events []audit.Event) {
	t.Helper()
	encoded, err := json.Marshal(events)
	if err != nil {
		t.Fatalf("marshal audit events: %v", err)
	}
	if bytes.Contains(encoded, []byte(`"action":"change_request.approved","result":"success"`)) ||
		bytes.Contains(encoded, []byte(`"action":"change_request.rejected","result":"success"`)) {
		t.Fatalf("unexpected successful decision audit: %s", encoded)
	}
}
