package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/rbac"
	"hexdns.local/manager-api/internal/store"
)

func TestNodeDesiredStateDeadLetterOperationsRequireExactAuthorizationAndInput(t *testing.T) {
	srv, adminToken, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	node, _ := enrollTestNode(t, srv, adminToken, "dead-letter-operations")
	setDesiredStateForApplyDelivery(t, srv, adminToken, node.ID, "dead-letter-v1", "dead-letter-desired-v1")
	deadLetterAPIDelivery(t, st, node.ID)

	appOwnerToken := addAuthenticatedUser(t, st, "appowner", []string{rbac.RoleAppOwner})
	denied := httptest.NewRequest(http.MethodGet, "/api/v1/nodes/"+node.ID+"/desired-state-deliveries?status=dead_letter", nil)
	authorize(denied, appOwnerToken)
	deniedRecorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(deniedRecorder, denied)
	if deniedRecorder.Code != http.StatusForbidden {
		t.Fatalf("unauthorized delivery inventory = %d body=%s", deniedRecorder.Code, deniedRecorder.Body.String())
	}

	list := httptest.NewRequest(http.MethodGet, "/api/v1/nodes/"+node.ID+"/desired-state-deliveries?status=dead_letter", nil)
	authorize(list, adminToken)
	listRecorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(listRecorder, list)
	if listRecorder.Code != http.StatusOK {
		t.Fatalf("list dead letters = %d body=%s", listRecorder.Code, listRecorder.Body.String())
	}
	if strings.Contains(listRecorder.Body.String(), "claimToken") || strings.Contains(listRecorder.Body.String(), "claim_token") || strings.Contains(listRecorder.Body.String(), "claimHash") {
		t.Fatalf("dead-letter inventory exposed claim material: %s", listRecorder.Body.String())
	}
	var envelope struct {
		Data []store.NodeDesiredStateDeliveryTask `json:"data"`
	}
	if err := json.Unmarshal(listRecorder.Body.Bytes(), &envelope); err != nil || len(envelope.Data) != 1 {
		t.Fatalf("decode dead-letter inventory: tasks=%#v error=%v", envelope.Data, err)
	}
	taskID := envelope.Data[0].ID

	invalidStatus := httptest.NewRequest(http.MethodGet, "/api/v1/nodes/"+node.ID+"/desired-state-deliveries?status=", nil)
	authorize(invalidStatus, adminToken)
	invalidStatusRecorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(invalidStatusRecorder, invalidStatus)
	if invalidStatusRecorder.Code != http.StatusBadRequest {
		t.Fatalf("empty status = %d body=%s", invalidStatusRecorder.Code, invalidStatusRecorder.Body.String())
	}

	missingKey := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/"+node.ID+"/desired-state-deliveries/"+taskID+"/disposition", bytes.NewBufferString(`{"action":"retry","reason":"confirmed safe retry"}`))
	authorize(missingKey, adminToken)
	missingKeyRecorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(missingKeyRecorder, missingKey)
	if missingKeyRecorder.Code != http.StatusBadRequest {
		t.Fatalf("missing idempotency key = %d body=%s", missingKeyRecorder.Code, missingKeyRecorder.Body.String())
	}

	unknownField := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/"+node.ID+"/desired-state-deliveries/"+taskID+"/disposition", bytes.NewBufferString(`{"action":"retry","reason":"confirmed safe retry","claimToken":"forbidden"}`))
	unknownField.Header.Set("Idempotency-Key", "dead-letter-unknown-field")
	authorize(unknownField, adminToken)
	unknownRecorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(unknownRecorder, unknownField)
	if unknownRecorder.Code != http.StatusBadRequest {
		t.Fatalf("unknown disposition field = %d body=%s", unknownRecorder.Code, unknownRecorder.Body.String())
	}

	invalidAction := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/"+node.ID+"/desired-state-deliveries/"+taskID+"/disposition", bytes.NewBufferString(`{"action":"replay","reason":"operator confirmed safe handling"}`))
	invalidAction.Header.Set("Idempotency-Key", "dead-letter-invalid-action")
	authorize(invalidAction, adminToken)
	invalidActionRecorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(invalidActionRecorder, invalidAction)
	if invalidActionRecorder.Code != http.StatusBadRequest || !strings.Contains(invalidActionRecorder.Body.String(), `"field":"action"`) {
		t.Fatalf("invalid action = %d body=%s", invalidActionRecorder.Code, invalidActionRecorder.Body.String())
	}

	auditsBeforeQueryDisposition := len(st.AuditEvents())
	queryDisposition := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/"+node.ID+"/desired-state-deliveries/"+taskID+"/disposition?action=query-disposition-secret", bytes.NewBufferString(`{"action":`))
	queryDisposition.Header.Set("Idempotency-Key", "dead-letter-query-disposition")
	authorize(queryDisposition, adminToken)
	queryDispositionRecorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(queryDispositionRecorder, queryDisposition)
	if queryDispositionRecorder.Code != http.StatusBadRequest || responseErrorCode(t, queryDispositionRecorder) != "INVALID_QUERY_PARAMETER" {
		t.Fatalf("query disposition status/code=%d/%s body=%s, want invalid query", queryDispositionRecorder.Code, responseErrorCode(t, queryDispositionRecorder), queryDispositionRecorder.Body.String())
	}
	if strings.Contains(queryDispositionRecorder.Body.String(), "query-disposition-secret") || strings.Contains(queryDispositionRecorder.Body.String(), taskID) {
		t.Fatalf("query disposition response exposed delivery material: %s", queryDispositionRecorder.Body.String())
	}
	afterQueryDisposition, err := st.ListNodeDesiredStateDeliveryTasks(context.Background(), node.ID, store.NodeDesiredStateDeliveryTaskFilter{Status: store.NodeDesiredStateTaskDeadLetter})
	if err != nil {
		t.Fatalf("list dead letters after query disposition: %v", err)
	}
	if len(afterQueryDisposition) != 1 || afterQueryDisposition[0].ID != taskID {
		t.Fatalf("query disposition mutated dead-letter task: %#v", afterQueryDisposition)
	}
	for _, event := range st.AuditEvents()[auditsBeforeQueryDisposition:] {
		if event.Action == "node.desired_state.delivery.dispositioned" {
			t.Fatalf("query disposition appended disposition audit: %#v", event)
		}
	}

	trailingJSON := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/"+node.ID+"/desired-state-deliveries/"+taskID+"/disposition", bytes.NewBufferString(`{"action":"retry","reason":"operator confirmed no effective activation"}{}`))
	trailingJSON.Header.Set("Idempotency-Key", "dead-letter-trailing-json")
	authorize(trailingJSON, adminToken)
	trailingJSONRecorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(trailingJSONRecorder, trailingJSON)
	if trailingJSONRecorder.Code != http.StatusBadRequest || responseErrorCode(t, trailingJSONRecorder) != "INVALID_JSON" {
		t.Fatalf("trailing disposition JSON = %d body=%s, want invalid JSON", trailingJSONRecorder.Code, trailingJSONRecorder.Body.String())
	}

	duplicateActionJSON := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/"+node.ID+"/desired-state-deliveries/"+taskID+"/disposition", bytes.NewBufferString(`{"action":"supersede","action":"retry","reason":"operator confirmed no effective activation"}`))
	duplicateActionJSON.Header.Set("Idempotency-Key", "dead-letter-duplicate-action-json")
	authorize(duplicateActionJSON, adminToken)
	duplicateActionRecorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(duplicateActionRecorder, duplicateActionJSON)
	if duplicateActionRecorder.Code != http.StatusBadRequest || responseErrorCode(t, duplicateActionRecorder) != "INVALID_JSON" {
		t.Fatalf("duplicate action disposition JSON = %d body=%s, want invalid JSON", duplicateActionRecorder.Code, duplicateActionRecorder.Body.String())
	}
	afterDuplicateAction, err := st.ListNodeDesiredStateDeliveryTasks(context.Background(), node.ID, store.NodeDesiredStateDeliveryTaskFilter{Status: store.NodeDesiredStateTaskDeadLetter})
	if err != nil {
		t.Fatalf("list dead letters after duplicate action JSON: %v", err)
	}
	if len(afterDuplicateAction) != 1 || afterDuplicateAction[0].ID != taskID {
		t.Fatalf("duplicate action disposition mutated dead-letter task: %#v", afterDuplicateAction)
	}

	retry := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/"+node.ID+"/desired-state-deliveries/"+taskID+"/disposition", bytes.NewBufferString(`{"action":"retry","reason":"operator confirmed no effective activation"}`))
	retry.Header.Set("Idempotency-Key", "dead-letter-retry-1")
	authorize(retry, adminToken)
	retryRecorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(retryRecorder, retry)
	if retryRecorder.Code != http.StatusOK || !strings.Contains(retryRecorder.Body.String(), `"status":"pending"`) {
		t.Fatalf("retry disposition = %d body=%s", retryRecorder.Code, retryRecorder.Body.String())
	}
	auditJSON, err := json.Marshal(st.AuditEvents())
	if err != nil {
		t.Fatalf("marshal audits: %v", err)
	}
	if strings.Contains(string(auditJSON), "claimToken") || strings.Contains(string(auditJSON), "claim_token") || strings.Contains(string(auditJSON), "claimHash") {
		t.Fatalf("audit history exposed claim material: %s", auditJSON)
	}

	duplicate := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/"+node.ID+"/desired-state-deliveries/"+taskID+"/disposition", bytes.NewBufferString(`{"action":"retry","reason":"operator confirmed no effective activation"}`))
	duplicate.Header.Set("Idempotency-Key", "dead-letter-retry-2")
	authorize(duplicate, adminToken)
	duplicateRecorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(duplicateRecorder, duplicate)
	if duplicateRecorder.Code != http.StatusConflict {
		t.Fatalf("duplicate disposition = %d body=%s", duplicateRecorder.Code, duplicateRecorder.Body.String())
	}
}

func deadLetterAPIDelivery(t *testing.T, st *store.SeedStore, nodeID string) {
	t.Helper()
	now := time.Now().UTC().Add(time.Minute)
	claim, err := st.ClaimNodeDesiredStateDelivery(context.Background(), nodeID, now, time.Second, nodeDeliveryAPIAudit("node.desired_state.claimed"))
	if err != nil {
		t.Fatalf("initial delivery claim: %v", err)
	}
	for attempt := 1; attempt <= store.DefaultNodeDesiredStateDeliveryMaxAttempts; attempt++ {
		expiresAt, parseErr := time.Parse(time.RFC3339Nano, claim.ClaimExpiresAt)
		if parseErr != nil {
			t.Fatalf("parse claim expiry: %v", parseErr)
		}
		if attempt == store.DefaultNodeDesiredStateDeliveryMaxAttempts {
			_, _ = st.ClaimNodeDesiredStateDelivery(context.Background(), nodeID, expiresAt.Add(time.Millisecond), time.Second, nodeDeliveryAPIAudit("node.desired_state.claimed"))
			return
		}
		recoveryAt := expiresAt.Add(time.Millisecond)
		if _, recoveryErr := st.ClaimNodeDesiredStateDelivery(context.Background(), nodeID, recoveryAt, time.Second, nodeDeliveryAPIAudit("node.desired_state.claimed")); !errors.Is(recoveryErr, store.ErrNotFound) {
			t.Fatalf("expire attempt %d: %v", attempt, recoveryErr)
		}
		claim, err = st.ClaimNodeDesiredStateDelivery(context.Background(), nodeID, recoveryAt.Add(time.Hour), time.Second, nodeDeliveryAPIAudit("node.desired_state.claimed"))
		if err != nil {
			t.Fatalf("reclaim attempt %d: %v", attempt+1, err)
		}
	}
}

func nodeDeliveryAPIAudit(action string) audit.Event {
	return audit.Event{EventType: "test", ActorID: "test", ActorType: "system", ActorDisplayName: "Test", Action: action, ObjectType: "node", Result: "success"}
}
