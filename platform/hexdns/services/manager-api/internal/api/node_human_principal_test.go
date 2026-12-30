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

func TestNodeAdministrationMutationsRejectMachinePrincipalBeforeStateChange(t *testing.T) {
	tests := []struct {
		name     string
		method   string
		path     func(nodeID string, tokenID string, taskID string) string
		body     string
		setup    func(*testing.T, *Server, *store.SeedStore, string) (nodeID string, tokenID string, taskID string)
		snapshot func(*testing.T, *store.SeedStore, string, string, string) any
	}{
		{
			name:   "enrollment token create",
			method: http.MethodPost,
			path:   func(string, string, string) string { return "/api/v1/nodes/enrollment-tokens" },
			body:   `{"allowedRoles":["resolver"],"allowedSite":"DC1"}`,
			snapshot: func(t *testing.T, st *store.SeedStore, _, _, _ string) any {
				t.Helper()
				tokens, err := st.ListNodeEnrollmentTokens(context.Background())
				if err != nil {
					t.Fatalf("ListNodeEnrollmentTokens: %v", err)
				}
				return tokens
			},
		},
		{
			name:   "enrollment token revoke",
			method: http.MethodDelete,
			path:   func(_ string, tokenID string, _ string) string { return "/api/v1/nodes/enrollment-tokens/" + tokenID },
			setup: func(t *testing.T, srv *Server, _ *store.SeedStore, humanToken string) (string, string, string) {
				t.Helper()
				return "", createNodeEnrollmentTokenForMachineDenial(t, srv, humanToken), ""
			},
			snapshot: func(t *testing.T, st *store.SeedStore, _, _, _ string) any {
				t.Helper()
				tokens, err := st.ListNodeEnrollmentTokens(context.Background())
				if err != nil {
					t.Fatalf("ListNodeEnrollmentTokens: %v", err)
				}
				return tokens
			},
		},
		{
			name:   "node update",
			method: http.MethodPatch,
			path:   func(nodeID string, _, _ string) string { return "/api/v1/nodes/" + nodeID },
			body:   `{"hostname":"machine-node-update"}`,
			setup:  seededNodeForMachineDenial,
			snapshot: func(t *testing.T, st *store.SeedStore, nodeID, _, _ string) any {
				t.Helper()
				node, err := st.GetNode(context.Background(), nodeID)
				if err != nil {
					t.Fatalf("GetNode: %v", err)
				}
				return node
			},
		},
		{
			name:   "node disable",
			method: http.MethodPost,
			path:   func(nodeID string, _, _ string) string { return "/api/v1/nodes/" + nodeID + "/disable" },
			setup:  seededNodeForMachineDenial,
			snapshot: func(t *testing.T, st *store.SeedStore, nodeID, _, _ string) any {
				t.Helper()
				node, err := st.GetNode(context.Background(), nodeID)
				if err != nil {
					t.Fatalf("GetNode: %v", err)
				}
				return node
			},
		},
		{
			name:   "desired state set",
			method: http.MethodPost,
			path:   func(nodeID string, _, _ string) string { return "/api/v1/nodes/" + nodeID + "/desired-state" },
			body:   `{"configVersion":"machine-node-desired-state","roles":["resolver"],"strictAirgap":true}`,
			setup:  seededNodeForMachineDenial,
			snapshot: func(t *testing.T, st *store.SeedStore, nodeID, _, _ string) any {
				t.Helper()
				desired, err := st.GetNodeDesiredState(context.Background(), nodeID)
				if err != nil && !errors.Is(err, store.ErrNotFound) {
					t.Fatalf("GetNodeDesiredState: %v", err)
				}
				return struct {
					Desired models.NodeDesiredState
					Exists  bool
				}{Desired: desired, Exists: err == nil}
			},
		},
		{
			name:   "delivery disposition",
			method: http.MethodPost,
			path: func(nodeID string, _ string, taskID string) string {
				return "/api/v1/nodes/" + nodeID + "/desired-state-deliveries/" + taskID + "/disposition"
			},
			body: `{"action":"retry","reason":"operator confirmed no effective activation"}`,
			setup: func(t *testing.T, srv *Server, st *store.SeedStore, humanToken string) (string, string, string) {
				t.Helper()
				node, _ := enrollTestNode(t, srv, humanToken, "machine-node-disposition")
				setDesiredStateForApplyDelivery(t, srv, humanToken, node.ID, "machine-node-disposition-v1", "machine-node-disposition-desired")
				deadLetterAPIDelivery(t, st, node.ID)
				tasks, err := st.ListNodeDesiredStateDeliveryTasks(context.Background(), node.ID, store.NodeDesiredStateDeliveryTaskFilter{Status: store.NodeDesiredStateTaskDeadLetter})
				if err != nil || len(tasks) != 1 {
					t.Fatalf("dead-letter tasks = %#v err=%v", tasks, err)
				}
				return node.ID, "", tasks[0].ID
			},
			snapshot: func(t *testing.T, st *store.SeedStore, nodeID, _, _ string) any {
				t.Helper()
				tasks, err := st.ListNodeDesiredStateDeliveryTasks(context.Background(), nodeID, store.NodeDesiredStateDeliveryTaskFilter{})
				if err != nil {
					t.Fatalf("ListNodeDesiredStateDeliveryTasks: %v", err)
				}
				return tasks
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			st := store.NewSeedStore()
			humanUsername := "node-machine-human-" + strings.ReplaceAll(test.name, " ", "-")
			humanToken := addAuthenticatedUser(t, st, humanUsername, []string{rbac.RolePlatformAdmin})
			owner, err := st.GetUserByUsername(context.Background(), humanUsername)
			if err != nil {
				t.Fatalf("GetUserByUsername: %v", err)
			}
			machineRaw, machineHash, machinePrefix, err := auth.NewAPIToken()
			if err != nil {
				t.Fatalf("NewAPIToken: %v", err)
			}
			machine, err := st.CreateAPIToken(context.Background(), store.APITokenCreate{
				TokenHash:   machineHash,
				TokenPrefix: machinePrefix,
				DisplayName: "node automation administrator",
				OwnerUserID: owner.ID,
				Scopes: []string{
					string(rbac.PermissionNodesRead),
					string(rbac.PermissionNodesEnroll),
					string(rbac.PermissionNodesWrite),
					string(rbac.PermissionNodesDisable),
					string(rbac.PermissionNodesDesiredState),
				},
			}, audit.Event{EventType: "test", Action: "test.api_token", ObjectType: "api_token", Result: "success"})
			if err != nil {
				t.Fatalf("CreateAPIToken: %v", err)
			}
			srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{})
			nodeID, tokenID, taskID := "", "", ""
			if test.setup != nil {
				nodeID, tokenID, taskID = test.setup(t, srv, st, humanToken)
			}
			before := test.snapshot(t, st, nodeID, tokenID, taskID)
			auditsBefore := len(st.AuditEvents())
			req := httptest.NewRequest(test.method, test.path(nodeID, tokenID, taskID), strings.NewReader(test.body))
			req.Header.Set("Idempotency-Key", "node-machine-denial-"+strings.ReplaceAll(test.name, " ", "-"))
			authorize(req, machineRaw)
			rec := httptest.NewRecorder()

			srv.Handler().ServeHTTP(rec, req)

			if rec.Code != http.StatusForbidden || responseErrorCode(t, rec) != "FORBIDDEN" {
				t.Fatalf("machine node %s status/code=%d/%s body=%s, want generic forbidden", test.name, rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
			if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Pragma") != "no-cache" {
				t.Fatalf("denial cache headers = Cache-Control %q Pragma %q, want no-store and no-cache",
					rec.Header().Get("Cache-Control"), rec.Header().Get("Pragma"))
			}
			for _, forbidden := range []string{machineRaw, machineHash, "machine-node", "machine node"} {
				if strings.Contains(rec.Body.String(), forbidden) {
					t.Fatalf("machine node denial exposed forbidden marker %q: %s", forbidden, rec.Body.String())
				}
			}
			after := test.snapshot(t, st, nodeID, tokenID, taskID)
			if !reflect.DeepEqual(before, after) {
				t.Fatalf("machine node %s mutated state before=%#v after=%#v", test.name, before, after)
			}
			newEvents := st.AuditEvents()[auditsBefore:]
			if len(newEvents) != 1 || newEvents[0].Action != "authz.human_principal_required" ||
				newEvents[0].Result != "denied" || newEvents[0].ActorType != auth.ActorTypeAPIToken ||
				newEvents[0].ActorID != machine.ID {
				t.Fatalf("denial audit = %#v, want one machine-principal denial", newEvents)
			}
			auditJSON, err := json.Marshal(newEvents)
			if err != nil {
				t.Fatalf("marshal denial audits: %v", err)
			}
			for _, forbidden := range []string{machineRaw, machineHash, "machine-node"} {
				if bytes.Contains(auditJSON, []byte(forbidden)) {
					t.Fatalf("machine node denial audit exposed forbidden marker %q: %s", forbidden, auditJSON)
				}
			}
		})
	}
}

func TestNodeAdministrationMutationsRejectQueryBeforeIdempotencyAndBody(t *testing.T) {
	tests := []struct {
		name        string
		method      string
		path        func(nodeID string, tokenID string, taskID string) string
		body        string
		setup       func(*testing.T, *Server, *store.SeedStore, string) (nodeID string, tokenID string, taskID string)
		snapshot    func(*testing.T, *store.SeedStore, string, string, string) any
		auditAction string
	}{
		{
			name:   "enrollment token create",
			method: http.MethodPost,
			path: func(string, string, string) string {
				return "/api/v1/nodes/enrollment-tokens?allowedSite=query-node-secret"
			},
			body: `{"allowedRoles":`,
			snapshot: func(t *testing.T, st *store.SeedStore, _, _, _ string) any {
				t.Helper()
				tokens, err := st.ListNodeEnrollmentTokens(context.Background())
				if err != nil {
					t.Fatalf("ListNodeEnrollmentTokens: %v", err)
				}
				return tokens
			},
			auditAction: "node.enrollment_token.create",
		},
		{
			name:   "enrollment token revoke",
			method: http.MethodDelete,
			path: func(_ string, tokenID string, _ string) string {
				return "/api/v1/nodes/enrollment-tokens/" + tokenID + "?reason=query-node-secret"
			},
			setup: func(t *testing.T, srv *Server, _ *store.SeedStore, humanToken string) (string, string, string) {
				t.Helper()
				return "", createNodeEnrollmentTokenForMachineDenial(t, srv, humanToken), ""
			},
			snapshot: func(t *testing.T, st *store.SeedStore, _, _, _ string) any {
				t.Helper()
				tokens, err := st.ListNodeEnrollmentTokens(context.Background())
				if err != nil {
					t.Fatalf("ListNodeEnrollmentTokens: %v", err)
				}
				return tokens
			},
			auditAction: "node.enrollment_token.revoke",
		},
		{
			name:   "node update",
			method: http.MethodPatch,
			path: func(nodeID string, _, _ string) string {
				return "/api/v1/nodes/" + nodeID + "?hostname=query-node-secret"
			},
			body:  `{"hostname":`,
			setup: seededNodeForMachineDenial,
			snapshot: func(t *testing.T, st *store.SeedStore, nodeID, _, _ string) any {
				t.Helper()
				node, err := st.GetNode(context.Background(), nodeID)
				if err != nil {
					t.Fatalf("GetNode: %v", err)
				}
				return node
			},
			auditAction: "node.update",
		},
		{
			name:   "node disable",
			method: http.MethodPost,
			path: func(nodeID string, _, _ string) string {
				return "/api/v1/nodes/" + nodeID + "/disable?reason=query-node-secret"
			},
			body:  `{"ignored":`,
			setup: seededNodeForMachineDenial,
			snapshot: func(t *testing.T, st *store.SeedStore, nodeID, _, _ string) any {
				t.Helper()
				node, err := st.GetNode(context.Background(), nodeID)
				if err != nil {
					t.Fatalf("GetNode: %v", err)
				}
				return node
			},
			auditAction: "node.disable",
		},
		{
			name:   "desired state set",
			method: http.MethodPost,
			path: func(nodeID string, _, _ string) string {
				return "/api/v1/nodes/" + nodeID + "/desired-state?configVersion=query-node-secret"
			},
			body:  `{"configVersion":`,
			setup: seededNodeForMachineDenial,
			snapshot: func(t *testing.T, st *store.SeedStore, nodeID, _, _ string) any {
				t.Helper()
				desired, err := st.GetNodeDesiredState(context.Background(), nodeID)
				if err != nil && !errors.Is(err, store.ErrNotFound) {
					t.Fatalf("GetNodeDesiredState: %v", err)
				}
				return struct {
					Desired models.NodeDesiredState
					Exists  bool
				}{Desired: desired, Exists: err == nil}
			},
			auditAction: "node.desired_state.set",
		},
		{
			name:   "delivery disposition",
			method: http.MethodPost,
			path: func(nodeID string, _ string, taskID string) string {
				return "/api/v1/nodes/" + nodeID + "/desired-state-deliveries/" + taskID + "/disposition?action=query-node-secret"
			},
			body: `{"action":`,
			setup: func(t *testing.T, srv *Server, st *store.SeedStore, humanToken string) (string, string, string) {
				t.Helper()
				node, _ := enrollTestNode(t, srv, humanToken, "node-query-disposition")
				setDesiredStateForApplyDelivery(t, srv, humanToken, node.ID, "node-query-disposition-v1", "node-query-disposition-desired")
				deadLetterAPIDelivery(t, st, node.ID)
				tasks, err := st.ListNodeDesiredStateDeliveryTasks(context.Background(), node.ID, store.NodeDesiredStateDeliveryTaskFilter{Status: store.NodeDesiredStateTaskDeadLetter})
				if err != nil || len(tasks) != 1 {
					t.Fatalf("dead-letter tasks = %#v err=%v", tasks, err)
				}
				return node.ID, "", tasks[0].ID
			},
			snapshot: func(t *testing.T, st *store.SeedStore, nodeID, _, _ string) any {
				t.Helper()
				tasks, err := st.ListNodeDesiredStateDeliveryTasks(context.Background(), nodeID, store.NodeDesiredStateDeliveryTaskFilter{})
				if err != nil {
					t.Fatalf("ListNodeDesiredStateDeliveryTasks: %v", err)
				}
				return tasks
			},
			auditAction: "node.desired_state.delivery.dispositioned",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			st := store.NewSeedStore()
			humanToken := addAuthenticatedUser(t, st, "node-query-human-"+strings.ReplaceAll(test.name, " ", "-"), []string{rbac.RolePlatformAdmin})
			srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{})
			nodeID, tokenID, taskID := "", "", ""
			if test.setup != nil {
				nodeID, tokenID, taskID = test.setup(t, srv, st, humanToken)
			}
			before := test.snapshot(t, st, nodeID, tokenID, taskID)
			auditsBefore := len(st.AuditEvents())
			req := httptest.NewRequest(test.method, test.path(nodeID, tokenID, taskID), strings.NewReader(test.body))
			authorize(req, humanToken)
			rec := httptest.NewRecorder()

			srv.Handler().ServeHTTP(rec, req)

			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_QUERY_PARAMETER" {
				t.Fatalf("query-bearing %s status/code=%d/%s body=%s, want invalid query",
					test.name, rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
			for _, forbidden := range []string{"IDEMPOTENCY_KEY_REQUIRED", "query-node-secret", nodeID, tokenID, taskID} {
				if forbidden != "" && strings.Contains(rec.Body.String(), forbidden) {
					t.Fatalf("query-bearing %s response exposed wrong boundary or request material %q: %s", test.name, forbidden, rec.Body.String())
				}
			}
			after := test.snapshot(t, st, nodeID, tokenID, taskID)
			if !reflect.DeepEqual(before, after) {
				t.Fatalf("query-bearing %s mutated state before=%#v after=%#v", test.name, before, after)
			}
			for _, event := range st.AuditEvents()[auditsBefore:] {
				if event.Action == test.auditAction {
					t.Fatalf("query-bearing %s appended mutation audit: %#v", test.name, event)
				}
			}
		})
	}
}

func seededNodeForMachineDenial(t *testing.T, _ *Server, _ *store.SeedStore, _ string) (string, string, string) {
	t.Helper()
	return "node-dc1-resolver", "", ""
}

func createNodeEnrollmentTokenForMachineDenial(t *testing.T, srv *Server, humanToken string) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/enrollment-tokens", strings.NewReader(`{"allowedRoles":["resolver"],"allowedSite":"DC1"}`))
	req.Header.Set("Idempotency-Key", "node-machine-setup-enrollment-token")
	authorize(req, humanToken)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("setup enrollment token status=%d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data nodeEnrollmentTokenResponse `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode enrollment token: %v", err)
	}
	if envelope.Data.EnrollmentToken.ID == "" || envelope.Data.Token == "" {
		t.Fatalf("setup enrollment token response incomplete: %#v", envelope.Data)
	}
	return envelope.Data.EnrollmentToken.ID
}
