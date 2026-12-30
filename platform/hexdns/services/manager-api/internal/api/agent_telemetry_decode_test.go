package api

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hexdns.local/manager-api/internal/rbac"
)

func TestAgentHeartbeatRejectsDuplicateTelemetryFieldsBeforeStateMutation(t *testing.T) {
	srv, adminToken, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	node, credential := enrollTestNode(t, srv, adminToken, "heartbeat-json-boundary")
	before, err := st.GetNode(context.Background(), node.ID)
	if err != nil {
		t.Fatalf("read node before duplicate heartbeat: %v", err)
	}

	body := `{"hostname":"heartbeat-json-boundary","roles":["resolver"],"agentVersion":"ambiguous-first","agentVersion":"ambiguous-last","serviceHealth":[{"service":"unbound","status":"healthy"}]}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/agent/heartbeat", bytes.NewBufferString(body))
	authorize(req, credential)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_JSON" {
		t.Fatalf("duplicate heartbeat telemetry status/code=%d/%s body=%s, want invalid JSON", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "ambiguous-first") || strings.Contains(rec.Body.String(), "ambiguous-last") {
		t.Fatalf("duplicate heartbeat response exposed telemetry material: %s", rec.Body.String())
	}
	after, err := st.GetNode(context.Background(), node.ID)
	if err != nil {
		t.Fatalf("read node after duplicate heartbeat: %v", err)
	}
	if after.AgentVersion != before.AgentVersion || after.LastHeartbeatAt != before.LastHeartbeatAt {
		t.Fatalf("duplicate heartbeat mutated node telemetry from version=%q heartbeat=%q to version=%q heartbeat=%q", before.AgentVersion, before.LastHeartbeatAt, after.AgentVersion, after.LastHeartbeatAt)
	}
	health, err := st.GetNodeHealth(context.Background(), node.ID)
	if err != nil {
		t.Fatalf("read node health after duplicate heartbeat: %v", err)
	}
	if health.Heartbeat != nil {
		t.Fatalf("duplicate heartbeat recorded health evidence: %#v", health.Heartbeat)
	}
}

func TestAgentPreflightRejectsDuplicateChecksBeforeStateMutation(t *testing.T) {
	srv, adminToken, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	node, credential := enrollTestNode(t, srv, adminToken, "preflight-json-boundary")

	body := `{"checks":[{"name":"ambiguous_first","severity":"pass","status":"pass"}],"checks":[{"name":"ambiguous_last","severity":"pass","status":"pass"}]}`
	rec := postAgentPreflight(t, srv, credential, body)

	if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_JSON" {
		t.Fatalf("duplicate preflight checks status/code=%d/%s body=%s, want invalid JSON", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "ambiguous_first") || strings.Contains(rec.Body.String(), "ambiguous_last") {
		t.Fatalf("duplicate preflight response exposed check material: %s", rec.Body.String())
	}
	health, err := st.GetNodeHealth(context.Background(), node.ID)
	if err != nil {
		t.Fatalf("read node health after duplicate preflight: %v", err)
	}
	if health.Preflight != nil {
		t.Fatalf("duplicate preflight recorded health evidence: %#v", health.Preflight)
	}
}

func TestAgentTelemetryPostRoutesRejectUnsupportedQueryBeforeBodyDecode(t *testing.T) {
	srv, adminToken, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	node, credential := enrollTestNode(t, srv, adminToken, "telemetry-query-boundary")
	before, err := st.GetNode(context.Background(), node.ID)
	if err != nil {
		t.Fatalf("read node before telemetry query: %v", err)
	}

	for _, tc := range []struct {
		name string
		path string
		body string
	}{
		{
			name: "heartbeat",
			path: "/api/v1/agent/heartbeat?agentVersion=query-heartbeat-secret",
			body: `{"agentVersion":`,
		},
		{
			name: "preflight",
			path: "/api/v1/agent/preflight?checks=query-preflight-secret",
			body: `{"checks":`,
		},
		{
			name: "service health",
			path: "/api/v1/agent/service-health?serviceHealth=query-service-health-secret",
			body: `{"serviceHealth":`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, tc.path, bytes.NewBufferString(tc.body))
			authorize(req, credential)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_QUERY_PARAMETER" {
				t.Fatalf("%s telemetry query status/code=%d/%s body=%s", tc.name, rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
			for _, forbidden := range []string{"query-heartbeat-secret", "query-preflight-secret", "query-service-health-secret"} {
				if strings.Contains(rec.Body.String(), forbidden) {
					t.Fatalf("%s telemetry query rejection leaked telemetry material %q: %s", tc.name, forbidden, rec.Body.String())
				}
			}
		})
	}

	after, err := st.GetNode(context.Background(), node.ID)
	if err != nil {
		t.Fatalf("read node after telemetry query: %v", err)
	}
	if after.AgentVersion != before.AgentVersion || after.LastHeartbeatAt != before.LastHeartbeatAt {
		t.Fatalf("query-bearing telemetry mutated node from version=%q heartbeat=%q to version=%q heartbeat=%q", before.AgentVersion, before.LastHeartbeatAt, after.AgentVersion, after.LastHeartbeatAt)
	}
	health, err := st.GetNodeHealth(context.Background(), node.ID)
	if err != nil {
		t.Fatalf("read node health after telemetry query: %v", err)
	}
	if health.Heartbeat != nil || health.Preflight != nil || len(health.ServiceHealth) != 0 {
		t.Fatalf("query-bearing telemetry recorded health evidence: %#v", health)
	}
}
