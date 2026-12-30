package api

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hexdns.local/manager-api/internal/rbac"
)

func TestAgentPreflightRejectsMalformedChecks(t *testing.T) {
	srv, adminToken, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	node, credential := enrollTestNode(t, srv, adminToken, "preflight-invalid")

	for _, tc := range []struct {
		name string
		body string
	}{
		{name: "missing checks", body: `{}`},
		{name: "empty checks", body: `{"checks":[]}`},
		{name: "too many checks", body: `{"checks":[` + strings.TrimSuffix(strings.Repeat(`{"name":"disk_space","severity":"pass","status":"pass"},`, 65), ",") + `]}`},
		{name: "blank name", body: `{"checks":[{"name":"","severity":"pass","status":"pass"}]}`},
		{name: "untrimmed status", body: `{"checks":[{"name":"disk_space","severity":"pass","status":"pass "}]}`},
		{name: "unsupported severity", body: `{"checks":[{"name":"disk_space","severity":"critical","status":"fail"}]}`},
		{name: "multiline detail", body: `{"checks":[{"name":"disk_space","severity":"pass","status":"pass","detail":"ok\nsecret"}]}`},
		{name: "form-feed detail", body: "{\"checks\":[{\"name\":\"disk_space\",\"severity\":\"pass\",\"status\":\"pass\",\"detail\":\"ok\\fsecret\"}]}"},
		{name: "invalid utf8 detail", body: `{"checks":[{"name":"disk_space","severity":"pass","status":"pass","detail":` + string(append([]byte{'"', 'b', 'a', 'd', '-'}, 0xff, '"')) + `}]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := postAgentPreflight(t, srv, credential, tc.body)
			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "AGENT_PREFLIGHT_INVALID" {
				t.Fatalf("invalid preflight status/code=%d/%s body=%s", rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
		})
	}

	health, err := st.GetNodeHealth(context.Background(), node.ID)
	if err != nil {
		t.Fatalf("GetNodeHealth: %v", err)
	}
	if health.Preflight != nil {
		t.Fatalf("invalid preflight mutated node health: %#v", health.Preflight)
	}
}

func TestAgentPreflightRecordsBoundedChecks(t *testing.T) {
	srv, adminToken, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	node, credential := enrollTestNode(t, srv, adminToken, "preflight-valid")
	body := fmt.Sprintf(`{"checks":[{"name":"zone_writer_gateway","severity":"pass","status":"pass","detail":%q}]}`, "gateway accepted protocol probe")

	rec := postAgentPreflight(t, srv, credential, body)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid preflight status=%d body=%s", rec.Code, rec.Body.String())
	}

	health, err := st.GetNodeHealth(context.Background(), node.ID)
	if err != nil {
		t.Fatalf("GetNodeHealth: %v", err)
	}
	if health.Preflight == nil || len(health.Preflight.Checks) != 1 || health.Preflight.Checks[0].Name != "zone_writer_gateway" {
		t.Fatalf("stored preflight = %#v", health.Preflight)
	}
}

func postAgentPreflight(t *testing.T, srv *Server, credential string, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/agent/preflight", bytes.NewBufferString(body))
	req.Header.Set("Authorization", "Bearer "+credential)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}
