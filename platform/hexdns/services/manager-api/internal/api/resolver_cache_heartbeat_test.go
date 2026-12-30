package api

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"hexdns.local/manager-api/internal/models"
	"hexdns.local/manager-api/internal/rbac"
)

func TestAgentHeartbeatAdvertisesResolverCacheCapability(t *testing.T) {
	srv, adminToken, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	node, credential := enrollTestNode(t, srv, adminToken, "resolver-cache-capability-heartbeat")

	valid := httptest.NewRequest(http.MethodPost, "/api/v1/agent/heartbeat", bytes.NewBufferString(`{
  "hostname":"resolver-cache-capability-heartbeat",
  "roles":["resolver"],
  "capabilities":["resolver-cache-invalidation-v1"],
  "agentVersion":"test",
  "metadata":{"resolverCacheInvalidationEnabled":true},
  "serviceHealth":[{"service":"unbound","status":"healthy"}]
}`))
	authorize(valid, credential)
	validResult := httptest.NewRecorder()
	srv.Handler().ServeHTTP(validResult, valid)
	if validResult.Code != http.StatusOK {
		t.Fatalf("capability heartbeat = %d body=%s", validResult.Code, validResult.Body.String())
	}
	retained, err := st.GetNode(context.Background(), node.ID)
	if err != nil || len(retained.Capabilities) != 1 || retained.Capabilities[0] != models.NodeCapabilityResolverCacheInvalidation {
		t.Fatalf("retained node capabilities = %#v, error %v", retained.Capabilities, err)
	}
	health, err := st.GetNodeHealth(context.Background(), node.ID)
	if err != nil || health.Heartbeat == nil || len(health.Heartbeat.Capabilities) != 1 ||
		health.Heartbeat.Metadata["resolverCacheInvalidationEnabled"] != true {
		t.Fatalf("retained heartbeat = %#v, error %v", health.Heartbeat, err)
	}

	invalid := httptest.NewRequest(http.MethodPost, "/api/v1/agent/heartbeat", bytes.NewBufferString(`{
  "hostname":"resolver-cache-capability-heartbeat",
  "roles":["resolver"],
  "capabilities":["resolver-cache-invalidation-v1","resolver-cache-invalidation-v1"],
  "agentVersion":"test",
  "serviceHealth":[{"service":"unbound","status":"healthy"}]
}`))
	authorize(invalid, credential)
	invalidResult := httptest.NewRecorder()
	srv.Handler().ServeHTTP(invalidResult, invalid)
	if invalidResult.Code != http.StatusBadRequest || responseErrorCode(t, invalidResult) != "AGENT_HEARTBEAT_INVALID" {
		t.Fatalf("duplicate capability heartbeat = %d body=%s", invalidResult.Code, invalidResult.Body.String())
	}
}
