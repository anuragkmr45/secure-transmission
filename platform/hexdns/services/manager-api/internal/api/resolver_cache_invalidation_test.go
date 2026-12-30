package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/models"
	"hexdns.local/manager-api/internal/rbac"
	"hexdns.local/manager-api/internal/store"
)

func TestResolverCacheRequiresZoneFlush(t *testing.T) {
	for _, recordType := range []models.RecordType{"SOA", "NS", "DS", "DNSKEY", " dnskey "} {
		if !resolverCacheRequiresZoneFlush(recordType) {
			t.Errorf("resolverCacheRequiresZoneFlush(%q) = false, want true", recordType)
		}
	}
	for _, recordType := range []models.RecordType{"A", "AAAA", "CNAME", "TXT", "PTR", "MX", "SRV", "CAA"} {
		if resolverCacheRequiresZoneFlush(recordType) {
			t.Errorf("resolverCacheRequiresZoneFlush(%q) = true, want false", recordType)
		}
	}
}

func TestResolverCacheInvalidationAgentHTTPContractAndOwnership(t *testing.T) {
	srv, adminToken, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	srv.enableResolverCacheInvalidation = true
	node, credential := enrollTestNode(t, srv, adminToken, "resolver-cache-agent")
	_, otherCredential := enrollTestNode(t, srv, adminToken, "resolver-cache-other-agent")
	advertiseResolverCacheCapability(t, srv, credential, "resolver-cache-agent")
	advertiseResolverCacheCapability(t, srv, otherCredential, "resolver-cache-other-agent")

	zones, err := st.ListZones(context.Background())
	if err != nil || len(zones) == 0 {
		t.Fatalf("ListZones = %d zones, error %v", len(zones), err)
	}
	expectedHash := strings.Repeat("a", 64)
	created, err := st.CreateResolverCacheInvalidation(context.Background(), store.ResolverCacheInvalidationCreate{
		ZoneID: zones[0].ID, ZoneName: zones[0].Name,
		Scope: store.ResolverCacheInvalidationScopeRRSet, Action: store.ResolverCacheInvalidationFlushType,
		OwnerName: "www", RecordType: "A", ExpectedStateHash: expectedHash, ExpectedSOASerial: 42,
	}, audit.Event{EventType: "test", Action: "resolver_cache.test_created", ObjectType: "zone", Result: "success"})
	if err != nil || created.TargetCount < 2 || created.UnsupportedCount < 1 {
		t.Fatalf("CreateResolverCacheInvalidation = %#v, error %v", created, err)
	}

	withBody := httptest.NewRequest(http.MethodPost, "/api/v1/agent/resolver-cache-invalidations/claim", bytes.NewBufferString(`{}`))
	authorize(withBody, credential)
	withBodyResult := httptest.NewRecorder()
	srv.Handler().ServeHTTP(withBodyResult, withBody)
	if withBodyResult.Code != http.StatusBadRequest || responseErrorCode(t, withBodyResult) != "REQUEST_BODY_NOT_ALLOWED" {
		t.Fatalf("claim with body = %d body=%s", withBodyResult.Code, withBodyResult.Body.String())
	}

	claimRequest := httptest.NewRequest(http.MethodPost, "/api/v1/agent/resolver-cache-invalidations/claim", nil)
	authorize(claimRequest, credential)
	claimResult := httptest.NewRecorder()
	srv.Handler().ServeHTTP(claimResult, claimRequest)
	if claimResult.Code != http.StatusOK {
		t.Fatalf("claim = %d body=%s", claimResult.Code, claimResult.Body.String())
	}
	var claimEnvelope struct {
		Data store.ResolverCacheInvalidationClaim `json:"data"`
	}
	if err := json.Unmarshal(claimResult.Body.Bytes(), &claimEnvelope); err != nil {
		t.Fatalf("decode claim: %v", err)
	}
	claim := claimEnvelope.Data
	if claim.TaskID == "" || claim.ClaimToken == "" || claim.Event.ExpectedStateHash != expectedHash || claim.Event.Tasks != nil {
		t.Fatalf("claim payload = %#v", claim)
	}

	renewBody, _ := json.Marshal(map[string]string{"taskId": claim.TaskID, "claimToken": claim.ClaimToken})
	renewRequest := httptest.NewRequest(http.MethodPost, "/api/v1/agent/resolver-cache-invalidations/claim/renew", bytes.NewReader(renewBody))
	authorize(renewRequest, credential)
	renewResult := httptest.NewRecorder()
	srv.Handler().ServeHTTP(renewResult, renewRequest)
	if renewResult.Code != http.StatusOK || strings.Contains(renewResult.Body.String(), claim.ClaimToken) {
		t.Fatalf("renew = %d body=%s", renewResult.Code, renewResult.Body.String())
	}

	unknownField := httptest.NewRequest(http.MethodPost, "/api/v1/agent/resolver-cache-invalidations/"+claim.TaskID+"/result", bytes.NewBufferString(`{"claimToken":"`+claim.ClaimToken+`","status":"succeeded","observedStateHash":"`+expectedHash+`","observedSoaSerial":42,"unexpected":true}`))
	authorize(unknownField, credential)
	unknownResult := httptest.NewRecorder()
	srv.Handler().ServeHTTP(unknownResult, unknownField)
	if unknownResult.Code != http.StatusBadRequest {
		t.Fatalf("unknown result field = %d body=%s", unknownResult.Code, unknownResult.Body.String())
	}

	resultBody := `{"claimToken":"` + claim.ClaimToken + `","status":"succeeded","observedStateHash":"` + expectedHash + `","observedSoaSerial":42,"rcode":"NOERROR"}`
	crossNode := httptest.NewRequest(http.MethodPost, "/api/v1/agent/resolver-cache-invalidations/"+claim.TaskID+"/result", bytes.NewBufferString(resultBody))
	authorize(crossNode, otherCredential)
	crossNodeResult := httptest.NewRecorder()
	srv.Handler().ServeHTTP(crossNodeResult, crossNode)
	if crossNodeResult.Code != http.StatusNotFound || strings.Contains(crossNodeResult.Body.String(), claim.ClaimToken) {
		t.Fatalf("cross-node result = %d body=%s", crossNodeResult.Code, crossNodeResult.Body.String())
	}

	for attempt := 0; attempt < 2; attempt++ {
		resultRequest := httptest.NewRequest(http.MethodPost, "/api/v1/agent/resolver-cache-invalidations/"+claim.TaskID+"/result", bytes.NewBufferString(resultBody))
		authorize(resultRequest, credential)
		result := httptest.NewRecorder()
		srv.Handler().ServeHTTP(result, resultRequest)
		if result.Code != http.StatusOK || responseDataString(t, result, "status") != string(store.ResolverCacheInvalidationTaskSucceeded) {
			t.Fatalf("result attempt %d = %d body=%s", attempt+1, result.Code, result.Body.String())
		}
	}
	conflictingReplay := httptest.NewRequest(http.MethodPost, "/api/v1/agent/resolver-cache-invalidations/"+claim.TaskID+"/result", bytes.NewBufferString(strings.Replace(resultBody, `"rcode":"NOERROR"`, `"rcode":"NXDOMAIN"`, 1)))
	authorize(conflictingReplay, credential)
	conflictingReplayResult := httptest.NewRecorder()
	srv.Handler().ServeHTTP(conflictingReplayResult, conflictingReplay)
	if conflictingReplayResult.Code != http.StatusConflict || strings.Contains(conflictingReplayResult.Body.String(), claim.ClaimToken) {
		t.Fatalf("conflicting result replay = %d body=%s", conflictingReplayResult.Code, conflictingReplayResult.Body.String())
	}

	inventoryRequest := httptest.NewRequest(http.MethodGet, "/api/v1/zones/"+zones[0].ID+"/resolver-cache-invalidations", nil)
	authorize(inventoryRequest, adminToken)
	inventory := httptest.NewRecorder()
	srv.Handler().ServeHTTP(inventory, inventoryRequest)
	if inventory.Code != http.StatusOK || !strings.Contains(inventory.Body.String(), node.ID) || strings.Contains(inventory.Body.String(), claim.ClaimToken) {
		t.Fatalf("inventory = %d body=%s", inventory.Code, inventory.Body.String())
	}
	missingInventoryRequest := httptest.NewRequest(http.MethodGet, "/api/v1/zones/missing-zone/resolver-cache-invalidations", nil)
	authorize(missingInventoryRequest, adminToken)
	missingInventory := httptest.NewRecorder()
	srv.Handler().ServeHTTP(missingInventory, missingInventoryRequest)
	if missingInventory.Code != http.StatusNotFound {
		t.Fatalf("missing zone inventory = %d body=%s", missingInventory.Code, missingInventory.Body.String())
	}
	for _, event := range st.AuditEvents() {
		encoded, marshalErr := json.Marshal(event)
		if marshalErr != nil {
			t.Fatalf("marshal audit event: %v", marshalErr)
		}
		if strings.Contains(string(encoded), claim.ClaimToken) {
			t.Fatalf("audit event exposed resolver claim token: %s", encoded)
		}
	}
}

func advertiseResolverCacheCapability(t *testing.T, srv *Server, credential string, hostname string) {
	t.Helper()
	body := `{"hostname":"` + hostname + `","roles":["resolver"],"capabilities":["resolver-cache-invalidation-v1"],"agentVersion":"test","serviceHealth":[{"service":"unbound","status":"healthy"}]}`
	request := httptest.NewRequest(http.MethodPost, "/api/v1/agent/heartbeat", bytes.NewBufferString(body))
	authorize(request, credential)
	result := httptest.NewRecorder()
	srv.Handler().ServeHTTP(result, request)
	if result.Code != http.StatusOK {
		t.Fatalf("advertise resolver capability for %s = %d body=%s", hostname, result.Code, result.Body.String())
	}
}
