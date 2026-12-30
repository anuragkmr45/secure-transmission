package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/auth"
	"hexdns.local/manager-api/internal/dns"
	"hexdns.local/manager-api/internal/models"
	"hexdns.local/manager-api/internal/rbac"
	"hexdns.local/manager-api/internal/signing"
	"hexdns.local/manager-api/internal/store"
	"hexdns.local/manager-api/internal/validation"
)

func TestHexShieldCapabilitiesAdvertisesDNS01DelegationTruth(t *testing.T) {
	seed := store.NewSeedStore()
	srv := newTestServerWithSlice7Config(seed, dns.NewMockProvider(nil), ServerConfig{EnableZoneChangeSets: true})
	token := addScopedHexShieldToken(t, seed, []string{string(rbac.PermissionHexShieldRead)})
	req := httptest.NewRequest(http.MethodGet, "/api/v1/integrations/hexshield/capabilities", nil)
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("capabilities status=%d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode capabilities: %v", err)
	}
	dns01, ok := envelope.Data["dns01"].(map[string]any)
	if !ok {
		t.Fatalf("capabilities missing dns01 delegation: %s", rec.Body.String())
	}
	if got := fmt.Sprint(dns01["integration"]); got != "acme-dns01" {
		t.Fatalf("dns01 integration = %q", got)
	}
	operations, ok := envelope.Data["operations"].([]any)
	if !ok {
		t.Fatalf("capabilities missing operations: %#v", envelope.Data)
	}
	advertisedOperations := make(map[string]bool, len(operations))
	for _, operation := range operations {
		advertisedOperations[fmt.Sprint(operation)] = true
	}
	for _, method := range []string{"RequestApplicationRecordRemoval", "GetApplicationRecordTombstone"} {
		if !advertisedOperations[method] {
			t.Fatalf("capabilities missing retirement operation %s", method)
		}
	}
	routes, ok := dns01["routes"].(map[string]any)
	if !ok {
		t.Fatalf("capabilities missing dns01 routes: %#v", dns01)
	}
	for operation, route := range map[string]string{
		"RequestDNS01Present":      "/api/v1/integrations/acme-dns01/present",
		"GetDNS01Status":           "/api/v1/integrations/acme-dns01/status/{intentId}",
		"RequestDNS01Cleanup":      "/api/v1/integrations/acme-dns01/cleanup",
		"RequestDNS01CleanupStale": "/api/v1/integrations/acme-dns01/cleanup-stale",
		"CheckDNS01Propagation":    "/api/v1/integrations/acme-dns01/check",
	} {
		if !advertisedOperations[operation] {
			t.Fatalf("capabilities operations missing DNS-01 operation %s", operation)
		}
		if got := fmt.Sprint(routes[operation]); got != route {
			t.Fatalf("dns01 route %s = %q, want %q", operation, got, route)
		}
	}
	truth, ok := dns01["truthModel"].(map[string]any)
	if !ok {
		t.Fatalf("capabilities missing dns01 truth model: %#v", dns01)
	}
	if got := fmt.Sprint(truth["acceptedIntentStatus"]); got != "intent_recorded" {
		t.Fatalf("acceptedIntentStatus = %q", got)
	}
	for _, needle := range []string{"agent_applied", "authoritative_dns_live", "dns01_propagated", "fenced_agent_publication", "authoritative_txt_observation"} {
		if !strings.Contains(rec.Body.String(), needle) {
			t.Fatalf("capabilities missing DNS-01 truth marker %q: %s", needle, rec.Body.String())
		}
	}
}

func TestHexShieldApplicationRecordRequestUsesCompleteRRSetChangeSet(t *testing.T) {
	seed := store.NewSeedStore()
	srv := newTestServerWithSlice7Config(seed, dns.NewMockProvider(nil), ServerConfig{EnableZoneChangeSets: true})
	token := addScopedHexShieldToken(t, seed, []string{
		string(rbac.PermissionHexShieldRead),
		string(rbac.PermissionHexShieldApplicationRecordsWrite),
		"hexshield:zone:prod.corp.internal.",
		"hexshield:environment:prod",
		"hexshield:site:dc1",
		"hexshield:application:checkout",
		"hexshield:fqdn:hexshield-app.prod.corp.internal.",
		"hexshield:record-type:A",
		"hexshield:gateway:gw-prod-edge-1",
		"hexshield:gateway-value:A:10.20.4.11",
		"hexshield:gateway-value:A:10.20.4.12",
		"hexshield:max-ttl:300",
	})
	baseline, err := seed.GetZoneDesiredState(context.Background(), "z2")
	if err != nil {
		t.Fatalf("GetZoneDesiredState baseline: %v", err)
	}
	baselineSOASerial := hexShieldTestSOASerial(t, baseline)

	body := hexShieldApplicationRecordTestBody("hexshield-app.prod.corp.internal.", "A", []string{"10.20.4.12", "10.20.4.11"}, []string{"10.20.4.11", "10.20.4.12"}, false, 300)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/hexshield/application-records", bytes.NewBufferString(body))
	req.Header.Set("Idempotency-Key", "hexshield-app-record-1")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("request status=%d body=%s", rec.Code, rec.Body.String())
	}
	response := decodeHexShieldResponse(t, rec)
	if response.RequestID != "hexshield-app-record-1" ||
		response.ChangeID == "" ||
		response.DesiredGeneration != 1 ||
		response.DeliveryStatus != "desired_state_recorded" ||
		response.AgentStatus != "pending_agent_delivery" ||
		response.AppliedStatus != "not_applied" ||
		response.CreatedAt == "" ||
		response.UpdatedAt != response.CreatedAt ||
		!strings.HasPrefix(response.AuditEvidenceReference, "zone_change_set:") {
		t.Fatalf("unexpected HexShield response: %#v", response)
	}
	if response.DesiredRecordSet == nil || response.DesiredRecordSet.Name != "hexshield-app" || response.DesiredRecordSet.Type != models.RecordTypeA || response.DesiredRecordSet.TTL != 300 {
		t.Fatalf("desired record set = %#v", response.DesiredRecordSet)
	}
	if got := strings.Join(response.DesiredRecordSet.Values, ","); got != "10.20.4.11,10.20.4.12" {
		t.Fatalf("canonical desired RRset values = %q", got)
	}
	if strings.Contains(rec.Body.String(), "recordSetHash") {
		t.Fatalf("HexShield application-record response leaked internal recordSetHash: %s", rec.Body.String())
	}
	after, err := seed.GetZoneDesiredState(context.Background(), "z2")
	if err != nil {
		t.Fatalf("GetZoneDesiredState after HexShield request: %v", err)
	}
	if got := hexShieldTestSOASerial(t, after); got != baselineSOASerial+1 {
		t.Fatalf("HexShield SOA serial = %d, want %d", got, baselineSOASerial+1)
	}

	changeRead := httptest.NewRequest(http.MethodGet, "/api/v1/integrations/hexshield/application-records/"+response.ChangeID, nil)
	authorize(changeRead, token)
	changeReadRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(changeReadRec, changeRead)
	if changeReadRec.Code != http.StatusOK {
		t.Fatalf("change read status=%d body=%s", changeReadRec.Code, changeReadRec.Body.String())
	}
	changeResponse := decodeHexShieldResponse(t, changeReadRec)
	if changeResponse.RequestID != "hexshield-app-record-1" ||
		changeResponse.ServiceIdentity != "hexshield-prod" ||
		changeResponse.ApplicationID != "checkout" ||
		changeResponse.ApplicationGeneration != "42" ||
		changeResponse.ApplicationOwner != "payments-team" ||
		changeResponse.Environment != "prod" ||
		changeResponse.Site != "dc1" ||
		changeResponse.Namespace != "payments" ||
		changeResponse.FQDN != "hexshield-app.prod.corp.internal." ||
		changeResponse.RecordName != "hexshield-app" ||
		changeResponse.RecordType != models.RecordTypeA ||
		changeResponse.TTL != 300 ||
		strings.Join(changeResponse.Values, ",") != "10.20.4.11,10.20.4.12" ||
		changeResponse.GatewayClusterID != "gw-prod-edge-1" ||
		changeResponse.DesiredRecordSet == nil {
		t.Fatalf("change read did not return retained HexShield binding: %#v", changeResponse)
	}
	mismatchedRead := httptest.NewRequest(http.MethodGet, "/api/v1/integrations/hexshield/application-records/"+response.ChangeID+"/observed-state?fqdn=other.prod.corp.internal.&recordType=A", nil)
	authorize(mismatchedRead, token)
	mismatchedReadRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(mismatchedReadRec, mismatchedRead)
	if mismatchedReadRec.Code != http.StatusBadRequest || responseErrorCode(t, mismatchedReadRec) != "HEXSHIELD_APP_RECORD_FILTER_MISMATCH" {
		t.Fatalf("mismatched read filter status/code=%d/%s body=%s", mismatchedReadRec.Code, responseErrorCode(t, mismatchedReadRec), mismatchedReadRec.Body.String())
	}

	read := httptest.NewRequest(http.MethodGet, "/api/v1/integrations/hexshield/application-records/"+response.ChangeID+"/desired-state?fqdn=hexshield-app.prod.corp.internal.&recordType=A", nil)
	authorize(read, token)
	readRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(readRec, read)
	if readRec.Code != http.StatusOK || !strings.Contains(readRec.Body.String(), `"applicationRecord"`) || !strings.Contains(readRec.Body.String(), `"desiredGeneration":1`) {
		t.Fatalf("desired-state status=%d body=%s", readRec.Code, readRec.Body.String())
	}
	for _, leaked := range []string{"recordSetHash", "zoneId", "schemaVersion", "canonicalizerVersion", "zoneGeneration", "desiredZoneHash", "managed"} {
		if strings.Contains(readRec.Body.String(), leaked) {
			t.Fatalf("HexShield desired-state response leaked internal field %q: %s", leaked, readRec.Body.String())
		}
	}

	replay := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/hexshield/application-records", bytes.NewBufferString(body))
	replay.Header.Set("Idempotency-Key", "hexshield-app-record-1")
	authorize(replay, token)
	replayRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(replayRec, replay)
	if replayRec.Code != http.StatusOK {
		t.Fatalf("replay status=%d body=%s", replayRec.Code, replayRec.Body.String())
	}
	replayedState, err := seed.GetZoneDesiredState(context.Background(), "z2")
	if err != nil {
		t.Fatalf("GetZoneDesiredState after replay: %v", err)
	}
	if got := hexShieldTestSOASerial(t, replayedState); got != baselineSOASerial+1 {
		t.Fatalf("HexShield replay SOA serial = %d, want unchanged %d", got, baselineSOASerial+1)
	}
}

func TestHexShieldApplicationRecordRejectsUnsupportedQueryBeforeChangeSet(t *testing.T) {
	for _, variant := range []struct {
		name               string
		includeIdempotency bool
	}{
		{name: "with idempotency key", includeIdempotency: true},
		{name: "without idempotency key", includeIdempotency: false},
	} {
		t.Run(variant.name, func(t *testing.T) {
			seed := store.NewSeedStore()
			srv := newTestServerWithSlice7Config(seed, dns.NewMockProvider(nil), ServerConfig{EnableZoneChangeSets: true})
			token := addScopedHexShieldToken(t, seed, []string{
				string(rbac.PermissionHexShieldApplicationRecordsWrite),
				"hexshield:zone:prod.corp.internal.",
				"hexshield:environment:prod",
				"hexshield:site:dc1",
				"hexshield:application:checkout",
				"hexshield:fqdn:query-hexshield-secret.prod.corp.internal.",
				"hexshield:record-type:A",
				"hexshield:gateway:gw-prod-edge-1",
				"hexshield:gateway-value:A:10.20.4.13",
				"hexshield:max-ttl:300",
			})
			before, err := seed.GetZoneDesiredState(context.Background(), "z2")
			if err != nil {
				t.Fatalf("GetZoneDesiredState before query mutation: %v", err)
			}
			auditsBefore := len(seed.AuditEvents())
			body := hexShieldApplicationRecordTestBody("query-hexshield-secret.prod.corp.internal.", "A", []string{"10.20.4.13"}, []string{"10.20.4.13"}, false, 300)
			req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/hexshield/application-records?fqdn=query-hexshield-secret.prod.corp.internal.", bytes.NewBufferString(body))
			if variant.includeIdempotency {
				req.Header.Set("Idempotency-Key", "hexshield-query-"+strings.ReplaceAll(variant.name, " ", "-"))
			}
			authorize(req, token)
			rec := httptest.NewRecorder()

			srv.Handler().ServeHTTP(rec, req)

			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_QUERY_PARAMETER" {
				t.Fatalf("query HexShield application-record %s status/code=%d/%s body=%s, want invalid query parameter", variant.name, rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
			for _, forbidden := range []string{"IDEMPOTENCY_KEY_REQUIRED", "query-hexshield-secret", "10.20.4.13"} {
				if strings.Contains(rec.Body.String(), forbidden) {
					t.Fatalf("query HexShield application-record %s response exposed forbidden marker %q: %s", variant.name, forbidden, rec.Body.String())
				}
			}
			after, err := seed.GetZoneDesiredState(context.Background(), "z2")
			if err != nil {
				t.Fatalf("GetZoneDesiredState after query mutation: %v", err)
			}
			if !reflect.DeepEqual(after, before) {
				t.Fatalf("query HexShield application-record %s mutated desired state:\nbefore=%#v\nafter=%#v", variant.name, before, after)
			}
			if got := len(seed.AuditEvents()); got != auditsBefore {
				t.Fatalf("query HexShield application-record %s changed audit count: got %d want %d events=%#v", variant.name, got, auditsBefore, seed.AuditEvents()[auditsBefore:])
			}
		})
	}
}

func TestHexShieldApplicationRecordReadsRejectUnsupportedQueryBeforeChangeLookup(t *testing.T) {
	seed := store.NewSeedStore()
	srv := newTestServerWithSlice7Config(seed, dns.NewMockProvider(nil), ServerConfig{EnableZoneChangeSets: true})
	token := addScopedHexShieldToken(t, seed, []string{string(rbac.PermissionHexShieldRead)})
	for _, path := range []string{
		"/api/v1/integrations/hexshield/application-records/missing-change-id?include=query-hexshield-secret",
		"/api/v1/integrations/hexshield/application-records/missing-change-id/desired-state?include=query-hexshield-secret",
		"/api/v1/integrations/hexshield/application-records/missing-change-id/observed-state?include=query-hexshield-secret",
		"/api/v1/integrations/hexshield/application-records/missing-change-id/authoritative-verification?include=query-hexshield-secret",
	} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		authorize(req, token)
		rec := httptest.NewRecorder()

		srv.Handler().ServeHTTP(rec, req)

		if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_QUERY_PARAMETER" {
			t.Fatalf("HexShield read %s status/code=%d/%s body=%s, want invalid query before change lookup", path, rec.Code, responseErrorCode(t, rec), rec.Body.String())
		}
		for _, forbidden := range []string{"missing-change-id", "query-hexshield-secret", "not found", "HEXSHIELD_APP_RECORD_CHANGE_GET_FAILED"} {
			if strings.Contains(rec.Body.String(), forbidden) {
				t.Fatalf("HexShield read %s leaked forbidden marker %q before query rejection: %s", path, forbidden, rec.Body.String())
			}
		}
	}
}

func TestHexShieldApplicationRecordObservedStateUsesIndependentEvidence(t *testing.T) {
	seed := store.NewSeedStore()
	srv := newTestServerWithSlice7Config(seed, dns.NewMockProvider(nil), ServerConfig{EnableZoneChangeSets: true})
	token := addScopedHexShieldToken(t, seed, []string{
		string(rbac.PermissionHexShieldRead),
		string(rbac.PermissionHexShieldApplicationRecordsWrite),
		"hexshield:zone:prod.corp.internal.",
		"hexshield:environment:prod",
		"hexshield:site:dc1",
		"hexshield:application:checkout",
		"hexshield:fqdn:hexshield-observed.prod.corp.internal.",
		"hexshield:record-type:A",
		"hexshield:gateway:gw-prod-edge-1",
		"hexshield:gateway-value:A:10.20.4.21",
		"hexshield:gateway-value:A:10.20.4.22",
		"hexshield:max-ttl:300",
	})
	body := hexShieldApplicationRecordTestBody("hexshield-observed.prod.corp.internal.", "A", []string{"10.20.4.21", "10.20.4.22"}, []string{"10.20.4.22", "10.20.4.21"}, false, 300)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/hexshield/application-records", bytes.NewBufferString(body))
	req.Header.Set("Idempotency-Key", "hexshield-app-record-observed")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("request status=%d body=%s", rec.Code, rec.Body.String())
	}
	response := decodeHexShieldResponse(t, rec)
	desiredState, err := seed.GetZoneDesiredState(context.Background(), "z2")
	if err != nil {
		t.Fatalf("GetZoneDesiredState after HexShield request: %v", err)
	}
	desiredSOASerial := hexShieldTestSOASerial(t, desiredState)

	staleArtifact := hexShieldObservedArtifact(t, "z2", "prod.corp.internal.", "hexshield-observed.prod.corp.internal.", "A", []string{"10.20.4.21", "10.20.4.22"}, 300, response.DesiredGeneration-1)
	if _, err := seed.RecordZoneObservedState(context.Background(), "z2", staleArtifact, audit.Event{EventType: "test", Action: "test.observed.stale_generation", ObjectType: "zone", ObjectID: "z2", Result: "success"}); err != nil {
		t.Fatalf("RecordZoneObservedState stale generation: %v", err)
	}
	stale := httptest.NewRequest(http.MethodGet, "/api/v1/integrations/hexshield/application-records/"+response.ChangeID+"/authoritative-verification?fqdn=hexshield-observed.prod.corp.internal.&recordType=A", nil)
	authorize(stale, token)
	staleRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(staleRec, stale)
	if staleRec.Code != http.StatusOK {
		t.Fatalf("stale observed status=%d body=%s", staleRec.Code, staleRec.Body.String())
	}
	if !strings.Contains(staleRec.Body.String(), `"authoritativeVerification":"mismatch"`) ||
		!strings.Contains(staleRec.Body.String(), `"failureCode":"HEXSHIELD_APP_RECORD_OBSERVED_GENERATION_MISMATCH"`) ||
		!strings.Contains(staleRec.Body.String(), `"retryable":true`) {
		t.Fatalf("stale-generation authoritative verification overclaimed truth: %s", staleRec.Body.String())
	}
	staleObserved := httptest.NewRequest(http.MethodGet, "/api/v1/integrations/hexshield/application-records/"+response.ChangeID+"/observed-state?fqdn=hexshield-observed.prod.corp.internal.&recordType=A", nil)
	authorize(staleObserved, token)
	staleObservedRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(staleObservedRec, staleObserved)
	if staleObservedRec.Code != http.StatusOK {
		t.Fatalf("stale observed-state status=%d body=%s", staleObservedRec.Code, staleObservedRec.Body.String())
	}
	if !strings.Contains(staleObservedRec.Body.String(), `"appliedStatus":"not_applied"`) || strings.Contains(staleObservedRec.Body.String(), `"appliedStatus":"independently_observed"`) {
		t.Fatalf("stale-generation observed-state overclaimed apply status: %s", staleObservedRec.Body.String())
	}

	staleSOAArtifact := hexShieldObservedArtifact(t, "z2", "prod.corp.internal.", "hexshield-observed.prod.corp.internal.", "A", []string{"10.20.4.21", "10.20.4.22"}, 300, response.DesiredGeneration)
	hexShieldSetObservedArtifactSOAGeneration(t, &staleSOAArtifact, desiredSOASerial-1)
	if _, err := seed.RecordZoneObservedState(context.Background(), "z2", staleSOAArtifact, audit.Event{EventType: "test", Action: "test.observed.stale_soa_generation", ObjectType: "zone", ObjectID: "z2", Result: "success"}); err != nil {
		t.Fatalf("RecordZoneObservedState stale SOA generation: %v", err)
	}
	staleSOA := httptest.NewRequest(http.MethodGet, "/api/v1/integrations/hexshield/application-records/"+response.ChangeID+"/authoritative-verification?fqdn=hexshield-observed.prod.corp.internal.&recordType=A", nil)
	authorize(staleSOA, token)
	staleSOARec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(staleSOARec, staleSOA)
	if staleSOARec.Code != http.StatusOK {
		t.Fatalf("stale SOA observed status=%d body=%s", staleSOARec.Code, staleSOARec.Body.String())
	}
	if !strings.Contains(staleSOARec.Body.String(), `"authoritativeVerification":"mismatch"`) ||
		!strings.Contains(staleSOARec.Body.String(), `"failureCode":"HEXSHIELD_APP_RECORD_OBSERVED_GENERATION_MISMATCH"`) ||
		!strings.Contains(staleSOARec.Body.String(), `"retryable":true`) {
		t.Fatalf("stale SOA-generation authoritative verification overclaimed truth: %s", staleSOARec.Body.String())
	}

	incompleteArtifact := hexShieldObservedArtifact(t, "z2", "prod.corp.internal.", "hexshield-observed.prod.corp.internal.", "A", []string{"10.20.4.21", "10.20.4.22"}, 300, response.DesiredGeneration)
	incompleteArtifact.DNSDistVIPResult = ""
	incompleteArtifact.SecondaryTransferState = ""
	for i := range incompleteArtifact.Observations {
		incompleteArtifact.Observations[i].DNSDistVIPResult = ""
		incompleteArtifact.Observations[i].SecondaryTransferState = ""
	}
	if _, err := seed.RecordZoneObservedState(context.Background(), "z2", incompleteArtifact, audit.Event{EventType: "test", Action: "test.observed.incomplete_authority", ObjectType: "zone", ObjectID: "z2", Result: "success"}); err != nil {
		t.Fatalf("RecordZoneObservedState incomplete authority: %v", err)
	}
	incomplete := httptest.NewRequest(http.MethodGet, "/api/v1/integrations/hexshield/application-records/"+response.ChangeID+"/authoritative-verification?fqdn=hexshield-observed.prod.corp.internal.&recordType=A", nil)
	authorize(incomplete, token)
	incompleteRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(incompleteRec, incomplete)
	if incompleteRec.Code != http.StatusOK {
		t.Fatalf("incomplete observed status=%d body=%s", incompleteRec.Code, incompleteRec.Body.String())
	}
	if !strings.Contains(incompleteRec.Body.String(), `"authoritativeVerification":"mismatch"`) ||
		!strings.Contains(incompleteRec.Body.String(), `"failureCode":"HEXSHIELD_APP_RECORD_OBSERVED_INCOMPLETE"`) ||
		!strings.Contains(incompleteRec.Body.String(), `"retryable":true`) {
		t.Fatalf("incomplete authoritative-path evidence overclaimed truth: %s", incompleteRec.Body.String())
	}

	artifact := hexShieldObservedArtifact(t, "z2", "prod.corp.internal.", "hexshield-observed.prod.corp.internal.", "A", []string{"10.20.4.21", "10.20.4.22"}, 300, response.DesiredGeneration)
	if _, err := seed.RecordZoneObservedState(context.Background(), "z2", artifact, audit.Event{EventType: "test", Action: "test.observed", ObjectType: "zone", ObjectID: "z2", Result: "success"}); err != nil {
		t.Fatalf("RecordZoneObservedState: %v", err)
	}

	observed := httptest.NewRequest(http.MethodGet, "/api/v1/integrations/hexshield/application-records/"+response.ChangeID+"/authoritative-verification?fqdn=hexshield-observed.prod.corp.internal.&recordType=A", nil)
	authorize(observed, token)
	observedRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(observedRec, observed)
	if observedRec.Code != http.StatusOK {
		t.Fatalf("observed status=%d body=%s", observedRec.Code, observedRec.Body.String())
	}
	if !strings.Contains(observedRec.Body.String(), `"authoritativeVerification":"observed"`) ||
		!strings.Contains(observedRec.Body.String(), `"auditEvidenceReference":"zone_change_set:`) ||
		!strings.Contains(observedRec.Body.String(), `"independentObserverEvidence"`) {
		t.Fatalf("authoritative verification did not return independent evidence: %s", observedRec.Body.String())
	}
	var observedEnvelope struct {
		Data struct {
			IndependentObserverEvidence map[string]any `json:"independentObserverEvidence"`
		} `json:"data"`
	}
	if err := json.Unmarshal(observedRec.Body.Bytes(), &observedEnvelope); err != nil {
		t.Fatalf("decode authoritative verification response: %v", err)
	}
	if _, leaked := observedEnvelope.Data.IndependentObserverEvidence["artifact"]; leaked {
		t.Fatalf("authoritative verification leaked internal observed-state artifact: %#v", observedEnvelope.Data.IndependentObserverEvidence)
	}
	if _, leaked := observedEnvelope.Data.IndependentObserverEvidence["id"]; leaked {
		t.Fatalf("authoritative verification leaked internal observed-state id: %#v", observedEnvelope.Data.IndependentObserverEvidence)
	}
	if got := fmt.Sprint(observedEnvelope.Data.IndependentObserverEvidence["observationSource"]); got != "independent-authoritative-observer" {
		t.Fatalf("independent observer source = %q", got)
	}
	if got := fmt.Sprint(observedEnvelope.Data.IndependentObserverEvidence["dnsdistVipResult"]); got != "DNSDIST_VIP_OK" {
		t.Fatalf("independent observer dnsdist result = %q", got)
	}
	if got := fmt.Sprint(observedEnvelope.Data.IndependentObserverEvidence["secondaryTransferState"]); got != "SECONDARIES_CONVERGED" {
		t.Fatalf("independent observer secondary state = %q", got)
	}
	if got := observedEnvelope.Data.IndependentObserverEvidence["soaSerial"]; got != float64(2026072401) {
		t.Fatalf("independent observer soa serial = %#v", got)
	}

	observedStateRead := httptest.NewRequest(http.MethodGet, "/api/v1/integrations/hexshield/application-records/"+response.ChangeID+"/observed-state?fqdn=hexshield-observed.prod.corp.internal.&recordType=A", nil)
	authorize(observedStateRead, token)
	observedStateReadRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(observedStateReadRec, observedStateRead)
	if observedStateReadRec.Code != http.StatusOK {
		t.Fatalf("observed-state read status=%d body=%s", observedStateReadRec.Code, observedStateReadRec.Body.String())
	}
	var observedStateEnvelope struct {
		Data struct {
			ObservedState map[string]any `json:"observedState"`
		} `json:"data"`
	}
	if err := json.Unmarshal(observedStateReadRec.Body.Bytes(), &observedStateEnvelope); err != nil {
		t.Fatalf("decode observed-state response: %v", err)
	}
	for _, leaked := range []string{"id", "zoneId", "zoneName", "zoneDigest", "soaSerial", "dnssecState", "secondaryTransferState", "dnsdistVipResult", "resolverResult", "observationTimestamp", "artifact", "createdAt"} {
		if _, ok := observedStateEnvelope.Data.ObservedState[leaked]; ok {
			t.Fatalf("observed-state response leaked internal field %q: %#v", leaked, observedStateEnvelope.Data.ObservedState)
		}
	}
	if got := fmt.Sprint(observedStateEnvelope.Data.ObservedState["observationSource"]); got != "independent-authoritative-observer" {
		t.Fatalf("observed-state source = %q", got)
	}
	if values, ok := observedStateEnvelope.Data.ObservedState["values"].([]any); !ok || len(values) != 2 || fmt.Sprint(values[0]) != "10.20.4.21" || fmt.Sprint(values[1]) != "10.20.4.22" {
		t.Fatalf("observed-state values = %#v", observedStateEnvelope.Data.ObservedState["values"])
	}

	soaArtifact := hexShieldObservedArtifact(t, "z2", "prod.corp.internal.", "hexshield-observed.prod.corp.internal.", "A", []string{"10.20.4.21", "10.20.4.22"}, 300, response.DesiredGeneration)
	hexShieldSetObservedArtifactSOAGeneration(t, &soaArtifact, desiredSOASerial)
	if _, err := seed.RecordZoneObservedState(context.Background(), "z2", soaArtifact, audit.Event{EventType: "test", Action: "test.observed.soa_generation", ObjectType: "zone", ObjectID: "z2", Result: "success"}); err != nil {
		t.Fatalf("RecordZoneObservedState SOA generation: %v", err)
	}
	soaObserved := httptest.NewRequest(http.MethodGet, "/api/v1/integrations/hexshield/application-records/"+response.ChangeID+"/authoritative-verification?fqdn=hexshield-observed.prod.corp.internal.&recordType=A", nil)
	authorize(soaObserved, token)
	soaObservedRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(soaObservedRec, soaObserved)
	if soaObservedRec.Code != http.StatusOK {
		t.Fatalf("SOA observed status=%d body=%s", soaObservedRec.Code, soaObservedRec.Body.String())
	}
	if !strings.Contains(soaObservedRec.Body.String(), `"authoritativeVerification":"observed"`) ||
		!strings.Contains(soaObservedRec.Body.String(), `"observedGeneration":"soa:`) ||
		!strings.Contains(soaObservedRec.Body.String(), `"retryable":false`) {
		t.Fatalf("SOA-generation authoritative verification did not accept independent evidence: %s", soaObservedRec.Body.String())
	}

	driftedArtifact := artifact
	driftedArtifact.ObservationTimestamp = "2026-07-24T12:01:00Z"
	driftedArtifact.ConvergenceState = "RRSET_CONVERGED_SERIAL_DIVERGED"
	driftedArtifact.DriftState = "SOA_SERIAL_DIVERGED"
	driftedArtifact.DNSDistVIPResult = "MATCHED_RRSET_SERIAL_DIVERGED"
	for i := range driftedArtifact.Observations {
		driftedArtifact.Observations[i].ConvergenceState = "MATCHED"
		driftedArtifact.Observations[i].DriftState = "SOA_SERIAL_DIVERGED"
		driftedArtifact.Observations[i].SOASerialState = "MISMATCHED"
		driftedArtifact.Observations[i].DNSDistVIPResult = "MATCHED"
		driftedArtifact.Observations[i].ObservationTimestamp = driftedArtifact.ObservationTimestamp
	}
	if _, err := seed.RecordZoneObservedState(context.Background(), "z2", driftedArtifact, audit.Event{EventType: "test", Action: "test.observed.drift", ObjectType: "zone", ObjectID: "z2", Result: "success"}); err != nil {
		t.Fatalf("RecordZoneObservedState drifted: %v", err)
	}

	drifted := httptest.NewRequest(http.MethodGet, "/api/v1/integrations/hexshield/application-records/"+response.ChangeID+"/authoritative-verification?fqdn=hexshield-observed.prod.corp.internal.&recordType=A", nil)
	authorize(drifted, token)
	driftedRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(driftedRec, drifted)
	if driftedRec.Code != http.StatusOK {
		t.Fatalf("drifted status=%d body=%s", driftedRec.Code, driftedRec.Body.String())
	}
	if !strings.Contains(driftedRec.Body.String(), `"authoritativeVerification":"mismatch"`) || !strings.Contains(driftedRec.Body.String(), `"failureCode":"HEXSHIELD_APP_RECORD_OBSERVED_DRIFT"`) {
		t.Fatalf("drifted authoritative verification did not remain truthful: %s", driftedRec.Body.String())
	}
}

func TestHexShieldApplicationRecordCompilesIntoSignedAgentZoneRecordSets(t *testing.T) {
	dir := t.TempDir()
	signer, err := signing.New(signing.Config{
		Enabled:        true,
		PrivateKeyFile: filepath.Join(dir, "desired-state.key"),
		PublicKeyFile:  filepath.Join(dir, "desired-state.pub"),
		DevAutoCreate:  true,
	})
	if err != nil {
		t.Fatalf("create desired-state signer: %v", err)
	}

	seed := store.NewSeedStore()
	srv := newTestServerWithSlice7Config(seed, dns.NewMockProvider(nil), ServerConfig{
		EnableZoneChangeSets:           true,
		DesiredStateSigner:             signer,
		DesiredStateExpiryEnforced:     true,
		DesiredStateMaxAge:             5 * time.Minute,
		RequireAgentZoneDeliveryFences: true,
		EnableAgentZoneRecordSets:      true,
	})
	adminToken := addAuthenticatedUser(t, seed, "hexshield-agent-admin", []string{rbac.RolePlatformAdmin})
	node, credential := enrollTestNode(t, srv, adminToken, "hexshield-agent-primary")
	authPrimaryRoles := []models.NodeRole{models.NodeRoleAuthPrimary}
	if _, err := seed.UpdateNode(context.Background(), node.ID, store.NodeUpdate{Roles: &authPrimaryRoles}, audit.Event{
		ActorID: "test", ActorType: "system", Action: "node.update", Result: "success",
	}); err != nil {
		t.Fatalf("promote enrolled node to auth-primary: %v", err)
	}
	token := addScopedHexShieldToken(t, seed, []string{
		string(rbac.PermissionHexShieldRead),
		string(rbac.PermissionHexShieldApplicationRecordsWrite),
		"hexshield:zone:prod.corp.internal.",
		"hexshield:environment:prod",
		"hexshield:site:dc1",
		"hexshield:application:checkout",
		"hexshield:fqdn:hexshield-agent.prod.corp.internal.",
		"hexshield:record-type:A",
		"hexshield:gateway:gw-prod-edge-1",
		"hexshield:gateway-value:A:10.20.4.81",
		"hexshield:gateway-value:A:10.20.4.82",
		"hexshield:max-ttl:300",
	})

	body := hexShieldApplicationRecordTestBody("hexshield-agent.prod.corp.internal.", "A", []string{"10.20.4.82", "10.20.4.81"}, []string{"10.20.4.81", "10.20.4.82"}, false, 300)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/hexshield/application-records", bytes.NewBufferString(body))
	req.Header.Set("Idempotency-Key", "hexshield-agent-publication")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("request status=%d body=%s", rec.Code, rec.Body.String())
	}
	response := decodeHexShieldResponse(t, rec)
	if response.DeliveryStatus != "desired_state_recorded" || response.AgentStatus != "pending_agent_delivery" || response.AppliedStatus != "not_applied" {
		t.Fatalf("HexShield response overclaimed delivery/apply state: %#v", response)
	}

	desired := setZoneDeliveryFenceDesiredState(t, srv, adminToken, node.ID, "hexshield-agent-publication-v1", "hexshield-agent-desired-v1", `{
		"configVersion":"hexshield-agent-publication-v1",
		"roles":["auth-primary"],
		"internalZones":["prod.corp.internal."],
		"strictAirgap":true
	}`)
	if len(desired.ZoneRecordSets) != 1 || len(desired.ZoneDeliveryFences) != 1 || desired.Signature == nil {
		t.Fatalf("desired Agent zone delivery payload incomplete: %#v", desired)
	}
	if desired.ZoneRecordSets[0].ZoneGeneration != response.DesiredGeneration ||
		desired.ZoneRecordSets[0].DesiredZoneHash != response.DesiredDigest ||
		desired.ZoneDeliveryFences[0].ZoneGeneration != desired.ZoneRecordSets[0].ZoneGeneration ||
		desired.ZoneDeliveryFences[0].DesiredZoneHash != desired.ZoneRecordSets[0].DesiredZoneHash {
		t.Fatalf("HexShield desired state was not bound by zone fence: response=%#v desired=%#v", response, desired.ZoneRecordSets)
	}
	recordSet := desiredNodeZoneRecordSet(t, desired.ZoneRecordSets[0], "hexshield-agent", models.RecordTypeA)
	if recordSet.TTL != 300 || strings.Join(recordSet.Values, ",") != "10.20.4.81,10.20.4.82" {
		t.Fatalf("compiled Agent HexShield A RRset = %#v", recordSet)
	}
	if got := desiredNodeZoneSOASerialNumber(t, desired.ZoneRecordSets[0]).String(); got != "2026060705" {
		t.Fatalf("compiled Agent HexShield SOA serial = %s, want 2026060705", got)
	}
	verifyZoneDeliveryFenceSignature(t, desired)

	claim := claimDesiredStateForApplyDelivery(t, srv, credential)
	if claim.DesiredState.Nonce != desired.Nonce || len(claim.DesiredState.ZoneRecordSets) != 1 {
		t.Fatalf("claimed desired-state does not match signed HexShield delivery: claim=%#v desired=%#v", claim.DesiredState, desired)
	}
	claimedRecordSet := desiredNodeZoneRecordSet(t, claim.DesiredState.ZoneRecordSets[0], "hexshield-agent", models.RecordTypeA)
	if claimedRecordSet.TTL != 300 || strings.Join(claimedRecordSet.Values, ",") != "10.20.4.81,10.20.4.82" {
		t.Fatalf("claimed Agent HexShield A RRset = %#v", claimedRecordSet)
	}
}

func TestHexShieldApplicationRecordRequestEnqueuesAgentDesiredState(t *testing.T) {
	dir := t.TempDir()
	signer, err := signing.New(signing.Config{
		Enabled:        true,
		PrivateKeyFile: filepath.Join(dir, "desired-state.key"),
		PublicKeyFile:  filepath.Join(dir, "desired-state.pub"),
		DevAutoCreate:  true,
	})
	if err != nil {
		t.Fatalf("create desired-state signer: %v", err)
	}

	seed := store.NewSeedStore()
	srv := newTestServerWithSlice7Config(seed, dns.NewMockProvider(nil), ServerConfig{
		EnableZoneChangeSets:           true,
		DesiredStateSigner:             signer,
		DesiredStateExpiryEnforced:     true,
		DesiredStateMaxAge:             5 * time.Minute,
		RequireAgentZoneDeliveryFences: true,
		EnableAgentZoneRecordSets:      true,
	})
	adminToken := addAuthenticatedUser(t, seed, "hexshield-agent-enqueue-admin", []string{rbac.RolePlatformAdmin})
	node, _ := enrollTestNode(t, srv, adminToken, "hexshield-agent-enqueue-primary")
	authPrimaryRoles := []models.NodeRole{models.NodeRoleAuthPrimary}
	if _, err := seed.UpdateNode(context.Background(), node.ID, store.NodeUpdate{Roles: &authPrimaryRoles}, audit.Event{
		ActorID: "test", ActorType: "system", Action: "node.update", Result: "success",
	}); err != nil {
		t.Fatalf("promote enrolled node to auth-primary: %v", err)
	}
	token := addScopedHexShieldToken(t, seed, []string{
		string(rbac.PermissionHexShieldRead),
		string(rbac.PermissionHexShieldApplicationRecordsWrite),
		"hexshield:zone:prod.corp.internal.",
		"hexshield:environment:prod",
		"hexshield:site:dc1",
		"hexshield:application:checkout",
		"hexshield:fqdn:hexshield-agent-enqueue-bootstrap.prod.corp.internal.",
		"hexshield:fqdn:hexshield-agent-enqueue.prod.corp.internal.",
		"hexshield:record-type:A",
		"hexshield:gateway:gw-prod-edge-1",
		"hexshield:gateway-value:A:10.20.4.90",
		"hexshield:gateway-value:A:10.20.4.91",
		"hexshield:gateway-value:A:10.20.4.92",
		"hexshield:max-ttl:300",
	})

	bootstrapBody := hexShieldApplicationRecordTestBody("hexshield-agent-enqueue-bootstrap.prod.corp.internal.", "A", []string{"10.20.4.90"}, []string{"10.20.4.90"}, false, 300)
	bootstrapReq := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/hexshield/application-records", bytes.NewBufferString(bootstrapBody))
	bootstrapReq.Header.Set("Idempotency-Key", "hexshield-agent-enqueue-bootstrap")
	authorize(bootstrapReq, token)
	bootstrapRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(bootstrapRec, bootstrapReq)
	if bootstrapRec.Code != http.StatusAccepted {
		t.Fatalf("bootstrap request status=%d body=%s", bootstrapRec.Code, bootstrapRec.Body.String())
	}

	baseline := setZoneDeliveryFenceDesiredState(t, srv, adminToken, node.ID, "hexshield-agent-enqueue-baseline-v1", "hexshield-agent-enqueue-baseline", `{
		"configVersion":"hexshield-agent-enqueue-baseline-v1",
		"roles":["auth-primary"],
		"internalZones":["prod.corp.internal."],
		"strictAirgap":true
	}`)

	body := hexShieldApplicationRecordTestBody("hexshield-agent-enqueue.prod.corp.internal.", "A", []string{"10.20.4.92", "10.20.4.91"}, []string{"10.20.4.91", "10.20.4.92"}, false, 300)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/hexshield/application-records", bytes.NewBufferString(body))
	req.Header.Set("Idempotency-Key", "hexshield-agent-enqueue-publication")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("request status=%d body=%s", rec.Code, rec.Body.String())
	}
	response := decodeHexShieldResponse(t, rec)

	updated, err := seed.GetNodeDesiredState(context.Background(), node.ID)
	if err != nil {
		t.Fatalf("read enqueued node desired state: %v", err)
	}
	if updated.Generation <= baseline.Generation || !strings.HasPrefix(updated.ConfigVersion, "hexshield-app-record-") {
		t.Fatalf("HexShield application-record request did not advance Agent desired state: baseline=%#v updated=%#v", baseline, updated)
	}
	if len(updated.ZoneRecordSets) != 1 || len(updated.ZoneDeliveryFences) != 1 || updated.Signature == nil {
		t.Fatalf("enqueued Agent zone delivery payload incomplete: %#v", updated)
	}
	if updated.ZoneRecordSets[0].ZoneGeneration != response.DesiredGeneration ||
		updated.ZoneRecordSets[0].DesiredZoneHash != response.DesiredDigest ||
		updated.ZoneDeliveryFences[0].ZoneGeneration != updated.ZoneRecordSets[0].ZoneGeneration ||
		updated.ZoneDeliveryFences[0].DesiredZoneHash != updated.ZoneRecordSets[0].DesiredZoneHash {
		t.Fatalf("enqueued HexShield desired state was not bound by zone fence: response=%#v updated=%#v", response, updated.ZoneRecordSets)
	}
	recordSet := desiredNodeZoneRecordSet(t, updated.ZoneRecordSets[0], "hexshield-agent-enqueue", models.RecordTypeA)
	if recordSet.TTL != 300 || strings.Join(recordSet.Values, ",") != "10.20.4.91,10.20.4.92" {
		t.Fatalf("enqueued Agent HexShield A RRset = %#v", recordSet)
	}
	verifyZoneDeliveryFenceSignature(t, updated)

	tasks, err := seed.ListNodeDesiredStateDeliveryTasks(context.Background(), node.ID, store.NodeDesiredStateDeliveryTaskFilter{Status: store.NodeDesiredStateTaskPending, Limit: 10})
	if err != nil {
		t.Fatalf("list node desired-state deliveries: %v", err)
	}
	foundUpdatedDelivery := false
	for _, task := range tasks {
		if task.DeliveryID == updated.Nonce && task.Generation == updated.Generation {
			foundUpdatedDelivery = true
			break
		}
	}
	if !foundUpdatedDelivery {
		t.Fatalf("enqueued HexShield delivery task not found for generation=%d nonce=%s tasks=%#v", updated.Generation, updated.Nonce, tasks)
	}
}

func TestHexShieldApplicationRecordRejectsForbiddenAndUnapprovedValues(t *testing.T) {
	seed := store.NewSeedStore()
	srv := newTestServerWithSlice7Config(seed, dns.NewMockProvider(nil), ServerConfig{EnableZoneChangeSets: true})
	token := addScopedHexShieldToken(t, seed, []string{
		string(rbac.PermissionHexShieldRead),
		string(rbac.PermissionHexShieldApplicationRecordsWrite),
		"hexshield:zone:prod.corp.internal.",
		"hexshield:environment:prod",
		"hexshield:site:dc1",
		"hexshield:application:checkout",
		"hexshield:fqdn:forbidden.prod.corp.internal.",
		"hexshield:record-type:A",
		"hexshield:record-type:NS",
		"hexshield:gateway:gw-prod-edge-1",
		"hexshield:gateway-value:A:10.20.4.52",
		"hexshield:max-ttl:300",
	})

	forbidden := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/hexshield/application-records", bytes.NewBufferString(hexShieldApplicationRecordTestBody("forbidden.prod.corp.internal.", "NS", []string{"ns1.prod.corp.internal."}, []string{"ns1.prod.corp.internal."}, false, 300)))
	forbidden.Header.Set("Idempotency-Key", "hexshield-forbidden-ns")
	authorize(forbidden, token)
	forbiddenRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(forbiddenRec, forbidden)
	if forbiddenRec.Code != http.StatusBadRequest || responseErrorCode(t, forbiddenRec) != "HEXSHIELD_APP_RECORD_TYPE_FORBIDDEN" {
		t.Fatalf("forbidden record type status/code=%d/%s body=%s", forbiddenRec.Code, responseErrorCode(t, forbiddenRec), forbiddenRec.Body.String())
	}

	unapproved := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/hexshield/application-records", bytes.NewBufferString(hexShieldApplicationRecordTestBody("forbidden.prod.corp.internal.", "A", []string{"10.20.4.51"}, []string{"10.20.4.52"}, false, 300)))
	unapproved.Header.Set("Idempotency-Key", "hexshield-unapproved-value")
	authorize(unapproved, token)
	unapprovedRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(unapprovedRec, unapproved)
	if unapprovedRec.Code != http.StatusBadRequest || responseErrorCode(t, unapprovedRec) != "HEXSHIELD_APP_RECORD_UNAPPROVED_GATEWAY_VALUE" {
		t.Fatalf("unapproved value status/code=%d/%s body=%s", unapprovedRec.Code, responseErrorCode(t, unapprovedRec), unapprovedRec.Body.String())
	}

	duplicateValues := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/hexshield/application-records", bytes.NewBufferString(hexShieldApplicationRecordTestBody("forbidden.prod.corp.internal.", "A", []string{"10.20.4.52", "10.20.4.52"}, []string{"10.20.4.52"}, false, 300)))
	duplicateValues.Header.Set("Idempotency-Key", "hexshield-duplicate-values")
	authorize(duplicateValues, token)
	duplicateValuesRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(duplicateValuesRec, duplicateValues)
	if duplicateValuesRec.Code != http.StatusBadRequest || responseErrorCode(t, duplicateValuesRec) != "HEXSHIELD_APP_RECORD_RRSET_INVALID" {
		t.Fatalf("duplicate values status/code=%d/%s body=%s", duplicateValuesRec.Code, responseErrorCode(t, duplicateValuesRec), duplicateValuesRec.Body.String())
	}

	duplicateApproved := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/hexshield/application-records", bytes.NewBufferString(hexShieldApplicationRecordTestBody("forbidden.prod.corp.internal.", "A", []string{"10.20.4.52"}, []string{"10.20.4.52", "10.20.4.52"}, false, 300)))
	duplicateApproved.Header.Set("Idempotency-Key", "hexshield-duplicate-approved")
	authorize(duplicateApproved, token)
	duplicateApprovedRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(duplicateApprovedRec, duplicateApproved)
	if duplicateApprovedRec.Code != http.StatusBadRequest || responseErrorCode(t, duplicateApprovedRec) != "HEXSHIELD_APP_RECORD_UNAPPROVED_GATEWAY_VALUE" {
		t.Fatalf("duplicate approved values status/code=%d/%s body=%s", duplicateApprovedRec.Code, responseErrorCode(t, duplicateApprovedRec), duplicateApprovedRec.Body.String())
	}
}

func TestHexShieldApplicationRecordValidatesOptionalApprovalContextMetadata(t *testing.T) {
	seed := store.NewSeedStore()
	srv := newTestServerWithSlice7Config(seed, dns.NewMockProvider(nil), ServerConfig{EnableZoneChangeSets: true})
	token := addScopedHexShieldToken(t, seed, []string{
		string(rbac.PermissionHexShieldRead),
		string(rbac.PermissionHexShieldApplicationRecordsWrite),
		"hexshield:zone:prod.corp.internal.",
		"hexshield:environment:prod",
		"hexshield:site:dc1",
		"hexshield:application:checkout",
		"hexshield:fqdn:approval-context.prod.corp.internal.",
		"hexshield:record-type:A",
		"hexshield:gateway:gw-prod-edge-1",
		"hexshield:gateway-value:A:10.20.4.53",
		"hexshield:max-ttl:300",
	})
	cases := []struct {
		name     string
		approval map[string]any
		field    string
	}{
		{
			name:     "malformed-approved-at",
			approval: map[string]any{"approvalId": "approval-ctx", "approvedBy": "hexshield-policy", "approvedAt": "not-a-timestamp"},
			field:    "approvalContext.approvedAt",
		},
		{
			name:     "reason-with-surrounding-whitespace",
			approval: map[string]any{"approvalId": "approval-ctx", "approvedBy": "hexshield-policy", "reason": " approved gateway"},
			field:    "approvalContext.reason",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			payload := hexShieldApplicationRecordTestPayload("approval-context.prod.corp.internal.", "A", []string{"10.20.4.53"}, []string{"10.20.4.53"}, false, 300)
			payload["approvalContext"] = tc.approval
			encoded, err := json.Marshal(payload)
			if err != nil {
				t.Fatalf("marshal request: %v", err)
			}
			req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/hexshield/application-records", bytes.NewBuffer(encoded))
			req.Header.Set("Idempotency-Key", "hexshield-approval-context-"+tc.name)
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "HEXSHIELD_APP_RECORD_METADATA_INVALID" || !strings.Contains(rec.Body.String(), tc.field) {
				t.Fatalf("approval context validation status/code=%d/%s body=%s", rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
		})
	}
}

func TestHexShieldApplicationRecordRejectsMalformedExactTextMetadataBeforeChangeSet(t *testing.T) {
	seed := store.NewSeedStore()
	srv := newTestServerWithSlice7Config(seed, dns.NewMockProvider(nil), ServerConfig{EnableZoneChangeSets: true})
	token := addScopedHexShieldToken(t, seed, []string{
		string(rbac.PermissionHexShieldRead),
		string(rbac.PermissionHexShieldApplicationRecordsWrite),
		"hexshield:zone:prod.corp.internal.",
		"hexshield:environment:prod",
		"hexshield:site:dc1",
		"hexshield:application:checkout",
		"hexshield:fqdn:metadata.prod.corp.internal.",
		"hexshield:record-type:A",
		"hexshield:gateway:gw-prod-edge-1",
		"hexshield:gateway-value:A:10.20.4.54",
		"hexshield:max-ttl:300",
	})
	baseline, err := seed.GetZoneDesiredState(context.Background(), "z2")
	if err != nil {
		t.Fatalf("GetZoneDesiredState baseline: %v", err)
	}
	cases := []struct {
		name string
		code string
		edit func(map[string]any)
	}{
		{
			name: "service-identity-leading-space",
			code: "HEXSHIELD_APP_RECORD_SERVICE_IDENTITY_INVALID",
			edit: func(payload map[string]any) { payload["serviceIdentity"] = " hexshield-prod" },
		},
		{
			name: "application-id-control-character",
			code: "HEXSHIELD_APP_RECORD_METADATA_INVALID",
			edit: func(payload map[string]any) { payload["applicationId"] = "checkout\nprod" },
		},
		{
			name: "application-id-too-long",
			code: "HEXSHIELD_APP_RECORD_METADATA_INVALID",
			edit: func(payload map[string]any) {
				payload["applicationId"] = strings.Repeat("a", hexShieldApplicationRecordMaxExactText+1)
			},
		},
		{
			name: "namespace-trailing-space",
			code: "HEXSHIELD_APP_RECORD_METADATA_INVALID",
			edit: func(payload map[string]any) { payload["namespace"] = "payments " },
		},
		{
			name: "gateway-cluster-id-leading-space",
			code: "HEXSHIELD_APP_RECORD_METADATA_INVALID",
			edit: func(payload map[string]any) { payload["gatewayClusterId"] = " gw-prod-edge-1" },
		},
		{
			name: "correlation-id-control-character",
			code: "HEXSHIELD_APP_RECORD_METADATA_INVALID",
			edit: func(payload map[string]any) { payload["correlationId"] = "hexshield-correlation-1\t" },
		},
		{
			name: "correlation-id-too-long",
			code: "HEXSHIELD_APP_RECORD_METADATA_INVALID",
			edit: func(payload map[string]any) {
				payload["correlationId"] = strings.Repeat("c", hexShieldApplicationRecordMaxExactText+1)
			},
		},
		{
			name: "approval-id-leading-space",
			code: "HEXSHIELD_APP_RECORD_APPROVAL_REQUIRED",
			edit: func(payload map[string]any) {
				approval := payload["approvalContext"].(map[string]any)
				approval["approvalId"] = " approval-123"
			},
		},
		{
			name: "approved-by-control-character",
			code: "HEXSHIELD_APP_RECORD_APPROVAL_REQUIRED",
			edit: func(payload map[string]any) {
				approval := payload["approvalContext"].(map[string]any)
				approval["approvedBy"] = "hexshield\npolicy"
			},
		},
		{
			name: "approved-by-too-long",
			code: "HEXSHIELD_APP_RECORD_APPROVAL_REQUIRED",
			edit: func(payload map[string]any) {
				approval := payload["approvalContext"].(map[string]any)
				approval["approvedBy"] = strings.Repeat("p", hexShieldApplicationRecordMaxExactText+1)
			},
		},
		{
			name: "approval-reason-trailing-space",
			code: "HEXSHIELD_APP_RECORD_METADATA_INVALID",
			edit: func(payload map[string]any) {
				approval := payload["approvalContext"].(map[string]any)
				approval["reason"] = "approved gateway "
			},
		},
		{
			name: "record-value-leading-space",
			code: "HEXSHIELD_APP_RECORD_VALUE_INVALID",
			edit: func(payload map[string]any) { payload["values"] = []string{" 10.20.4.54"} },
		},
		{
			name: "approved-gateway-value-control-character",
			code: "HEXSHIELD_APP_RECORD_UNAPPROVED_GATEWAY_VALUE",
			edit: func(payload map[string]any) { payload["approvedGatewayVIPs"] = []string{"10.20.4.54\n"} },
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			payload := hexShieldApplicationRecordTestPayload("metadata.prod.corp.internal.", "A", []string{"10.20.4.54"}, []string{"10.20.4.54"}, false, 300)
			tc.edit(payload)
			encoded, err := json.Marshal(payload)
			if err != nil {
				t.Fatalf("marshal request: %v", err)
			}
			req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/hexshield/application-records", bytes.NewBuffer(encoded))
			req.Header.Set("Idempotency-Key", "hexshield-metadata-"+tc.name)
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != tc.code {
				t.Fatalf("metadata validation status/code=%d/%s body=%s", rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
			current, err := seed.GetZoneDesiredState(context.Background(), "z2")
			if err != nil {
				t.Fatalf("GetZoneDesiredState current: %v", err)
			}
			if current.ZoneGeneration != baseline.ZoneGeneration || current.DesiredZoneHash != baseline.DesiredZoneHash {
				t.Fatalf("malformed metadata changed desired state: before generation/hash=%d/%s after=%d/%s", baseline.ZoneGeneration, baseline.DesiredZoneHash, current.ZoneGeneration, current.DesiredZoneHash)
			}
		})
	}
}

func TestHexShieldApplicationRecordRequiresExactABACScopes(t *testing.T) {
	seed := store.NewSeedStore()
	srv := newTestServerWithSlice7Config(seed, dns.NewMockProvider(nil), ServerConfig{EnableZoneChangeSets: true})
	token := addScopedHexShieldToken(t, seed, []string{
		string(rbac.PermissionHexShieldRead),
		string(rbac.PermissionHexShieldApplicationRecordsWrite),
		"hexshield:zone:prod.corp.internal.",
		"hexshield:environment:prod",
		"hexshield:site:dc1",
		"hexshield:application:checkout",
		"hexshield:fqdn:allowed.prod.corp.internal.",
		"hexshield:record-type:A",
		"hexshield:gateway:gw-prod-edge-1",
		"hexshield:gateway-value:A:10.20.4.61",
		"hexshield:max-ttl:300",
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/hexshield/application-records", bytes.NewBufferString(hexShieldApplicationRecordTestBody("not-allowed.prod.corp.internal.", "A", []string{"10.20.4.61"}, []string{"10.20.4.61"}, false, 300)))
	req.Header.Set("Idempotency-Key", "hexshield-scope-denied")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || responseErrorCode(t, rec) != "HEXSHIELD_APP_RECORD_SCOPE_FORBIDDEN" {
		t.Fatalf("scope denial status/code=%d/%s body=%s", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
}

func TestHexShieldApplicationRecordRequiresGatewayValueScopes(t *testing.T) {
	seed := store.NewSeedStore()
	srv := newTestServerWithSlice7Config(seed, dns.NewMockProvider(nil), ServerConfig{EnableZoneChangeSets: true})
	token := addScopedHexShieldToken(t, seed, []string{
		string(rbac.PermissionHexShieldRead),
		string(rbac.PermissionHexShieldApplicationRecordsWrite),
		"hexshield:zone:prod.corp.internal.",
		"hexshield:environment:prod",
		"hexshield:site:dc1",
		"hexshield:application:checkout",
		"hexshield:fqdn:gateway-scope.prod.corp.internal.",
		"hexshield:record-type:A",
		"hexshield:gateway:gw-prod-edge-1",
		"hexshield:max-ttl:300",
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/hexshield/application-records", bytes.NewBufferString(hexShieldApplicationRecordTestBody("gateway-scope.prod.corp.internal.", "A", []string{"10.20.4.71"}, []string{"10.20.4.71"}, false, 300)))
	req.Header.Set("Idempotency-Key", "hexshield-gateway-value-denied")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || responseErrorCode(t, rec) != "HEXSHIELD_APP_RECORD_SCOPE_FORBIDDEN" {
		t.Fatalf("gateway value scope denial status/code=%d/%s body=%s", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
}

func TestHexShieldGatewayValueTokenScopesAreCanonical(t *testing.T) {
	actor := auth.Actor{Roles: []string{rbac.RolePlatformAdmin}}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/api-tokens", nil)
	rec := httptest.NewRecorder()
	scopes, ok := validateTokenScopes(rec, req, actor, []string{
		"hexshield:gateway-value:AAAA:2001:0db8:0:0:0:0:0:10",
		"hexshield:gateway-value:CNAME:Gateway.Prod.Corp.Internal",
	})
	if !ok {
		t.Fatalf("validateTokenScopes returned false: %s", rec.Body.String())
	}
	want := []string{
		"hexshield:gateway-value:AAAA:2001:db8::10",
		"hexshield:gateway-value:CNAME:gateway.prod.corp.internal.",
	}
	if strings.Join(scopes, ",") != strings.Join(want, ",") {
		t.Fatalf("canonical scopes = %#v, want %#v", scopes, want)
	}
	invalid := httptest.NewRecorder()
	if _, ok := validateTokenScopes(invalid, req, actor, []string{"hexshield:gateway-value:TXT:not-allowed"}); ok || responseErrorCode(t, invalid) != "TOKEN_SCOPE_INVALID" {
		t.Fatalf("invalid gateway value scope accepted status/code=%d/%s body=%s", invalid.Code, responseErrorCode(t, invalid), invalid.Body.String())
	}
}

func hexShieldApplicationRecordTestBody(fqdn string, recordType string, values []string, approved []string, cnameApproved bool, ttl int) string {
	payload := hexShieldApplicationRecordTestPayload(fqdn, recordType, values, approved, cnameApproved, ttl)
	encoded, _ := json.Marshal(payload)
	return string(encoded)
}

func hexShieldApplicationRecordTestPayload(fqdn string, recordType string, values []string, approved []string, cnameApproved bool, ttl int) map[string]any {
	payload := map[string]any{
		"serviceIdentity":       "hexshield-prod",
		"applicationId":         "checkout",
		"applicationGeneration": "42",
		"applicationOwner":      "payments-team",
		"environment":           "prod",
		"site":                  "dc1",
		"namespace":             "payments",
		"zone":                  "prod.corp.internal.",
		"fqdn":                  fqdn,
		"recordType":            recordType,
		"values":                values,
		"gatewayClusterId":      "gw-prod-edge-1",
		"approvedGatewayVIPs":   approved,
		"ttl":                   ttl,
		"correlationId":         "hexshield-correlation-1",
		"requestExpiresAt":      time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
		"approvalContext": map[string]any{
			"approvalId": "approval-123",
			"approvedBy": "hexshield-policy",
		},
	}
	if cnameApproved {
		payload["cnameApproved"] = true
	}
	return payload
}

func hexShieldTestSOASerial(t *testing.T, state models.ZoneDesiredState) uint64 {
	t.Helper()
	recordSet := desiredRecordSet(t, state, "@", models.RecordTypeSOA)
	if len(recordSet.Values) != 1 {
		t.Fatalf("SOA RRset = %#v, want one value", recordSet)
	}
	fields := strings.Fields(recordSet.Values[0])
	if len(fields) < 3 {
		t.Fatalf("SOA value %q does not contain a serial", recordSet.Values[0])
	}
	serial, err := strconv.ParseUint(fields[2], 10, 32)
	if err != nil {
		t.Fatalf("parse SOA serial %q: %v", fields[2], err)
	}
	return serial
}

func decodeHexShieldResponse(t *testing.T, rec *httptest.ResponseRecorder) hexShieldApplicationRecordResponse {
	t.Helper()
	var envelope struct {
		Data hexShieldApplicationRecordResponse `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode HexShield response: %v", err)
	}
	return envelope.Data
}

func addScopedHexShieldToken(t *testing.T, st *store.SeedStore, scopes []string) string {
	t.Helper()
	hash, algorithm, err := auth.HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatalf("HashPassword returned error: %v", err)
	}
	user, err := st.CreateUser(context.Background(), store.UserCreate{
		Username:          "hexshield",
		DisplayName:       "HexShield",
		PasswordHash:      hash,
		PasswordAlgorithm: algorithm,
		Status:            "active",
		Roles:             []string{rbac.RolePlatformAdmin},
	}, audit.Event{EventType: "test", Action: "test.user", ObjectType: "user", Result: "success"})
	if err != nil {
		t.Fatalf("CreateUser returned error: %v", err)
	}
	rawToken, tokenHash, prefix, err := auth.NewAPIToken()
	if err != nil {
		t.Fatalf("NewAPIToken returned error: %v", err)
	}
	if _, err := st.CreateAPIToken(context.Background(), store.APITokenCreate{
		TokenHash:   tokenHash,
		TokenPrefix: prefix,
		DisplayName: "hexshield_application_record_writer",
		OwnerUserID: user.ID,
		Scopes:      scopes,
		ExpiresAt:   ptrTime(time.Now().UTC().Add(time.Hour)),
	}, audit.Event{EventType: "test", Action: "test.token", ObjectType: "api_token", Result: "success"}); err != nil {
		t.Fatalf("CreateAPIToken returned error: %v", err)
	}
	return rawToken
}

func hexShieldObservedArtifact(t *testing.T, zoneID string, zoneName string, fqdn string, recordType string, values []string, ttl int, generation int64) models.ZoneObservedStateArtifact {
	t.Helper()
	recordName, err := validation.NormalizeRecordName(fqdn, zoneName)
	if err != nil {
		t.Fatalf("NormalizeRecordName: %v", err)
	}
	canonical, err := dns.CanonicalizeRecordSet(dns.RecordSet{Name: recordName, Type: models.RecordType(recordType), TTL: ttl, Values: values})
	if err != nil {
		t.Fatalf("CanonicalizeRecordSet: %v", err)
	}
	rrsetDigest, err := dns.CanonicalRecordSetHash(canonical)
	if err != nil {
		t.Fatalf("CanonicalRecordSetHash: %v", err)
	}
	zoneDigest, err := dns.CanonicalZoneHash(dns.Zone{Name: zoneName, Records: []dns.RecordSet{canonical}})
	if err != nil {
		t.Fatalf("CanonicalZoneHash: %v", err)
	}
	generationText := strconv.FormatInt(generation, 10)
	return models.ZoneObservedStateArtifact{
		SchemaVersion:               "hexdns-observed-state-v1",
		ZoneID:                      zoneID,
		Zone:                        zoneName,
		FQDN:                        fqdn,
		RecordType:                  recordType,
		ExpectedRRSet:               canonical.Values,
		ExpectedTTL:                 ttl,
		ObservedTTL:                 map[string]int{"site-a-authoritative-vip-udp": ttl},
		RRSetDigest:                 rrsetDigest,
		ZoneDigest:                  zoneDigest,
		SOASerial:                   "2026072401",
		DesiredGeneration:           generationText,
		BestKnownObservedGeneration: generationText,
		ObservationTimestamp:        "2026-07-24T12:00:00Z",
		ConvergenceState:            "converged",
		DriftState:                  "in_sync",
		DNSSECState:                 "DNSSEC_UNSIGNED_EXPECTED",
		SecondaryTransferState:      "SECONDARIES_CONVERGED",
		DNSDistVIPResult:            "DNSDIST_VIP_OK",
		ResolverResult:              "RESOLVER_OK",
		Observations: []models.ZoneObservedStateObservation{{
			ObservationSource:           "site-a-authoritative-vip-udp",
			Role:                        "authoritative-vip",
			Server:                      "127.0.0.1",
			Port:                        5303,
			Protocol:                    "udp",
			ZoneID:                      zoneID,
			Zone:                        zoneName,
			FQDN:                        fqdn,
			RecordType:                  recordType,
			RCode:                       "NOERROR",
			CompleteObservedRRSet:       canonical.Values,
			ObservedTTL:                 ttl,
			RRSetDigest:                 rrsetDigest,
			ZoneDigest:                  zoneDigest,
			SOASerial:                   "2026072401",
			RRSetState:                  "MATCH",
			DesiredGeneration:           generationText,
			BestKnownObservedGeneration: generationText,
			ObservationTimestamp:        "2026-07-24T12:00:00Z",
			ConvergenceState:            "converged",
			DriftState:                  "in_sync",
			SOASerialState:              "MATCH",
			DNSSECState:                 "DNSSEC_UNSIGNED_EXPECTED",
			SecondaryTransferState:      "SECONDARIES_CONVERGED",
			DNSDistVIPResult:            "DNSDIST_VIP_OK",
			ResolverResult:              "RESOLVER_OK",
		}},
	}
}

func hexShieldSetObservedArtifactSOAGeneration(t *testing.T, artifact *models.ZoneObservedStateArtifact, soaSerial uint64) {
	t.Helper()
	if soaSerial == 0 {
		t.Fatal("SOA serial must be positive")
	}
	serial := strconv.FormatUint(soaSerial, 10)
	generation := "soa:" + serial
	artifact.SOASerial = serial
	artifact.DesiredGeneration = generation
	artifact.BestKnownObservedGeneration = generation
	for i := range artifact.Observations {
		artifact.Observations[i].SOASerial = serial
		artifact.Observations[i].DesiredGeneration = generation
		artifact.Observations[i].BestKnownObservedGeneration = generation
	}
}
