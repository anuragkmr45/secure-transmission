package api

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/auth"
	"hexdns.local/manager-api/internal/dns"
	"hexdns.local/manager-api/internal/models"
	"hexdns.local/manager-api/internal/pki"
	"hexdns.local/manager-api/internal/rbac"
	"hexdns.local/manager-api/internal/store"
)

func TestRequireIdempotencyKeyRejectsMalformedValues(t *testing.T) {
	valid := httptest.NewRequest(http.MethodPost, "/api/v1/test", nil)
	valid.Header.Set("Idempotency-Key", "valid-idempotency-key")
	validRecorder := httptest.NewRecorder()
	value, ok := requireIdempotencyKey(validRecorder, valid)
	if !ok || value != "valid-idempotency-key" || validRecorder.Code != http.StatusOK {
		t.Fatalf("valid idempotency key value=%q ok=%t status=%d body=%s", value, ok, validRecorder.Code, validRecorder.Body.String())
	}

	duplicate := httptest.NewRequest(http.MethodPost, "/api/v1/test", nil)
	duplicate.Header["Idempotency-Key"] = []string{"valid-idempotency-key", "different-valid-key"}
	duplicateRecorder := httptest.NewRecorder()
	value, ok = requireIdempotencyKey(duplicateRecorder, duplicate)
	if ok || value != "" || duplicateRecorder.Code != http.StatusBadRequest || responseErrorCode(t, duplicateRecorder) != "IDEMPOTENCY_KEY_REQUIRED" {
		t.Fatalf("duplicate idempotency key value=%q ok=%t status=%d body=%s", value, ok, duplicateRecorder.Code, duplicateRecorder.Body.String())
	}
	if strings.Contains(duplicateRecorder.Body.String(), "valid-idempotency-key") || strings.Contains(duplicateRecorder.Body.String(), "different-valid-key") {
		t.Fatalf("duplicate idempotency response reflected key material: %s", duplicateRecorder.Body.String())
	}

	for _, test := range []struct {
		name  string
		value string
	}{
		{name: "replacement rune", value: "malformed\ufffdidempotency"},
		{name: "invalid utf8", value: "malformed-" + string([]byte{0xff})},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/api/v1/test", nil)
			request.Header.Set("Idempotency-Key", test.value)
			recorder := httptest.NewRecorder()
			value, ok := requireIdempotencyKey(recorder, request)
			if ok || value != "" || recorder.Code != http.StatusBadRequest || responseErrorCode(t, recorder) != "IDEMPOTENCY_KEY_REQUIRED" {
				t.Fatalf("malformed idempotency key value=%q ok=%t status=%d body=%s", value, ok, recorder.Code, recorder.Body.String())
			}
			if strings.Contains(recorder.Body.String(), test.value) {
				t.Fatalf("malformed idempotency response reflected key material: %s", recorder.Body.String())
			}
		})
	}
}

func TestListZonesReturnsSeedZones(t *testing.T) {
	srv, token := newAuthenticatedTestServer(t, false)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/zones", nil)
	authorize(req, token)
	rec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("unexpected status: %d", rec.Code)
	}

	var envelope struct {
		Data []models.Zone `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode response: %v", err)
	}

	if len(envelope.Data) == 0 {
		t.Fatal("expected seed zones")
	}
	if envelope.Data[0].Name != "corp.internal" {
		t.Fatalf("expected first zone to be corp.internal, got %q", envelope.Data[0].Name)
	}
}

func TestVersionIdentityFanoutPreservesAPIVersion(t *testing.T) {
	const productVersion = "9.8.7-test.1"
	srv := NewServer(ServerConfig{
		Version:     productVersion,
		Store:       store.NewSeedStore(),
		DNSProvider: dns.NewMockProvider(nil),
		Logger:      slog.New(slog.NewTextHandler(testDiscard{}, nil)),
	})
	req := httptest.NewRequest(http.MethodGet, "/api/v1/version", nil)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("version status=%d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data models.VersionInfo `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode version response: %v", err)
	}
	if envelope.Data.Version != productVersion {
		t.Fatalf("product version=%q, want %q", envelope.Data.Version, productVersion)
	}
	if envelope.Data.APIVersion != "v1" {
		t.Fatalf("apiVersion=%q, want v1", envelope.Data.APIVersion)
	}

	status := srv.buildOpsStatus(httptest.NewRequest(http.MethodGet, "/api/v1/ops/status", nil))
	if got := status.Manager["version"]; got != productVersion {
		t.Fatalf("ops manager version=%v, want %q", got, productVersion)
	}

	diagnosticsReq := httptest.NewRequest(http.MethodGet, "/api/v1/ops/diagnostics", nil)
	diagnosticsRec := httptest.NewRecorder()
	srv.opsDiagnostics(diagnosticsRec, diagnosticsReq)
	var diagnosticsEnvelope struct {
		Data models.OpsDiagnostics `json:"data"`
	}
	if err := json.Unmarshal(diagnosticsRec.Body.Bytes(), &diagnosticsEnvelope); err != nil {
		t.Fatalf("decode diagnostics response: %v", err)
	}
	if got := diagnosticsEnvelope.Data.Version["version"]; got != productVersion {
		t.Fatalf("diagnostics version=%v, want %q", got, productVersion)
	}
}

func TestRequestIDBoundaryRejectsAmbiguousOrMalformedHeaders(t *testing.T) {
	srv := newTestServerWithStore(store.NewSeedStore(), false)

	valid := httptest.NewRequest(http.MethodGet, "/api/v1/version", nil)
	valid.Header.Set("X-Request-ID", "request-id_123.abc")
	validRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(validRec, valid)
	assertResponseRequestID(t, validRec, "request-id_123.abc")

	for _, test := range []struct {
		name   string
		values []string
	}{
		{name: "duplicate", values: []string{"request-id-one", "request-id-two"}},
		{name: "padded", values: []string{" padded-request-id "}},
		{name: "control", values: []string{"bad\nrequest-id"}},
		{name: "unicode", values: []string{"request-\u2603"}},
		{name: "oversized", values: []string{strings.Repeat("a", maxRequestIDRunes+1)}},
	} {
		t.Run(test.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/api/v1/version", nil)
			req.Header["X-Request-ID"] = test.values
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("version status=%d body=%s", rec.Code, rec.Body.String())
			}
			got := responseRequestID(t, rec)
			if !validRequestID(got) {
				t.Fatalf("generated request id %q is not valid", got)
			}
			for _, value := range test.values {
				if got == value || strings.Contains(rec.Body.String(), value) {
					t.Fatalf("response reflected malformed request id %q: header=%q body=%s", value, got, rec.Body.String())
				}
			}
		})
	}
}

func TestSearchRecordsFiltersByQueryAndType(t *testing.T) {
	srv, token := newAuthenticatedTestServer(t, false)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/records/search?q=repo&type=A", nil)
	authorize(req, token)
	rec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("unexpected status: %d", rec.Code)
	}

	var envelope struct {
		Data []models.DNSRecord `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode response: %v", err)
	}

	if len(envelope.Data) != 1 {
		t.Fatalf("expected one repo A record, got %d", len(envelope.Data))
	}
	if envelope.Data[0].Name != "repo" || envelope.Data[0].Type != models.RecordTypeA {
		t.Fatalf("unexpected record: %#v", envelope.Data[0])
	}
}

func TestSearchRecordsReturnsEmptyArray(t *testing.T) {
	srv, token := newAuthenticatedTestServer(t, false)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/records/search?q=no-such-record", nil)
	authorize(req, token)
	rec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("unexpected status: %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `"data":[]`) {
		t.Fatalf("expected empty collection, got %s", rec.Body.String())
	}
}

func TestSearchRecordsRejectsAmbiguousQueryBeforeStoreRead(t *testing.T) {
	srv, token, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	auditsBefore := len(st.AuditEvents())

	for _, test := range []struct {
		name string
		path string
	}{
		{name: "duplicate query", path: "/api/v1/records/search?q=repo&q=api"},
		{name: "duplicate type", path: "/api/v1/records/search?type=A&type=TXT"},
		{name: "duplicate zone", path: "/api/v1/records/search?zoneId=z1&zoneId=z2"},
		{name: "malformed query", path: "/api/v1/records/search?q=%zz"},
	} {
		t.Run(test.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, test.path, nil)
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_QUERY_PARAMETER" {
				t.Fatalf("ambiguous search status/code=%d/%s body=%s, want invalid query", rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
			for _, forbidden := range []string{"repo.corp.internal", "api.corp.internal"} {
				if strings.Contains(rec.Body.String(), forbidden) {
					t.Fatalf("ambiguous search response exposed record %q: %s", forbidden, rec.Body.String())
				}
			}
		})
	}
	if got := len(st.AuditEvents()); got != auditsBefore {
		t.Fatalf("ambiguous search appended audits: before=%d after=%d events=%#v", auditsBefore, got, st.AuditEvents()[auditsBefore:])
	}
}

func TestCreateZoneRequiresIdempotencyKey(t *testing.T) {
	srv, token := newAuthenticatedTestServer(t, false)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/zones", bytes.NewBufferString(`{"name":"test.corp.internal","type":"primary"}`))
	authorize(req, token)
	rec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("unexpected status: %d", rec.Code)
	}
}

func TestCreateZonePersistsInStore(t *testing.T) {
	srv, token := newAuthenticatedTestServer(t, false)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/zones", bytes.NewBufferString(`{"name":"test.corp.internal","type":"primary","defaultTtl":300,"owner":"qa"}`))
	req.Header.Set("Idempotency-Key", "test-zone-create-1")
	authorize(req, token)
	rec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("unexpected status: %d body=%s", rec.Code, rec.Body.String())
	}

	var envelope struct {
		Data models.Zone `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if envelope.Data.Name != "test.corp.internal" {
		t.Fatalf("unexpected zone name: %q", envelope.Data.Name)
	}
}

func TestCreateZoneRejectsDuplicateJSONBeforeZoneMutation(t *testing.T) {
	srv, token, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	before, err := st.ListZones(context.Background())
	if err != nil {
		t.Fatalf("ListZones before duplicate create: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/zones", bytes.NewBufferString(`{"name":"ambiguous-first.corp.internal","name":"ambiguous-last.corp.internal","type":"primary","defaultTtl":300,"owner":"qa"}`))
	req.Header.Set("Idempotency-Key", "test-zone-create-duplicate-json")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_JSON" {
		t.Fatalf("duplicate zone create JSON status/code=%d/%s body=%s, want invalid JSON", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "ambiguous-first") || strings.Contains(rec.Body.String(), "ambiguous-last") {
		t.Fatalf("duplicate zone create response reflected submitted names: %s", rec.Body.String())
	}
	after, err := st.ListZones(context.Background())
	if err != nil {
		t.Fatalf("ListZones after duplicate create: %v", err)
	}
	if len(after) != len(before) {
		t.Fatalf("duplicate zone create changed zone count from %d to %d: %#v", len(before), len(after), after)
	}
	for _, zone := range after {
		if strings.HasPrefix(zone.Name, "ambiguous-") {
			t.Fatalf("duplicate zone create JSON created zone: %#v", zone)
		}
	}

	valid := httptest.NewRequest(http.MethodPost, "/api/v1/zones", bytes.NewBufferString(`{"name":"valid-after-duplicate.corp.internal","type":"primary","defaultTtl":300,"owner":"qa"}`))
	valid.Header.Set("Idempotency-Key", "test-zone-create-valid-after-duplicate-json")
	authorize(valid, token)
	validRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(validRec, valid)
	if validRec.Code != http.StatusCreated {
		t.Fatalf("valid zone create after duplicate JSON status=%d body=%s", validRec.Code, validRec.Body.String())
	}
}

func TestPatchZoneRejectsDuplicateJSONBeforeZoneMutation(t *testing.T) {
	srv, token, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	before, err := st.GetZone(context.Background(), "z2")
	if err != nil {
		t.Fatalf("GetZone before duplicate patch: %v", err)
	}

	req := httptest.NewRequest(http.MethodPatch, "/api/v1/zones/z2", bytes.NewBufferString(`{"owner":"ambiguous-first","owner":"ambiguous-last"}`))
	req.Header.Set("Idempotency-Key", "test-zone-patch-duplicate-json")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_JSON" {
		t.Fatalf("duplicate zone patch JSON status/code=%d/%s body=%s, want invalid JSON", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "ambiguous-first") || strings.Contains(rec.Body.String(), "ambiguous-last") {
		t.Fatalf("duplicate zone patch response reflected submitted owners: %s", rec.Body.String())
	}
	after, err := st.GetZone(context.Background(), "z2")
	if err != nil {
		t.Fatalf("GetZone after duplicate patch: %v", err)
	}
	if after.Owner != before.Owner || after.Name != before.Name || after.DefaultTTL != before.DefaultTTL {
		t.Fatalf("duplicate zone patch mutated zone before=%#v after=%#v", before, after)
	}

	valid := httptest.NewRequest(http.MethodPatch, "/api/v1/zones/z2", bytes.NewBufferString(`{"owner":"valid-after-duplicate"}`))
	valid.Header.Set("Idempotency-Key", "test-zone-patch-valid-after-duplicate-json")
	authorize(valid, token)
	validRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(validRec, valid)
	if validRec.Code != http.StatusOK {
		t.Fatalf("valid zone patch after duplicate JSON status=%d body=%s", validRec.Code, validRec.Body.String())
	}
}

func TestCreateRecordRejectsCNAMEConflict(t *testing.T) {
	srv, token := newAuthenticatedTestServer(t, false)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/zones/z1/records", bytes.NewBufferString(`{"name":"repo","type":"CNAME","ttl":300,"value":"registry.corp.internal"}`))
	req.Header.Set("Idempotency-Key", "test-record-conflict-1")
	authorize(req, token)
	rec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusConflict {
		t.Fatalf("unexpected status: %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestCreateRecordAllowsAdditionalAValueAndRejectsDuplicate(t *testing.T) {
	srv, token := newAuthenticatedTestServer(t, false)
	body := `{"name":"api","type":"A","ttl":60,"value":"10.30.10.23","owner":"sre"}`

	req := httptest.NewRequest(http.MethodPost, "/api/v1/zones/z2/records", bytes.NewBufferString(body))
	req.Header.Set("Idempotency-Key", "test-record-create-1")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("unexpected create status: %d body=%s", rec.Code, rec.Body.String())
	}

	dupReq := httptest.NewRequest(http.MethodPost, "/api/v1/zones/z2/records", bytes.NewBufferString(body))
	dupReq.Header.Set("Idempotency-Key", "test-record-create-2")
	authorize(dupReq, token)
	dupRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(dupRec, dupReq)
	if dupRec.Code != http.StatusConflict {
		t.Fatalf("unexpected duplicate status: %d body=%s", dupRec.Code, dupRec.Body.String())
	}
}

func TestCreateRecordRejectsDuplicateJSONBeforeRecordMutation(t *testing.T) {
	srv, token, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	body := `{"name":"api-duplicate-json","type":"A","ttl":60,"value":"10.30.10.24","value":"10.30.10.25","owner":"sre"}`

	req := httptest.NewRequest(http.MethodPost, "/api/v1/zones/z2/records", bytes.NewBufferString(body))
	req.Header.Set("Idempotency-Key", "test-record-create-duplicate-json")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_JSON" {
		t.Fatalf("duplicate record create JSON status/code=%d/%s body=%s, want invalid JSON", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "10.30.10.24") || strings.Contains(rec.Body.String(), "10.30.10.25") {
		t.Fatalf("duplicate record create response reflected submitted values: %s", rec.Body.String())
	}
	records, err := st.ListRecords(context.Background(), "z2")
	if err != nil {
		t.Fatalf("ListRecords after duplicate record create: %v", err)
	}
	for _, record := range records {
		if record.Name == "api-duplicate-json" {
			t.Fatalf("duplicate record create JSON mutated records: %#v", record)
		}
	}

	valid := httptest.NewRequest(http.MethodPost, "/api/v1/zones/z2/records", bytes.NewBufferString(`{"name":"api-valid-after-duplicate-json","type":"A","ttl":60,"value":"10.30.10.26","owner":"sre"}`))
	valid.Header.Set("Idempotency-Key", "test-record-create-valid-after-duplicate-json")
	authorize(valid, token)
	validRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(validRec, valid)
	if validRec.Code != http.StatusCreated {
		t.Fatalf("valid record create after duplicate JSON status=%d body=%s", validRec.Code, validRec.Body.String())
	}
}

func TestRecordCRUDRejectsReservedACMEDNS01Owner(t *testing.T) {
	srv, token := newAuthenticatedTestServer(t, false)

	createReq := httptest.NewRequest(http.MethodPost, "/api/v1/zones/z2/records", bytes.NewBufferString(`{"name":"api","type":"TXT","ttl":60,"value":"manual-value","owner":" securecomm_acme_dns01_writer "}`))
	createReq.Header.Set("Idempotency-Key", "test-record-reserved-owner-create")
	authorize(createReq, token)
	createRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createRec, createReq)
	if createRec.Code != http.StatusBadRequest || !strings.Contains(createRec.Body.String(), "RECORD_OWNER_RESERVED") {
		t.Fatalf("reserved owner create status=%d body=%s, want 400 RECORD_OWNER_RESERVED", createRec.Code, createRec.Body.String())
	}

	patchReq := httptest.NewRequest(http.MethodPatch, "/api/v1/records/z1-repo-A-10_20_4_11", bytes.NewBufferString(`{"owner":"securecomm_acme_dns01_writer"}`))
	patchReq.Header.Set("Idempotency-Key", "test-record-reserved-owner-patch")
	authorize(patchReq, token)
	patchRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(patchRec, patchReq)
	if patchRec.Code != http.StatusBadRequest || !strings.Contains(patchRec.Body.String(), "RECORD_OWNER_RESERVED") {
		t.Fatalf("reserved owner patch status=%d body=%s, want 400 RECORD_OWNER_RESERVED", patchRec.Code, patchRec.Body.String())
	}
}

func TestPatchRecordValidatesNewValueAgainstExistingType(t *testing.T) {
	srv, token := newAuthenticatedTestServer(t, false)
	req := httptest.NewRequest(http.MethodPatch, "/api/v1/records/z1-repo-A-10_20_4_11", bytes.NewBufferString(`{"value":"not-an-ip"}`))
	req.Header.Set("Idempotency-Key", "test-record-patch-1")
	authorize(req, token)
	rec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("unexpected status: %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestPatchRecordRejectsDuplicateJSONBeforeRecordMutation(t *testing.T) {
	srv, token, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	recordID := "z1-repo-A-10_20_4_11"
	before, err := st.GetRecord(context.Background(), recordID)
	if err != nil {
		t.Fatalf("GetRecord before duplicate patch: %v", err)
	}

	req := httptest.NewRequest(http.MethodPatch, "/api/v1/records/"+recordID, bytes.NewBufferString(`{"value":"10.20.4.24","value":"10.20.4.25"}`))
	req.Header.Set("Idempotency-Key", "test-record-patch-duplicate-json")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_JSON" {
		t.Fatalf("duplicate record patch JSON status/code=%d/%s body=%s, want invalid JSON", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "10.20.4.24") || strings.Contains(rec.Body.String(), "10.20.4.25") {
		t.Fatalf("duplicate record patch response reflected submitted values: %s", rec.Body.String())
	}
	after, err := st.GetRecord(context.Background(), recordID)
	if err != nil {
		t.Fatalf("GetRecord after duplicate patch: %v", err)
	}
	if after.Value != before.Value || after.LastChanged != before.LastChanged {
		t.Fatalf("duplicate record patch mutated record from value=%q changed=%q to value=%q changed=%q", before.Value, before.LastChanged, after.Value, after.LastChanged)
	}

	valid := httptest.NewRequest(http.MethodPatch, "/api/v1/records/"+recordID, bytes.NewBufferString(`{"value":"10.20.4.26"}`))
	valid.Header.Set("Idempotency-Key", "test-record-patch-valid-after-duplicate-json")
	authorize(valid, token)
	validRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(validRec, valid)
	if validRec.Code != http.StatusOK {
		t.Fatalf("valid record patch after duplicate JSON status=%d body=%s", validRec.Code, validRec.Body.String())
	}
	updated, err := st.GetRecord(context.Background(), recordID)
	if err != nil {
		t.Fatalf("GetRecord after valid patch: %v", err)
	}
	if updated.Value != "10.20.4.26" {
		t.Fatalf("valid record patch did not persist value: %#v", updated)
	}
}

func TestGenericDNSCRUDMutationsRejectMachinePrincipalBeforeStateChange(t *testing.T) {
	tests := []struct {
		name   string
		method string
		path   string
		body   string
	}{
		{
			name:   "zone create",
			method: http.MethodPost,
			path:   "/api/v1/zones",
			body:   `{"name":"machine-created.corp.internal","type":"primary","defaultTtl":300,"owner":"machine"}`,
		},
		{
			name:   "zone update",
			method: http.MethodPatch,
			path:   "/api/v1/zones/z2",
			body:   `{"owner":"machine-zone-owner"}`,
		},
		{
			name:   "zone delete",
			method: http.MethodDelete,
			path:   "/api/v1/zones/z2",
		},
		{
			name:   "record create",
			method: http.MethodPost,
			path:   "/api/v1/zones/z2/records",
			body:   `{"name":"machine-record","type":"A","ttl":60,"value":"10.30.10.99","owner":"machine"}`,
		},
		{
			name:   "record update",
			method: http.MethodPatch,
			path:   "/api/v1/records/z1-repo-A-10_20_4_11",
			body:   `{"value":"10.20.4.99"}`,
		},
		{
			name:   "record delete",
			method: http.MethodDelete,
			path:   "/api/v1/records/z1-repo-A-10_20_4_11",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			srv, _, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
			_ = addAuthenticatedUser(t, st, "generic-dns-machine-owner-"+strings.ReplaceAll(test.name, " ", "-"), []string{rbac.RolePlatformAdmin})
			owner, err := st.GetUserByUsername(context.Background(), "generic-dns-machine-owner-"+strings.ReplaceAll(test.name, " ", "-"))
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
				DisplayName: "machine generic dns administrator",
				OwnerUserID: owner.ID,
				Scopes:      []string{string(rbac.PermissionZonesWrite), string(rbac.PermissionRecordsWrite)},
			}, audit.Event{EventType: "test", Action: "test.api_token", ObjectType: "api_token", Result: "success"})
			if err != nil {
				t.Fatalf("CreateAPIToken: %v", err)
			}
			zonesBefore, err := st.ListZones(context.Background())
			if err != nil {
				t.Fatalf("ListZones before machine denial: %v", err)
			}
			recordsBefore := allRecordsForTest(t, st)
			auditsBefore := len(st.AuditEvents())
			var req *http.Request
			if test.body == "" {
				req = httptest.NewRequest(test.method, test.path, nil)
			} else {
				req = httptest.NewRequest(test.method, test.path, bytes.NewBufferString(test.body))
			}
			req.Header.Set("Idempotency-Key", "generic-dns-machine-denial-"+strings.ReplaceAll(test.name, " ", "-"))
			authorize(req, rawToken)
			rec := httptest.NewRecorder()

			srv.Handler().ServeHTTP(rec, req)

			if rec.Code != http.StatusForbidden || responseErrorCode(t, rec) != "FORBIDDEN" {
				t.Fatalf("machine generic DNS %s status/code=%d/%s body=%s, want generic forbidden", test.name, rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
			if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Pragma") != "no-cache" {
				t.Fatalf("denial cache headers = Cache-Control %q Pragma %q, want no-store and no-cache",
					rec.Header().Get("Cache-Control"), rec.Header().Get("Pragma"))
			}
			for _, forbidden := range []string{rawToken, tokenHash, "machine generic", "machine-created", "machine-record", "10.30.10.99", "10.20.4.99"} {
				if strings.Contains(rec.Body.String(), forbidden) {
					t.Fatalf("machine generic DNS denial exposed forbidden marker %q: %s", forbidden, rec.Body.String())
				}
			}
			zonesAfter, err := st.ListZones(context.Background())
			if err != nil {
				t.Fatalf("ListZones after machine denial: %v", err)
			}
			if !reflect.DeepEqual(zonesBefore, zonesAfter) {
				t.Fatalf("machine generic DNS %s changed zones before=%#v after=%#v", test.name, zonesBefore, zonesAfter)
			}
			if recordsAfter := allRecordsForTest(t, st); !reflect.DeepEqual(recordsBefore, recordsAfter) {
				t.Fatalf("machine generic DNS %s changed records before=%#v after=%#v", test.name, recordsBefore, recordsAfter)
			}
			newEvents := st.AuditEvents()[auditsBefore:]
			if len(newEvents) != 1 || newEvents[0].Action != "authz.human_principal_required" ||
				newEvents[0].Result != "denied" || newEvents[0].ActorType != auth.ActorTypeAPIToken ||
				newEvents[0].ActorID != machine.ID {
				t.Fatalf("denial audit = %#v, want one machine-principal denial", newEvents)
			}
		})
	}
}

func TestDNSMutationsRejectUnsupportedQueryBeforeMutation(t *testing.T) {
	for _, testCase := range []struct {
		name           string
		method         string
		path           string
		body           string
		idempotencyKey string
		assert         func(t *testing.T, st *store.SeedStore, before any)
		before         func(t *testing.T, st *store.SeedStore) any
	}{
		{
			name:           "zone create without idempotency key",
			method:         http.MethodPost,
			path:           "/api/v1/zones?name=query-zone-secret",
			body:           `{"name":`,
			idempotencyKey: "",
			before: func(t *testing.T, st *store.SeedStore) any {
				t.Helper()
				zones, err := st.ListZones(context.Background())
				if err != nil {
					t.Fatalf("ListZones before query zone create: %v", err)
				}
				return len(zones)
			},
			assert: func(t *testing.T, st *store.SeedStore, before any) {
				t.Helper()
				zones, err := st.ListZones(context.Background())
				if err != nil {
					t.Fatalf("ListZones after query zone create: %v", err)
				}
				if len(zones) != before.(int) {
					t.Fatalf("query-bearing zone create changed zone count from %d to %d", before.(int), len(zones))
				}
			},
		},
		{
			name:           "zone create with idempotency key",
			method:         http.MethodPost,
			path:           "/api/v1/zones?name=query-zone-secret",
			body:           `{"name":`,
			idempotencyKey: "dns-mutation-query-zone-create",
			before: func(t *testing.T, st *store.SeedStore) any {
				t.Helper()
				zones, err := st.ListZones(context.Background())
				if err != nil {
					t.Fatalf("ListZones before query zone create: %v", err)
				}
				return len(zones)
			},
			assert: func(t *testing.T, st *store.SeedStore, before any) {
				t.Helper()
				zones, err := st.ListZones(context.Background())
				if err != nil {
					t.Fatalf("ListZones after query zone create: %v", err)
				}
				if len(zones) != before.(int) {
					t.Fatalf("query-bearing zone create changed zone count from %d to %d", before.(int), len(zones))
				}
			},
		},
		{
			name:           "zone update without idempotency key",
			method:         http.MethodPatch,
			path:           "/api/v1/zones/z2?owner=query-zone-secret",
			body:           `{"owner":`,
			idempotencyKey: "",
			before: func(t *testing.T, st *store.SeedStore) any {
				t.Helper()
				zone, err := st.GetZone(context.Background(), "z2")
				if err != nil {
					t.Fatalf("GetZone before query zone update: %v", err)
				}
				return zone
			},
			assert: func(t *testing.T, st *store.SeedStore, before any) {
				t.Helper()
				zone, err := st.GetZone(context.Background(), "z2")
				if err != nil {
					t.Fatalf("GetZone after query zone update: %v", err)
				}
				want := before.(models.Zone)
				if zone.Owner != want.Owner || zone.DefaultTTL != want.DefaultTTL || zone.LastChanged != want.LastChanged {
					t.Fatalf("query-bearing zone update mutated zone before=%#v after=%#v", want, zone)
				}
			},
		},
		{
			name:           "zone update with idempotency key",
			method:         http.MethodPatch,
			path:           "/api/v1/zones/z2?owner=query-zone-secret",
			body:           `{"owner":`,
			idempotencyKey: "dns-mutation-query-zone-update",
			before: func(t *testing.T, st *store.SeedStore) any {
				t.Helper()
				zone, err := st.GetZone(context.Background(), "z2")
				if err != nil {
					t.Fatalf("GetZone before query zone update: %v", err)
				}
				return zone
			},
			assert: func(t *testing.T, st *store.SeedStore, before any) {
				t.Helper()
				zone, err := st.GetZone(context.Background(), "z2")
				if err != nil {
					t.Fatalf("GetZone after query zone update: %v", err)
				}
				want := before.(models.Zone)
				if zone.Owner != want.Owner || zone.DefaultTTL != want.DefaultTTL || zone.LastChanged != want.LastChanged {
					t.Fatalf("query-bearing zone update mutated zone before=%#v after=%#v", want, zone)
				}
			},
		},
		{
			name:           "zone delete without idempotency key",
			method:         http.MethodDelete,
			path:           "/api/v1/zones/z2?confirm=query-zone-secret",
			idempotencyKey: "",
			before: func(t *testing.T, st *store.SeedStore) any {
				t.Helper()
				zone, err := st.GetZone(context.Background(), "z2")
				if err != nil {
					t.Fatalf("GetZone before query zone delete: %v", err)
				}
				return zone
			},
			assert: func(t *testing.T, st *store.SeedStore, before any) {
				t.Helper()
				zone, err := st.GetZone(context.Background(), "z2")
				if err != nil {
					t.Fatalf("GetZone after query zone delete: %v", err)
				}
				want := before.(models.Zone)
				if zone.Status != want.Status || zone.LastChanged != want.LastChanged {
					t.Fatalf("query-bearing zone delete mutated zone before=%#v after=%#v", want, zone)
				}
			},
		},
		{
			name:           "zone delete with idempotency key",
			method:         http.MethodDelete,
			path:           "/api/v1/zones/z2?confirm=query-zone-secret",
			idempotencyKey: "dns-mutation-query-zone-delete",
			before: func(t *testing.T, st *store.SeedStore) any {
				t.Helper()
				zone, err := st.GetZone(context.Background(), "z2")
				if err != nil {
					t.Fatalf("GetZone before query zone delete: %v", err)
				}
				return zone
			},
			assert: func(t *testing.T, st *store.SeedStore, before any) {
				t.Helper()
				zone, err := st.GetZone(context.Background(), "z2")
				if err != nil {
					t.Fatalf("GetZone after query zone delete: %v", err)
				}
				want := before.(models.Zone)
				if zone.Status != want.Status || zone.LastChanged != want.LastChanged {
					t.Fatalf("query-bearing zone delete mutated zone before=%#v after=%#v", want, zone)
				}
			},
		},
		{
			name:           "record create without idempotency key",
			method:         http.MethodPost,
			path:           "/api/v1/zones/z2/records?value=query-record-secret",
			body:           `{"name":`,
			idempotencyKey: "",
			before: func(t *testing.T, st *store.SeedStore) any {
				t.Helper()
				records, err := st.ListRecords(context.Background(), "z2")
				if err != nil {
					t.Fatalf("ListRecords before query record create: %v", err)
				}
				return len(records)
			},
			assert: func(t *testing.T, st *store.SeedStore, before any) {
				t.Helper()
				records, err := st.ListRecords(context.Background(), "z2")
				if err != nil {
					t.Fatalf("ListRecords after query record create: %v", err)
				}
				if len(records) != before.(int) {
					t.Fatalf("query-bearing record create changed record count from %d to %d", before.(int), len(records))
				}
			},
		},
		{
			name:           "record create with idempotency key",
			method:         http.MethodPost,
			path:           "/api/v1/zones/z2/records?value=query-record-secret",
			body:           `{"name":`,
			idempotencyKey: "dns-mutation-query-record-create",
			before: func(t *testing.T, st *store.SeedStore) any {
				t.Helper()
				records, err := st.ListRecords(context.Background(), "z2")
				if err != nil {
					t.Fatalf("ListRecords before query record create: %v", err)
				}
				return len(records)
			},
			assert: func(t *testing.T, st *store.SeedStore, before any) {
				t.Helper()
				records, err := st.ListRecords(context.Background(), "z2")
				if err != nil {
					t.Fatalf("ListRecords after query record create: %v", err)
				}
				if len(records) != before.(int) {
					t.Fatalf("query-bearing record create changed record count from %d to %d", before.(int), len(records))
				}
			},
		},
		{
			name:           "record update without idempotency key",
			method:         http.MethodPatch,
			path:           "/api/v1/records/z1-repo-A-10_20_4_11?value=query-record-secret",
			body:           `{"value":`,
			idempotencyKey: "",
			before: func(t *testing.T, st *store.SeedStore) any {
				t.Helper()
				record, err := st.GetRecord(context.Background(), "z1-repo-A-10_20_4_11")
				if err != nil {
					t.Fatalf("GetRecord before query record update: %v", err)
				}
				return record
			},
			assert: func(t *testing.T, st *store.SeedStore, before any) {
				t.Helper()
				record, err := st.GetRecord(context.Background(), "z1-repo-A-10_20_4_11")
				if err != nil {
					t.Fatalf("GetRecord after query record update: %v", err)
				}
				want := before.(models.DNSRecord)
				if record.Value != want.Value || record.LastChanged != want.LastChanged {
					t.Fatalf("query-bearing record update mutated record before=%#v after=%#v", want, record)
				}
			},
		},
		{
			name:           "record update with idempotency key",
			method:         http.MethodPatch,
			path:           "/api/v1/records/z1-repo-A-10_20_4_11?value=query-record-secret",
			body:           `{"value":`,
			idempotencyKey: "dns-mutation-query-record-update",
			before: func(t *testing.T, st *store.SeedStore) any {
				t.Helper()
				record, err := st.GetRecord(context.Background(), "z1-repo-A-10_20_4_11")
				if err != nil {
					t.Fatalf("GetRecord before query record update: %v", err)
				}
				return record
			},
			assert: func(t *testing.T, st *store.SeedStore, before any) {
				t.Helper()
				record, err := st.GetRecord(context.Background(), "z1-repo-A-10_20_4_11")
				if err != nil {
					t.Fatalf("GetRecord after query record update: %v", err)
				}
				want := before.(models.DNSRecord)
				if record.Value != want.Value || record.LastChanged != want.LastChanged {
					t.Fatalf("query-bearing record update mutated record before=%#v after=%#v", want, record)
				}
			},
		},
		{
			name:           "record delete without idempotency key",
			method:         http.MethodDelete,
			path:           "/api/v1/records/z1-repo-A-10_20_4_11?force=query-record-secret",
			idempotencyKey: "",
			before: func(t *testing.T, st *store.SeedStore) any {
				t.Helper()
				record, err := st.GetRecord(context.Background(), "z1-repo-A-10_20_4_11")
				if err != nil {
					t.Fatalf("GetRecord before query record delete: %v", err)
				}
				return record
			},
			assert: func(t *testing.T, st *store.SeedStore, before any) {
				t.Helper()
				record, err := st.GetRecord(context.Background(), "z1-repo-A-10_20_4_11")
				if err != nil {
					t.Fatalf("GetRecord after query record delete: %v", err)
				}
				want := before.(models.DNSRecord)
				if record.Status != want.Status || record.LastChanged != want.LastChanged {
					t.Fatalf("query-bearing record delete mutated record before=%#v after=%#v", want, record)
				}
			},
		},
		{
			name:           "record delete with idempotency key",
			method:         http.MethodDelete,
			path:           "/api/v1/records/z1-repo-A-10_20_4_11?force=query-record-secret",
			idempotencyKey: "dns-mutation-query-record-delete",
			before: func(t *testing.T, st *store.SeedStore) any {
				t.Helper()
				record, err := st.GetRecord(context.Background(), "z1-repo-A-10_20_4_11")
				if err != nil {
					t.Fatalf("GetRecord before query record delete: %v", err)
				}
				return record
			},
			assert: func(t *testing.T, st *store.SeedStore, before any) {
				t.Helper()
				record, err := st.GetRecord(context.Background(), "z1-repo-A-10_20_4_11")
				if err != nil {
					t.Fatalf("GetRecord after query record delete: %v", err)
				}
				want := before.(models.DNSRecord)
				if record.Status != want.Status || record.LastChanged != want.LastChanged {
					t.Fatalf("query-bearing record delete mutated record before=%#v after=%#v", want, record)
				}
			},
		},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			srv, token, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
			before := testCase.before(t, st)
			auditsBefore := len(st.AuditEvents())
			var body *bytes.Buffer
			if testCase.body != "" {
				body = bytes.NewBufferString(testCase.body)
			} else {
				body = bytes.NewBuffer(nil)
			}
			req := httptest.NewRequest(testCase.method, testCase.path, body)
			if testCase.idempotencyKey != "" {
				req.Header.Set("Idempotency-Key", testCase.idempotencyKey)
			}
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)

			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_QUERY_PARAMETER" {
				t.Fatalf("query-bearing DNS mutation status/code=%d/%s body=%s, want invalid query",
					rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), "query-zone-secret") || strings.Contains(rec.Body.String(), "query-record-secret") {
				t.Fatalf("query-bearing DNS mutation reflected query material: %s", rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), "IDEMPOTENCY_KEY_REQUIRED") {
				t.Fatalf("query-bearing DNS mutation returned idempotency-key error before query rejection: %s", rec.Body.String())
			}
			testCase.assert(t, st, before)
			if len(st.AuditEvents()) != auditsBefore {
				t.Fatalf("query-bearing DNS mutation appended audits: before=%d after=%d events=%#v",
					auditsBefore, len(st.AuditEvents()), st.AuditEvents())
			}
		})
	}
}

func allRecordsForTest(t *testing.T, st *store.SeedStore) []models.DNSRecord {
	t.Helper()
	records, err := st.SearchRecords(context.Background(), store.RecordSearchFilter{})
	if err != nil {
		t.Fatalf("SearchRecords: %v", err)
	}
	return records
}

func TestChangeRequestsRejectReservedACMEDNS01Owner(t *testing.T) {
	srv, token := newAuthenticatedTestServer(t, false)
	body := `{
		"title":"reserved owner",
		"description":"test workflow request",
		"reason":"test",
		"zoneId":"z1",
		"items":[{
			"operation":"upsert_record",
			"zoneId":"z1",
			"record":{"name":"reserved-owner","type":"A","ttl":300,"value":"10.20.4.82","owner":" securecomm_acme_dns01_writer "}
		}]
	}`
	createReq := httptest.NewRequest(http.MethodPost, "/api/v1/change-requests", bytes.NewBufferString(body))
	createReq.Header.Set("Idempotency-Key", "test-change-request-reserved-owner-create")
	authorize(createReq, token)
	createRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createRec, createReq)
	if createRec.Code != http.StatusBadRequest || !strings.Contains(createRec.Body.String(), "RECORD_OWNER_RESERVED") {
		t.Fatalf("reserved owner change request create status=%d body=%s, want 400 RECORD_OWNER_RESERVED", createRec.Code, createRec.Body.String())
	}

	allowed := createWorkflowRecordRequest(t, srv, token, "z1", "reserved-owner-patch", "10.20.4.83")
	patchBody := `{"items":[{
		"operation":"upsert_record",
		"zoneId":"z1",
		"record":{"name":"reserved-owner-patch","type":"A","ttl":300,"value":"10.20.4.84","owner":"securecomm_acme_dns01_writer"}
	}]}`
	patchReq := httptest.NewRequest(http.MethodPatch, "/api/v1/change-requests/"+allowed.ID, bytes.NewBufferString(patchBody))
	patchReq.Header.Set("Idempotency-Key", "test-change-request-reserved-owner-patch")
	authorize(patchReq, token)
	patchRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(patchRec, patchReq)
	if patchRec.Code != http.StatusBadRequest || !strings.Contains(patchRec.Body.String(), "RECORD_OWNER_RESERVED") {
		t.Fatalf("reserved owner change request patch status=%d body=%s, want 400 RECORD_OWNER_RESERVED", patchRec.Code, patchRec.Body.String())
	}
}

type changeRequestListSpyStore struct {
	store.Store
	listCalls              int
	listScheduledCalls     int
	getCalls               int
	getRollbackPlanCalls   int
	filter                 store.ChangeRequestFilter
	scheduledDueOnly       bool
	lastGetChangeRequestID string
	lastRollbackPlanID     string
}

func (s *changeRequestListSpyStore) ListChangeRequests(ctx context.Context, filter store.ChangeRequestFilter) ([]models.ChangeRequest, error) {
	s.listCalls++
	s.filter = filter
	return []models.ChangeRequest{}, nil
}

func (s *changeRequestListSpyStore) ListScheduledChangeRequests(ctx context.Context, dueOnly bool) ([]models.ChangeRequest, error) {
	s.listScheduledCalls++
	s.scheduledDueOnly = dueOnly
	return s.Store.ListScheduledChangeRequests(ctx, dueOnly)
}

func (s *changeRequestListSpyStore) GetChangeRequest(ctx context.Context, id string) (models.ChangeRequest, error) {
	s.getCalls++
	s.lastGetChangeRequestID = id
	return s.Store.GetChangeRequest(ctx, id)
}

func (s *changeRequestListSpyStore) GetRollbackPlan(ctx context.Context, id string) (models.RollbackPlan, error) {
	s.getRollbackPlanCalls++
	s.lastRollbackPlanID = id
	return s.Store.GetRollbackPlan(ctx, id)
}

func TestListChangeRequestsRejectsAmbiguousQueryBeforeStoreRead(t *testing.T) {
	srv, token, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	spy := &changeRequestListSpyStore{Store: st}
	srv.store = spy

	for _, test := range []struct {
		name string
		path string
	}{
		{name: "duplicate status", path: "/api/v1/change-requests?status=draft&status=approved"},
		{name: "duplicate risk", path: "/api/v1/change-requests?risk=low&risk=critical"},
		{name: "duplicate requester", path: "/api/v1/change-requests?requester=alice&requester=bob"},
		{name: "duplicate zone_id", path: "/api/v1/change-requests?zone_id=z1&zone_id=z2"},
		{name: "duplicate zoneId", path: "/api/v1/change-requests?zoneId=z1&zoneId=z2"},
		{name: "mixed zone aliases", path: "/api/v1/change-requests?zone_id=z1&zoneId=z2"},
		{name: "duplicate from", path: "/api/v1/change-requests?from=2026-07-01&from=2026-07-02"},
		{name: "duplicate to", path: "/api/v1/change-requests?to=2026-07-01&to=2026-07-02"},
		{name: "malformed query", path: "/api/v1/change-requests?status=%zz"},
	} {
		t.Run(test.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, test.path, nil)
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_QUERY_PARAMETER" {
				t.Fatalf("ambiguous change request query status/code=%d/%s body=%s, want invalid query", rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
			if spy.listCalls != 0 {
				t.Fatalf("ambiguous change request query reached ListChangeRequests %d time(s) with filter %#v", spy.listCalls, spy.filter)
			}
		})
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/change-requests?status=%20draft%20&risk=low&requester=%20admin%20&zoneId=%20z1%20&from=%202026-07-01%20&to=%202026-07-02%20", nil)
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid change request query status=%d body=%s", rec.Code, rec.Body.String())
	}
	if spy.listCalls != 1 {
		t.Fatalf("valid change request query ListChangeRequests calls=%d, want 1", spy.listCalls)
	}
	want := store.ChangeRequestFilter{
		Status:    models.ChangeRequestStatusDraft,
		Risk:      models.RiskLow,
		Requester: "admin",
		ZoneID:    "z1",
		From:      "2026-07-01",
		To:        "2026-07-02",
	}
	if !reflect.DeepEqual(spy.filter, want) {
		t.Fatalf("valid change request query filter=%#v, want %#v", spy.filter, want)
	}
}

func TestWorkflowCoreMutationsRejectUnsupportedQueryBeforeMutation(t *testing.T) {
	validCreateBody := `{
		"title":"query-workflow-create-secret",
		"description":"test workflow request",
		"reason":"test",
		"zoneId":"z1",
		"items":[{
			"operation":"upsert_record",
			"zoneId":"z1",
			"record":{"name":"query-workflow-create-secret","type":"A","ttl":300,"value":"10.20.7.250","owner":"qa"}
		}]
	}`
	tests := []struct {
		name   string
		method string
		setup  func(t *testing.T, srv *Server, requesterToken string, approverToken string) (string, string)
	}{
		{
			name:   "create",
			method: http.MethodPost,
			setup: func(t *testing.T, srv *Server, requesterToken string, approverToken string) (string, string) {
				return "/api/v1/change-requests?title=query-workflow-create-secret", validCreateBody
			},
		},
		{
			name:   "update",
			method: http.MethodPatch,
			setup: func(t *testing.T, srv *Server, requesterToken string, approverToken string) (string, string) {
				cr := createWorkflowRecordRequest(t, srv, requesterToken, "z1", "query-workflow-update-base", "10.20.7.251")
				return "/api/v1/change-requests/" + cr.ID + "?title=query-workflow-update-secret", `{"title":"query-workflow-update-secret"}`
			},
		},
		{
			name:   "submit",
			method: http.MethodPost,
			setup: func(t *testing.T, srv *Server, requesterToken string, approverToken string) (string, string) {
				cr := createWorkflowRecordRequest(t, srv, requesterToken, "z1", "query-workflow-submit-base", "10.20.7.252")
				return "/api/v1/change-requests/" + cr.ID + "/submit?status=query-workflow-submit-secret", ``
			},
		},
		{
			name:   "approve",
			method: http.MethodPost,
			setup: func(t *testing.T, srv *Server, requesterToken string, approverToken string) (string, string) {
				cr := createWorkflowRecordRequest(t, srv, requesterToken, "z1", "query-workflow-approve-base", "10.20.7.253")
				submitWorkflowRequest(t, srv, requesterToken, cr.ID)
				return "/api/v1/change-requests/" + cr.ID + "/approve?note=query-workflow-approve-secret", `{"note":"query-workflow-approve-secret"}`
			},
		},
		{
			name:   "reject",
			method: http.MethodPost,
			setup: func(t *testing.T, srv *Server, requesterToken string, approverToken string) (string, string) {
				cr := createWorkflowRecordRequest(t, srv, requesterToken, "z1", "query-workflow-reject-base", "10.20.7.254")
				submitWorkflowRequest(t, srv, requesterToken, cr.ID)
				return "/api/v1/change-requests/" + cr.ID + "/reject?note=query-workflow-reject-secret", `{"note":"query-workflow-reject-secret"}`
			},
		},
		{
			name:   "cancel",
			method: http.MethodPost,
			setup: func(t *testing.T, srv *Server, requesterToken string, approverToken string) (string, string) {
				cr := createWorkflowRecordRequest(t, srv, requesterToken, "z1", "query-workflow-cancel-base", "10.20.7.255")
				return "/api/v1/change-requests/" + cr.ID + "/cancel?reason=query-workflow-cancel-secret", ``
			},
		},
	}

	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			for _, variant := range []struct {
				name               string
				includeIdempotency bool
			}{
				{name: "with idempotency key", includeIdempotency: true},
				{name: "without idempotency key", includeIdempotency: false},
			} {
				t.Run(variant.name, func(t *testing.T) {
					st := store.NewSeedStore()
					requesterToken := addAuthenticatedUser(t, st, "workflow-query-requester-"+testCase.name+"-"+strings.ReplaceAll(variant.name, " ", "-"), []string{rbac.RoleDNSAdmin})
					approverToken := addAuthenticatedUser(t, st, "workflow-query-approver-"+testCase.name+"-"+strings.ReplaceAll(variant.name, " ", "-"), []string{rbac.RoleDNSAdmin})
					srv := newTestServerWithStore(st, false)
					path, body := testCase.setup(t, srv, requesterToken, approverToken)
					before, err := st.ListChangeRequests(context.Background(), store.ChangeRequestFilter{})
					if err != nil {
						t.Fatalf("ListChangeRequests before query mutation: %v", err)
					}
					beforeAudit := len(st.AuditEvents())

					req := httptest.NewRequest(testCase.method, path, strings.NewReader(body))
					if variant.includeIdempotency {
						req.Header.Set("Idempotency-Key", "workflow-query-"+testCase.name+"-"+strings.ReplaceAll(variant.name, " ", "-"))
					}
					if testCase.name == "approve" || testCase.name == "reject" {
						authorize(req, approverToken)
					} else {
						authorize(req, requesterToken)
					}
					rec := httptest.NewRecorder()

					srv.Handler().ServeHTTP(rec, req)

					if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_QUERY_PARAMETER" {
						t.Fatalf("%s query mutation %s status/code=%d/%s body=%s, want invalid query parameter", testCase.name, variant.name, rec.Code, responseErrorCode(t, rec), rec.Body.String())
					}
					for _, forbidden := range []string{"IDEMPOTENCY_KEY_REQUIRED", "query-workflow-create-secret", "query-workflow-update-secret", "query-workflow-submit-secret", "query-workflow-approve-secret", "query-workflow-reject-secret", "query-workflow-cancel-secret"} {
						if strings.Contains(rec.Body.String(), forbidden) {
							t.Fatalf("%s query mutation %s response exposed forbidden marker %q: %s", testCase.name, variant.name, forbidden, rec.Body.String())
						}
					}
					after, err := st.ListChangeRequests(context.Background(), store.ChangeRequestFilter{})
					if err != nil {
						t.Fatalf("ListChangeRequests after query mutation: %v", err)
					}
					if !reflect.DeepEqual(after, before) {
						t.Fatalf("%s query mutation %s changed workflow state:\nbefore=%#v\nafter=%#v", testCase.name, variant.name, before, after)
					}
					if got := len(st.AuditEvents()); got != beforeAudit {
						t.Fatalf("%s query mutation %s changed audit count: got %d want %d events=%#v", testCase.name, variant.name, got, beforeAudit, st.AuditEvents()[beforeAudit:])
					}
				})
			}
		})
	}
}

func TestWorkflowReadEndpointsRejectRequestBodiesBeforeStoreRead(t *testing.T) {
	srv, token, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	cr := createWorkflowRecordRequest(t, srv, token, "z1", "workflow-read-body", "10.20.4.94")
	spy := &changeRequestListSpyStore{Store: st}
	srv.store = spy
	auditsBefore := len(st.AuditEvents())

	for _, test := range []struct {
		name      string
		path      string
		forbidden string
	}{
		{name: "list", path: "/api/v1/change-requests", forbidden: cr.ID},
		{name: "scheduled list", path: "/api/v1/change-requests/scheduled?due=false", forbidden: cr.ID},
		{name: "detail", path: "/api/v1/change-requests/" + cr.ID, forbidden: cr.ID},
		{name: "diff", path: "/api/v1/change-requests/" + cr.ID + "/diff", forbidden: "workflow-read-body"},
		{name: "rollback plan", path: "/api/v1/change-requests/" + cr.ID + "/rollback-plan", forbidden: "workflow-read-body"},
	} {
		t.Run(test.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, test.path, bytes.NewBufferString(`{"unexpected":true}`))
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)

			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "REQUEST_BODY_NOT_ALLOWED" {
				t.Fatalf("body-bearing %s status/code=%d/%s body=%s, want body rejection", test.path, rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), test.forbidden) {
				t.Fatalf("body-bearing %s exposed %q: %s", test.path, test.forbidden, rec.Body.String())
			}
		})
	}
	if spy.listCalls != 0 || spy.listScheduledCalls != 0 || spy.getCalls != 0 || spy.getRollbackPlanCalls != 0 {
		t.Fatalf("body-bearing workflow reads reached store: list=%d scheduled=%d get=%d getRollbackPlan=%d lastGet=%q lastRollback=%q",
			spy.listCalls, spy.listScheduledCalls, spy.getCalls, spy.getRollbackPlanCalls, spy.lastGetChangeRequestID, spy.lastRollbackPlanID)
	}
	if len(st.AuditEvents()) != auditsBefore {
		t.Fatalf("body-bearing workflow reads appended audits: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents()[auditsBefore:])
	}
}

func TestChangeRequestCreateRejectsDuplicateJSONBeforeWorkflowMutation(t *testing.T) {
	srv, token, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	before, err := st.ListChangeRequests(context.Background(), store.ChangeRequestFilter{})
	if err != nil {
		t.Fatalf("ListChangeRequests before duplicate create: %v", err)
	}
	body := `{"title":"ambiguous-first","title":"ambiguous-last","reason":"workflow ambiguity","zoneId":"z1","items":[{"operation":"upsert_record","zoneId":"z1","record":{"name":"ambiguous-change-create","type":"A","ttl":300,"value":"10.20.4.91","owner":"qa"}}]}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/change-requests", bytes.NewBufferString(body))
	req.Header.Set("Idempotency-Key", "test-change-request-create-duplicate-json")
	authorize(req, token)
	rec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_JSON" {
		t.Fatalf("duplicate change request create JSON status/code=%d/%s body=%s, want invalid JSON", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "ambiguous-first") || strings.Contains(rec.Body.String(), "ambiguous-last") {
		t.Fatalf("duplicate change request create response reflected submitted titles: %s", rec.Body.String())
	}
	after, err := st.ListChangeRequests(context.Background(), store.ChangeRequestFilter{})
	if err != nil {
		t.Fatalf("ListChangeRequests after duplicate create: %v", err)
	}
	if len(after) != len(before) {
		t.Fatalf("duplicate change request create changed request count from %d to %d: %#v", len(before), len(after), after)
	}

	valid := httptest.NewRequest(http.MethodPost, "/api/v1/change-requests", bytes.NewBufferString(`{"title":"valid after duplicate","reason":"workflow valid","zoneId":"z1","items":[{"operation":"upsert_record","zoneId":"z1","record":{"name":"valid-after-duplicate-create","type":"A","ttl":300,"value":"10.20.4.92","owner":"qa"}}]}`))
	valid.Header.Set("Idempotency-Key", "test-change-request-create-valid-after-duplicate-json")
	authorize(valid, token)
	validRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(validRec, valid)
	if validRec.Code != http.StatusCreated {
		t.Fatalf("valid change request create after duplicate JSON status=%d body=%s", validRec.Code, validRec.Body.String())
	}
}

func TestChangeRequestPatchRejectsDuplicateJSONBeforeWorkflowMutation(t *testing.T) {
	srv, token, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	existing := createWorkflowRecordRequest(t, srv, token, "z1", "ambiguous-change-patch", "10.20.4.93")
	before, err := st.GetChangeRequest(context.Background(), existing.ID)
	if err != nil {
		t.Fatalf("GetChangeRequest before duplicate patch: %v", err)
	}
	req := httptest.NewRequest(http.MethodPatch, "/api/v1/change-requests/"+existing.ID, bytes.NewBufferString(`{"title":"ambiguous-first","title":"ambiguous-last"}`))
	req.Header.Set("Idempotency-Key", "test-change-request-patch-duplicate-json")
	authorize(req, token)
	rec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_JSON" {
		t.Fatalf("duplicate change request patch JSON status/code=%d/%s body=%s, want invalid JSON", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "ambiguous-first") || strings.Contains(rec.Body.String(), "ambiguous-last") {
		t.Fatalf("duplicate change request patch response reflected submitted titles: %s", rec.Body.String())
	}
	after, err := st.GetChangeRequest(context.Background(), existing.ID)
	if err != nil {
		t.Fatalf("GetChangeRequest after duplicate patch: %v", err)
	}
	if after.Title != before.Title || after.UpdatedAt != before.UpdatedAt {
		t.Fatalf("duplicate change request patch mutated request before=%#v after=%#v", before, after)
	}

	valid := httptest.NewRequest(http.MethodPatch, "/api/v1/change-requests/"+existing.ID, bytes.NewBufferString(`{"title":"valid after duplicate patch"}`))
	valid.Header.Set("Idempotency-Key", "test-change-request-patch-valid-after-duplicate-json")
	authorize(valid, token)
	validRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(validRec, valid)
	if validRec.Code != http.StatusOK {
		t.Fatalf("valid change request patch after duplicate JSON status=%d body=%s", validRec.Code, validRec.Body.String())
	}
}

func TestDNSProviderHealthUsesMockProvider(t *testing.T) {
	srv, token := newAuthenticatedTestServer(t, false)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/dns/provider/health", nil)
	authorize(req, token)
	rec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("unexpected status: %d", rec.Code)
	}
	var envelope struct {
		Data dns.HealthResult `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if envelope.Data.Provider != "mock" || envelope.Data.Status != "healthy" {
		t.Fatalf("unexpected health result: %#v", envelope.Data)
	}
}

func TestProviderReadEndpointsRejectUnexpectedBodyBeforeProviderRead(t *testing.T) {
	for _, tc := range []struct {
		name       string
		path       string
		auditCheck string
		callCount  func(*countingProviderReadProvider) int
	}{
		{
			name:      "health",
			path:      "/api/v1/dns/provider/health",
			callCount: func(provider *countingProviderReadProvider) int { return provider.healthCalls },
		},
		{
			name:      "zones",
			path:      "/api/v1/dns/provider/zones",
			callCount: func(provider *countingProviderReadProvider) int { return provider.listZonesCalls },
		},
		{
			name:       "zone export",
			path:       "/api/v1/zones/z2/engine/export",
			auditCheck: "dns.engine.exported",
			callCount:  func(provider *countingProviderReadProvider) int { return provider.exportZoneCalls },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := store.NewSeedStore()
			token := addAuthenticatedUser(t, st, "provider-read-body-"+tc.name, []string{rbac.RolePlatformAdmin})
			provider := &countingProviderReadProvider{Provider: seededProdProvider()}
			srv := newTestServerWithSlice7Config(st, provider, ServerConfig{})
			auditsBefore := len(st.AuditEvents())

			req := httptest.NewRequest(http.MethodGet, tc.path, bytes.NewBufferString(`{"ignored":"body"}`))
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)

			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "REQUEST_BODY_NOT_ALLOWED" {
				t.Fatalf("%s provider read with body status/code=%d/%s body=%s, want body-not-allowed",
					tc.name, rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
			if calls := tc.callCount(provider); calls != 0 {
				t.Fatalf("%s provider read with body reached provider %d time(s)", tc.name, calls)
			}
			if tc.auditCheck != "" {
				for _, event := range st.AuditEvents()[auditsBefore:] {
					if event.Action == tc.auditCheck {
						t.Fatalf("%s provider read with body appended success audit: %#v", tc.name, event)
					}
				}
			}
		})
	}
}

func TestDNSInventoryReadEndpointsRejectRequestBodies(t *testing.T) {
	srv, token := newAuthenticatedTestServerWithRoles(t, false, []string{rbac.RolePlatformAdmin})

	for _, test := range []struct {
		name      string
		path      string
		forbidden string
	}{
		{name: "zones", path: "/api/v1/zones", forbidden: "prod.corp.internal"},
		{name: "zone", path: "/api/v1/zones/z2", forbidden: "prod.corp.internal"},
		{name: "desired state", path: "/api/v1/zones/z2/desired-state", forbidden: "prod.corp.internal"},
		{name: "records", path: "/api/v1/zones/z2/records", forbidden: "grafana"},
		{name: "search", path: "/api/v1/records/search?q=grafana", forbidden: "grafana"},
	} {
		t.Run(test.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, test.path, bytes.NewBufferString(`{"unexpected":true}`))
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)

			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "REQUEST_BODY_NOT_ALLOWED" {
				t.Fatalf("body-bearing %s status/code=%d/%s body=%s, want body rejection", test.path, rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), test.forbidden) {
				t.Fatalf("body-bearing %s exposed %q: %s", test.path, test.forbidden, rec.Body.String())
			}
		})
	}
}

func TestDNSInventoryReadEndpointsRejectUnsupportedQueryBeforeDisclosure(t *testing.T) {
	srv, token, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	auditsBefore := len(st.AuditEvents())

	for _, test := range []struct {
		name      string
		path      string
		forbidden string
	}{
		{name: "zones", path: "/api/v1/zones?name=query-dns-read-secret", forbidden: "prod.corp.internal"},
		{name: "zone", path: "/api/v1/zones/z2?include=query-dns-read-secret", forbidden: "prod.corp.internal"},
		{name: "records", path: "/api/v1/zones/z2/records?name=query-dns-read-secret", forbidden: "grafana"},
	} {
		t.Run(test.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, test.path, nil)
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)

			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_QUERY_PARAMETER" {
				t.Fatalf("query-bearing %s status/code=%d/%s body=%s, want query rejection", test.path, rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
			for _, forbidden := range []string{"query-dns-read-secret", test.forbidden} {
				if strings.Contains(rec.Body.String(), forbidden) {
					t.Fatalf("query-bearing %s exposed %q: %s", test.path, forbidden, rec.Body.String())
				}
			}
		})
	}
	if len(st.AuditEvents()) != auditsBefore {
		t.Fatalf("query-bearing DNS inventory read appended audits: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents()[auditsBefore:])
	}
}

func TestProviderReadEndpointsRejectUnsupportedQueryBeforeProviderRead(t *testing.T) {
	for _, tc := range []struct {
		name       string
		path       string
		auditCheck string
		callCount  func(*countingProviderReadProvider) int
	}{
		{
			name:      "health",
			path:      "/api/v1/dns/provider/health?provider-read-secret=health",
			callCount: func(provider *countingProviderReadProvider) int { return provider.healthCalls },
		},
		{
			name:      "zones",
			path:      "/api/v1/dns/provider/zones?provider-read-secret=zones",
			callCount: func(provider *countingProviderReadProvider) int { return provider.listZonesCalls },
		},
		{
			name:       "zone export",
			path:       "/api/v1/zones/z2/engine/export?provider-read-secret=export",
			auditCheck: "dns.engine.exported",
			callCount:  func(provider *countingProviderReadProvider) int { return provider.exportZoneCalls },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := store.NewSeedStore()
			token := addAuthenticatedUser(t, st, "provider-read-query-"+tc.name, []string{rbac.RolePlatformAdmin})
			provider := &countingProviderReadProvider{Provider: seededProdProvider()}
			srv := newTestServerWithSlice7Config(st, provider, ServerConfig{})
			auditsBefore := len(st.AuditEvents())

			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)

			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_QUERY_PARAMETER" {
				t.Fatalf("%s provider read with query status/code=%d/%s body=%s, want invalid query",
					tc.name, rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), "provider-read-secret") || strings.Contains(rec.Body.String(), "prod.corp.internal") {
				t.Fatalf("%s provider read with query leaked query or provider material: %s", tc.name, rec.Body.String())
			}
			if calls := tc.callCount(provider); calls != 0 {
				t.Fatalf("%s provider read with query reached provider %d time(s)", tc.name, calls)
			}
			if tc.auditCheck != "" {
				for _, event := range st.AuditEvents()[auditsBefore:] {
					if event.Action == tc.auditCheck {
						t.Fatalf("%s provider read with query appended success audit: %#v", tc.name, event)
					}
				}
			}
		})
	}
}

type countingProviderReadProvider struct {
	dns.Provider
	healthCalls     int
	listZonesCalls  int
	exportZoneCalls int
}

func (p *countingProviderReadProvider) HealthCheck(ctx context.Context) dns.HealthResult {
	p.healthCalls++
	return p.Provider.HealthCheck(ctx)
}

func (p *countingProviderReadProvider) ListZones(ctx context.Context) ([]dns.Zone, error) {
	p.listZonesCalls++
	return p.Provider.ListZones(ctx)
}

func (p *countingProviderReadProvider) ExportZone(ctx context.Context, zoneName string) (dns.ZoneExport, error) {
	p.exportZoneCalls++
	return p.Provider.ExportZone(ctx, zoneName)
}

func TestPlanDNSActionUsesDesiredStateAndDoesNotApply(t *testing.T) {
	srv, token := newAuthenticatedTestServer(t, false)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/dns/plan", bytes.NewBufferString(`{"operation":"create_zone","zoneId":"z1","reason":"test plan"}`))
	authorize(req, token)
	rec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("unexpected status: %d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data dns.ApplyResult `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !envelope.Data.DryRun || envelope.Data.Applied {
		t.Fatalf("expected dry-run plan, got %#v", envelope.Data)
	}
}

func TestApplyDNSActionDisabledByDefault(t *testing.T) {
	srv, token, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/dns/apply", bytes.NewBufferString(`{"operation":"create_zone","zoneId":"z1","reason":"test apply"}`))
	req.Header.Set("Idempotency-Key", "test-dns-apply-1")
	authorize(req, token)
	rec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusConflict {
		t.Fatalf("unexpected status: %d body=%s", rec.Code, rec.Body.String())
	}
	if !hasAuditEvent(st.AuditEvents(), "dns.engine.apply.denied", "denied") {
		t.Fatalf("expected denied direct apply audit event, got %#v", st.AuditEvents())
	}
}

func TestApplyDNSActionUsesMockProviderWhenDirectApplyEnabled(t *testing.T) {
	srv, token := newAuthenticatedTestServer(t, true)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/dns/apply", bytes.NewBufferString(`{"operation":"create_zone","zoneId":"z1","reason":"test apply"}`))
	req.Header.Set("Idempotency-Key", "test-dns-apply-allowed-1")
	authorize(req, token)
	rec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("unexpected status: %d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data dns.ApplyResult `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !envelope.Data.Applied {
		t.Fatalf("expected apply result, got %#v", envelope.Data)
	}
}

func TestApplyDNSRecordSetRequiresPublishedProviderZoneBeforeMutation(t *testing.T) {
	st := store.NewSeedStore()
	token := addAuthenticatedUser(t, st, "dns-zone-first-admin", []string{rbac.RolePlatformAdmin})
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{AllowDirectDNSApply: true})
	auditsBefore := len(st.AuditEvents())

	req := httptest.NewRequest(http.MethodPost, "/api/v1/dns/apply", bytes.NewBufferString(`{"operation":"upsert_record_set","recordId":"z1-repo-A-10_20_4_11","reason":"publish record before zone"}`))
	req.Header.Set("Idempotency-Key", "test-dns-record-zone-first-1")
	authorize(req, token)
	rec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusConflict || responseErrorCode(t, rec) != "DNS_ZONE_NOT_PUBLISHED" {
		t.Fatalf("record publish before zone status/code=%d/%s body=%s, want DNS_ZONE_NOT_PUBLISHED", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	attempts, err := st.ListUnresolvedZoneProviderMutations(context.Background(), "z1")
	if err != nil {
		t.Fatalf("ListUnresolvedZoneProviderMutations: %v", err)
	}
	if len(attempts) != 0 {
		t.Fatalf("record publish before zone created unresolved provider mutation: %#v", attempts)
	}
	for _, event := range st.AuditEvents()[auditsBefore:] {
		if event.Action == "zone.provider_mutation.started" || event.Action == "zone.provider_mutation.ambiguous" {
			t.Fatalf("record publish before zone wrote provider mutation audit: %#v", event)
		}
	}
}

func TestApplyDNSActionRejectsDuplicateJSONBeforeProviderMutation(t *testing.T) {
	st := store.NewSeedStore()
	token := addAuthenticatedUser(t, st, "dns-apply-admin", []string{rbac.RolePlatformAdmin})
	provider := &countingZoneMutationProvider{
		Provider: seededProdProvider(),
	}
	srv := newTestServerWithConfig(st, provider, true, false)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/dns/apply", bytes.NewBufferString(`{"operation":"delete_zone","operation":"update_zone","zoneId":"z1","zoneId":"z2","reason":"ambiguous-first","reason":"ambiguous-last"}`))
	req.Header.Set("Idempotency-Key", "test-dns-apply-duplicate-json")
	authorize(req, token)
	rec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_JSON" {
		t.Fatalf("duplicate DNS apply JSON status/code=%d/%s body=%s, want invalid JSON", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "ambiguous-first") || strings.Contains(rec.Body.String(), "ambiguous-last") {
		t.Fatalf("duplicate DNS apply response reflected submitted reasons: %s", rec.Body.String())
	}
	if provider.updateZoneCalls != 0 {
		t.Fatalf("duplicate DNS apply dispatched provider update %d time(s)", provider.updateZoneCalls)
	}
}

func TestDirectDNSApplyRejectsMachinePrincipalBeforeProviderAction(t *testing.T) {
	st := store.NewSeedStore()
	_ = addAuthenticatedUser(t, st, "dns-apply-machine-owner", []string{rbac.RolePlatformAdmin})
	owner, err := st.GetUserByUsername(context.Background(), "dns-apply-machine-owner")
	if err != nil {
		t.Fatalf("GetUserByUsername: %v", err)
	}
	machineRaw, machineHash, machinePrefix, err := auth.NewAPIToken()
	if err != nil {
		t.Fatalf("NewAPIToken: %v", err)
	}
	machine, err := st.CreateAPIToken(context.Background(), store.APITokenCreate{
		TokenHash: machineHash, TokenPrefix: machinePrefix, DisplayName: "machine dns apply administrator",
		OwnerUserID: owner.ID,
		Scopes:      []string{string(rbac.PermissionDNSApply)},
	}, audit.Event{EventType: "test", Action: "test.api_token", ObjectType: "api_token", Result: "success"})
	if err != nil {
		t.Fatalf("CreateAPIToken: %v", err)
	}
	provider := &countingZoneMutationProvider{
		Provider: seededProdProvider(),
	}
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{AllowDirectDNSApply: true})
	auditsBefore := len(st.AuditEvents())
	req := httptest.NewRequest(http.MethodPost, "/api/v1/dns/apply", bytes.NewBufferString(`{"operation":"update_zone","zoneId":"z1","reason":"machine-direct-apply"}`))
	req.Header.Set("Idempotency-Key", "machine-dns-apply-denial")
	authorize(req, machineRaw)
	rec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("machine DNS apply status=%d body=%s, want 403", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Pragma") != "no-cache" {
		t.Fatalf("denial cache headers = Cache-Control %q Pragma %q, want no-store and no-cache",
			rec.Header().Get("Cache-Control"), rec.Header().Get("Pragma"))
	}
	if responseErrorCode(t, rec) != "FORBIDDEN" {
		t.Fatalf("machine DNS apply error code=%s body=%s, want generic FORBIDDEN", responseErrorCode(t, rec), rec.Body.String())
	}
	for _, forbidden := range []string{machineRaw, machineHash, "machine-direct-apply"} {
		if strings.Contains(rec.Body.String(), forbidden) {
			t.Fatalf("machine DNS apply denial exposed forbidden marker %q: %s", forbidden, rec.Body.String())
		}
	}
	if provider.updateZonePlanCalls != 0 || provider.updateZoneCalls != 0 || provider.createZonePlanCalls != 0 || provider.createZoneCalls != 0 {
		t.Fatalf("machine DNS apply reached provider: create_plan=%d create=%d update_plan=%d update=%d",
			provider.createZonePlanCalls, provider.createZoneCalls, provider.updateZonePlanCalls, provider.updateZoneCalls)
	}
	newEvents := st.AuditEvents()[auditsBefore:]
	if len(newEvents) != 1 || newEvents[0].Action != "authz.human_principal_required" ||
		newEvents[0].Result != "denied" || newEvents[0].ActorType != auth.ActorTypeAPIToken ||
		newEvents[0].ActorID != machine.ID {
		t.Fatalf("denial audit = %#v, want one redacted machine-principal denial", newEvents)
	}
	auditJSON, err := json.Marshal(newEvents)
	if err != nil {
		t.Fatalf("marshal denial audits: %v", err)
	}
	for _, forbidden := range []string{machineRaw, machineHash, "machine-direct-apply"} {
		if strings.Contains(string(auditJSON), forbidden) {
			t.Fatalf("machine DNS apply denial audit exposed forbidden marker %q: %s", forbidden, string(auditJSON))
		}
	}
}

func TestDNSPlanAndApplyRejectUnsupportedQueryBeforeProviderAction(t *testing.T) {
	for _, tc := range []struct {
		name           string
		path           string
		body           string
		idempotencyKey string
		wantCode       string
	}{
		{
			name:     "plan",
			path:     "/api/v1/dns/plan?reason=query-dns-secret",
			body:     `{"operation":"update_zone","zoneId":"z1","reason":"valid plan body"}`,
			wantCode: "INVALID_QUERY_PARAMETER",
		},
		{
			name:           "apply without idempotency key",
			path:           "/api/v1/dns/apply?reason=query-dns-secret",
			body:           `{"operation":"update_zone","zoneId":"z1","reason":"valid apply body"}`,
			wantCode:       "INVALID_QUERY_PARAMETER",
			idempotencyKey: "",
		},
		{
			name:           "apply",
			path:           "/api/v1/dns/apply?reason=query-dns-secret",
			body:           `{"operation":"update_zone","zoneId":"z1","reason":"valid apply body"}`,
			wantCode:       "INVALID_QUERY_PARAMETER",
			idempotencyKey: "test-dns-apply-query-0001",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := store.NewSeedStore()
			token := addAuthenticatedUser(t, st, "dns-plan-apply-query-"+tc.name, []string{rbac.RolePlatformAdmin})
			provider := &countingZoneMutationProvider{
				Provider: dns.NewMockProvider([]dns.Zone{{Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300}}),
			}
			srv := newTestServerWithSlice7Config(st, provider, ServerConfig{AllowDirectDNSApply: true})
			auditsBefore := len(st.AuditEvents())

			req := httptest.NewRequest(http.MethodPost, tc.path, bytes.NewBufferString(tc.body))
			if tc.idempotencyKey != "" {
				req.Header.Set("Idempotency-Key", tc.idempotencyKey)
			}
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)

			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != tc.wantCode {
				t.Fatalf("%s query status/code=%d/%s body=%s, want %s",
					tc.name, rec.Code, responseErrorCode(t, rec), rec.Body.String(), tc.wantCode)
			}
			if strings.Contains(rec.Body.String(), "query-dns-secret") || strings.Contains(rec.Body.String(), "valid apply body") || strings.Contains(rec.Body.String(), "valid plan body") {
				t.Fatalf("%s query response leaked query or body material: %s", tc.name, rec.Body.String())
			}
			if provider.updateZonePlanCalls != 0 || provider.updateZoneCalls != 0 {
				t.Fatalf("%s query reached provider plan/apply: plan=%d apply=%d", tc.name, provider.updateZonePlanCalls, provider.updateZoneCalls)
			}
			for _, event := range st.AuditEvents()[auditsBefore:] {
				if strings.HasPrefix(event.Action, "dns.engine.") {
					t.Fatalf("%s query appended DNS engine audit: %#v", tc.name, event)
				}
			}
		})
	}
}

func TestApplyDNSActionReplaysVerifiedZoneMutationWithoutRedispatch(t *testing.T) {
	st := store.NewSeedStore()
	token := addAuthenticatedUser(t, st, "admin", []string{rbac.RolePlatformAdmin})
	provider := &countingZoneMutationProvider{
		Provider: dns.NewMockProvider([]dns.Zone{{Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300}}),
	}
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{AllowDirectDNSApply: true})

	apply := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/dns/apply", bytes.NewBufferString(`{"operation":"update_zone","zoneId":"z1","reason":"test replay"}`))
		req.Header.Set("Idempotency-Key", "test-dns-zone-update-replay-0001")
		authorize(req, token)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	first := apply()
	if first.Code != http.StatusOK {
		t.Fatalf("first zone update status=%d body=%s", first.Code, first.Body.String())
	}
	second := apply()
	if second.Code != http.StatusOK {
		t.Fatalf("replayed zone update status=%d body=%s", second.Code, second.Body.String())
	}
	if provider.updateZoneCalls != 1 {
		t.Fatalf("provider update calls=%d, want one dispatch with retained replay", provider.updateZoneCalls)
	}
	var envelope struct {
		Data dns.ApplyResult `json:"data"`
	}
	if err := json.Unmarshal(second.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode replay response: %v", err)
	}
	if !envelope.Data.Applied || envelope.Data.Readback == nil || envelope.Data.Readback.Status != "verified" || envelope.Data.Readback.Scope != store.ZoneProviderMutationScopeZone {
		t.Fatalf("replay response lacks retained verified zone evidence: %#v", envelope.Data)
	}
}

func TestDirectDNSApplyAgentFencePolicyAllowsBootstrapZoneCreate(t *testing.T) {
	st := store.NewSeedStore()
	token := addAuthenticatedUser(t, st, "admin", []string{rbac.RolePlatformAdmin})
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{
		AllowDirectDNSApply:            true,
		RequireAgentZoneDeliveryFences: true,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/dns/apply", bytes.NewBufferString(`{"operation":"create_zone","zoneId":"z1","reason":"bootstrap zone"}`))
	req.Header.Set("Idempotency-Key", "test-agent-fence-bootstrap-create")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("bootstrap direct create status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestDirectDNSApplyAgentFencePolicyRejectsSteadyStateMutation(t *testing.T) {
	st := store.NewSeedStore()
	token := addAuthenticatedUser(t, st, "admin", []string{rbac.RolePlatformAdmin})
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{
		AllowDirectDNSApply:            true,
		RequireAgentZoneDeliveryFences: true,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/dns/apply", bytes.NewBufferString(`{"operation":"update_zone","zoneId":"z1","reason":"steady-state mutation"}`))
	req.Header.Set("Idempotency-Key", "test-agent-fence-steady-state")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "DIRECT_DNS_APPLY_AGENT_REQUIRED") {
		t.Fatalf("steady-state direct mutation status/body=%d/%s", rec.Code, rec.Body.String())
	}
	if !hasAuditEvent(st.AuditEvents(), "dns.engine.apply.denied", "denied") {
		t.Fatalf("expected denied direct-apply audit event, got %#v", st.AuditEvents())
	}
}

func TestDirectDNSPlanAgentFencePolicyRejectsSteadyStateProviderPlan(t *testing.T) {
	st := store.NewSeedStore()
	token := addAuthenticatedUser(t, st, "plan-agent-fence-admin", []string{rbac.RolePlatformAdmin})
	provider := &countingZoneMutationProvider{
		Provider: dns.NewMockProvider([]dns.Zone{{Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300}}),
	}
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{
		AllowDirectDNSApply:            true,
		RequireAgentZoneDeliveryFences: true,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/dns/plan", bytes.NewBufferString(`{"operation":"update_zone","zoneId":"z1","reason":"steady-state plan"}`))
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict || responseErrorCode(t, rec) != "DIRECT_DNS_APPLY_AGENT_REQUIRED" {
		t.Fatalf("steady-state direct plan status/code/body=%d/%s/%s", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	if provider.updateZonePlanCalls != 0 || provider.updateZoneCalls != 0 {
		t.Fatalf("steady-state direct plan reached provider: plan=%d apply=%d", provider.updateZonePlanCalls, provider.updateZoneCalls)
	}
	if !hasAuditEvent(st.AuditEvents(), "dns.engine.plan.denied", "denied") {
		t.Fatalf("expected denied direct-plan audit event, got %#v", st.AuditEvents())
	}
}

func TestDirectDNSPlanAgentFencePolicyRejectsManagedBootstrapZonePlan(t *testing.T) {
	st := store.NewSeedStore()
	baseline, err := st.GetZoneDesiredState(context.Background(), "z2")
	if err != nil {
		t.Fatalf("GetZoneDesiredState: %v", err)
	}
	_, err = st.ApplyZoneChangeSet(context.Background(), "z2", store.ZoneChangeSetApply{
		SchemaVersion:           models.ZoneChangeSetSchemaVersion,
		CanonicalizerVersion:    dns.CanonicalizerVersion,
		ExpectedZoneGeneration:  baseline.ZoneGeneration,
		ExpectedDesiredZoneHash: baseline.DesiredZoneHash,
		Operations: []models.ZoneChangeSetOperation{{
			Action: models.ZoneChangeSetReplace, Name: "api", Type: models.RecordTypeA, TTL: 300, Values: []string{"10.20.30.43"},
		}},
		IdempotencyKey: "test-plan-agent-fence-managed-zone",
		RequestHash:    "41d8b97f591aee0c5d246f2c1fcfcf05f9ad49883b73526c1adfdc1d3f37b688",
	}, audit.Event{Action: "zone.change_set.apply", Result: "success"})
	if err != nil {
		t.Fatalf("ApplyZoneChangeSet: %v", err)
	}

	token := addAuthenticatedUser(t, st, "plan-managed-agent-fence-admin", []string{rbac.RolePlatformAdmin})
	provider := &countingZoneMutationProvider{
		Provider: dns.NewMockProvider([]dns.Zone{{Name: "prod.corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300}}),
	}
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{
		AllowDirectDNSApply:            true,
		RequireAgentZoneDeliveryFences: true,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/dns/plan", bytes.NewBufferString(`{"operation":"create_zone","zoneId":"z2","reason":"managed bootstrap plan"}`))
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict || responseErrorCode(t, rec) != "ZONE_CHANGE_SET_REQUIRED" {
		t.Fatalf("managed bootstrap direct plan status/code/body=%d/%s/%s", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	if provider.createZonePlanCalls != 0 || provider.createZoneCalls != 0 {
		t.Fatalf("managed bootstrap direct plan reached provider: plan=%d apply=%d", provider.createZonePlanCalls, provider.createZoneCalls)
	}
	if !hasAuditEvent(st.AuditEvents(), "dns.engine.plan.denied", "denied") {
		t.Fatalf("expected denied direct-plan audit event, got %#v", st.AuditEvents())
	}
}

type countingZoneMutationProvider struct {
	dns.Provider
	createZonePlanCalls int
	createZoneCalls     int
	updateZonePlanCalls int
	updateZoneCalls     int
}

func (p *countingZoneMutationProvider) CreateZone(ctx context.Context, zone dns.Zone, opts dns.ApplyOptions) (dns.ApplyResult, error) {
	if opts.DryRun {
		p.createZonePlanCalls++
	} else {
		p.createZoneCalls++
	}
	return p.Provider.CreateZone(ctx, zone, opts)
}

func (p *countingZoneMutationProvider) UpdateZone(ctx context.Context, zone dns.Zone, opts dns.ApplyOptions) (dns.ApplyResult, error) {
	if opts.DryRun {
		p.updateZonePlanCalls++
	} else {
		p.updateZoneCalls++
	}
	return p.Provider.UpdateZone(ctx, zone, opts)
}

func TestProtectedEndpointRejectsMissingAuth(t *testing.T) {
	srv := newTestServerWithStore(store.NewSeedStore(), false)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/zones", nil)
	rec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unexpected status: %d", rec.Code)
	}
}

func TestProtectedEndpointRejectsInsufficientPermission(t *testing.T) {
	srv, token := newAuthenticatedTestServerWithRoles(t, false, []string{rbac.RoleAuditor})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/zones", bytes.NewBufferString(`{"name":"blocked.corp.internal","type":"primary"}`))
	req.Header.Set("Idempotency-Key", "test-forbidden-zone-1")
	authorize(req, token)
	rec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("unexpected status: %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestBootstrapOnlyOnceAndLogin(t *testing.T) {
	srv := newTestServerWithStore(store.NewSeedStore(), false)
	body := `{"username":"admin","password":"correct horse battery staple","displayName":"Admin"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/bootstrap", bytes.NewBufferString(body))
	req.Header.Set("Idempotency-Key", "test-bootstrap-1")
	rec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("unexpected bootstrap status: %d body=%s", rec.Code, rec.Body.String())
	}

	second := httptest.NewRequest(http.MethodPost, "/api/v1/auth/bootstrap", bytes.NewBufferString(body))
	second.Header.Set("Idempotency-Key", "test-bootstrap-2")
	secondRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(secondRec, second)
	if secondRec.Code != http.StatusConflict {
		t.Fatalf("unexpected second bootstrap status: %d body=%s", secondRec.Code, secondRec.Body.String())
	}

	login := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewBufferString(`{"username":"admin","password":"correct horse battery staple"}`))
	loginRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(loginRec, login)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("unexpected login status: %d body=%s", loginRec.Code, loginRec.Body.String())
	}
	var envelope struct {
		Data loginResponse `json:"data"`
	}
	if err := json.Unmarshal(loginRec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode login response: %v", err)
	}
	if envelope.Data.Token == "" || envelope.Data.Actor.ID == "" {
		t.Fatalf("unexpected login response: %#v", envelope.Data)
	}
	if !reflect.DeepEqual(envelope.Data.Actor.Scopes, []string{}) || !reflect.DeepEqual(envelope.Data.Actor.Permissions, []string{"*"}) {
		t.Fatalf("login actor authorization projection is not canonical: %#v", envelope.Data.Actor)
	}
}

func TestBootstrapRejectsUnsupportedQueryBeforeIdempotencyOrMutation(t *testing.T) {
	body := `{"username":"admin","password":"correct horse battery staple","displayName":"query-bootstrap-secret"}`
	for _, testCase := range []struct {
		name             string
		idempotencyKey   string
		initialUserCount int
	}{
		{name: "without idempotency"},
		{name: "with idempotency", idempotencyKey: "query-bootstrap-secret-key"},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			st := store.NewSeedStore()
			srv := newTestServerWithStore(st, false)
			req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/bootstrap?seed=query-bootstrap-secret&displayName=ignored", bytes.NewBufferString(body))
			if testCase.idempotencyKey != "" {
				req.Header.Set("Idempotency-Key", testCase.idempotencyKey)
			}
			rec := httptest.NewRecorder()

			srv.Handler().ServeHTTP(rec, req)

			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_QUERY_PARAMETER" {
				t.Fatalf("bootstrap query status/code=%d/%s body=%s, want invalid query", rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
			responseBody := rec.Body.String()
			for _, forbidden := range []string{"IDEMPOTENCY_KEY_REQUIRED", "query-bootstrap-secret", "correct horse battery staple"} {
				if strings.Contains(responseBody, forbidden) {
					t.Fatalf("bootstrap query response leaked %q: %s", forbidden, responseBody)
				}
			}
			count, err := st.CountUsers(context.Background())
			if err != nil {
				t.Fatalf("CountUsers: %v", err)
			}
			if count != testCase.initialUserCount {
				t.Fatalf("bootstrap query created users: count=%d want %d", count, testCase.initialUserCount)
			}
			if audits := st.AuditEvents(); len(audits) != 0 {
				t.Fatalf("bootstrap query wrote audit events before rejection: %#v", audits)
			}
		})
	}
}

func TestBootstrapRejectsUnsupportedQueryBeforeDisabledAudit(t *testing.T) {
	st := store.NewSeedStore()
	addAuthenticatedUser(t, st, "admin", []string{rbac.RolePlatformAdmin})
	initialAudits := len(st.AuditEvents())
	srv := newTestServerWithStore(st, false)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/bootstrap?seed=query-bootstrap-secret", bytes.NewBufferString(`{"username":"other","password":"correct horse battery staple","displayName":"query-bootstrap-secret"}`))
	req.Header.Set("Idempotency-Key", "query-bootstrap-disabled-secret")
	rec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_QUERY_PARAMETER" {
		t.Fatalf("disabled bootstrap query status/code=%d/%s body=%s, want invalid query", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	responseBody := rec.Body.String()
	for _, forbidden := range []string{"BOOTSTRAP_DISABLED", "query-bootstrap-secret", "query-bootstrap-disabled-secret", "correct horse battery staple"} {
		if strings.Contains(responseBody, forbidden) {
			t.Fatalf("disabled bootstrap query response leaked %q: %s", forbidden, responseBody)
		}
	}
	count, err := st.CountUsers(context.Background())
	if err != nil {
		t.Fatalf("CountUsers: %v", err)
	}
	if count != 1 {
		t.Fatalf("disabled bootstrap query changed user count: count=%d want 1", count)
	}
	if audits := st.AuditEvents(); len(audits) != initialAudits {
		t.Fatalf("disabled bootstrap query wrote audit event before rejection: got %d want %d events=%#v", len(audits), initialAudits, audits)
	}
}

func TestAPITokenCreateAndRevoke(t *testing.T) {
	srv, token := newAuthenticatedTestServer(t, false)
	create := httptest.NewRequest(http.MethodPost, "/api/v1/auth/api-tokens", bytes.NewBufferString(`{"displayName":"test token","scopes":["zones:read"]}`))
	create.Header.Set("Idempotency-Key", "test-api-token-create-1")
	authorize(create, token)
	createRec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(createRec, create)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("unexpected create status: %d body=%s", createRec.Code, createRec.Body.String())
	}
	var envelope struct {
		Data apiTokenCreateResponse `json:"data"`
	}
	if err := json.Unmarshal(createRec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode token response: %v", err)
	}
	if envelope.Data.Token == "" || envelope.Data.APIToken.TokenHash != "" {
		t.Fatalf("unexpected token response: %#v", envelope.Data)
	}

	me := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	authorize(me, envelope.Data.Token)
	meRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(meRec, me)
	if meRec.Code != http.StatusOK {
		t.Fatalf("unexpected API-token me status: %d body=%s", meRec.Code, meRec.Body.String())
	}
	var meEnvelope struct {
		Data auth.Actor `json:"data"`
	}
	if err := json.Unmarshal(meRec.Body.Bytes(), &meEnvelope); err != nil {
		t.Fatalf("decode API-token actor: %v", err)
	}
	if meEnvelope.Data.Type != auth.ActorTypeAPIToken ||
		!reflect.DeepEqual(meEnvelope.Data.Scopes, []string{"zones:read"}) ||
		!reflect.DeepEqual(meEnvelope.Data.Permissions, []string{"zones:read"}) {
		t.Fatalf("API-token actor authorization projection is not canonical: %#v", meEnvelope.Data)
	}

	list := httptest.NewRequest(http.MethodGet, "/api/v1/auth/api-tokens", nil)
	authorize(list, token)
	listRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(listRec, list)
	if listRec.Code != http.StatusOK {
		t.Fatalf("unexpected list status: %d body=%s", listRec.Code, listRec.Body.String())
	}

	revoke := httptest.NewRequest(http.MethodDelete, "/api/v1/auth/api-tokens/"+envelope.Data.APIToken.ID, nil)
	revoke.Header.Set("Idempotency-Key", "test-api-token-revoke-1")
	authorize(revoke, token)
	revokeRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(revokeRec, revoke)
	if revokeRec.Code != http.StatusOK {
		t.Fatalf("unexpected revoke status: %d body=%s", revokeRec.Code, revokeRec.Body.String())
	}
}

func TestAuthMeAndLogoutRejectRequestBodies(t *testing.T) {
	srv, token, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})

	me := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", bytes.NewBufferString(`{"unexpected":true}`))
	authorize(me, token)
	meRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(meRec, me)
	if meRec.Code != http.StatusBadRequest || responseErrorCode(t, meRec) != "REQUEST_BODY_NOT_ALLOWED" {
		t.Fatalf("body-bearing /auth/me status=%d code=%s body=%s, want body rejection", meRec.Code, responseErrorCode(t, meRec), meRec.Body.String())
	}
	if strings.Contains(meRec.Body.String(), "admin") {
		t.Fatalf("body-bearing /auth/me exposed actor details: %s", meRec.Body.String())
	}

	auditCount := len(st.AuditEvents())
	logout := httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout", bytes.NewBufferString(`{"unexpected":true}`))
	authorize(logout, token)
	logoutRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(logoutRec, logout)
	if logoutRec.Code != http.StatusBadRequest || responseErrorCode(t, logoutRec) != "REQUEST_BODY_NOT_ALLOWED" {
		t.Fatalf("body-bearing /auth/logout status=%d code=%s body=%s, want body rejection", logoutRec.Code, responseErrorCode(t, logoutRec), logoutRec.Body.String())
	}
	for _, event := range st.AuditEvents()[auditCount:] {
		if event.Action == "auth.logout" {
			t.Fatalf("body-bearing logout appended auth.logout audit: %#v", event)
		}
	}

	check := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	authorize(check, token)
	checkRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(checkRec, check)
	if checkRec.Code != http.StatusOK {
		t.Fatalf("body-bearing logout revoked the session: status=%d body=%s", checkRec.Code, checkRec.Body.String())
	}
}

func TestAuthSessionEndpointsRejectUnsupportedQueryBeforeDisclosureOrMutation(t *testing.T) {
	st := store.NewSeedStore()
	token := addAuthenticatedUser(t, st, "admin", []string{rbac.RolePlatformAdmin})
	srv := newTestServerWithStore(st, false)
	auditsBefore := len(st.AuditEvents())
	sessionsBefore, err := st.ListSessions(context.Background())
	if err != nil {
		t.Fatalf("ListSessions before login query: %v", err)
	}

	login := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login?token=query-auth-secret", bytes.NewBufferString(`{"username":"admin","password":"correct horse battery staple"}`))
	loginRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(loginRec, login)
	if loginRec.Code != http.StatusBadRequest || responseErrorCode(t, loginRec) != "INVALID_QUERY_PARAMETER" {
		t.Fatalf("query-bearing login status/code=%d/%s body=%s, want invalid query", loginRec.Code, responseErrorCode(t, loginRec), loginRec.Body.String())
	}
	for _, forbidden := range []string{"query-auth-secret", "correct horse battery staple", "auth.login.success"} {
		if strings.Contains(loginRec.Body.String(), forbidden) {
			t.Fatalf("query-bearing login leaked %q: %s", forbidden, loginRec.Body.String())
		}
	}
	sessionsAfterLogin, err := st.ListSessions(context.Background())
	if err != nil {
		t.Fatalf("ListSessions after login query: %v", err)
	}
	if len(sessionsAfterLogin) != len(sessionsBefore) {
		t.Fatalf("query-bearing login changed session count: got %d want %d", len(sessionsAfterLogin), len(sessionsBefore))
	}
	if len(st.AuditEvents()) != auditsBefore {
		t.Fatalf("query-bearing login appended audits: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents()[auditsBefore:])
	}

	me := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me?actor=query-auth-secret", nil)
	authorize(me, token)
	meRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(meRec, me)
	if meRec.Code != http.StatusBadRequest || responseErrorCode(t, meRec) != "INVALID_QUERY_PARAMETER" {
		t.Fatalf("query-bearing /auth/me status/code=%d/%s body=%s, want invalid query", meRec.Code, responseErrorCode(t, meRec), meRec.Body.String())
	}
	for _, forbidden := range []string{"query-auth-secret", "admin", `"permissions"`} {
		if strings.Contains(meRec.Body.String(), forbidden) {
			t.Fatalf("query-bearing /auth/me leaked %q: %s", forbidden, meRec.Body.String())
		}
	}
	if len(st.AuditEvents()) != auditsBefore {
		t.Fatalf("query-bearing /auth/me appended audits: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents()[auditsBefore:])
	}

	logout := httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout?session=query-auth-secret", nil)
	authorize(logout, token)
	logoutRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(logoutRec, logout)
	if logoutRec.Code != http.StatusBadRequest || responseErrorCode(t, logoutRec) != "INVALID_QUERY_PARAMETER" {
		t.Fatalf("query-bearing logout status/code=%d/%s body=%s, want invalid query", logoutRec.Code, responseErrorCode(t, logoutRec), logoutRec.Body.String())
	}
	for _, forbidden := range []string{"query-auth-secret", "auth.logout"} {
		if strings.Contains(logoutRec.Body.String(), forbidden) {
			t.Fatalf("query-bearing logout leaked %q: %s", forbidden, logoutRec.Body.String())
		}
	}
	if len(st.AuditEvents()) != auditsBefore {
		t.Fatalf("query-bearing logout appended audits: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents()[auditsBefore:])
	}

	check := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	authorize(check, token)
	checkRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(checkRec, check)
	if checkRec.Code != http.StatusOK {
		t.Fatalf("query-bearing logout revoked the session: status=%d body=%s", checkRec.Code, checkRec.Body.String())
	}
}

func TestAPITokenCreateCanonicalizesDNS01Scopes(t *testing.T) {
	srv, token := newAuthenticatedTestServer(t, false)
	create := httptest.NewRequest(http.MethodPost, "/api/v1/auth/api-tokens", bytes.NewBufferString(`{"displayName":"dns01 token","scopes":["DNS01:ZONE:Corp.Internal","dns01:zone:corp.internal."]}`))
	create.Header.Set("Idempotency-Key", "test-dns01-token-create-1")
	authorize(create, token)
	rec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(rec, create)
	if rec.Code != http.StatusCreated {
		t.Fatalf("unexpected create status: %d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data apiTokenCreateResponse `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode token response: %v", err)
	}
	want := []string{"dns01:zone:corp.internal."}
	if !reflect.DeepEqual(envelope.Data.APIToken.Scopes, want) {
		t.Fatalf("canonical API-token scopes=%#v, want %#v", envelope.Data.APIToken.Scopes, want)
	}
}

func TestAPITokenCreateRequiresZoneScopeForDNS01Automation(t *testing.T) {
	srv, token := newAuthenticatedTestServer(t, false)
	for _, tc := range []struct {
		name       string
		body       string
		wantStatus int
	}{
		{
			name:       "present without zone",
			body:       `{"displayName":"dns01 present token","scopes":["dns01:present"]}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "cleanup without zone",
			body:       `{"displayName":"dns01 cleanup token","scopes":["dns01:cleanup"]}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "check without zone",
			body:       `{"displayName":"dns01 check token","scopes":["dns01:check"]}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "read without zone",
			body:       `{"displayName":"dns01 read token","scopes":["dns01:read"]}`,
			wantStatus: http.StatusCreated,
		},
		{
			name:       "automation with zone",
			body:       `{"displayName":"dns01 scoped token","scopes":["dns01:present","dns01:cleanup","dns01:check","dns01:zone:corp.internal."]}`,
			wantStatus: http.StatusCreated,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			create := httptest.NewRequest(http.MethodPost, "/api/v1/auth/api-tokens", bytes.NewBufferString(tc.body))
			create.Header.Set("Idempotency-Key", "test-dns01-token-zone-scope-"+strings.ReplaceAll(tc.name, " ", "-"))
			authorize(create, token)
			rec := httptest.NewRecorder()

			srv.Handler().ServeHTTP(rec, create)
			if rec.Code != tc.wantStatus {
				t.Fatalf("API-token create status=%d want=%d body=%s", rec.Code, tc.wantStatus, rec.Body.String())
			}
			if tc.wantStatus == http.StatusBadRequest && !strings.Contains(rec.Body.String(), `"code":"TOKEN_SCOPE_INVALID"`) {
				t.Fatalf("API-token create error did not report TOKEN_SCOPE_INVALID: %s", rec.Body.String())
			}
		})
	}
}

func TestScopedAPITokenAuthorizesLiveZoneReadButNotMutation(t *testing.T) {
	seed := store.NewSeedStore()
	_ = addAuthenticatedUser(t, seed, "scoped-zone-owner", []string{rbac.RolePlatformAdmin})
	owner, err := seed.GetUserByUsername(context.Background(), "scoped-zone-owner")
	if err != nil {
		t.Fatalf("GetUserByUsername: %v", err)
	}

	zone, err := seed.CreateZone(context.Background(), store.ZoneCreate{
		Name:       "scoped-live-object.internal",
		Type:       models.ZoneTypePrimary,
		Status:     models.ZoneStatusActive,
		DefaultTTL: 300,
		Owner:      "scoped-zone-owner",
		SOASerial:  1,
	}, audit.Event{EventType: "test", Action: "test.zone.create", ObjectType: "zone", Result: "success"})
	if err != nil {
		t.Fatalf("CreateZone: %v", err)
	}

	rawToken, tokenHash, tokenPrefix, err := auth.NewAPIToken()
	if err != nil {
		t.Fatalf("NewAPIToken: %v", err)
	}
	if _, err := seed.CreateAPIToken(context.Background(), store.APITokenCreate{
		TokenHash:   tokenHash,
		TokenPrefix: tokenPrefix,
		DisplayName: "scoped zone reader",
		OwnerUserID: owner.ID,
		Scopes:      []string{string(rbac.PermissionZonesRead)},
	}, audit.Event{EventType: "test", Action: "test.api_token", ObjectType: "api_token", Result: "success"}); err != nil {
		t.Fatalf("CreateAPIToken: %v", err)
	}

	srv := newTestServerWithStore(seed, false)

	me := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	authorize(me, rawToken)
	meRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(meRec, me)
	if meRec.Code != http.StatusOK {
		t.Fatalf("scoped /auth/me status=%d body=%s", meRec.Code, meRec.Body.String())
	}
	var meEnvelope struct {
		Data auth.Actor `json:"data"`
	}
	if err := json.Unmarshal(meRec.Body.Bytes(), &meEnvelope); err != nil {
		t.Fatalf("decode scoped actor: %v", err)
	}
	if meEnvelope.Data.Type != auth.ActorTypeAPIToken ||
		!reflect.DeepEqual(meEnvelope.Data.Scopes, []string{string(rbac.PermissionZonesRead)}) ||
		!reflect.DeepEqual(meEnvelope.Data.Permissions, []string{string(rbac.PermissionZonesRead)}) {
		t.Fatalf("scoped actor projection is not canonical: %#v", meEnvelope.Data)
	}

	list := httptest.NewRequest(http.MethodGet, "/api/v1/zones", nil)
	authorize(list, rawToken)
	listRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(listRec, list)
	if listRec.Code != http.StatusOK {
		t.Fatalf("scoped zone list status=%d body=%s", listRec.Code, listRec.Body.String())
	}
	var listEnvelope struct {
		Data []models.Zone `json:"data"`
	}
	if err := json.Unmarshal(listRec.Body.Bytes(), &listEnvelope); err != nil {
		t.Fatalf("decode scoped zone list: %v", err)
	}
	found := false
	for _, candidate := range listEnvelope.Data {
		if candidate.ID == zone.ID && candidate.Name == zone.Name {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("scoped zone reader could not observe live zone %q in %#v", zone.ID, listEnvelope.Data)
	}

	detail := httptest.NewRequest(http.MethodGet, "/api/v1/zones/"+zone.ID, nil)
	authorize(detail, rawToken)
	detailRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(detailRec, detail)
	if detailRec.Code != http.StatusOK || !bytes.Contains(detailRec.Body.Bytes(), []byte(zone.Name)) {
		t.Fatalf("scoped zone detail status=%d body=%s", detailRec.Code, detailRec.Body.String())
	}

	mutate := httptest.NewRequest(http.MethodPost, "/api/v1/zones", bytes.NewBufferString(`{"name":"scoped-denied.internal","type":"primary"}`))
	mutate.Header.Set("Idempotency-Key", "scoped-zone-mutation-denied")
	authorize(mutate, rawToken)
	mutateRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(mutateRec, mutate)
	if mutateRec.Code != http.StatusForbidden {
		t.Fatalf("scoped zone mutation status=%d body=%s, want 403", mutateRec.Code, mutateRec.Body.String())
	}
	if bytes.Contains(mutateRec.Body.Bytes(), []byte("scoped-denied.internal")) {
		t.Fatal("forbidden zone mutation echoed untrusted request data")
	}

	audits := seed.AuditEvents()
	last := audits[len(audits)-1]
	if last.Action != "authz.denied" || last.ObjectType != "permission" || last.ObjectID != string(rbac.PermissionZonesWrite) || last.Result != "denied" {
		t.Fatalf("scoped mutation denial audit=%#v", last)
	}
}

func TestUnknownRoleFailsClosedForLiveZoneAccess(t *testing.T) {
	seed := store.NewSeedStore()
	rawToken := addAuthenticatedUser(t, seed, "unknown-role-user", []string{"Untrusted Runtime Role"})
	srv := newTestServerWithStore(seed, false)

	me := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	authorize(me, rawToken)
	meRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(meRec, me)
	if meRec.Code != http.StatusOK {
		t.Fatalf("unknown-role /auth/me status=%d body=%s", meRec.Code, meRec.Body.String())
	}
	var meEnvelope struct {
		Data auth.Actor `json:"data"`
	}
	if err := json.Unmarshal(meRec.Body.Bytes(), &meEnvelope); err != nil {
		t.Fatalf("decode unknown-role actor: %v", err)
	}
	if !reflect.DeepEqual(meEnvelope.Data.Roles, []string{"Untrusted Runtime Role"}) || len(meEnvelope.Data.Permissions) != 0 {
		t.Fatalf("unknown role did not fail closed in actor projection: %#v", meEnvelope.Data)
	}

	list := httptest.NewRequest(http.MethodGet, "/api/v1/zones", nil)
	authorize(list, rawToken)
	listRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(listRec, list)
	if listRec.Code != http.StatusForbidden {
		t.Fatalf("unknown-role zone list status=%d body=%s, want 403", listRec.Code, listRec.Body.String())
	}
	if bytes.Contains(listRec.Body.Bytes(), []byte("zone")) {
		t.Fatal("unknown-role denial exposed zone data")
	}
}

func TestSuccessfulMutationWritesActorAudit(t *testing.T) {
	srv, token, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/zones", bytes.NewBufferString(`{"name":"audit.corp.internal","type":"primary","defaultTtl":300}`))
	req.Header.Set("Idempotency-Key", "test-audit-zone-1")
	authorize(req, token)
	rec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("unexpected status: %d body=%s", rec.Code, rec.Body.String())
	}
	events := st.AuditEvents()
	found := false
	for _, event := range events {
		if event.Action == "zone.create" {
			found = true
			if event.ActorID == "" || event.ActorType != auth.ActorTypeUser || event.IdempotencyKey != "test-audit-zone-1" {
				t.Fatalf("audit event missing actor/idempotency metadata: %#v", event)
			}
			if strings.Contains(fmtAny(event.AfterValue), token) {
				t.Fatalf("audit event leaked bearer token: %#v", event)
			}
		}
	}
	if !found {
		t.Fatalf("expected zone.create audit event, got %#v", events)
	}
}

func TestChangeRequestSubmitApproveAndExecuteDisabledByDefault(t *testing.T) {
	srv, requesterToken, st := newAuthenticatedSeedServer(t, false, []string{rbac.RoleDNSAdmin})
	approverToken := addAuthenticatedUser(t, st, "approver", []string{rbac.RoleDNSAdmin})

	cr := createWorkflowRecordRequest(t, srv, requesterToken, "z1", "slice6-disabled", "10.20.4.70")
	submitted := submitWorkflowRequest(t, srv, requesterToken, cr.ID)
	if submitted.Status != models.ChangeRequestStatusPendingApproval {
		t.Fatalf("expected pending approval, got %#v", submitted)
	}

	approved := approveWorkflowRequest(t, srv, approverToken, cr.ID)
	if approved.Status != models.ChangeRequestStatusApproved {
		t.Fatalf("expected approved, got %#v", approved)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/change-requests/"+cr.ID+"/execute", nil)
	req.Header.Set("Idempotency-Key", "test-workflow-execute-disabled-1")
	authorize(req, approverToken)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("unexpected execute status: %d body=%s", rec.Code, rec.Body.String())
	}
	if !hasAuditEvent(st.AuditEvents(), "change_request.execution_failed", "denied") {
		t.Fatalf("expected denied execution audit, got %#v", st.AuditEvents())
	}
}

func TestWorkflowMutationsRejectMachinePrincipalBeforeStateChange(t *testing.T) {
	tests := []struct {
		name     string
		method   string
		path     func(models.ChangeRequest) string
		body     string
		setup    func(*testing.T, *Server, string, string) models.ChangeRequest
		snapshot func(*store.SeedStore, models.ChangeRequest) any
	}{
		{
			name:   "create",
			method: http.MethodPost,
			path:   func(models.ChangeRequest) string { return "/api/v1/change-requests" },
			body:   `{"title":"machine workflow create","reason":"machine-workflow-reason","zoneId":"z1","items":[{"operation":"upsert_record","zoneId":"z1","record":{"name":"machine-workflow-create","type":"A","ttl":300,"value":"10.20.8.10","owner":"qa"}}]}`,
			setup: func(t *testing.T, srv *Server, requesterToken string, approverToken string) models.ChangeRequest {
				t.Helper()
				return models.ChangeRequest{}
			},
			snapshot: func(st *store.SeedStore, _ models.ChangeRequest) any {
				requests, _ := st.ListChangeRequests(context.Background(), store.ChangeRequestFilter{})
				return requests
			},
		},
		{
			name:   "update",
			method: http.MethodPatch,
			path:   func(cr models.ChangeRequest) string { return "/api/v1/change-requests/" + cr.ID },
			body:   `{"title":"machine workflow update"}`,
			setup:  workflowDraftForMachineDenial,
		},
		{
			name:   "submit",
			method: http.MethodPost,
			path:   func(cr models.ChangeRequest) string { return "/api/v1/change-requests/" + cr.ID + "/submit" },
			setup:  workflowDraftForMachineDenial,
		},
		{
			name:   "cancel",
			method: http.MethodPost,
			path:   func(cr models.ChangeRequest) string { return "/api/v1/change-requests/" + cr.ID + "/cancel" },
			setup:  workflowDraftForMachineDenial,
		},
		{
			name:   "approve",
			method: http.MethodPost,
			path:   func(cr models.ChangeRequest) string { return "/api/v1/change-requests/" + cr.ID + "/approve" },
			body:   `{"note":"machine workflow approval"}`,
			setup:  workflowSubmittedForMachineDenial,
		},
		{
			name:   "reject",
			method: http.MethodPost,
			path:   func(cr models.ChangeRequest) string { return "/api/v1/change-requests/" + cr.ID + "/reject" },
			body:   `{"note":"machine workflow rejection"}`,
			setup:  workflowSubmittedForMachineDenial,
		},
		{
			name:   "schedule",
			method: http.MethodPost,
			path:   func(cr models.ChangeRequest) string { return "/api/v1/change-requests/" + cr.ID + "/schedule" },
			body:   `{"scheduledFor":"2026-12-31T23:59:59Z"}`,
			setup:  workflowApprovedForMachineDenial,
		},
		{
			name:   "unschedule",
			method: http.MethodPost,
			path:   func(cr models.ChangeRequest) string { return "/api/v1/change-requests/" + cr.ID + "/unschedule" },
			setup: func(t *testing.T, srv *Server, requesterToken string, approverToken string) models.ChangeRequest {
				t.Helper()
				cr := workflowApprovedForMachineDenial(t, srv, requesterToken, approverToken)
				req := httptest.NewRequest(http.MethodPost, "/api/v1/change-requests/"+cr.ID+"/schedule", bytes.NewBufferString(`{"scheduledFor":"2026-12-31T23:59:59Z"}`))
				req.Header.Set("Idempotency-Key", "machine-workflow-setup-schedule-"+cr.ID)
				authorize(req, approverToken)
				rec := httptest.NewRecorder()
				srv.Handler().ServeHTTP(rec, req)
				if rec.Code != http.StatusOK {
					t.Fatalf("setup schedule status=%d body=%s", rec.Code, rec.Body.String())
				}
				return decodeChangeRequestResponse(t, rec)
			},
		},
		{
			name:   "execute",
			method: http.MethodPost,
			path:   func(cr models.ChangeRequest) string { return "/api/v1/change-requests/" + cr.ID + "/execute" },
			setup:  workflowApprovedForMachineDenial,
		},
		{
			name:   "rollback",
			method: http.MethodPost,
			path:   func(cr models.ChangeRequest) string { return "/api/v1/change-requests/" + cr.ID + "/rollback" },
			setup:  workflowApprovedForMachineDenial,
		},
		{
			name:   "run-due",
			method: http.MethodPost,
			path:   func(models.ChangeRequest) string { return "/api/v1/change-requests/run-due" },
			body:   `{"reason":"machine workflow run due"}`,
			setup:  workflowApprovedForMachineDenial,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			st := store.NewSeedStore()
			requesterToken := addAuthenticatedUser(t, st, "workflow-machine-requester-"+test.name, []string{rbac.RoleDNSAdmin})
			approverToken := addAuthenticatedUser(t, st, "workflow-machine-approver-"+test.name, []string{rbac.RoleDNSAdmin})
			owner, err := st.GetUserByUsername(context.Background(), "workflow-machine-approver-"+test.name)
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
				DisplayName: "workflow automation administrator",
				OwnerUserID: owner.ID,
				Scopes: []string{
					string(rbac.PermissionRequestsRead),
					string(rbac.PermissionRequestsWrite),
					string(rbac.PermissionApprovalsApprove),
					string(rbac.PermissionDNSApply),
				},
			}, audit.Event{EventType: "test", Action: "test.api_token", ObjectType: "api_token", Result: "success"})
			if err != nil {
				t.Fatalf("CreateAPIToken: %v", err)
			}
			srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{
				EnableWorkflowDNSExecution: true,
				EnableWorkflowRollback:     true,
			})
			cr := test.setup(t, srv, requesterToken, approverToken)
			snapshot := any(nil)
			if test.snapshot != nil {
				snapshot = test.snapshot(st, cr)
			} else if cr.ID != "" {
				snapshot = mustGetChangeRequest(t, st, cr.ID)
			}
			auditsBefore := len(st.AuditEvents())
			req := httptest.NewRequest(test.method, test.path(cr), strings.NewReader(test.body))
			req.Header.Set("Idempotency-Key", "machine-workflow-denial-"+test.name)
			authorize(req, machineRaw)
			rec := httptest.NewRecorder()

			srv.Handler().ServeHTTP(rec, req)

			if rec.Code != http.StatusForbidden || responseErrorCode(t, rec) != "FORBIDDEN" {
				t.Fatalf("machine workflow %s status/code=%d/%s body=%s, want generic forbidden", test.name, rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
			if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Pragma") != "no-cache" {
				t.Fatalf("denial cache headers = Cache-Control %q Pragma %q, want no-store and no-cache",
					rec.Header().Get("Cache-Control"), rec.Header().Get("Pragma"))
			}
			for _, forbidden := range []string{machineRaw, machineHash, "machine workflow", "machine-workflow"} {
				if strings.Contains(rec.Body.String(), forbidden) {
					t.Fatalf("machine workflow denial exposed forbidden marker %q: %s", forbidden, rec.Body.String())
				}
			}
			if test.snapshot != nil {
				if after := test.snapshot(st, cr); !reflect.DeepEqual(snapshot, after) {
					t.Fatalf("machine workflow %s mutated state before=%#v after=%#v", test.name, snapshot, after)
				}
			} else if cr.ID != "" {
				if after := mustGetChangeRequest(t, st, cr.ID); !reflect.DeepEqual(snapshot, after) {
					t.Fatalf("machine workflow %s mutated request before=%#v after=%#v", test.name, snapshot, after)
				}
			}
			newEvents := st.AuditEvents()[auditsBefore:]
			if len(newEvents) != 1 || newEvents[0].Action != "authz.human_principal_required" ||
				newEvents[0].Result != "denied" || newEvents[0].ActorType != auth.ActorTypeAPIToken ||
				newEvents[0].ActorID != machine.ID {
				t.Fatalf("denial audit = %#v, want one redacted machine-principal denial", newEvents)
			}
			auditJSON, err := json.Marshal(newEvents)
			if err != nil {
				t.Fatalf("marshal denial audits: %v", err)
			}
			for _, forbidden := range []string{machineRaw, machineHash, "machine workflow", "machine-workflow"} {
				if strings.Contains(string(auditJSON), forbidden) {
					t.Fatalf("machine workflow denial audit exposed forbidden marker %q: %s", forbidden, string(auditJSON))
				}
			}
		})
	}
}

func workflowDraftForMachineDenial(t *testing.T, srv *Server, requesterToken string, _ string) models.ChangeRequest {
	t.Helper()
	return createWorkflowRecordRequest(t, srv, requesterToken, "z1", "machine-workflow-draft", "10.20.8.20")
}

func workflowSubmittedForMachineDenial(t *testing.T, srv *Server, requesterToken string, _ string) models.ChangeRequest {
	t.Helper()
	cr := workflowDraftForMachineDenial(t, srv, requesterToken, "")
	return submitWorkflowRequest(t, srv, requesterToken, cr.ID)
}

func workflowApprovedForMachineDenial(t *testing.T, srv *Server, requesterToken string, approverToken string) models.ChangeRequest {
	t.Helper()
	cr := workflowSubmittedForMachineDenial(t, srv, requesterToken, "")
	return approveWorkflowRequest(t, srv, approverToken, cr.ID)
}

func decodeChangeRequestResponse(t *testing.T, rec *httptest.ResponseRecorder) models.ChangeRequest {
	t.Helper()
	var envelope struct {
		Data models.ChangeRequest `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode change request response: %v body=%s", err, rec.Body.String())
	}
	return envelope.Data
}

func mustGetChangeRequest(t *testing.T, st *store.SeedStore, id string) models.ChangeRequest {
	t.Helper()
	cr, err := st.GetChangeRequest(context.Background(), id)
	if err != nil {
		t.Fatalf("GetChangeRequest(%s): %v", id, err)
	}
	return cr
}

func TestChangeRequestRequesterCannotApproveOwnRequest(t *testing.T) {
	srv, requesterToken := newAuthenticatedTestServer(t, false)
	cr := createWorkflowRecordRequest(t, srv, requesterToken, "z1", "slice6-self", "10.20.4.71")
	submitWorkflowRequest(t, srv, requesterToken, cr.ID)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/change-requests/"+cr.ID+"/approve", bytes.NewBufferString(`{"note":"self"}`))
	req.Header.Set("Idempotency-Key", "test-workflow-self-approve-1")
	authorize(req, requesterToken)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("unexpected self approve status: %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestChangeRequestDecisionBodyContract(t *testing.T) {
	endpoints := []struct {
		name         string
		path         string
		action       string
		decision     string
		expectStatus models.ChangeRequestStatus
	}{
		{
			name:         "approve",
			path:         "approve",
			action:       "change_request.approved",
			decision:     "approved",
			expectStatus: models.ChangeRequestStatusApproved,
		},
		{
			name:         "reject",
			path:         "reject",
			action:       "change_request.rejected",
			decision:     "rejected",
			expectStatus: models.ChangeRequestStatusRejected,
		},
	}
	decisionEnvelopeBytes := len(`{"note":""}`)
	maximumNote := strings.Repeat("x", int(maxChangeRequestDecisionBodyBytes)-decisionEnvelopeBytes)
	overLimitNote := maximumNote + "x"
	bodies := []struct {
		name       string
		body       string
		omitBody   bool
		wantStatus int
		wantCode   string
		wantNote   string
	}{
		{name: "omitted body", omitBody: true, wantStatus: http.StatusOK},
		{name: "empty object", body: `{}`, wantStatus: http.StatusOK},
		{name: "note", body: `{"note":"reviewed"}`, wantStatus: http.StatusOK, wantNote: "reviewed"},
		{name: "maximum body", body: `{"note":"` + maximumNote + `"}`, wantStatus: http.StatusOK, wantNote: maximumNote},
		{name: "whitespace only", body: " \n\t", wantStatus: http.StatusBadRequest, wantCode: "INVALID_JSON"},
		{name: "legacy reason", body: `{"reason":"legacy"}`, wantStatus: http.StatusBadRequest},
		{name: "unknown field", body: `{"unknown":true}`, wantStatus: http.StatusBadRequest},
		{name: "malformed", body: `{"note":`, wantStatus: http.StatusBadRequest},
		{name: "trailing object", body: `{"note":"reviewed"}{}`, wantStatus: http.StatusBadRequest},
		{name: "trailing garbage", body: `{"note":"reviewed"}garbage`, wantStatus: http.StatusBadRequest},
		{name: "top level null", body: `null`, wantStatus: http.StatusBadRequest},
		{name: "top level string", body: `"reviewed"`, wantStatus: http.StatusBadRequest},
		{name: "top level number", body: `7`, wantStatus: http.StatusBadRequest},
		{name: "top level boolean", body: `true`, wantStatus: http.StatusBadRequest},
		{name: "top level array", body: `[]`, wantStatus: http.StatusBadRequest},
		{name: "null note", body: `{"note":null}`, wantStatus: http.StatusBadRequest},
		{name: "numeric note", body: `{"note":7}`, wantStatus: http.StatusBadRequest},
		{name: "boolean note", body: `{"note":true}`, wantStatus: http.StatusBadRequest},
		{name: "object note", body: `{"note":{}}`, wantStatus: http.StatusBadRequest},
		{name: "array note", body: `{"note":[]}`, wantStatus: http.StatusBadRequest},
		{name: "body too large", body: `{"note":"` + overLimitNote + `"}`, wantStatus: http.StatusRequestEntityTooLarge, wantCode: "REQUEST_BODY_TOO_LARGE"},
	}

	for _, endpoint := range endpoints {
		endpoint := endpoint
		for index, bodyCase := range bodies {
			bodyCase := bodyCase
			t.Run(endpoint.name+"/"+bodyCase.name, func(t *testing.T) {
				st := store.NewSeedStore()
				requesterToken := addAuthenticatedUser(t, st, "decision-requester", []string{rbac.RoleDNSAdmin})
				approverToken := addAuthenticatedUser(t, st, "decision-approver", []string{rbac.RoleDNSAdmin})
				srv := newTestServerWithStore(st, false)

				cr := createWorkflowRecordRequest(
					t,
					srv,
					requesterToken,
					"z1",
					fmt.Sprintf("decision-%s-%d", endpoint.path, index),
					fmt.Sprintf("10.20.5.%d", index+10),
				)
				submitted := submitWorkflowRequest(t, srv, requesterToken, cr.ID)
				if submitted.Status != models.ChangeRequestStatusPendingApproval {
					t.Fatalf("expected pending approval, got %#v", submitted)
				}

				url := "/api/v1/change-requests/" + cr.ID + "/" + endpoint.path
				var req *http.Request
				if bodyCase.omitBody {
					req = httptest.NewRequest(http.MethodPost, url, nil)
				} else {
					req = httptest.NewRequest(http.MethodPost, url, strings.NewReader(bodyCase.body))
				}
				idempotencyKey := fmt.Sprintf("decision-%s-%02d", endpoint.path, index)
				req.Header.Set("Idempotency-Key", idempotencyKey)
				authorize(req, approverToken)
				eventsBefore := len(st.AuditEvents())
				rec := httptest.NewRecorder()

				srv.Handler().ServeHTTP(rec, req)

				if rec.Code != bodyCase.wantStatus {
					t.Fatalf("unexpected status: got %d want %d body=%s", rec.Code, bodyCase.wantStatus, rec.Body.String())
				}
				if bodyCase.wantStatus == http.StatusOK {
					var envelope struct {
						Data models.ChangeRequest `json:"data"`
					}
					if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
						t.Fatalf("decode decision response: %v", err)
					}
					if envelope.Data.Status != endpoint.expectStatus {
						t.Fatalf("unexpected decision status: got %q want %q", envelope.Data.Status, endpoint.expectStatus)
					}
					if len(envelope.Data.Approvals) != 1 {
						t.Fatalf("expected one decision, got %#v", envelope.Data.Approvals)
					}
					decision := envelope.Data.Approvals[0]
					if decision.Decision != endpoint.decision || decision.Note != bodyCase.wantNote {
						t.Fatalf("unexpected decision payload: %#v", decision)
					}
					foundAudit := false
					for _, event := range st.AuditEvents()[eventsBefore:] {
						if event.Action == endpoint.action && event.Result == "success" {
							foundAudit = true
							if event.IdempotencyKey != idempotencyKey || event.ActorID == "" {
								t.Fatalf("decision audit lacks actor/idempotency binding: %#v", event)
							}
						}
					}
					if !foundAudit {
						t.Fatalf("missing successful %s audit: %#v", endpoint.action, st.AuditEvents()[eventsBefore:])
					}
					return
				}

				wantCode := bodyCase.wantCode
				if wantCode == "" {
					wantCode = "INVALID_JSON"
				}
				if !strings.Contains(rec.Body.String(), `"code":"`+wantCode+`"`) {
					t.Fatalf("expected %s response, got %s", wantCode, rec.Body.String())
				}
				persisted, err := st.GetChangeRequest(context.Background(), cr.ID)
				if err != nil {
					t.Fatalf("GetChangeRequest returned error: %v", err)
				}
				if persisted.Status != models.ChangeRequestStatusPendingApproval || len(persisted.Approvals) != 0 {
					t.Fatalf("invalid body mutated request: %#v", persisted)
				}
				if got := len(st.AuditEvents()); got != eventsBefore {
					t.Fatalf("invalid body changed audit count: got %d want %d events=%#v", got, eventsBefore, st.AuditEvents()[eventsBefore:])
				}
			})
		}
	}
}

func TestChangeRequestDecisionIdempotencyFailsClosed(t *testing.T) {
	st := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, st, "decision-key-requester", []string{rbac.RoleDNSAdmin})
	approverOneToken := addAuthenticatedUser(t, st, "decision-key-approver-one", []string{rbac.RoleDNSAdmin})
	approverTwoToken := addAuthenticatedUser(t, st, "decision-key-approver-two", []string{rbac.RoleDNSAdmin})
	approverOne, err := st.GetUserByUsername(context.Background(), "decision-key-approver-one")
	if err != nil {
		t.Fatalf("GetUserByUsername returned error: %v", err)
	}
	if approverOne.ID == "" {
		t.Fatal("expected approver one user to exist")
	}
	srv := newTestServerWithStore(st, false)

	cr := createWorkflowRequestFromBody(t, srv, requesterToken, `{
		"title":"Delete corp.internal",
		"reason":"decision key security contract",
		"zoneId":"z1",
		"items":[{"operation":"delete_zone","zoneId":"z1"}]
	}`, "decision-key-create")
	submitted := submitWorkflowRequest(t, srv, requesterToken, cr.ID)
	if submitted.Status != models.ChangeRequestStatusPendingApproval || submitted.Risk != models.RiskCritical {
		t.Fatalf("expected critical request pending approval, got %#v", submitted)
	}

	decision := func(token string, action string, key string, note string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(
			http.MethodPost,
			"/api/v1/change-requests/"+cr.ID+"/"+action,
			strings.NewReader(`{"note":"`+note+`"}`),
		)
		req.Header.Set("Idempotency-Key", key)
		authorize(req, token)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}
	assertUnchanged := func(wantAudits int) {
		t.Helper()
		persisted, err := st.GetChangeRequest(context.Background(), cr.ID)
		if err != nil {
			t.Fatalf("GetChangeRequest returned error: %v", err)
		}
		if persisted.Status != models.ChangeRequestStatusPendingApproval || len(persisted.Approvals) != 1 {
			t.Fatalf("reused decision key mutated request: %#v", persisted)
		}
		if got := len(st.AuditEvents()); got != wantAudits {
			t.Fatalf("reused decision key changed audit count: got %d want %d", got, wantAudits)
		}
	}

	const sharedKey = "decision-key-shared-0001"
	first := decision(approverOneToken, "approve", sharedKey, "first approval")
	if first.Code != http.StatusOK {
		t.Fatalf("first approval failed: status=%d body=%s", first.Code, first.Body.String())
	}
	auditsAfterFirst := len(st.AuditEvents())

	for _, replay := range []struct {
		name   string
		token  string
		action string
		note   string
	}{
		{name: "same action and payload", token: approverOneToken, action: "approve", note: "first approval"},
		{name: "same action different payload", token: approverOneToken, action: "approve", note: "changed approval"},
		{name: "different action", token: approverOneToken, action: "reject", note: "changed to rejection"},
	} {
		t.Run(replay.name, func(t *testing.T) {
			rec := decision(replay.token, replay.action, sharedKey, replay.note)
			if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `"code":"CHANGE_REQUEST_DECISION_CONFLICT"`) {
				t.Fatalf("reused key must fail closed: status=%d body=%s", rec.Code, rec.Body.String())
			}
			assertUnchanged(auditsAfterFirst)
		})
	}

	// Keys are scoped to the authenticated principal so one approver cannot reserve
	// an opaque client-generated key for every other approver.
	second := decision(approverTwoToken, "approve", sharedKey, "second distinct approval")
	if second.Code != http.StatusOK {
		t.Fatalf("same key from a distinct principal should be accepted: status=%d body=%s", second.Code, second.Body.String())
	}
	var envelope struct {
		Data models.ChangeRequest `json:"data"`
	}
	if err := json.Unmarshal(second.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode second approval: %v", err)
	}
	if envelope.Data.Status != models.ChangeRequestStatusApproved || len(envelope.Data.Approvals) != 2 {
		t.Fatalf("distinct principal did not satisfy quorum exactly once: %#v", envelope.Data)
	}

	// The SeedStore must match PostgreSQL: approval is legal only while pending,
	// even when the caller supplies a fresh idempotency key.
	afterQuorum := decision(approverTwoToken, "approve", "decision-key-fresh-0002", "after quorum")
	if afterQuorum.Code != http.StatusConflict || !strings.Contains(afterQuorum.Body.String(), `"code":"CHANGE_REQUEST_DECISION_CONFLICT"`) {
		t.Fatalf("approval after quorum must conflict: status=%d body=%s", afterQuorum.Code, afterQuorum.Body.String())
	}
}

func TestChangeRequestExecutionUsesProviderAndUpdatesDesiredState(t *testing.T) {
	st := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, st, "requester", []string{rbac.RoleDNSAdmin})
	approverToken := addAuthenticatedUser(t, st, "approver", []string{rbac.RoleDNSAdmin})
	provider := dns.NewMockProvider([]dns.Zone{{Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300}})
	srv := newTestServerWithConfig(st, provider, false, true)

	cr := createWorkflowRecordRequest(t, srv, requesterToken, "z1", "slice6-exec", "10.20.4.72")
	submitWorkflowRequest(t, srv, requesterToken, cr.ID)
	approveWorkflowRequest(t, srv, approverToken, cr.ID)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/change-requests/"+cr.ID+"/execute", nil)
	req.Header.Set("Idempotency-Key", "test-workflow-execute-allowed-1")
	authorize(req, approverToken)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("unexpected execute status: %d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data models.ChangeRequest `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode execute response: %v", err)
	}
	if envelope.Data.Status != models.ChangeRequestStatusSucceeded {
		t.Fatalf("expected succeeded, got %#v", envelope.Data)
	}

	search := httptest.NewRequest(http.MethodGet, "/api/v1/records/search?q=slice6-exec&type=A", nil)
	authorize(search, requesterToken)
	searchRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(searchRec, search)
	if searchRec.Code != http.StatusOK {
		t.Fatalf("unexpected search status: %d body=%s", searchRec.Code, searchRec.Body.String())
	}
	var recordsEnvelope struct {
		Data []models.DNSRecord `json:"data"`
	}
	if err := json.Unmarshal(searchRec.Body.Bytes(), &recordsEnvelope); err != nil {
		t.Fatalf("decode records response: %v", err)
	}
	if len(recordsEnvelope.Data) != 1 || recordsEnvelope.Data[0].Value != "10.20.4.72" {
		t.Fatalf("expected desired-state record after provider success, got %#v", recordsEnvelope.Data)
	}
}

func TestWorkflowExecutionFailsClosedWhenAgentDeliveryFencesAreRequired(t *testing.T) {
	st := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, st, "fenced-workflow-requester", []string{rbac.RoleDNSAdmin})
	approverToken := addAuthenticatedUser(t, st, "fenced-workflow-approver", []string{rbac.RoleDNSAdmin})
	provider := dns.NewMockProvider([]dns.Zone{{Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300}})
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{
		EnableWorkflowDNSExecution:     true,
		RequireAgentZoneDeliveryFences: true,
	})

	cr := createWorkflowRecordRequest(t, srv, requesterToken, "z1", "fenced-workflow", "10.20.4.90")
	submitWorkflowRequest(t, srv, requesterToken, cr.ID)
	approveWorkflowRequest(t, srv, approverToken, cr.ID)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/change-requests/"+cr.ID+"/execute", nil)
	req.Header.Set("Idempotency-Key", "fenced-workflow-execute-0001")
	authorize(req, approverToken)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict || responseErrorCode(t, rec) != "WORKFLOW_DNS_EXECUTION_AGENT_REQUIRED" {
		t.Fatalf("fenced workflow execution status/code=%d/%s body=%s", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	zone, err := provider.ReadZone(context.Background(), "corp.internal.")
	if err != nil {
		t.Fatalf("provider ReadZone: %v", err)
	}
	if len(zone.Records) != 0 {
		t.Fatalf("fenced workflow execution mutated the provider: %#v", zone.Records)
	}
	persisted, err := st.GetChangeRequest(context.Background(), cr.ID)
	if err != nil {
		t.Fatalf("GetChangeRequest: %v", err)
	}
	if persisted.Status != models.ChangeRequestStatusApproved || persisted.ExecutionResult != nil {
		t.Fatalf("fenced workflow execution changed request state: %#v", persisted)
	}
	if !hasAuditEventWithCode(st.AuditEvents(), "change_request.execution_failed", "denied", "WORKFLOW_DNS_EXECUTION_AGENT_REQUIRED") {
		t.Fatalf("expected fenced execution denial audit, got %#v", st.AuditEvents())
	}
}

func TestWorkflowRollbackFailsClosedWhenAgentDeliveryFencesAreRequired(t *testing.T) {
	st := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, st, "fenced-rollback-requester", []string{rbac.RoleDNSAdmin})
	approverToken := addAuthenticatedUser(t, st, "fenced-rollback-approver", []string{rbac.RoleDNSAdmin})
	provider := dns.NewMockProvider([]dns.Zone{{Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300}})
	executionSrv := newTestServerWithSlice7Config(st, provider, ServerConfig{
		EnableWorkflowDNSExecution: true,
	})

	cr := createWorkflowRecordRequest(t, executionSrv, requesterToken, "z1", "fenced-rollback", "10.20.4.91")
	submitWorkflowRequest(t, executionSrv, requesterToken, cr.ID)
	approveWorkflowRequest(t, executionSrv, approverToken, cr.ID)
	executeWorkflowRequest(t, executionSrv, approverToken, cr.ID, "fenced-rollback-execute-0001")
	fencedSrv := newTestServerWithSlice7Config(st, provider, ServerConfig{
		EnableWorkflowRollback:         true,
		RequireAgentZoneDeliveryFences: true,
	})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/change-requests/"+cr.ID+"/rollback", nil)
	req.Header.Set("Idempotency-Key", "fenced-rollback-0001")
	authorize(req, approverToken)
	rec := httptest.NewRecorder()
	fencedSrv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict || responseErrorCode(t, rec) != "WORKFLOW_ROLLBACK_AGENT_REQUIRED" {
		t.Fatalf("fenced workflow rollback status/code=%d/%s body=%s", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	if !hasAuditEventWithCode(st.AuditEvents(), "change_request.rollback_failed", "denied", "WORKFLOW_ROLLBACK_AGENT_REQUIRED") {
		t.Fatalf("expected fenced rollback denial audit, got %#v", st.AuditEvents())
	}
}

func TestCriticalChangeRequiresTwoDistinctApprovers(t *testing.T) {
	st := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, st, "critical-requester", []string{rbac.RoleDNSAdmin})
	approverOne := addAuthenticatedUser(t, st, "critical-approver-one", []string{rbac.RoleDNSAdmin})
	approverTwo := addAuthenticatedUser(t, st, "critical-approver-two", []string{rbac.RoleDNSAdmin})
	srv := newTestServerWithStore(st, false)

	cr := createWorkflowRequestFromBody(t, srv, requesterToken, `{
		"title":"Delete corp.internal",
		"reason":"critical quorum test",
		"zoneId":"z1",
		"items":[{"operation":"delete_zone","zoneId":"z1"}]
	}`, "critical-create")
	submitted := submitWorkflowRequest(t, srv, requesterToken, cr.ID)
	if submitted.Risk != models.RiskCritical {
		t.Fatalf("expected critical risk, got %#v", submitted)
	}

	first := approveWorkflowRequest(t, srv, approverOne, cr.ID)
	if first.Status != models.ChangeRequestStatusPendingApproval {
		t.Fatalf("expected first approval to leave request pending, got %#v", first)
	}
	if first.ApprovalSummary == nil || first.ApprovalSummary.ReceivedApprovals != 1 || first.ApprovalSummary.QuorumSatisfied {
		t.Fatalf("unexpected first approval summary: %#v", first.ApprovalSummary)
	}

	second := approveWorkflowRequestWithKey(t, srv, approverTwo, cr.ID, "test-workflow-approve-critical-2")
	if second.Status != models.ChangeRequestStatusApproved {
		t.Fatalf("expected second distinct approval to approve request, got %#v", second)
	}
	if second.ApprovalSummary == nil || !second.ApprovalSummary.QuorumSatisfied || second.ApprovalSummary.ReceivedApprovals != 2 {
		t.Fatalf("unexpected second approval summary: %#v", second.ApprovalSummary)
	}
}

func TestDuplicateApproverDoesNotSatisfyCriticalQuorum(t *testing.T) {
	st := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, st, "dup-requester", []string{rbac.RoleDNSAdmin})
	approverToken := addAuthenticatedUser(t, st, "dup-approver", []string{rbac.RoleDNSAdmin})
	srv := newTestServerWithStore(st, false)

	cr := createWorkflowRequestFromBody(t, srv, requesterToken, `{
		"title":"Delete corp.internal",
		"reason":"duplicate quorum test",
		"zoneId":"z1",
		"items":[{"operation":"delete_zone","zoneId":"z1"}]
	}`, "dup-create")
	submitWorkflowRequest(t, srv, requesterToken, cr.ID)
	approveWorkflowRequest(t, srv, approverToken, cr.ID)
	second := approveWorkflowRequestWithKey(t, srv, approverToken, cr.ID, "test-workflow-approve-duplicate-2")

	if second.Status != models.ChangeRequestStatusPendingApproval {
		t.Fatalf("expected duplicate approver to leave request pending, got %#v", second)
	}
	if second.ApprovalSummary == nil || second.ApprovalSummary.ReceivedApprovals != 1 || second.ApprovalSummary.QuorumSatisfied {
		t.Fatalf("duplicate approval counted toward quorum: %#v", second.ApprovalSummary)
	}
}

func TestInsufficientQuorumBlocksExecution(t *testing.T) {
	st := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, st, "quorum-requester", []string{rbac.RoleDNSAdmin})
	approverToken := addAuthenticatedUser(t, st, "quorum-approver", []string{rbac.RoleDNSAdmin})
	provider := dns.NewMockProvider([]dns.Zone{{Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300}})
	srv := newTestServerWithConfig(st, provider, false, true)

	cr := createWorkflowRequestFromBody(t, srv, requesterToken, `{
		"title":"Delete corp.internal",
		"reason":"quorum block test",
		"zoneId":"z1",
		"items":[{"operation":"delete_zone","zoneId":"z1"}]
	}`, "quorum-create")
	submitWorkflowRequest(t, srv, requesterToken, cr.ID)
	approveWorkflowRequest(t, srv, approverToken, cr.ID)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/change-requests/"+cr.ID+"/execute", nil)
	req.Header.Set("Idempotency-Key", "test-workflow-execute-insufficient-quorum")
	authorize(req, approverToken)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("unexpected execute status: %d body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "APPROVAL_QUORUM_NOT_MET") {
		t.Fatalf("expected quorum error, got %s", rec.Body.String())
	}
}

func TestStaleDiffBlocksExecution(t *testing.T) {
	st := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, st, "stale-requester", []string{rbac.RoleDNSAdmin})
	approverToken := addAuthenticatedUser(t, st, "stale-approver", []string{rbac.RoleDNSAdmin})
	provider := dns.NewMockProvider([]dns.Zone{{Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300}})
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{
		EnableWorkflowDNSExecution: true,
		BlockStaleDiffExecution:    true,
	})

	cr := createWorkflowRequestFromBody(t, srv, requesterToken, `{
		"title":"Update repo",
		"reason":"stale diff test",
		"zoneId":"z1",
		"items":[{"operation":"upsert_record","zoneId":"z1","recordId":"z1-repo-A-10_20_4_11","record":{"name":"repo","type":"A","ttl":300,"value":"10.20.4.81","owner":"qa"}}]
	}`, "stale-create")
	submitWorkflowRequest(t, srv, requesterToken, cr.ID)
	approveWorkflowRequest(t, srv, approverToken, cr.ID)

	patch := models.RecordStatusActive
	_, err := st.UpdateRecord(context.Background(), "z1-repo-A-10_20_4_11", store.RecordUpdate{Status: &patch}, audit.Event{EventType: "test", Action: "test.stale", Result: "success"})
	if err != nil {
		t.Fatalf("UpdateRecord returned error: %v", err)
	}
	newValue := "10.20.4.82"
	_, err = st.UpdateRecord(context.Background(), "z1-repo-A-10_20_4_11", store.RecordUpdate{Value: &newValue}, audit.Event{EventType: "test", Action: "test.stale", Result: "success"})
	if err != nil {
		t.Fatalf("UpdateRecord returned error: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/change-requests/"+cr.ID+"/execute", nil)
	req.Header.Set("Idempotency-Key", "test-workflow-execute-stale")
	authorize(req, approverToken)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("unexpected execute status: %d body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "STALE_DIFF_DETECTED") {
		t.Fatalf("expected stale diff error, got %s", rec.Body.String())
	}
}

func TestMultiItemWorkflowRejectsDistinctRRsetsBeforeProviderDispatch(t *testing.T) {
	st := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, st, "multi-requester", []string{rbac.RoleDNSAdmin})
	provider := dns.NewMockProvider([]dns.Zone{{Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300}})
	srv := newTestServerWithConfig(st, provider, false, true)

	cr := createWorkflowRequestFromBody(t, srv, requesterToken, `{
		"title":"Create two records",
		"reason":"multi item test",
		"zoneId":"z1",
		"items":[
			{"operation":"upsert_record","zoneId":"z1","record":{"name":"slice7-a","type":"A","ttl":300,"value":"10.20.4.83","owner":"qa"}},
			{"operation":"upsert_record","zoneId":"z1","record":{"name":"slice7-b","type":"A","ttl":300,"value":"10.20.4.84","owner":"qa"}}
		]
	}`, "multi-create")
	req := httptest.NewRequest(http.MethodPost, "/api/v1/change-requests/"+cr.ID+"/submit", nil)
	req.Header.Set("Idempotency-Key", "test-workflow-submit-multi")
	authorize(req, requesterToken)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "DNS_MULTIRRSET_ATOMICITY_UNPROVEN") {
		t.Fatalf("expected multi-RRset gate, got status=%d body=%s", rec.Code, rec.Body.String())
	}
	records, err := st.SearchRecords(context.Background(), store.RecordSearchFilter{Query: "slice7-", ZoneID: "z1"})
	if err != nil {
		t.Fatalf("SearchRecords returned error: %v", err)
	}
	if len(records) != 0 {
		t.Fatalf("expected no new records after pre-dispatch rejection, got %#v", records)
	}
	if !hasAuditEvent(st.AuditEvents(), "change_request.submitted", "failure") {
		t.Fatalf("expected rejected submission audit, got %#v", st.AuditEvents())
	}
}

func TestWorkflowSubmitRejectsContradictoryZoneIdentity(t *testing.T) {
	st := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, st, "zone-identity-requester", []string{rbac.RoleDNSAdmin})
	provider := dns.NewMockProvider([]dns.Zone{{Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300}})
	srv := newTestServerWithConfig(st, provider, false, true)

	cr := createWorkflowRequestFromBody(t, srv, requesterToken, `{
		"title":"Create record with contradictory zone identity",
		"reason":"zone identity mismatch test",
		"zoneId":"z1",
		"items":[
			{"operation":"upsert_record","zoneId":"z1","zoneName":"other.internal","record":{"name":"zone-mismatch","type":"A","ttl":300,"value":"10.20.4.83","owner":"qa"}}
		]
	}`, "zone-identity-create")
	req := httptest.NewRequest(http.MethodPost, "/api/v1/change-requests/"+cr.ID+"/submit", nil)
	req.Header.Set("Idempotency-Key", "test-workflow-submit-zone-identity")
	authorize(req, requesterToken)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "ZONE_ID_NAME_MISMATCH") {
		t.Fatalf("expected zone identity validation failure, got status=%d body=%s", rec.Code, rec.Body.String())
	}
	records, err := st.SearchRecords(context.Background(), store.RecordSearchFilter{Query: "zone-mismatch", ZoneID: "z1"})
	if err != nil {
		t.Fatalf("SearchRecords returned error: %v", err)
	}
	if len(records) != 0 {
		t.Fatalf("expected no new records after zone identity rejection, got %#v", records)
	}
}

func TestScheduleAndUnscheduleChangeRequest(t *testing.T) {
	st := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, st, "schedule-requester", []string{rbac.RoleDNSAdmin})
	approverToken := addAuthenticatedUser(t, st, "schedule-approver", []string{rbac.RoleDNSAdmin})
	srv := newTestServerWithStore(st, false)

	cr := createWorkflowRecordRequest(t, srv, requesterToken, "z1", "slice7-schedule", "10.20.4.85")
	submitWorkflowRequest(t, srv, requesterToken, cr.ID)
	approveWorkflowRequest(t, srv, approverToken, cr.ID)

	scheduledFor := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/change-requests/"+cr.ID+"/schedule", bytes.NewBufferString(`{"scheduledFor":"`+scheduledFor+`"}`))
	req.Header.Set("Idempotency-Key", "test-workflow-schedule")
	authorize(req, approverToken)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("unexpected schedule status: %d body=%s", rec.Code, rec.Body.String())
	}

	unschedule := httptest.NewRequest(http.MethodPost, "/api/v1/change-requests/"+cr.ID+"/unschedule", nil)
	unschedule.Header.Set("Idempotency-Key", "test-workflow-unschedule")
	authorize(unschedule, approverToken)
	unscheduleRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(unscheduleRec, unschedule)
	if unscheduleRec.Code != http.StatusOK {
		t.Fatalf("unexpected unschedule status: %d body=%s", unscheduleRec.Code, unscheduleRec.Body.String())
	}
}

func TestSchedulerDisabledByDefault(t *testing.T) {
	srv, token := newAuthenticatedTestServer(t, false)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/change-requests/run-due", nil)
	req.Header.Set("Idempotency-Key", "test-workflow-run-due-disabled")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("unexpected run-due status: %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestRollbackRecordCreateRequiresConfigAndCanSucceed(t *testing.T) {
	st := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, st, "rollback-requester", []string{rbac.RoleDNSAdmin})
	approverToken := addAuthenticatedUser(t, st, "rollback-approver", []string{rbac.RoleDNSAdmin})
	provider := dns.NewMockProvider([]dns.Zone{{Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300}})
	disabledSrv := newTestServerWithConfig(st, provider, false, true)

	cr := createWorkflowRecordRequest(t, disabledSrv, requesterToken, "z1", "slice7-rollback-disabled", "10.20.4.86")
	submitWorkflowRequest(t, disabledSrv, requesterToken, cr.ID)
	approveWorkflowRequest(t, disabledSrv, approverToken, cr.ID)
	executeWorkflowRequest(t, disabledSrv, approverToken, cr.ID, "test-workflow-execute-rollback-disabled")

	rollbackReq := httptest.NewRequest(http.MethodPost, "/api/v1/change-requests/"+cr.ID+"/rollback", nil)
	rollbackReq.Header.Set("Idempotency-Key", "test-workflow-rollback-disabled")
	authorize(rollbackReq, approverToken)
	rollbackRec := httptest.NewRecorder()
	disabledSrv.Handler().ServeHTTP(rollbackRec, rollbackReq)
	if rollbackRec.Code != http.StatusConflict {
		t.Fatalf("unexpected disabled rollback status: %d body=%s", rollbackRec.Code, rollbackRec.Body.String())
	}

	enabledSrv := newTestServerWithSlice7Config(st, provider, ServerConfig{
		EnableWorkflowDNSExecution: true,
		EnableWorkflowRollback:     true,
	})
	rollbackReq = httptest.NewRequest(http.MethodPost, "/api/v1/change-requests/"+cr.ID+"/rollback", nil)
	rollbackReq.Header.Set("Idempotency-Key", "test-workflow-rollback-enabled")
	authorize(rollbackReq, approverToken)
	rollbackRec = httptest.NewRecorder()
	enabledSrv.Handler().ServeHTTP(rollbackRec, rollbackReq)
	if rollbackRec.Code != http.StatusOK {
		t.Fatalf("unexpected rollback status: %d body=%s", rollbackRec.Code, rollbackRec.Body.String())
	}
	records, err := st.SearchRecords(context.Background(), store.RecordSearchFilter{Query: "slice7-rollback-disabled", ZoneID: "z1"})
	if err != nil {
		t.Fatalf("SearchRecords returned error: %v", err)
	}
	if len(records) != 0 {
		t.Fatalf("expected rollback-created record to be absent from active search, got %#v", records)
	}
	persisted, err := st.GetChangeRequest(context.Background(), cr.ID)
	if err != nil {
		t.Fatalf("GetChangeRequest after rollback: %v", err)
	}
	if persisted.RollbackResult == nil || len(persisted.RollbackResult.ItemResults) != 1 {
		t.Fatalf("successful rollback lacks one durable item result: %#v", persisted.RollbackResult)
	}
	assertVerifiedRRSetReadback(t, persisted.RollbackResult.ItemResults[0].Readback, "corp.internal.", "slice7-rollback-disabled", models.RecordTypeA)
}

func TestRollbackIdempotencyKeyCannotStartDifferentRequest(t *testing.T) {
	st := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, st, "rollback-key-requester", []string{rbac.RoleDNSAdmin})
	approverToken := addAuthenticatedUser(t, st, "rollback-key-approver", []string{rbac.RoleDNSAdmin})
	provider := dns.NewMockProvider([]dns.Zone{{Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300}})
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{
		EnableWorkflowDNSExecution: true,
		EnableWorkflowRollback:     true,
	})

	firstName := "rollback-key-first"
	secondName := "rollback-key-second"
	first := createWorkflowRecordRequest(t, srv, requesterToken, "z1", firstName, "10.20.4.188")
	submitWorkflowRequest(t, srv, requesterToken, first.ID)
	approveWorkflowRequest(t, srv, approverToken, first.ID)
	executeWorkflowRequest(t, srv, approverToken, first.ID, "rollback-key-first-execute")
	second := createWorkflowRecordRequest(t, srv, requesterToken, "z1", secondName, "10.20.4.189")
	submitWorkflowRequest(t, srv, requesterToken, second.ID)
	approveWorkflowRequest(t, srv, approverToken, second.ID)
	executeWorkflowRequest(t, srv, approverToken, second.ID, "rollback-key-second-execute")

	const sharedRollbackKey = "rollback-key-shared-sentinel"
	rollback := func(id string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/change-requests/"+id+"/rollback", nil)
		req.Header.Set("Idempotency-Key", sharedRollbackKey)
		authorize(req, approverToken)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	firstRollback := rollback(first.ID)
	if firstRollback.Code != http.StatusOK {
		t.Fatalf("first rollback did not reserve key: status=%d body=%s", firstRollback.Code, firstRollback.Body.String())
	}
	auditsBeforeConflict := len(st.AuditEvents())
	secondRollback := rollback(second.ID)
	if secondRollback.Code != http.StatusConflict || responseErrorCode(t, secondRollback) != "CHANGE_REQUEST_ROLLBACK_IDEMPOTENCY_CONFLICT" {
		t.Fatalf("rollback key reuse status/code=%d/%s body=%s", secondRollback.Code, responseErrorCode(t, secondRollback), secondRollback.Body.String())
	}
	if strings.Contains(secondRollback.Body.String(), sharedRollbackKey) {
		t.Fatalf("rollback idempotency conflict reflected the supplied key: %s", secondRollback.Body.String())
	}

	persisted, err := st.GetChangeRequest(context.Background(), second.ID)
	if err != nil {
		t.Fatalf("GetChangeRequest after rollback key reuse: %v", err)
	}
	if persisted.Status != models.ChangeRequestStatusSucceeded || persisted.RollbackResult != nil || persisted.RolledBackAt != "" {
		t.Fatalf("reused rollback key mutated second request: %#v", persisted)
	}
	records, err := st.SearchRecords(context.Background(), store.RecordSearchFilter{Query: secondName, ZoneID: "z1"})
	if err != nil {
		t.Fatalf("SearchRecords after rollback key reuse: %v", err)
	}
	if len(records) != 1 || records[0].Status != models.RecordStatusActive {
		t.Fatalf("reused rollback key changed second DNS record: %#v", records)
	}

	events := st.AuditEvents()
	if len(events) != auditsBeforeConflict+1 {
		t.Fatalf("rollback idempotency conflict audit count: got %d want %d", len(events), auditsBeforeConflict+1)
	}
	conflict := events[len(events)-1]
	if conflict.Action != "change_request.rollback_failed" || conflict.ObjectID != second.ID ||
		conflict.Result != "denied" || conflict.ErrorCode != "CHANGE_REQUEST_ROLLBACK_IDEMPOTENCY_CONFLICT" ||
		conflict.IdempotencyKey != sharedRollbackKey {
		t.Fatalf("rollback idempotency conflict audit is not truthful: %#v", conflict)
	}
}

func TestRollbackProviderReadbackMismatchIsAmbiguous(t *testing.T) {
	st := store.NewSeedStore()
	requesterToken := addAuthenticatedUser(t, st, "rollback-readback-requester", []string{rbac.RoleDNSAdmin})
	approverToken := addAuthenticatedUser(t, st, "rollback-readback-approver", []string{rbac.RoleDNSAdmin})
	base := dns.NewMockProvider([]dns.Zone{{Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300, Serial: 46}})
	provider := &workflowReadbackProvider{Provider: base}
	srv := newTestServerWithSlice7Config(st, provider, ServerConfig{
		EnableWorkflowDNSExecution: true,
		EnableWorkflowRollback:     true,
	})

	cr := createWorkflowRecordRequest(t, srv, requesterToken, "z1", "rollback-readback-mismatch", "10.20.4.187")
	submitWorkflowRequest(t, srv, requesterToken, cr.ID)
	approveWorkflowRequest(t, srv, approverToken, cr.ID)
	executeWorkflowRequest(t, srv, approverToken, cr.ID, "rollback-readback-execute-0001")
	provider.calls = 0
	provider.readZone = func(ctx context.Context, zoneName string) (dns.Zone, error) {
		zone, err := base.ReadZone(ctx, zoneName)
		if err != nil {
			return dns.Zone{}, err
		}
		zone.Records = append(zone.Records, dns.RecordSet{
			Name: "rollback-readback-mismatch", Type: models.RecordTypeA, TTL: 300, Values: []string{"192.0.2.200"},
		})
		return zone, nil
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/change-requests/"+cr.ID+"/rollback", nil)
	req.Header.Set("Idempotency-Key", "rollback-readback-mismatch-0001")
	authorize(req, approverToken)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), `"code":"DNS_APPLY_OUTCOME_UNKNOWN"`) {
		t.Fatalf("expected ambiguous rollback, got status=%d body=%s", rec.Code, rec.Body.String())
	}
	if provider.calls != 1 {
		t.Fatalf("rollback provider read-back calls = %d, want exactly 1", provider.calls)
	}
	if strings.Contains(rec.Body.String(), "10.20.4.187") || strings.Contains(rec.Body.String(), "192.0.2.200") {
		t.Fatalf("ambiguous rollback response leaked expected or observed record content: %s", rec.Body.String())
	}
	persisted, err := st.GetChangeRequest(context.Background(), cr.ID)
	if err != nil {
		t.Fatalf("GetChangeRequest after ambiguous rollback: %v", err)
	}
	if persisted.Status == models.ChangeRequestStatusRolledBack || persisted.RolledBackAt != "" {
		t.Fatalf("ambiguous rollback was represented as completed: %#v", persisted)
	}
	if persisted.RollbackResult == nil || persisted.RollbackResult.Status != "failed" || len(persisted.RollbackResult.ItemResults) != 1 {
		t.Fatalf("ambiguous rollback lacks durable failed result: %#v", persisted.RollbackResult)
	}
	readback := persisted.RollbackResult.ItemResults[0].Readback
	if readback == nil || readback.Status != "mismatch" || readback.ExpectedHash == "" ||
		readback.ObservedHash == "" || readback.ExpectedHash == readback.ObservedHash || readback.ObservedAt == "" {
		t.Fatalf("ambiguous rollback lacks exact mismatch evidence: %#v", readback)
	}
	auditJSON, err := json.Marshal(st.AuditEvents())
	if err != nil {
		t.Fatalf("marshal rollback audit: %v", err)
	}
	if strings.Contains(string(auditJSON), "192.0.2.200") {
		t.Fatalf("ambiguous rollback audit leaked observed record content: %s", auditJSON)
	}
	zone, err := base.ReadZone(context.Background(), "corp.internal.")
	if err != nil {
		t.Fatalf("read actual provider state after ambiguous rollback: %v", err)
	}
	for _, recordSet := range zone.Records {
		if dns.RecordSetKey(recordSet.Name, recordSet.Type) == dns.RecordSetKey("rollback-readback-mismatch", models.RecordTypeA) {
			t.Fatalf("rollback provider mutation was not applied before ambiguous read-back: %#v", zone)
		}
	}
}

func TestNodeEnrollmentTokenAndAgentEnrollOneTimeUse(t *testing.T) {
	srv, adminToken, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/enrollment-tokens", bytes.NewBufferString(`{"allowedRoles":["resolver"],"allowedSite":"DC1"}`))
	req.Header.Set("Idempotency-Key", "test-node-enrollment-token")
	authorize(req, adminToken)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("unexpected token create status: %d body=%s", rec.Code, rec.Body.String())
	}
	var tokenEnvelope struct {
		Data nodeEnrollmentTokenResponse `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &tokenEnvelope); err != nil {
		t.Fatalf("decode token response: %v", err)
	}
	if tokenEnvelope.Data.Token == "" || tokenEnvelope.Data.EnrollmentToken.TokenPrefix == "" {
		t.Fatalf("unexpected token response: %#v", tokenEnvelope.Data)
	}
	if strings.Contains(fmtAny(tokenEnvelope.Data.EnrollmentToken), tokenEnvelope.Data.Token) {
		t.Fatalf("enrollment token metadata leaked raw token")
	}
	listed, err := st.ListNodeEnrollmentTokens(context.Background())
	if err != nil {
		t.Fatalf("ListNodeEnrollmentTokens returned error: %v", err)
	}
	if len(listed) != 1 || strings.Contains(fmtAny(listed[0]), tokenEnvelope.Data.Token) {
		t.Fatalf("stored enrollment token leaked raw token: %#v", listed)
	}

	bodyList := httptest.NewRequest(http.MethodGet, "/api/v1/nodes/enrollment-tokens", bytes.NewBufferString(`{"include":"tokens"}`))
	authorize(bodyList, adminToken)
	bodyListRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(bodyListRec, bodyList)
	if bodyListRec.Code != http.StatusBadRequest || responseErrorCode(t, bodyListRec) != "REQUEST_BODY_NOT_ALLOWED" {
		t.Fatalf("enrollment token list with body = %d code=%s body=%s, want body-not-allowed", bodyListRec.Code, responseErrorCode(t, bodyListRec), bodyListRec.Body.String())
	}
	if strings.Contains(bodyListRec.Body.String(), tokenEnvelope.Data.EnrollmentToken.TokenPrefix) {
		t.Fatalf("body-bearing enrollment token list exposed token metadata: %s", bodyListRec.Body.String())
	}

	queryList := httptest.NewRequest(http.MethodGet, "/api/v1/nodes/enrollment-tokens?token=query-list-secret", nil)
	authorize(queryList, adminToken)
	queryListRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(queryListRec, queryList)
	if queryListRec.Code != http.StatusBadRequest || responseErrorCode(t, queryListRec) != "INVALID_QUERY_PARAMETER" {
		t.Fatalf("enrollment token list with query = %d code=%s body=%s, want invalid query", queryListRec.Code, responseErrorCode(t, queryListRec), queryListRec.Body.String())
	}
	if strings.Contains(queryListRec.Body.String(), "query-list-secret") || strings.Contains(queryListRec.Body.String(), tokenEnvelope.Data.EnrollmentToken.TokenPrefix) {
		t.Fatalf("query-bearing enrollment token list exposed token material: %s", queryListRec.Body.String())
	}

	bodylessList := httptest.NewRequest(http.MethodGet, "/api/v1/nodes/enrollment-tokens", nil)
	authorize(bodylessList, adminToken)
	bodylessListRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(bodylessListRec, bodylessList)
	if bodylessListRec.Code != http.StatusOK || !strings.Contains(bodylessListRec.Body.String(), tokenEnvelope.Data.EnrollmentToken.TokenPrefix) {
		t.Fatalf("bodyless enrollment token list = %d body=%s, want token metadata", bodylessListRec.Code, bodylessListRec.Body.String())
	}

	enrollBody := fmt.Sprintf(`{"token":%q,"hostname":"slice8-agent","site":"DC1","roles":["resolver"],"agentVersion":"test"}`, tokenEnvelope.Data.Token)
	enroll := httptest.NewRequest(http.MethodPost, "/api/v1/agent/enroll", bytes.NewBufferString(enrollBody))
	enrollRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(enrollRec, enroll)
	if enrollRec.Code != http.StatusCreated {
		t.Fatalf("unexpected enroll status: %d body=%s", enrollRec.Code, enrollRec.Body.String())
	}
	var enrollEnvelope struct {
		Data agentEnrollResponse `json:"data"`
	}
	if err := json.Unmarshal(enrollRec.Body.Bytes(), &enrollEnvelope); err != nil {
		t.Fatalf("decode enroll response: %v", err)
	}
	if enrollEnvelope.Data.Node.ID == "" || enrollEnvelope.Data.NodeCredential == "" {
		t.Fatalf("unexpected enroll response: %#v", enrollEnvelope.Data)
	}

	reuse := httptest.NewRequest(http.MethodPost, "/api/v1/agent/enroll", bytes.NewBufferString(enrollBody))
	reuseRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(reuseRec, reuse)
	if reuseRec.Code != http.StatusConflict {
		t.Fatalf("expected reused token conflict, got %d body=%s", reuseRec.Code, reuseRec.Body.String())
	}
}

func TestNodeEnrollmentTokenRevokeRejectsUnexpectedBodyBeforeMutation(t *testing.T) {
	srv, adminToken, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/enrollment-tokens", bytes.NewBufferString(`{"allowedRoles":["resolver"],"allowedSite":"DC1"}`))
	req.Header.Set("Idempotency-Key", "test-node-enrollment-token-revoke-body-create")
	authorize(req, adminToken)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("unexpected token create status: %d body=%s", rec.Code, rec.Body.String())
	}
	var tokenEnvelope struct {
		Data nodeEnrollmentTokenResponse `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &tokenEnvelope); err != nil {
		t.Fatalf("decode token response: %v", err)
	}

	auditsBeforeRevokeBody := len(st.AuditEvents())
	bodyRevoke := httptest.NewRequest(http.MethodDelete, "/api/v1/nodes/enrollment-tokens/"+tokenEnvelope.Data.EnrollmentToken.ID, bytes.NewBufferString(`{"reason":"ignored"}`))
	bodyRevoke.Header.Set("Idempotency-Key", "test-node-enrollment-token-revoke-body")
	authorize(bodyRevoke, adminToken)
	bodyRevokeRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(bodyRevokeRec, bodyRevoke)
	if bodyRevokeRec.Code != http.StatusBadRequest || responseErrorCode(t, bodyRevokeRec) != "REQUEST_BODY_NOT_ALLOWED" {
		t.Fatalf("enrollment token revoke with body = %d code=%s body=%s, want body-not-allowed", bodyRevokeRec.Code, responseErrorCode(t, bodyRevokeRec), bodyRevokeRec.Body.String())
	}
	listedAfterBodyRevoke, err := st.ListNodeEnrollmentTokens(context.Background())
	if err != nil {
		t.Fatalf("ListNodeEnrollmentTokens after body revoke returned error: %v", err)
	}
	if len(listedAfterBodyRevoke) != 1 || listedAfterBodyRevoke[0].RevokedAt != "" {
		t.Fatalf("body-bearing revoke mutated enrollment token state: %#v", listedAfterBodyRevoke)
	}
	for _, event := range st.AuditEvents()[auditsBeforeRevokeBody:] {
		if event.Action == "node.enrollment_token.revoke" {
			t.Fatalf("body-bearing enrollment token revoke appended revoke audit: %#v", event)
		}
	}

	auditsBeforeRevokeQuery := len(st.AuditEvents())
	queryRevoke := httptest.NewRequest(http.MethodDelete, "/api/v1/nodes/enrollment-tokens/"+tokenEnvelope.Data.EnrollmentToken.ID+"?token=query-revoke-secret", bytes.NewBufferString(`{"reason":`))
	queryRevoke.Header.Set("Idempotency-Key", "test-node-enrollment-token-revoke-query")
	authorize(queryRevoke, adminToken)
	queryRevokeRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(queryRevokeRec, queryRevoke)
	if queryRevokeRec.Code != http.StatusBadRequest || responseErrorCode(t, queryRevokeRec) != "INVALID_QUERY_PARAMETER" {
		t.Fatalf("enrollment token revoke with query = %d code=%s body=%s, want invalid query", queryRevokeRec.Code, responseErrorCode(t, queryRevokeRec), queryRevokeRec.Body.String())
	}
	if strings.Contains(queryRevokeRec.Body.String(), "query-revoke-secret") || strings.Contains(queryRevokeRec.Body.String(), tokenEnvelope.Data.EnrollmentToken.TokenPrefix) {
		t.Fatalf("query-bearing enrollment token revoke exposed token material: %s", queryRevokeRec.Body.String())
	}
	listedAfterQueryRevoke, err := st.ListNodeEnrollmentTokens(context.Background())
	if err != nil {
		t.Fatalf("ListNodeEnrollmentTokens after query revoke returned error: %v", err)
	}
	if len(listedAfterQueryRevoke) != 1 || listedAfterQueryRevoke[0].RevokedAt != "" {
		t.Fatalf("query-bearing revoke mutated enrollment token state: %#v", listedAfterQueryRevoke)
	}
	for _, event := range st.AuditEvents()[auditsBeforeRevokeQuery:] {
		if event.Action == "node.enrollment_token.revoke" {
			t.Fatalf("query-bearing enrollment token revoke appended revoke audit: %#v", event)
		}
	}

	revoke := httptest.NewRequest(http.MethodDelete, "/api/v1/nodes/enrollment-tokens/"+tokenEnvelope.Data.EnrollmentToken.ID, nil)
	revoke.Header.Set("Idempotency-Key", "test-node-enrollment-token-revoke")
	authorize(revoke, adminToken)
	revokeRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(revokeRec, revoke)
	if revokeRec.Code != http.StatusOK {
		t.Fatalf("bodyless enrollment token revoke = %d body=%s, want success", revokeRec.Code, revokeRec.Body.String())
	}
}

func TestNodeEnrollmentRejectsDuplicateJSONBeforeIdentityMutation(t *testing.T) {
	srv, adminToken, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/enrollment-tokens", bytes.NewBufferString(`{"allowedRoles":["edge"],"allowedRoles":["resolver"],"allowedSite":"DC1"}`))
	req.Header.Set("Idempotency-Key", "test-node-enrollment-token-duplicate-json")
	authorize(req, adminToken)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_JSON" {
		t.Fatalf("duplicate enrollment token JSON status/code=%d/%s body=%s, want invalid JSON", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	listed, err := st.ListNodeEnrollmentTokens(context.Background())
	if err != nil {
		t.Fatalf("ListNodeEnrollmentTokens returned error: %v", err)
	}
	if len(listed) != 0 {
		t.Fatalf("duplicate enrollment token JSON created tokens: %#v", listed)
	}

	validCreate := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/enrollment-tokens", bytes.NewBufferString(`{"allowedRoles":["resolver"],"allowedSite":"DC1"}`))
	validCreate.Header.Set("Idempotency-Key", "test-node-enrollment-token-after-duplicate-json")
	authorize(validCreate, adminToken)
	validCreateRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(validCreateRec, validCreate)
	if validCreateRec.Code != http.StatusCreated {
		t.Fatalf("valid token create after duplicate JSON status=%d body=%s", validCreateRec.Code, validCreateRec.Body.String())
	}
}

func TestNodeEnrollmentTokenCreateRejectsUnsupportedQueryBeforeIdentityMutation(t *testing.T) {
	srv, adminToken, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	auditsBeforeCreate := len(st.AuditEvents())
	req := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/enrollment-tokens?allowedRoles=query-role-secret", bytes.NewBufferString(`{"allowedRoles":`))
	req.Header.Set("Idempotency-Key", "test-node-enrollment-token-query")
	authorize(req, adminToken)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_QUERY_PARAMETER" {
		t.Fatalf("query enrollment token create status/code=%d/%s body=%s, want invalid query", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "query-role-secret") {
		t.Fatalf("query enrollment token create response exposed query material: %s", rec.Body.String())
	}
	listed, err := st.ListNodeEnrollmentTokens(context.Background())
	if err != nil {
		t.Fatalf("ListNodeEnrollmentTokens returned error: %v", err)
	}
	if len(listed) != 0 {
		t.Fatalf("query enrollment token create persisted tokens: %#v", listed)
	}
	for _, event := range st.AuditEvents()[auditsBeforeCreate:] {
		if event.Action == "node.enrollment_token.create" {
			t.Fatalf("query enrollment token create appended create audit: %#v", event)
		}
	}

	validCreate := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/enrollment-tokens", bytes.NewBufferString(`{"allowedRoles":["resolver"],"allowedSite":"DC1"}`))
	validCreate.Header.Set("Idempotency-Key", "test-node-enrollment-token-after-query")
	authorize(validCreate, adminToken)
	validCreateRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(validCreateRec, validCreate)
	if validCreateRec.Code != http.StatusCreated {
		t.Fatalf("valid token create after query rejection status=%d body=%s", validCreateRec.Code, validCreateRec.Body.String())
	}
}

func TestAgentEnrollRejectsDuplicateJSONBeforeTokenUse(t *testing.T) {
	srv, adminToken, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/enrollment-tokens", bytes.NewBufferString(`{"allowedRoles":["resolver"],"allowedSite":"DC1"}`))
	req.Header.Set("Idempotency-Key", "test-agent-enroll-duplicate-json-token")
	authorize(req, adminToken)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("unexpected token create status: %d body=%s", rec.Code, rec.Body.String())
	}
	var tokenEnvelope struct {
		Data nodeEnrollmentTokenResponse `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &tokenEnvelope); err != nil {
		t.Fatalf("decode token response: %v", err)
	}

	body := fmt.Sprintf(`{"token":"ambiguous-token","token":%q,"hostname":"duplicate-enroll","site":"DC1","roles":["resolver"],"agentVersion":"test"}`, tokenEnvelope.Data.Token)
	enroll := httptest.NewRequest(http.MethodPost, "/api/v1/agent/enroll", bytes.NewBufferString(body))
	enrollRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(enrollRec, enroll)
	if enrollRec.Code != http.StatusBadRequest || responseErrorCode(t, enrollRec) != "INVALID_JSON" {
		t.Fatalf("duplicate enroll JSON status/code=%d/%s body=%s, want invalid JSON", enrollRec.Code, responseErrorCode(t, enrollRec), enrollRec.Body.String())
	}
	nodes, err := st.ListNodes(context.Background())
	if err != nil {
		t.Fatalf("ListNodes returned error: %v", err)
	}
	for _, node := range nodes {
		if node.Hostname == "duplicate-enroll" {
			t.Fatalf("duplicate enroll JSON created node: %#v", node)
		}
	}

	validBody := fmt.Sprintf(`{"token":%q,"hostname":"valid-after-duplicate-enroll","site":"DC1","roles":["resolver"],"agentVersion":"test"}`, tokenEnvelope.Data.Token)
	valid := httptest.NewRequest(http.MethodPost, "/api/v1/agent/enroll", bytes.NewBufferString(validBody))
	validRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(validRec, valid)
	if validRec.Code != http.StatusCreated {
		t.Fatalf("valid enroll after duplicate JSON status=%d body=%s", validRec.Code, validRec.Body.String())
	}
}

func TestAgentEnrollRejectsUnsupportedQueryBeforeTokenUse(t *testing.T) {
	srv, adminToken, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/enrollment-tokens", bytes.NewBufferString(`{"allowedRoles":["resolver"],"allowedSite":"DC1"}`))
	req.Header.Set("Idempotency-Key", "test-agent-enroll-query-token")
	authorize(req, adminToken)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("unexpected token create status: %d body=%s", rec.Code, rec.Body.String())
	}
	var tokenEnvelope struct {
		Data nodeEnrollmentTokenResponse `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &tokenEnvelope); err != nil {
		t.Fatalf("decode token response: %v", err)
	}

	auditsBeforeEnroll := len(st.AuditEvents())
	enroll := httptest.NewRequest(http.MethodPost, "/api/v1/agent/enroll?token=query-enroll-secret", bytes.NewBufferString(`{"token":`))
	enrollRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(enrollRec, enroll)
	if enrollRec.Code != http.StatusBadRequest || responseErrorCode(t, enrollRec) != "INVALID_QUERY_PARAMETER" {
		t.Fatalf("query enroll status/code=%d/%s body=%s, want invalid query", enrollRec.Code, responseErrorCode(t, enrollRec), enrollRec.Body.String())
	}
	if strings.Contains(enrollRec.Body.String(), "query-enroll-secret") || strings.Contains(enrollRec.Body.String(), tokenEnvelope.Data.Token) {
		t.Fatalf("query enroll response exposed enrollment token material: %s", enrollRec.Body.String())
	}
	nodes, err := st.ListNodes(context.Background())
	if err != nil {
		t.Fatalf("ListNodes returned error: %v", err)
	}
	for _, node := range nodes {
		if node.Hostname == "query-enroll" {
			t.Fatalf("query-bearing enroll created node: %#v", node)
		}
	}
	for _, event := range st.AuditEvents()[auditsBeforeEnroll:] {
		if event.Action == "node.enrolled" {
			t.Fatalf("query-bearing enroll appended enrollment audit: %#v", event)
		}
	}

	validBody := fmt.Sprintf(`{"token":%q,"hostname":"valid-after-query-enroll","site":"DC1","roles":["resolver"],"agentVersion":"test"}`, tokenEnvelope.Data.Token)
	valid := httptest.NewRequest(http.MethodPost, "/api/v1/agent/enroll", bytes.NewBufferString(validBody))
	validRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(validRec, valid)
	if validRec.Code != http.StatusCreated {
		t.Fatalf("valid enroll after query rejection status=%d body=%s", validRec.Code, validRec.Body.String())
	}
}

func TestUpdateNodeRejectsDuplicateJSONBeforeMetadataMutation(t *testing.T) {
	srv, adminToken, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	node, _ := enrollTestNode(t, srv, adminToken, "node-update-duplicate-json")
	before, err := st.GetNode(context.Background(), node.ID)
	if err != nil {
		t.Fatalf("read node before duplicate update: %v", err)
	}
	auditsBeforeQuery := len(st.AuditEvents())

	queryUpdate := httptest.NewRequest(http.MethodPatch, "/api/v1/nodes/"+node.ID+"?hostname=query-node-secret", bytes.NewBufferString(`{"hostname":`))
	queryUpdate.Header.Set("Idempotency-Key", "node-update-query")
	authorize(queryUpdate, adminToken)
	queryRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(queryRec, queryUpdate)
	if queryRec.Code != http.StatusBadRequest || responseErrorCode(t, queryRec) != "INVALID_QUERY_PARAMETER" {
		t.Fatalf("query node update status/code=%d/%s body=%s, want invalid query", queryRec.Code, responseErrorCode(t, queryRec), queryRec.Body.String())
	}
	if strings.Contains(queryRec.Body.String(), "query-node-secret") || strings.Contains(queryRec.Body.String(), node.ID) {
		t.Fatalf("query node update response exposed node material: %s", queryRec.Body.String())
	}
	afterQuery, err := st.GetNode(context.Background(), node.ID)
	if err != nil {
		t.Fatalf("read node after query update: %v", err)
	}
	if afterQuery.Hostname != before.Hostname || afterQuery.UpdatedAt != before.UpdatedAt {
		t.Fatalf("query node update mutated node from hostname=%q updatedAt=%q to hostname=%q updatedAt=%q", before.Hostname, before.UpdatedAt, afterQuery.Hostname, afterQuery.UpdatedAt)
	}
	for _, event := range st.AuditEvents()[auditsBeforeQuery:] {
		if event.Action == "node.update" {
			t.Fatalf("query node update appended update audit: %#v", event)
		}
	}

	update := httptest.NewRequest(http.MethodPatch, "/api/v1/nodes/"+node.ID, bytes.NewBufferString(`{"hostname":"ambiguous-first","hostname":"ambiguous-last"}`))
	update.Header.Set("Idempotency-Key", "node-update-duplicate-json")
	authorize(update, adminToken)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, update)
	if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_JSON" {
		t.Fatalf("duplicate node update JSON status/code=%d/%s body=%s, want invalid JSON", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "ambiguous-first") || strings.Contains(rec.Body.String(), "ambiguous-last") {
		t.Fatalf("duplicate node update response reflected submitted hostname material: %s", rec.Body.String())
	}
	after, err := st.GetNode(context.Background(), node.ID)
	if err != nil {
		t.Fatalf("read node after duplicate update: %v", err)
	}
	if after.Hostname != before.Hostname || after.UpdatedAt != before.UpdatedAt {
		t.Fatalf("duplicate node update mutated node from hostname=%q updatedAt=%q to hostname=%q updatedAt=%q", before.Hostname, before.UpdatedAt, after.Hostname, after.UpdatedAt)
	}

	valid := httptest.NewRequest(http.MethodPatch, "/api/v1/nodes/"+node.ID, bytes.NewBufferString(`{"hostname":"node-update-valid"}`))
	valid.Header.Set("Idempotency-Key", "node-update-valid-after-duplicate-json")
	authorize(valid, adminToken)
	validRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(validRec, valid)
	if validRec.Code != http.StatusOK {
		t.Fatalf("valid node update after duplicate JSON status=%d body=%s", validRec.Code, validRec.Body.String())
	}
	updated, err := st.GetNode(context.Background(), node.ID)
	if err != nil {
		t.Fatalf("read node after valid update: %v", err)
	}
	if updated.Hostname != "node-update-valid" {
		t.Fatalf("valid node update did not persist hostname: %#v", updated)
	}
}

func TestUpdateNodeRejectsMalformedHostnameBeforeMetadataMutation(t *testing.T) {
	for _, test := range []struct {
		name     string
		hostname string
	}{
		{name: "padded", hostname: " node-update-padded"},
		{name: "uppercase", hostname: "Node-Update-Uppercase"},
		{name: "wildcard", hostname: "*.node-update"},
		{name: "empty label", hostname: "node..update"},
		{name: "label too long", hostname: strings.Repeat("a", 64)},
		{name: "control", hostname: "node-update\tcontrol"},
	} {
		t.Run(test.name, func(t *testing.T) {
			srv, adminToken, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
			nameSlug := strings.ToLower(strings.ReplaceAll(test.name, " ", "-"))
			node, _ := enrollTestNode(t, srv, adminToken, "node-update-"+nameSlug)
			before, err := st.GetNode(context.Background(), node.ID)
			if err != nil {
				t.Fatalf("read node before malformed update: %v", err)
			}
			auditsBefore := len(st.AuditEvents())

			body, err := json.Marshal(map[string]string{"hostname": test.hostname})
			if err != nil {
				t.Fatalf("marshal malformed update: %v", err)
			}
			update := httptest.NewRequest(http.MethodPatch, "/api/v1/nodes/"+node.ID, bytes.NewReader(body))
			update.Header.Set("Idempotency-Key", "node-update-malformed-hostname-"+strings.ReplaceAll(test.name, " ", "-"))
			authorize(update, adminToken)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, update)
			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "NODE_HOSTNAME_INVALID" || !strings.Contains(rec.Body.String(), `"field":"hostname"`) {
				t.Fatalf("malformed hostname update status/code=%d/%s body=%s, want NODE_HOSTNAME_INVALID", rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), test.hostname) || strings.Contains(rec.Body.String(), node.ID) {
				t.Fatalf("malformed hostname update response exposed node material: %s", rec.Body.String())
			}
			after, err := st.GetNode(context.Background(), node.ID)
			if err != nil {
				t.Fatalf("read node after malformed update: %v", err)
			}
			if after.Hostname != before.Hostname || after.UpdatedAt != before.UpdatedAt {
				t.Fatalf("malformed hostname update mutated node from hostname=%q updatedAt=%q to hostname=%q updatedAt=%q", before.Hostname, before.UpdatedAt, after.Hostname, after.UpdatedAt)
			}
			for _, event := range st.AuditEvents()[auditsBefore:] {
				if event.Action == "node.update" {
					t.Fatalf("malformed hostname update appended update audit: %#v", event)
				}
			}

			valid := httptest.NewRequest(http.MethodPatch, "/api/v1/nodes/"+node.ID, bytes.NewBufferString(`{"hostname":"node-update-valid-after-malformed"}`))
			valid.Header.Set("Idempotency-Key", "node-update-valid-after-malformed-"+strings.ReplaceAll(test.name, " ", "-"))
			authorize(valid, adminToken)
			validRec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(validRec, valid)
			if validRec.Code != http.StatusOK {
				t.Fatalf("valid hostname update after malformed rejection status=%d body=%s", validRec.Code, validRec.Body.String())
			}
		})
	}
}

func TestUpdateNodeRejectsMalformedSiteAndManagementIPBeforeMetadataMutation(t *testing.T) {
	for _, test := range []struct {
		name       string
		body       map[string]string
		errorCode  string
		field      string
		validPatch string
		assert     func(t *testing.T, node models.Node)
	}{
		{
			name:       "padded site",
			body:       map[string]string{"site": "DC1 "},
			errorCode:  "NODE_SITE_INVALID",
			field:      "site",
			validPatch: `{"site":"DC2"}`,
			assert: func(t *testing.T, node models.Node) {
				t.Helper()
				if node.Site != "DC2" {
					t.Fatalf("valid site update did not persist: %#v", node)
				}
			},
		},
		{
			name:       "control site",
			body:       map[string]string{"site": "DC1\t"},
			errorCode:  "NODE_SITE_INVALID",
			field:      "site",
			validPatch: `{"site":"DC2"}`,
			assert: func(t *testing.T, node models.Node) {
				t.Helper()
				if node.Site != "DC2" {
					t.Fatalf("valid site update did not persist: %#v", node)
				}
			},
		},
		{
			name:       "padded management IP",
			body:       map[string]string{"managementIp": "192.0.2.10 "},
			errorCode:  "NODE_MANAGEMENT_IP_INVALID",
			field:      "managementIp",
			validPatch: `{"managementIp":"192.0.2.44"}`,
			assert: func(t *testing.T, node models.Node) {
				t.Helper()
				if node.ManagementIP != "192.0.2.44" {
					t.Fatalf("valid management IP update did not persist: %#v", node)
				}
			},
		},
		{
			name:       "unspecified management IP",
			body:       map[string]string{"managementIp": "0.0.0.0"},
			errorCode:  "NODE_MANAGEMENT_IP_INVALID",
			field:      "managementIp",
			validPatch: `{"managementIp":"192.0.2.44"}`,
			assert: func(t *testing.T, node models.Node) {
				t.Helper()
				if node.ManagementIP != "192.0.2.44" {
					t.Fatalf("valid management IP update did not persist: %#v", node)
				}
			},
		},
		{
			name:       "multicast management IP",
			body:       map[string]string{"managementIp": "224.0.0.1"},
			errorCode:  "NODE_MANAGEMENT_IP_INVALID",
			field:      "managementIp",
			validPatch: `{"managementIp":"192.0.2.44"}`,
			assert: func(t *testing.T, node models.Node) {
				t.Helper()
				if node.ManagementIP != "192.0.2.44" {
					t.Fatalf("valid management IP update did not persist: %#v", node)
				}
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			srv, adminToken, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
			nameSlug := strings.ToLower(strings.ReplaceAll(test.name, " ", "-"))
			node, _ := enrollTestNode(t, srv, adminToken, "node-update-"+nameSlug)
			before, err := st.GetNode(context.Background(), node.ID)
			if err != nil {
				t.Fatalf("read node before malformed update: %v", err)
			}
			auditsBefore := len(st.AuditEvents())

			body, err := json.Marshal(test.body)
			if err != nil {
				t.Fatalf("marshal malformed update: %v", err)
			}
			update := httptest.NewRequest(http.MethodPatch, "/api/v1/nodes/"+node.ID, bytes.NewReader(body))
			update.Header.Set("Idempotency-Key", "node-update-malformed-"+nameSlug)
			authorize(update, adminToken)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, update)
			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != test.errorCode || !strings.Contains(rec.Body.String(), `"field":"`+test.field+`"`) {
				t.Fatalf("malformed node metadata update status/code=%d/%s body=%s, want %s", rec.Code, responseErrorCode(t, rec), rec.Body.String(), test.errorCode)
			}
			for _, submitted := range test.body {
				if strings.Contains(rec.Body.String(), submitted) {
					t.Fatalf("malformed node metadata update response exposed submitted value: %s", rec.Body.String())
				}
			}
			if strings.Contains(rec.Body.String(), node.ID) {
				t.Fatalf("malformed node metadata update response exposed node material: %s", rec.Body.String())
			}
			after, err := st.GetNode(context.Background(), node.ID)
			if err != nil {
				t.Fatalf("read node after malformed update: %v", err)
			}
			if after.Site != before.Site || after.ManagementIP != before.ManagementIP || after.UpdatedAt != before.UpdatedAt {
				t.Fatalf("malformed metadata update mutated node from site=%q ip=%q updatedAt=%q to site=%q ip=%q updatedAt=%q",
					before.Site, before.ManagementIP, before.UpdatedAt, after.Site, after.ManagementIP, after.UpdatedAt)
			}
			for _, event := range st.AuditEvents()[auditsBefore:] {
				if event.Action == "node.update" {
					t.Fatalf("malformed metadata update appended update audit: %#v", event)
				}
			}

			valid := httptest.NewRequest(http.MethodPatch, "/api/v1/nodes/"+node.ID, bytes.NewBufferString(test.validPatch))
			valid.Header.Set("Idempotency-Key", "node-update-valid-after-malformed-"+nameSlug)
			authorize(valid, adminToken)
			validRec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(validRec, valid)
			if validRec.Code != http.StatusOK {
				t.Fatalf("valid node metadata update after malformed rejection status=%d body=%s", validRec.Code, validRec.Body.String())
			}
			updated, err := st.GetNode(context.Background(), node.ID)
			if err != nil {
				t.Fatalf("read node after valid metadata update: %v", err)
			}
			test.assert(t, updated)
		})
	}
}

func TestUpdateNodeRejectsMalformedRolesAndStatusBeforeMetadataMutation(t *testing.T) {
	for _, test := range []struct {
		name       string
		body       string
		errorCode  string
		field      string
		validPatch string
		assert     func(t *testing.T, node models.Node)
	}{
		{
			name:       "unknown role",
			body:       `{"roles":["operator"]}`,
			errorCode:  "NODE_ROLES_INVALID",
			field:      "roles",
			validPatch: `{"roles":["manager","resolver"]}`,
			assert: func(t *testing.T, node models.Node) {
				t.Helper()
				want := []models.NodeRole{models.NodeRoleManager, models.NodeRoleResolver}
				if !reflect.DeepEqual(node.Roles, want) {
					t.Fatalf("valid role update did not persist: got %#v want %#v", node.Roles, want)
				}
			},
		},
		{
			name:       "padded role",
			body:       `{"roles":["resolver "]}`,
			errorCode:  "NODE_ROLES_INVALID",
			field:      "roles",
			validPatch: `{"roles":["manager","resolver"]}`,
			assert: func(t *testing.T, node models.Node) {
				t.Helper()
				want := []models.NodeRole{models.NodeRoleManager, models.NodeRoleResolver}
				if !reflect.DeepEqual(node.Roles, want) {
					t.Fatalf("valid role update did not persist: got %#v want %#v", node.Roles, want)
				}
			},
		},
		{
			name:       "duplicate role",
			body:       `{"roles":["resolver","resolver"]}`,
			errorCode:  "NODE_ROLES_INVALID",
			field:      "roles",
			validPatch: `{"roles":["manager","resolver"]}`,
			assert: func(t *testing.T, node models.Node) {
				t.Helper()
				want := []models.NodeRole{models.NodeRoleManager, models.NodeRoleResolver}
				if !reflect.DeepEqual(node.Roles, want) {
					t.Fatalf("valid role update did not persist: got %#v want %#v", node.Roles, want)
				}
			},
		},
		{
			name:       "too many roles",
			body:       `{"roles":["manager","auth-primary","auth-secondary","resolver","edge","manager","auth-primary","auth-secondary","resolver","edge","manager","auth-primary","auth-secondary","resolver","edge","manager","auth-primary","auth-secondary","resolver","edge","manager","auth-primary","auth-secondary","resolver","edge","manager","auth-primary","auth-secondary","resolver","edge","manager","auth-primary","auth-secondary"]}`,
			errorCode:  "NODE_ROLES_INVALID",
			field:      "roles",
			validPatch: `{"roles":["manager","resolver"]}`,
			assert: func(t *testing.T, node models.Node) {
				t.Helper()
				want := []models.NodeRole{models.NodeRoleManager, models.NodeRoleResolver}
				if !reflect.DeepEqual(node.Roles, want) {
					t.Fatalf("valid role update did not persist: got %#v want %#v", node.Roles, want)
				}
			},
		},
		{
			name:       "unknown status",
			body:       `{"status":"maintenance"}`,
			errorCode:  "NODE_STATUS_INVALID",
			field:      "status",
			validPatch: `{"status":"disabled"}`,
			assert: func(t *testing.T, node models.Node) {
				t.Helper()
				if node.Status != models.NodeStatusDisabled {
					t.Fatalf("valid status update did not persist: %#v", node)
				}
			},
		},
		{
			name:       "padded status",
			body:       `{"status":"healthy "}`,
			errorCode:  "NODE_STATUS_INVALID",
			field:      "status",
			validPatch: `{"status":"disabled"}`,
			assert: func(t *testing.T, node models.Node) {
				t.Helper()
				if node.Status != models.NodeStatusDisabled {
					t.Fatalf("valid status update did not persist: %#v", node)
				}
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			srv, adminToken, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
			nameSlug := strings.ToLower(strings.ReplaceAll(test.name, " ", "-"))
			node, _ := enrollTestNode(t, srv, adminToken, "node-update-"+nameSlug)
			before, err := st.GetNode(context.Background(), node.ID)
			if err != nil {
				t.Fatalf("read node before malformed update: %v", err)
			}
			auditsBefore := len(st.AuditEvents())

			update := httptest.NewRequest(http.MethodPatch, "/api/v1/nodes/"+node.ID, bytes.NewBufferString(test.body))
			update.Header.Set("Idempotency-Key", "node-update-malformed-"+nameSlug)
			authorize(update, adminToken)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, update)
			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != test.errorCode || !strings.Contains(rec.Body.String(), `"field":"`+test.field+`"`) {
				t.Fatalf("malformed node roles/status update status/code=%d/%s body=%s, want %s", rec.Code, responseErrorCode(t, rec), rec.Body.String(), test.errorCode)
			}
			if strings.Contains(rec.Body.String(), node.ID) {
				t.Fatalf("malformed node roles/status update response exposed node material: %s", rec.Body.String())
			}
			after, err := st.GetNode(context.Background(), node.ID)
			if err != nil {
				t.Fatalf("read node after malformed update: %v", err)
			}
			if !reflect.DeepEqual(after.Roles, before.Roles) || after.Status != before.Status || after.UpdatedAt != before.UpdatedAt {
				t.Fatalf("malformed roles/status update mutated node from roles=%#v status=%q updatedAt=%q to roles=%#v status=%q updatedAt=%q",
					before.Roles, before.Status, before.UpdatedAt, after.Roles, after.Status, after.UpdatedAt)
			}
			for _, event := range st.AuditEvents()[auditsBefore:] {
				if event.Action == "node.update" {
					t.Fatalf("malformed roles/status update appended update audit: %#v", event)
				}
			}

			valid := httptest.NewRequest(http.MethodPatch, "/api/v1/nodes/"+node.ID, bytes.NewBufferString(test.validPatch))
			valid.Header.Set("Idempotency-Key", "node-update-valid-after-malformed-"+nameSlug)
			authorize(valid, adminToken)
			validRec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(validRec, valid)
			if validRec.Code != http.StatusOK {
				t.Fatalf("valid node roles/status update after malformed rejection status=%d body=%s", validRec.Code, validRec.Body.String())
			}
			updated, err := st.GetNode(context.Background(), node.ID)
			if err != nil {
				t.Fatalf("read node after valid roles/status update: %v", err)
			}
			test.assert(t, updated)
		})
	}
}

func TestAgentEnrollRejectsMalformedEnrollmentTokenBeforeUse(t *testing.T) {
	for _, test := range []struct {
		name   string
		format string
	}{
		{name: "padded", format: "%s "},
		{name: "control", format: "%s\t"},
		{name: "replacement", format: "%s\ufffd"},
	} {
		t.Run(test.name, func(t *testing.T) {
			srv, adminToken, _ := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
			req := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/enrollment-tokens", bytes.NewBufferString(`{"allowedRoles":["resolver"],"allowedSite":"DC1"}`))
			req.Header.Set("Idempotency-Key", "test-node-enrollment-token-malformed-"+test.name)
			authorize(req, adminToken)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusCreated {
				t.Fatalf("unexpected token create status: %d body=%s", rec.Code, rec.Body.String())
			}
			var tokenEnvelope struct {
				Data nodeEnrollmentTokenResponse `json:"data"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &tokenEnvelope); err != nil {
				t.Fatalf("decode token response: %v", err)
			}

			malformedBody := fmt.Sprintf(`{"token":%q,"hostname":"enroll-malformed-%s","site":"DC1","roles":["resolver"],"agentVersion":"test"}`, fmt.Sprintf(test.format, tokenEnvelope.Data.Token), test.name)
			malformed := httptest.NewRequest(http.MethodPost, "/api/v1/agent/enroll", bytes.NewBufferString(malformedBody))
			malformedRec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(malformedRec, malformed)
			if malformedRec.Code != http.StatusBadRequest || responseErrorCode(t, malformedRec) != "ENROLLMENT_TOKEN_INVALID" {
				t.Fatalf("malformed enrollment token status/code=%d/%s body=%s", malformedRec.Code, responseErrorCode(t, malformedRec), malformedRec.Body.String())
			}

			validBody := fmt.Sprintf(`{"token":%q,"hostname":"enroll-valid-%s","site":"DC1","roles":["resolver"],"agentVersion":"test"}`, tokenEnvelope.Data.Token, test.name)
			valid := httptest.NewRequest(http.MethodPost, "/api/v1/agent/enroll", bytes.NewBufferString(validBody))
			validRec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(validRec, valid)
			if validRec.Code != http.StatusCreated {
				t.Fatalf("exact enrollment token was consumed or rejected: %d body=%s", validRec.Code, validRec.Body.String())
			}
		})
	}
}

func TestAgentEnrollRejectsMalformedRequestMetadataBeforeTokenUse(t *testing.T) {
	validCSR := testNodeCSR(t, "enroll-valid-csr", []string{"enroll-valid-csr"})
	for _, test := range []struct {
		name   string
		mutate func(map[string]any)
		code   string
		field  string
	}{
		{
			name: "padded hostname",
			mutate: func(payload map[string]any) {
				payload["hostname"] = " enroll-invalid-padded"
			},
			code:  "NODE_HOSTNAME_INVALID",
			field: "hostname",
		},
		{
			name: "uppercase hostname",
			mutate: func(payload map[string]any) {
				payload["hostname"] = "Enroll-Invalid-Uppercase"
			},
			code:  "NODE_HOSTNAME_INVALID",
			field: "hostname",
		},
		{
			name: "wildcard hostname",
			mutate: func(payload map[string]any) {
				payload["hostname"] = "*.enroll-invalid"
			},
			code:  "NODE_HOSTNAME_INVALID",
			field: "hostname",
		},
		{
			name: "padded site",
			mutate: func(payload map[string]any) {
				payload["site"] = "DC1 "
			},
			code:  "NODE_SITE_INVALID",
			field: "site",
		},
		{
			name: "unsupported role",
			mutate: func(payload map[string]any) {
				payload["roles"] = []string{"manager"}
			},
			code:  "NODE_ROLES_INVALID",
			field: "roles",
		},
		{
			name: "duplicate role",
			mutate: func(payload map[string]any) {
				payload["roles"] = []string{"resolver", "resolver"}
			},
			code:  "NODE_ROLES_INVALID",
			field: "roles",
		},
		{
			name: "padded management IP",
			mutate: func(payload map[string]any) {
				payload["managementIp"] = "192.0.2.10 "
			},
			code:  "NODE_MANAGEMENT_IP_INVALID",
			field: "managementIp",
		},
		{
			name: "unsafe management IP",
			mutate: func(payload map[string]any) {
				payload["managementIp"] = "0.0.0.0"
			},
			code:  "NODE_MANAGEMENT_IP_INVALID",
			field: "managementIp",
		},
		{
			name: "padded agent version",
			mutate: func(payload map[string]any) {
				payload["agentVersion"] = "test "
			},
			code:  "NODE_AGENT_VERSION_INVALID",
			field: "agentVersion",
		},
		{
			name: "malformed csr",
			mutate: func(payload map[string]any) {
				payload["csrPem"] = "not a csr"
			},
			code:  "NODE_CSR_INVALID",
			field: "csrPem",
		},
		{
			name: "trailing csr block",
			mutate: func(payload map[string]any) {
				payload["csrPem"] = validCSR + validCSR
			},
			code:  "NODE_CSR_INVALID",
			field: "csrPem",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			srv, adminToken, _ := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
			req := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/enrollment-tokens", bytes.NewBufferString(`{"allowedRoles":["resolver"],"allowedSite":"DC1"}`))
			req.Header.Set("Idempotency-Key", "test-agent-enroll-metadata-"+strings.ReplaceAll(test.name, " ", "-"))
			authorize(req, adminToken)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusCreated {
				t.Fatalf("unexpected token create status: %d body=%s", rec.Code, rec.Body.String())
			}
			var tokenEnvelope struct {
				Data nodeEnrollmentTokenResponse `json:"data"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &tokenEnvelope); err != nil {
				t.Fatalf("decode token response: %v", err)
			}

			suffix := strings.ToLower(strings.ReplaceAll(test.name, " ", "-"))
			malformedPayload := map[string]any{
				"token":        tokenEnvelope.Data.Token,
				"hostname":     "enroll-invalid-" + suffix,
				"site":         "DC1",
				"roles":        []string{"resolver"},
				"managementIp": "192.0.2.10",
				"agentVersion": "test",
			}
			test.mutate(malformedPayload)
			malformed := serveJSONRequest(t, srv, http.MethodPost, "/api/v1/agent/enroll", malformedPayload, "")
			if malformed.Code != http.StatusBadRequest || responseErrorCode(t, malformed) != test.code || !strings.Contains(malformed.Body.String(), `"field":"`+test.field+`"`) {
				t.Fatalf("malformed enrollment metadata status/code=%d/%s body=%s, want %s field %s", malformed.Code, responseErrorCode(t, malformed), malformed.Body.String(), test.code, test.field)
			}
			if strings.Contains(malformed.Body.String(), tokenEnvelope.Data.Token) || strings.Contains(malformed.Body.String(), tokenEnvelope.Data.EnrollmentToken.TokenPrefix) {
				t.Fatalf("malformed enrollment response exposed enrollment token material: %s", malformed.Body.String())
			}

			validPayload := map[string]any{
				"token":        tokenEnvelope.Data.Token,
				"hostname":     "enroll-valid-" + suffix,
				"site":         "DC1",
				"roles":        []string{"resolver"},
				"managementIp": "192.0.2.10",
				"agentVersion": "test",
			}
			valid := serveJSONRequest(t, srv, http.MethodPost, "/api/v1/agent/enroll", validPayload, "")
			if valid.Code != http.StatusCreated {
				t.Fatalf("valid enrollment after malformed metadata status=%d body=%s, want created", valid.Code, valid.Body.String())
			}
		})
	}
}

func TestNodeEnrollmentTokenRejectsNonCanonicalExpiry(t *testing.T) {
	for _, test := range []struct {
		name      string
		expiresAt string
	}{
		{name: "offset expiry", expiresAt: "2099-01-02T17:35:00+05:30"},
		{name: "padded utc expiry", expiresAt: "2099-01-02T12:05:00.000Z"},
		{name: "whitespace", expiresAt: " 2099-01-02T12:05:00Z"},
	} {
		t.Run(test.name, func(t *testing.T) {
			srv, adminToken, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
			body := fmt.Sprintf(`{"allowedRoles":["resolver"],"allowedSite":"DC1","expiresAt":%q}`, test.expiresAt)
			req := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/enrollment-tokens", bytes.NewBufferString(body))
			req.Header.Set("Idempotency-Key", "test-node-enrollment-token-expiry-"+strings.ReplaceAll(test.name, " ", "-"))
			authorize(req, adminToken)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)

			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "TIME_INVALID" {
				t.Fatalf("unexpected token create status: %d body=%s", rec.Code, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), "expiresAt") {
				t.Fatalf("expiry rejection did not identify field: %s", rec.Body.String())
			}
			listed, err := st.ListNodeEnrollmentTokens(context.Background())
			if err != nil {
				t.Fatalf("ListNodeEnrollmentTokens returned error: %v", err)
			}
			if len(listed) != 0 {
				t.Fatalf("non-canonical expiry created enrollment tokens: %#v", listed)
			}
		})
	}
}

func TestNodeCredentialDesiredStateHeartbeatAndDisable(t *testing.T) {
	srv, adminToken := newAuthenticatedTestServer(t, false)
	node, credential := enrollTestNode(t, srv, adminToken, "slice8-managed")

	desiredBody := `{"configVersion":"slice8-v1","roles":["resolver","edge"],"site":"DC1","internalZones":["corp.internal."],"trustedCidrs":["10.0.0.0/8"],"authServers":["127.0.0.1@5300"],"resolverPool":["127.0.0.1@5301"],"servicePorts":{"unbound":5301,"dnsdist":5302},"strictAirgap":true}`
	setDesired := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/"+node.ID+"/desired-state", bytes.NewBufferString(desiredBody))
	setDesired.Header.Set("Idempotency-Key", "test-node-desired-state")
	authorize(setDesired, adminToken)
	setDesiredRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(setDesiredRec, setDesired)
	if setDesiredRec.Code != http.StatusOK {
		t.Fatalf("unexpected desired-state set status: %d body=%s", setDesiredRec.Code, setDesiredRec.Body.String())
	}

	agentDesired := httptest.NewRequest(http.MethodPost, "/api/v1/agent/desired-state/claim", nil)
	authorize(agentDesired, credential)
	agentDesiredRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(agentDesiredRec, agentDesired)
	if agentDesiredRec.Code != http.StatusOK {
		t.Fatalf("unexpected agent desired-state status: %d body=%s", agentDesiredRec.Code, agentDesiredRec.Body.String())
	}
	if !strings.Contains(agentDesiredRec.Body.String(), `"configVersion":"slice8-v1"`) || !strings.Contains(agentDesiredRec.Body.String(), `"claimToken"`) {
		t.Fatalf("unexpected claimed desired state: %s", agentDesiredRec.Body.String())
	}

	hb := httptest.NewRequest(http.MethodPost, "/api/v1/agent/heartbeat", bytes.NewBufferString(`{"hostname":"slice8-managed","roles":["resolver"],"agentVersion":"test","activeConfigVersion":"slice8-v1","lastKnownGoodVersion":"slice8-v1","serviceHealth":[{"service":"unbound","status":"healthy"}]}`))
	authorize(hb, credential)
	hbRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(hbRec, hb)
	if hbRec.Code != http.StatusOK {
		t.Fatalf("unexpected heartbeat status: %d body=%s", hbRec.Code, hbRec.Body.String())
	}

	healthReq := httptest.NewRequest(http.MethodGet, "/api/v1/nodes/"+node.ID+"/health", nil)
	authorize(healthReq, adminToken)
	healthRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(healthRec, healthReq)
	if healthRec.Code != http.StatusOK {
		t.Fatalf("unexpected health status: %d body=%s", healthRec.Code, healthRec.Body.String())
	}
	if !strings.Contains(healthRec.Body.String(), "slice8-v1") {
		t.Fatalf("node health did not include heartbeat/config version: %s", healthRec.Body.String())
	}

	disable := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/"+node.ID+"/disable", nil)
	disable.Header.Set("Idempotency-Key", "test-node-disable")
	authorize(disable, adminToken)
	disableRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(disableRec, disable)
	if disableRec.Code != http.StatusOK {
		t.Fatalf("unexpected disable status: %d body=%s", disableRec.Code, disableRec.Body.String())
	}

	afterDisable := httptest.NewRequest(http.MethodPost, "/api/v1/agent/desired-state/claim", nil)
	authorize(afterDisable, credential)
	afterDisableRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(afterDisableRec, afterDisable)
	if afterDisableRec.Code != http.StatusUnauthorized {
		t.Fatalf("disabled node credential should be rejected, got %d body=%s", afterDisableRec.Code, afterDisableRec.Body.String())
	}
}

func TestNodeEnrollmentAppliesConfiguredCredentialExpiry(t *testing.T) {
	st := store.NewSeedStore()
	adminToken := addAuthenticatedUser(t, st, "node-credential-expiry-admin", []string{rbac.RolePlatformAdmin})
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{NodeCredentialTTL: time.Hour})
	before := time.Now().UTC()
	node, credential := enrollTestNode(t, srv, adminToken, "node-credential-expiry")
	if credential == "" {
		t.Fatal("enrollment did not return node credential")
	}
	if node.CredentialExpiresAt == "" {
		t.Fatalf("node credential expiry was not returned: %#v", node)
	}
	expiresAt, err := time.Parse(time.RFC3339Nano, node.CredentialExpiresAt)
	if err != nil {
		t.Fatalf("credential expiry is not RFC3339Nano: %v", err)
	}
	if expiresAt.Before(before.Add(55*time.Minute)) || expiresAt.After(before.Add(65*time.Minute)) {
		t.Fatalf("credential expiry=%s, want about one hour after %s", expiresAt.Format(time.RFC3339Nano), before.Format(time.RFC3339Nano))
	}

	claim := httptest.NewRequest(http.MethodPost, "/api/v1/agent/desired-state/claim", nil)
	authorize(claim, credential)
	claimRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(claimRec, claim)
	if claimRec.Code != http.StatusNoContent {
		t.Fatalf("fresh expiring node credential status=%d body=%s, want no content", claimRec.Code, claimRec.Body.String())
	}
}

func TestExpiredNodeCredentialCannotAuthenticateAgentEndpoint(t *testing.T) {
	st := store.NewSeedStore()
	rawEnrollment, enrollmentHash, enrollmentPrefix, err := auth.NewEnrollmentToken()
	if err != nil {
		t.Fatalf("NewEnrollmentToken: %v", err)
	}
	if _, err := st.CreateNodeEnrollmentToken(context.Background(), store.NodeEnrollmentTokenCreate{
		TokenHash:    enrollmentHash,
		TokenPrefix:  enrollmentPrefix,
		AllowedRoles: []models.NodeRole{models.NodeRoleResolver},
		AllowedSite:  "DC1",
	}, audit.Event{EventType: "test", Action: "test.node_enrollment_token", ObjectType: "node_enrollment_token", Result: "success"}); err != nil {
		t.Fatalf("CreateNodeEnrollmentToken: %v", err)
	}
	rawCredential, credentialHash, credentialPrefix, err := auth.NewNodeCredential()
	if err != nil {
		t.Fatalf("NewNodeCredential: %v", err)
	}
	expiredAt := time.Now().UTC().Add(-time.Minute)
	if _, _, err := st.EnrollNode(context.Background(), store.NodeEnroll{
		TokenHash:           auth.HashBearerToken(rawEnrollment),
		CredentialHash:      credentialHash,
		CredentialPrefix:    credentialPrefix,
		Hostname:            "expired-node-credential",
		Site:                "DC1",
		Roles:               []models.NodeRole{models.NodeRoleResolver},
		AgentVersion:        "test",
		CredentialExpiresAt: &expiredAt,
	}, audit.Event{EventType: "test", Action: "test.node_enroll", ObjectType: "node", Result: "success"}); err != nil {
		t.Fatalf("EnrollNode: %v", err)
	}
	srv := newTestServerWithStore(st, false)
	claim := httptest.NewRequest(http.MethodPost, "/api/v1/agent/desired-state/claim", nil)
	authorize(claim, rawCredential)
	rec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(rec, claim)

	if rec.Code != http.StatusUnauthorized || responseErrorCode(t, rec) != "NODE_UNAUTHENTICATED" {
		t.Fatalf("expired node credential status/code=%d/%s body=%s, want node unauthenticated", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
}

func TestAgentNodeCredentialRotationCreatesReplacementWithOverlap(t *testing.T) {
	st := store.NewSeedStore()
	adminToken := addAuthenticatedUser(t, st, "node-credential-rotation-admin", []string{rbac.RolePlatformAdmin})
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{
		NodeCredentialTTL:             time.Hour,
		NodeCredentialRotationOverlap: 200 * time.Millisecond,
	})
	node, credential := enrollTestNode(t, srv, adminToken, "node-credential-rotation")

	rotate := httptest.NewRequest(http.MethodPost, "/api/v1/agent/credentials/rotate", nil)
	authorize(rotate, credential)
	rotateRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rotateRec, rotate)
	if rotateRec.Code != http.StatusOK {
		t.Fatalf("credential rotation status=%d body=%s, want ok", rotateRec.Code, rotateRec.Body.String())
	}
	var envelope struct {
		Data agentCredentialRotateResponse `json:"data"`
	}
	if err := json.Unmarshal(rotateRec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode rotation response: %v", err)
	}
	if envelope.Data.NodeCredential == "" || envelope.Data.NodeCredential == credential {
		t.Fatalf("rotation did not return a replacement credential: %#v", envelope.Data)
	}
	if envelope.Data.Node.ID != node.ID || envelope.Data.CredentialExpiresAt == "" || envelope.Data.PreviousCredentialExpiresAt == "" {
		t.Fatalf("rotation response missing node or expiry data: %#v", envelope.Data)
	}
	if _, err := time.Parse(time.RFC3339Nano, envelope.Data.CredentialExpiresAt); err != nil {
		t.Fatalf("credential expiry is not canonical RFC3339Nano: %v", err)
	}
	previousExpiresAt, err := time.Parse(time.RFC3339Nano, envelope.Data.PreviousCredentialExpiresAt)
	if err != nil {
		t.Fatalf("previous credential expiry is not canonical RFC3339Nano: %v", err)
	}
	if remaining := time.Until(previousExpiresAt); remaining <= 0 || remaining > time.Second {
		t.Fatalf("previous credential overlap remaining=%s, want short positive overlap", remaining)
	}

	oldOverlapClaim := httptest.NewRequest(http.MethodPost, "/api/v1/agent/desired-state/claim", nil)
	authorize(oldOverlapClaim, credential)
	oldOverlapRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(oldOverlapRec, oldOverlapClaim)
	if oldOverlapRec.Code != http.StatusNoContent {
		t.Fatalf("old credential during overlap status=%d body=%s, want no content", oldOverlapRec.Code, oldOverlapRec.Body.String())
	}

	newClaim := httptest.NewRequest(http.MethodPost, "/api/v1/agent/desired-state/claim", nil)
	authorize(newClaim, envelope.Data.NodeCredential)
	newClaimRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(newClaimRec, newClaim)
	if newClaimRec.Code != http.StatusNoContent {
		t.Fatalf("replacement credential status=%d body=%s, want no content", newClaimRec.Code, newClaimRec.Body.String())
	}

	time.Sleep(300 * time.Millisecond)
	oldAfterOverlap := httptest.NewRequest(http.MethodPost, "/api/v1/agent/desired-state/claim", nil)
	authorize(oldAfterOverlap, credential)
	oldAfterOverlapRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(oldAfterOverlapRec, oldAfterOverlap)
	if oldAfterOverlapRec.Code != http.StatusUnauthorized || responseErrorCode(t, oldAfterOverlapRec) != "NODE_UNAUTHENTICATED" {
		t.Fatalf("old credential after overlap status/code=%d/%s body=%s, want node unauthenticated", oldAfterOverlapRec.Code, responseErrorCode(t, oldAfterOverlapRec), oldAfterOverlapRec.Body.String())
	}

	newAfterOverlap := httptest.NewRequest(http.MethodPost, "/api/v1/agent/desired-state/claim", nil)
	authorize(newAfterOverlap, envelope.Data.NodeCredential)
	newAfterOverlapRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(newAfterOverlapRec, newAfterOverlap)
	if newAfterOverlapRec.Code != http.StatusNoContent {
		t.Fatalf("replacement credential after overlap status=%d body=%s, want no content", newAfterOverlapRec.Code, newAfterOverlapRec.Body.String())
	}
}

func TestAgentNodeCredentialRotationRejectsQueryAndBodyBeforeMutation(t *testing.T) {
	st := store.NewSeedStore()
	adminToken := addAuthenticatedUser(t, st, "node-credential-rotation-body-admin", []string{rbac.RolePlatformAdmin})
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{NodeCredentialTTL: time.Hour})
	_, credential := enrollTestNode(t, srv, adminToken, "node-credential-rotation-body")

	bodyRotate := httptest.NewRequest(http.MethodPost, "/api/v1/agent/credentials/rotate", bytes.NewBufferString(`{}`))
	authorize(bodyRotate, credential)
	bodyRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(bodyRec, bodyRotate)
	if bodyRec.Code != http.StatusBadRequest || responseErrorCode(t, bodyRec) != "REQUEST_BODY_NOT_ALLOWED" {
		t.Fatalf("body rotation status/code=%d/%s body=%s, want body-not-allowed", bodyRec.Code, responseErrorCode(t, bodyRec), bodyRec.Body.String())
	}

	queryRotate := httptest.NewRequest(http.MethodPost, "/api/v1/agent/credentials/rotate?nodeCredential=query-secret", nil)
	authorize(queryRotate, credential)
	queryRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(queryRec, queryRotate)
	if queryRec.Code != http.StatusBadRequest || responseErrorCode(t, queryRec) != "INVALID_QUERY_PARAMETER" {
		t.Fatalf("query rotation status/code=%d/%s body=%s, want invalid query", queryRec.Code, responseErrorCode(t, queryRec), queryRec.Body.String())
	}

	claim := httptest.NewRequest(http.MethodPost, "/api/v1/agent/desired-state/claim", nil)
	authorize(claim, credential)
	claimRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(claimRec, claim)
	if claimRec.Code != http.StatusNoContent {
		t.Fatalf("credential changed after rejected rotation status=%d body=%s, want original credential still valid", claimRec.Code, claimRec.Body.String())
	}
}

func TestAgentNodeCredentialRotationAcceptsMatchingBearerWhenMTLSRequired(t *testing.T) {
	dir := t.TempDir()
	pkiManager, err := pki.New(pki.Config{
		Mode:          pki.ModeDevLocalCA,
		CACertFile:    filepath.Join(dir, "ca.pem"),
		CAKeyFile:     filepath.Join(dir, "ca-key.pem"),
		DevAutoCreate: true,
		NodeCertTTL:   time.Hour,
	})
	if err != nil {
		t.Fatalf("create test PKI: %v", err)
	}
	st := store.NewSeedStore()
	adminToken := addAuthenticatedUser(t, st, "node-credential-mtls-rotation-admin", []string{rbac.RolePlatformAdmin})
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{
		PKIManager:                   pkiManager,
		TLSRequireClientCertForAgent: true,
		NodeCredentialTTL:            time.Hour,
	})
	enrollWithCertificate := func(hostname string) (agentEnrollResponse, *x509.Certificate) {
		t.Helper()
		tokenRequest := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/enrollment-tokens", bytes.NewBufferString(`{"allowedRoles":["resolver"],"allowedSite":"DC1"}`))
		tokenRequest.Header.Set("Idempotency-Key", "certificate-rotation-token-"+hostname)
		authorize(tokenRequest, adminToken)
		tokenResponse := httptest.NewRecorder()
		srv.Handler().ServeHTTP(tokenResponse, tokenRequest)
		if tokenResponse.Code != http.StatusCreated {
			t.Fatalf("create enrollment token status=%d body=%s", tokenResponse.Code, tokenResponse.Body.String())
		}
		var tokenEnvelope struct {
			Data nodeEnrollmentTokenResponse `json:"data"`
		}
		if err := json.Unmarshal(tokenResponse.Body.Bytes(), &tokenEnvelope); err != nil {
			t.Fatalf("decode enrollment token: %v", err)
		}
		enrollmentResponse := serveJSONRequest(t, srv, http.MethodPost, "/api/v1/agent/enroll", agentEnrollRequest{
			Token:    tokenEnvelope.Data.Token,
			Hostname: hostname,
			Site:     "DC1",
			Roles:    []models.NodeRole{models.NodeRoleResolver},
			CSRPem:   testNodeCSR(t, hostname, []string{hostname}),
		}, "")
		if enrollmentResponse.Code != http.StatusCreated {
			t.Fatalf("enroll %s status=%d body=%s", hostname, enrollmentResponse.Code, enrollmentResponse.Body.String())
		}
		var envelope struct {
			Data agentEnrollResponse `json:"data"`
		}
		if err := json.Unmarshal(enrollmentResponse.Body.Bytes(), &envelope); err != nil {
			t.Fatalf("decode enrollment response: %v", err)
		}
		return envelope.Data, parseTestCertificate(t, envelope.Data.NodeCertificate)
	}
	first, firstCertificate := enrollWithCertificate("mtls-rotation-node-1")
	second, _ := enrollWithCertificate("mtls-rotation-node-2")

	mismatch := httptest.NewRequest(http.MethodPost, "/api/v1/agent/credentials/rotate", nil)
	authorize(mismatch, second.NodeCredential)
	mismatch.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{firstCertificate}}
	mismatchRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(mismatchRec, mismatch)
	if mismatchRec.Code != http.StatusUnauthorized || responseErrorCode(t, mismatchRec) != "NODE_UNAUTHENTICATED" {
		t.Fatalf("mismatched mTLS/bearer rotation status/code=%d/%s body=%s, want node unauthenticated", mismatchRec.Code, responseErrorCode(t, mismatchRec), mismatchRec.Body.String())
	}

	rotate := httptest.NewRequest(http.MethodPost, "/api/v1/agent/credentials/rotate", nil)
	authorize(rotate, first.NodeCredential)
	rotate.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{firstCertificate}}
	rotateRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rotateRec, rotate)
	if rotateRec.Code != http.StatusOK {
		t.Fatalf("mTLS plus matching bearer rotation status=%d body=%s, want ok", rotateRec.Code, rotateRec.Body.String())
	}
	var rotatedEnvelope struct {
		Data agentCredentialRotateResponse `json:"data"`
	}
	if err := json.Unmarshal(rotateRec.Body.Bytes(), &rotatedEnvelope); err != nil {
		t.Fatalf("decode rotation response: %v", err)
	}
	if rotatedEnvelope.Data.Node.ID != first.Node.ID || rotatedEnvelope.Data.NodeCredential == "" || rotatedEnvelope.Data.NodeCredential == first.NodeCredential {
		t.Fatalf("unexpected mTLS rotation response: %#v", rotatedEnvelope.Data)
	}
}

func TestNodeIdentityReadEndpointsRejectUnexpectedBodyBeforeStateExposure(t *testing.T) {
	srv, adminToken := newAuthenticatedTestServer(t, false)
	node, _ := enrollTestNode(t, srv, adminToken, "node-identity-body-boundary")

	for _, tc := range []struct {
		name string
		path string
	}{
		{name: "node list", path: "/api/v1/nodes"},
		{name: "node get", path: "/api/v1/nodes/" + node.ID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, bytes.NewBufferString(`{"ignored":"body"}`))
			authorize(req, adminToken)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "REQUEST_BODY_NOT_ALLOWED" {
				t.Fatalf("%s read with body = %d code=%s body=%s, want body-not-allowed", tc.name, rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), "node-identity-body-boundary") {
				t.Fatalf("%s read with body exposed node identity content: %s", tc.name, rec.Body.String())
			}
		})
	}

	for _, tc := range []struct {
		name string
		path string
	}{
		{name: "node list", path: "/api/v1/nodes?hostname=query-node-secret"},
		{name: "node get", path: "/api/v1/nodes/" + node.ID + "?include=query-node-secret"},
	} {
		t.Run(tc.name+" query", func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			authorize(req, adminToken)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_QUERY_PARAMETER" {
				t.Fatalf("%s read with query = %d code=%s body=%s, want invalid query", tc.name, rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), "node-identity-body-boundary") || strings.Contains(rec.Body.String(), "query-node-secret") || strings.Contains(rec.Body.String(), node.ID) {
				t.Fatalf("%s read with query exposed node identity material: %s", tc.name, rec.Body.String())
			}
		})
	}

	bodylessGet := httptest.NewRequest(http.MethodGet, "/api/v1/nodes/"+node.ID, nil)
	authorize(bodylessGet, adminToken)
	bodylessGetRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(bodylessGetRec, bodylessGet)
	if bodylessGetRec.Code != http.StatusOK || !strings.Contains(bodylessGetRec.Body.String(), "node-identity-body-boundary") {
		t.Fatalf("bodyless node get = %d body=%s, want existing node", bodylessGetRec.Code, bodylessGetRec.Body.String())
	}
}

func TestDisableNodeRejectsUnexpectedBodyBeforeMutation(t *testing.T) {
	srv, adminToken, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	node, _ := enrollTestNode(t, srv, adminToken, "node-disable-body-boundary")
	before, err := st.GetNode(context.Background(), node.ID)
	if err != nil {
		t.Fatalf("read node before body-bearing disable: %v", err)
	}
	auditsBefore := len(st.AuditEvents())

	queryDisable := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/"+node.ID+"/disable?reason=query-disable-secret", bytes.NewBufferString(`{"reason":`))
	queryDisable.Header.Set("Idempotency-Key", "test-node-disable-query-boundary")
	authorize(queryDisable, adminToken)
	queryDisableRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(queryDisableRec, queryDisable)
	if queryDisableRec.Code != http.StatusBadRequest || responseErrorCode(t, queryDisableRec) != "INVALID_QUERY_PARAMETER" {
		t.Fatalf("node disable with query = %d code=%s body=%s, want invalid query", queryDisableRec.Code, responseErrorCode(t, queryDisableRec), queryDisableRec.Body.String())
	}
	if strings.Contains(queryDisableRec.Body.String(), "query-disable-secret") || strings.Contains(queryDisableRec.Body.String(), node.ID) {
		t.Fatalf("query node disable response exposed node material: %s", queryDisableRec.Body.String())
	}
	afterQuery, err := st.GetNode(context.Background(), node.ID)
	if err != nil {
		t.Fatalf("read node after query disable: %v", err)
	}
	if afterQuery.Status != before.Status || afterQuery.UpdatedAt != before.UpdatedAt {
		t.Fatalf("query node disable mutated node from status=%q updatedAt=%q to status=%q updatedAt=%q", before.Status, before.UpdatedAt, afterQuery.Status, afterQuery.UpdatedAt)
	}
	for _, event := range st.AuditEvents()[auditsBefore:] {
		if event.Action == "node.disable" {
			t.Fatalf("query node disable appended disable audit: %#v", event)
		}
	}

	bodyDisable := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/"+node.ID+"/disable", bytes.NewBufferString(`{"reason":"ignored"}`))
	bodyDisable.Header.Set("Idempotency-Key", "test-node-disable-body-boundary")
	authorize(bodyDisable, adminToken)
	bodyDisableRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(bodyDisableRec, bodyDisable)
	if bodyDisableRec.Code != http.StatusBadRequest || responseErrorCode(t, bodyDisableRec) != "REQUEST_BODY_NOT_ALLOWED" {
		t.Fatalf("node disable with body = %d code=%s body=%s, want body-not-allowed", bodyDisableRec.Code, responseErrorCode(t, bodyDisableRec), bodyDisableRec.Body.String())
	}
	after, err := st.GetNode(context.Background(), node.ID)
	if err != nil {
		t.Fatalf("read node after body-bearing disable: %v", err)
	}
	if after.Status != before.Status || after.UpdatedAt != before.UpdatedAt {
		t.Fatalf("body-bearing disable mutated node from status=%q updatedAt=%q to status=%q updatedAt=%q", before.Status, before.UpdatedAt, after.Status, after.UpdatedAt)
	}
	for _, event := range st.AuditEvents()[auditsBefore:] {
		if event.Action == "node.disable" {
			t.Fatalf("body-bearing node disable appended disable audit: %#v", event)
		}
	}

	disable := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/"+node.ID+"/disable", nil)
	disable.Header.Set("Idempotency-Key", "test-node-disable-bodyless")
	authorize(disable, adminToken)
	disableRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(disableRec, disable)
	if disableRec.Code != http.StatusOK {
		t.Fatalf("bodyless node disable = %d body=%s, want success", disableRec.Code, disableRec.Body.String())
	}
}

func TestNodeStateReadEndpointsRejectUnexpectedBodyBeforeStateExposure(t *testing.T) {
	srv, adminToken := newAuthenticatedTestServer(t, false)
	node, _ := enrollTestNode(t, srv, adminToken, "node-read-body-boundary")

	desiredBody := `{"configVersion":"node-read-body-v1","roles":["resolver"],"strictAirgap":true}`
	setDesired := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/"+node.ID+"/desired-state", bytes.NewBufferString(desiredBody))
	setDesired.Header.Set("Idempotency-Key", "test-node-read-body-boundary")
	authorize(setDesired, adminToken)
	setDesiredRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(setDesiredRec, setDesired)
	if setDesiredRec.Code != http.StatusOK {
		t.Fatalf("set desired state = %d body=%s", setDesiredRec.Code, setDesiredRec.Body.String())
	}

	for _, tc := range []struct {
		name string
		path string
	}{
		{name: "desired state", path: "/api/v1/nodes/" + node.ID + "/desired-state"},
		{name: "desired state deliveries", path: "/api/v1/nodes/" + node.ID + "/desired-state-deliveries"},
		{name: "certificate overlaps", path: "/api/v1/nodes/" + node.ID + "/certificates/overlaps"},
		{name: "health", path: "/api/v1/nodes/" + node.ID + "/health"},
		{name: "config applies", path: "/api/v1/nodes/" + node.ID + "/config-applies"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, bytes.NewBufferString(`{"ignored":"body"}`))
			authorize(req, adminToken)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "REQUEST_BODY_NOT_ALLOWED" {
				t.Fatalf("%s read with body = %d code=%s body=%s, want body-not-allowed", tc.name, rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), "node-read-body-v1") {
				t.Fatalf("%s read with body exposed desired-state content: %s", tc.name, rec.Body.String())
			}
		})
	}

	for _, tc := range []struct {
		name string
		path string
	}{
		{name: "desired state", path: "/api/v1/nodes/" + node.ID + "/desired-state?include=query-state-secret"},
		{name: "desired state deliveries", path: "/api/v1/nodes/" + node.ID + "/desired-state-deliveries?claimToken=query-delivery-secret"},
		{name: "certificate overlaps", path: "/api/v1/nodes/" + node.ID + "/certificates/overlaps?fingerprint=query-certificate-secret"},
		{name: "health", path: "/api/v1/nodes/" + node.ID + "/health?include=query-health-secret"},
		{name: "config applies", path: "/api/v1/nodes/" + node.ID + "/config-applies?include=query-apply-secret"},
	} {
		t.Run(tc.name+" query", func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			authorize(req, adminToken)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("%s read with query = %d code=%s body=%s, want bad request", tc.name, rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
			for _, forbidden := range []string{"node-read-body-v1", "query-state-secret", "query-delivery-secret", "query-health-secret", "query-apply-secret"} {
				if strings.Contains(rec.Body.String(), forbidden) {
					t.Fatalf("%s read with query exposed state or query material %q: %s", tc.name, forbidden, rec.Body.String())
				}
			}
		})
	}

	bodylessDesired := httptest.NewRequest(http.MethodGet, "/api/v1/nodes/"+node.ID+"/desired-state", nil)
	authorize(bodylessDesired, adminToken)
	bodylessDesiredRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(bodylessDesiredRec, bodylessDesired)
	if bodylessDesiredRec.Code != http.StatusOK || !strings.Contains(bodylessDesiredRec.Body.String(), "node-read-body-v1") {
		t.Fatalf("bodyless desired-state read = %d body=%s, want existing state", bodylessDesiredRec.Code, bodylessDesiredRec.Body.String())
	}
}

func TestSetNodeDesiredStateRejectsMalformedConfigVersion(t *testing.T) {
	srv, adminToken, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	node, _ := enrollTestNode(t, srv, adminToken, "desired-state-malformed-config")

	for _, test := range []struct {
		name          string
		configVersion string
		wantCode      string
		wantField     bool
	}{
		{name: "leading whitespace", configVersion: " unsafe-v1", wantCode: "CONFIG_VERSION_INVALID", wantField: true},
		{name: "trailing control", configVersion: "unsafe-v1\n", wantCode: "CONFIG_VERSION_INVALID", wantField: true},
		{name: "path traversal", configVersion: "../unsafe-v1", wantCode: "CONFIG_VERSION_INVALID", wantField: true},
		{name: "nested path", configVersion: "unsafe/v1", wantCode: "CONFIG_VERSION_INVALID", wantField: true},
		{name: "replacement rune", configVersion: "unsafe-\ufffd", wantCode: "CONFIG_VERSION_INVALID", wantField: true},
		{name: "invalid utf8", configVersion: "unsafe-" + string([]byte{0xff}), wantCode: "INVALID_JSON"},
		{name: "overlong", configVersion: strings.Repeat("v", 129), wantCode: "CONFIG_VERSION_INVALID", wantField: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			body := fmt.Sprintf(`{"configVersion":%q,"roles":["resolver"],"strictAirgap":true}`, test.configVersion)
			req := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/"+node.ID+"/desired-state", bytes.NewBufferString(body))
			req.Header.Set("Idempotency-Key", "malformed-config-"+strings.ReplaceAll(test.name, " ", "-"))
			authorize(req, adminToken)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != test.wantCode {
				t.Fatalf("malformed configVersion status=%d body=%s", rec.Code, rec.Body.String())
			}
			if test.wantField && !strings.Contains(rec.Body.String(), `"field":"configVersion"`) {
				t.Fatalf("malformed configVersion did not identify field: %s", rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), test.configVersion) {
				t.Fatalf("malformed configVersion response reflected input: %s", rec.Body.String())
			}
		})
	}

	desired, err := st.GetNodeDesiredState(context.Background(), node.ID)
	if err != nil {
		t.Fatalf("GetNodeDesiredState: %v", err)
	}
	if desired.ConfigVersion != "none" || desired.Generation != 0 || desired.Nonce != "" {
		t.Fatalf("malformed desired-state request mutated retained desired state: %#v", desired)
	}
	tasks, err := st.ListNodeDesiredStateDeliveryTasks(context.Background(), node.ID, store.NodeDesiredStateDeliveryTaskFilter{})
	if err != nil {
		t.Fatalf("ListNodeDesiredStateDeliveryTasks: %v", err)
	}
	if len(tasks) != 0 {
		t.Fatalf("malformed desired-state request enqueued %d delivery tasks: %#v", len(tasks), tasks)
	}
}

func TestSetNodeDesiredStateRejectsUnsupportedQueryBeforeDeliveryMutation(t *testing.T) {
	srv, adminToken, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	node, _ := enrollTestNode(t, srv, adminToken, "desired-state-query-boundary")
	auditsBeforeSet := len(st.AuditEvents())

	req := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/"+node.ID+"/desired-state?configVersion=query-desired-secret", bytes.NewBufferString(`{"configVersion":`))
	req.Header.Set("Idempotency-Key", "desired-state-query-boundary")
	authorize(req, adminToken)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_QUERY_PARAMETER" {
		t.Fatalf("query desired-state status/code=%d/%s body=%s, want invalid query", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "query-desired-secret") {
		t.Fatalf("query desired-state response reflected configVersion material: %s", rec.Body.String())
	}
	desired, err := st.GetNodeDesiredState(context.Background(), node.ID)
	if err != nil {
		t.Fatalf("GetNodeDesiredState: %v", err)
	}
	if desired.ConfigVersion != "none" || desired.Generation != 0 || desired.Nonce != "" {
		t.Fatalf("query desired-state request mutated retained desired state: %#v", desired)
	}
	tasks, err := st.ListNodeDesiredStateDeliveryTasks(context.Background(), node.ID, store.NodeDesiredStateDeliveryTaskFilter{})
	if err != nil {
		t.Fatalf("ListNodeDesiredStateDeliveryTasks: %v", err)
	}
	if len(tasks) != 0 {
		t.Fatalf("query desired-state request enqueued %d delivery tasks: %#v", len(tasks), tasks)
	}
	for _, event := range st.AuditEvents()[auditsBeforeSet:] {
		if event.Action == "node.desired_state.set" {
			t.Fatalf("query desired-state request appended set audit: %#v", event)
		}
	}

	valid := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/"+node.ID+"/desired-state", bytes.NewBufferString(`{"configVersion":"valid-after-query","roles":["resolver"],"strictAirgap":true}`))
	valid.Header.Set("Idempotency-Key", "desired-state-valid-after-query")
	authorize(valid, adminToken)
	validRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(validRec, valid)
	if validRec.Code != http.StatusOK {
		t.Fatalf("valid desired-state after query status=%d body=%s", validRec.Code, validRec.Body.String())
	}
}

func TestSetNodeDesiredStateRejectsDuplicateJSONBeforeDeliveryMutation(t *testing.T) {
	srv, adminToken, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	node, _ := enrollTestNode(t, srv, adminToken, "desired-state-duplicate-json")

	req := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/"+node.ID+"/desired-state", bytes.NewBufferString(`{"configVersion":"ambiguous-v1","configVersion":"ambiguous-v2","roles":["resolver"],"strictAirgap":true}`))
	req.Header.Set("Idempotency-Key", "desired-state-duplicate-json")
	authorize(req, adminToken)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_JSON" {
		t.Fatalf("duplicate desired-state JSON status/code=%d/%s body=%s, want invalid JSON", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "ambiguous-v1") || strings.Contains(rec.Body.String(), "ambiguous-v2") {
		t.Fatalf("duplicate desired-state response reflected configVersion material: %s", rec.Body.String())
	}
	desired, err := st.GetNodeDesiredState(context.Background(), node.ID)
	if err != nil {
		t.Fatalf("GetNodeDesiredState: %v", err)
	}
	if desired.ConfigVersion != "none" || desired.Generation != 0 || desired.Nonce != "" {
		t.Fatalf("duplicate desired-state JSON mutated retained desired state: %#v", desired)
	}
	tasks, err := st.ListNodeDesiredStateDeliveryTasks(context.Background(), node.ID, store.NodeDesiredStateDeliveryTaskFilter{})
	if err != nil {
		t.Fatalf("ListNodeDesiredStateDeliveryTasks: %v", err)
	}
	if len(tasks) != 0 {
		t.Fatalf("duplicate desired-state JSON enqueued %d delivery tasks: %#v", len(tasks), tasks)
	}

	valid := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/"+node.ID+"/desired-state", bytes.NewBufferString(`{"configVersion":"valid-after-duplicate","roles":["resolver"],"strictAirgap":true}`))
	valid.Header.Set("Idempotency-Key", "desired-state-valid-after-duplicate-json")
	authorize(valid, adminToken)
	validRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(validRec, valid)
	if validRec.Code != http.StatusOK {
		t.Fatalf("valid desired-state after duplicate JSON status=%d body=%s", validRec.Code, validRec.Body.String())
	}
}

func TestPrepareDesiredStateRejectsNonCanonicalEnvelopeTimes(t *testing.T) {
	st := store.NewSeedStore()
	srv := newTestServerWithStore(st, false)
	nodeID := "node-dc1-auth1"

	for _, test := range []struct {
		name      string
		issuedAt  string
		expiresAt string
	}{
		{
			name:      "offset issue time",
			issuedAt:  "2026-07-21T17:30:00+05:30",
			expiresAt: "2026-07-21T12:05:00Z",
		},
		{
			name:      "padded issue time",
			issuedAt:  "2026-07-21T12:00:00.000Z",
			expiresAt: "2026-07-21T12:05:00Z",
		},
		{
			name:      "offset expiry time",
			issuedAt:  "2026-07-21T12:00:00Z",
			expiresAt: "2026-07-21T17:35:00+05:30",
		},
		{
			name:      "padded expiry time",
			issuedAt:  "2026-07-21T12:00:00Z",
			expiresAt: "2026-07-21T12:05:00.000Z",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := srv.prepareDesiredStateForStorage(context.Background(), nodeID, store.NodeDesiredStateSet{
				ConfigVersion: "non-canonical-time-" + strings.ReplaceAll(test.name, " ", "-"),
				Roles:         []models.NodeRole{models.NodeRoleResolver},
				IssuedAt:      test.issuedAt,
				ExpiresAt:     test.expiresAt,
				Nonce:         "nonce-" + strings.ReplaceAll(test.name, " ", "-"),
			})
			if err == nil || !strings.Contains(err.Error(), "desired-state") {
				t.Fatalf("prepareDesiredStateForStorage error = %v, want desired-state envelope rejection", err)
			}
		})
	}

	prepared, err := srv.prepareDesiredStateForStorage(context.Background(), nodeID, store.NodeDesiredStateSet{
		ConfigVersion: "canonical-time-v1",
		Roles:         []models.NodeRole{models.NodeRoleResolver},
		IssuedAt:      "2026-07-21T12:00:00Z",
		ExpiresAt:     "2026-07-21T12:05:00Z",
		Nonce:         "nonce-canonical-time-v1",
	})
	if err != nil {
		t.Fatalf("prepareDesiredStateForStorage rejected canonical envelope: %v", err)
	}
	if prepared.Generation != 1 {
		t.Fatalf("generation after rejected non-canonical envelopes = %d, want 1", prepared.Generation)
	}
}

func TestPrepareDesiredStateRejectsUnsupportedEnvelopeWindow(t *testing.T) {
	nodeID := "node-dc1-auth1"
	issuedAt := "2026-07-21T12:00:00Z"

	for _, test := range []struct {
		name      string
		expiresAt string
	}{
		{
			name:      "same instant expiry",
			expiresAt: "2026-07-21T12:00:00Z",
		},
		{
			name:      "backward expiry",
			expiresAt: "2026-07-21T11:59:59Z",
		},
		{
			name:      "beyond configured max age",
			expiresAt: "2026-07-21T12:05:01Z",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			st := store.NewSeedStore()
			srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{
				DesiredStateMaxAge: 5 * time.Minute,
			})
			_, err := srv.prepareDesiredStateForStorage(context.Background(), nodeID, store.NodeDesiredStateSet{
				ConfigVersion: "unsupported-envelope-window-" + strings.ReplaceAll(test.name, " ", "-"),
				Roles:         []models.NodeRole{models.NodeRoleResolver},
				IssuedAt:      issuedAt,
				ExpiresAt:     test.expiresAt,
				Nonce:         "nonce-unsupported-envelope-window-" + strings.ReplaceAll(test.name, " ", "-"),
			})
			if err == nil || !strings.Contains(err.Error(), "desired-state validity") {
				t.Fatalf("prepareDesiredStateForStorage error = %v, want desired-state validity rejection", err)
			}
		})
	}

	st := store.NewSeedStore()
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{
		DesiredStateMaxAge: 5 * time.Minute,
	})
	prepared, err := srv.prepareDesiredStateForStorage(context.Background(), nodeID, store.NodeDesiredStateSet{
		ConfigVersion: "supported-envelope-window-v1",
		Roles:         []models.NodeRole{models.NodeRoleResolver},
		IssuedAt:      issuedAt,
		ExpiresAt:     "2026-07-21T12:05:00Z",
		Nonce:         "nonce-supported-envelope-window-v1",
	})
	if err != nil {
		t.Fatalf("prepareDesiredStateForStorage rejected supported envelope window: %v", err)
	}
	if prepared.NotBefore != issuedAt || prepared.ExpiresAt != "2026-07-21T12:05:00Z" {
		t.Fatalf("prepared envelope = notBefore %q expiresAt %q", prepared.NotBefore, prepared.ExpiresAt)
	}
}

func TestAgentHeartbeatRejectsUnsupportedSummaryStatuses(t *testing.T) {
	srv, adminToken, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	node, credential := enrollTestNode(t, srv, adminToken, "heartbeat-status-boundary")

	for _, tc := range []struct {
		name  string
		field string
	}{
		{name: "signature", field: "signatureStatus"},
		{name: "health gate", field: "healthGateStatus"},
		{name: "service reload", field: "serviceReloadStatus"},
		{name: "rollback", field: "rollbackStatus"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := fmt.Sprintf(`{"hostname":"heartbeat-status-boundary","roles":["resolver"],"agentVersion":"test",%q:"forged","serviceHealth":[{"service":"unbound","status":"healthy"}]}`, tc.field)
			req := httptest.NewRequest(http.MethodPost, "/api/v1/agent/heartbeat", bytes.NewBufferString(body))
			authorize(req, credential)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "AGENT_HEARTBEAT_INVALID" {
				t.Fatalf("unsupported heartbeat %s = %d body=%s, want 400 invalid heartbeat", tc.field, rec.Code, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), fmt.Sprintf(`"field":%q`, tc.field)) {
				t.Fatalf("unsupported heartbeat %s did not identify field: %s", tc.field, rec.Body.String())
			}
		})
	}

	for _, tc := range []struct {
		name  string
		field string
		value string
	}{
		{name: "padded signature", field: "signatureStatus", value: " skipped "},
		{name: "padded health gate", field: "healthGateStatus", value: " blocked "},
		{name: "padded service reload", field: "serviceReloadStatus", value: " recovered "},
		{name: "padded rollback", field: "rollbackStatus", value: " skipped "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := fmt.Sprintf(`{"hostname":"heartbeat-status-boundary","roles":["resolver"],"agentVersion":"test",%q:%q,"serviceHealth":[{"service":"unbound","status":"healthy"}]}`, tc.field, tc.value)
			req := httptest.NewRequest(http.MethodPost, "/api/v1/agent/heartbeat", bytes.NewBufferString(body))
			authorize(req, credential)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "AGENT_HEARTBEAT_INVALID" {
				t.Fatalf("padded heartbeat %s = %d body=%s, want 400 invalid heartbeat", tc.field, rec.Code, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), fmt.Sprintf(`"field":%q`, tc.field)) {
				t.Fatalf("padded heartbeat %s did not identify field: %s", tc.field, rec.Body.String())
			}
		})
	}

	health, err := st.GetNodeHealth(context.Background(), node.ID)
	if err != nil {
		t.Fatalf("GetNodeHealth after invalid heartbeats: %v", err)
	}
	if health.Heartbeat != nil {
		t.Fatalf("invalid heartbeat mutated node health: %#v", health)
	}

	valid := httptest.NewRequest(http.MethodPost, "/api/v1/agent/heartbeat", bytes.NewBufferString(`{"hostname":"heartbeat-status-boundary","roles":["resolver"],"agentVersion":"test","signatureStatus":"skipped","healthGateStatus":"blocked","serviceReloadStatus":"recovered","rollbackStatus":"skipped","serviceHealth":[{"service":"unbound","status":"healthy"}]}`))
	authorize(valid, credential)
	validRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(validRec, valid)
	if validRec.Code != http.StatusOK {
		t.Fatalf("valid heartbeat statuses = %d body=%s, want 200", validRec.Code, validRec.Body.String())
	}
	if responseDataString(t, validRec, "signatureStatus") != "skipped" || responseDataString(t, validRec, "healthGateStatus") != "blocked" ||
		responseDataString(t, validRec, "serviceReloadStatus") != "recovered" || responseDataString(t, validRec, "rollbackStatus") != "skipped" {
		t.Fatalf("valid heartbeat statuses were not retained exactly: %s", validRec.Body.String())
	}
}

func TestAgentHeartbeatRejectsProductionRollbackStatusWithoutRollbackPosture(t *testing.T) {
	srv, adminToken, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	node, credential := enrollTestNode(t, srv, adminToken, "heartbeat-rollback-status-posture")
	productionMetadata := `"serviceController":"systemd","applyEnabled":true,"serviceReloadEnabled":true,"serviceRestartEnabled":false,"healthGateEnabled":true,"autoRollbackEnabled":false,"allowRollbackEnabled":true,"dnsProbesEnabled":true,"validationEnabled":true,"requireDNSProbeSuccess":true,"healthGateFailOnProbeError":true,"runtimeProfile":"production","expectedEnvironment":"production","authMode":"mtls","requireMTLS":true,"allowInsecureHTTP":false,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"requireZoneDeliveryFences":true,"zoneWriterEnabled":true,"nodeCredentialRotationEnabled":true,"certificateRenewalEnabled":true,"certificateKeyRotationEnabled":true,"nodeCredentialFileConfigured":true,"desiredStateSigningPublicKeyConfigured":true`

	req := httptest.NewRequest(http.MethodPost, "/api/v1/agent/heartbeat", bytes.NewBufferString(fmt.Sprintf(`{"hostname":"heartbeat-rollback-status-posture","roles":["resolver"],"agentVersion":"test","rollbackStatus":"succeeded","metadata":{%s},"serviceHealth":[{"service":"unbound","status":"healthy"}]}`, productionMetadata)))
	authorize(req, credential)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "AGENT_HEARTBEAT_INVALID" {
		t.Fatalf("production rollback status without rollback posture = %d body=%s, want 400 invalid heartbeat", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"field":"metadata.autoRollbackEnabled"`) {
		t.Fatalf("production rollback status rejection did not identify autoRollback posture: %s", rec.Body.String())
	}

	health, err := st.GetNodeHealth(context.Background(), node.ID)
	if err != nil {
		t.Fatalf("GetNodeHealth after invalid rollback status posture: %v", err)
	}
	if health.Heartbeat != nil {
		t.Fatalf("invalid rollback status posture mutated node health: %#v", health)
	}
}

func TestAgentHeartbeatRejectsMalformedScalarTelemetry(t *testing.T) {
	srv, adminToken, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	node, credential := enrollTestNode(t, srv, adminToken, "heartbeat-scalar-boundary")

	for _, tc := range []struct {
		name  string
		body  string
		field string
	}{
		{
			name:  "negative disk",
			body:  `{"hostname":"heartbeat-scalar-boundary","roles":["resolver"],"agentVersion":"test","diskFreeBytes":-1,"serviceHealth":[{"service":"unbound","status":"healthy"}]}`,
			field: "diskFreeBytes",
		},
		{
			name:  "bad current time",
			body:  `{"hostname":"heartbeat-scalar-boundary","roles":["resolver"],"agentVersion":"test","currentTime":"not-a-time","serviceHealth":[{"service":"unbound","status":"healthy"}]}`,
			field: "currentTime",
		},
		{
			name:  "offset current time",
			body:  `{"hostname":"heartbeat-scalar-boundary","roles":["resolver"],"agentVersion":"test","currentTime":"2026-07-21T17:30:00+05:30","serviceHealth":[{"service":"unbound","status":"healthy"}]}`,
			field: "currentTime",
		},
		{
			name:  "padded current time",
			body:  `{"hostname":"heartbeat-scalar-boundary","roles":["resolver"],"agentVersion":"test","currentTime":"2026-07-21T12:00:00.000Z","serviceHealth":[{"service":"unbound","status":"healthy"}]}`,
			field: "currentTime",
		},
		{
			name:  "whitespace current time",
			body:  `{"hostname":"heartbeat-scalar-boundary","roles":["resolver"],"agentVersion":"test","currentTime":" 2026-07-21T12:00:00Z","serviceHealth":[{"service":"unbound","status":"healthy"}]}`,
			field: "currentTime",
		},
		{
			name:  "bad certificate expiry",
			body:  `{"hostname":"heartbeat-scalar-boundary","roles":["resolver"],"agentVersion":"test","certExpiresAt":"not-a-time","serviceHealth":[{"service":"unbound","status":"healthy"}]}`,
			field: "certExpiresAt",
		},
		{
			name:  "offset certificate expiry",
			body:  `{"hostname":"heartbeat-scalar-boundary","roles":["resolver"],"agentVersion":"test","certExpiresAt":"2026-08-21T17:30:00+05:30","serviceHealth":[{"service":"unbound","status":"healthy"}]}`,
			field: "certExpiresAt",
		},
		{
			name:  "padded certificate expiry",
			body:  `{"hostname":"heartbeat-scalar-boundary","roles":["resolver"],"agentVersion":"test","certExpiresAt":"2026-08-21T12:00:00.000Z","serviceHealth":[{"service":"unbound","status":"healthy"}]}`,
			field: "certExpiresAt",
		},
		{
			name:  "whitespace certificate expiry",
			body:  `{"hostname":"heartbeat-scalar-boundary","roles":["resolver"],"agentVersion":"test","certExpiresAt":"2026-08-21T12:00:00Z ","serviceHealth":[{"service":"unbound","status":"healthy"}]}`,
			field: "certExpiresAt",
		},
		{
			name:  "blank warning",
			body:  `{"hostname":"heartbeat-scalar-boundary","roles":["resolver"],"agentVersion":"test","warnings":[" "],"serviceHealth":[{"service":"unbound","status":"healthy"}]}`,
			field: "warnings[0]",
		},
		{
			name:  "control error",
			body:  `{"hostname":"heartbeat-scalar-boundary","roles":["resolver"],"agentVersion":"test","errors":["line\nbreak"],"serviceHealth":[{"service":"unbound","status":"healthy"}]}`,
			field: "errors[0]",
		},
		{
			name:  "form-feed warning",
			body:  "{\"hostname\":\"heartbeat-scalar-boundary\",\"roles\":[\"resolver\"],\"agentVersion\":\"test\",\"warnings\":[\"line\\fbreak\"],\"serviceHealth\":[{\"service\":\"unbound\",\"status\":\"healthy\"}]}",
			field: "warnings[0]",
		},
		{
			name:  "invalid utf8 warning",
			body:  `{"hostname":"heartbeat-scalar-boundary","roles":["resolver"],"agentVersion":"test","warnings":[` + string(append([]byte{'"', 'b', 'a', 'd', '-'}, 0xff, '"')) + `],"serviceHealth":[{"service":"unbound","status":"healthy"}]}`,
			field: "warnings[0]",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/api/v1/agent/heartbeat", bytes.NewBufferString(tc.body))
			authorize(req, credential)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "AGENT_HEARTBEAT_INVALID" {
				t.Fatalf("malformed heartbeat telemetry = %d body=%s, want 400 invalid heartbeat", rec.Code, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), fmt.Sprintf(`"field":%q`, tc.field)) {
				t.Fatalf("malformed heartbeat telemetry did not identify field %s: %s", tc.field, rec.Body.String())
			}
		})
	}

	health, err := st.GetNodeHealth(context.Background(), node.ID)
	if err != nil {
		t.Fatalf("GetNodeHealth after invalid heartbeat telemetry: %v", err)
	}
	if health.Heartbeat != nil {
		t.Fatalf("invalid scalar heartbeat mutated node health: %#v", health)
	}

	valid := httptest.NewRequest(http.MethodPost, "/api/v1/agent/heartbeat", bytes.NewBufferString(`{"hostname":"heartbeat-scalar-boundary","roles":["resolver"],"agentVersion":"test","diskFreeBytes":42,"currentTime":"2026-07-21T12:00:00Z","certExpiresAt":"2026-08-21T12:00:00Z","warnings":[" bounded warning "],"serviceHealth":[{"service":"unbound","status":"healthy"}]}`))
	authorize(valid, credential)
	validRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(validRec, valid)
	if validRec.Code != http.StatusOK {
		t.Fatalf("valid heartbeat telemetry = %d body=%s, want 200", validRec.Code, validRec.Body.String())
	}
	health, err = st.GetNodeHealth(context.Background(), node.ID)
	if err != nil {
		t.Fatalf("GetNodeHealth after valid heartbeat telemetry: %v", err)
	}
	if health.Heartbeat == nil || health.Heartbeat.DiskFreeBytes != 42 || health.Heartbeat.CurrentTime != "2026-07-21T12:00:00Z" ||
		health.Heartbeat.CertExpiresAt != "2026-08-21T12:00:00Z" || len(health.Heartbeat.Warnings) != 1 ||
		health.Heartbeat.Warnings[0] != "bounded warning" {
		t.Fatalf("valid scalar heartbeat was not retained normalized: %#v", health.Heartbeat)
	}
}

func TestAgentHeartbeatRejectsUnsupportedSecurityPostureMetadata(t *testing.T) {
	srv, adminToken, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	node, credential := enrollTestNode(t, srv, adminToken, "heartbeat-metadata-boundary")

	for _, tc := range []struct {
		name     string
		metadata string
		field    string
	}{
		{name: "unsupported key", metadata: `"nodeCredential":"secret-value"`, field: "metadata.nodeCredential"},
		{name: "wrong string type", metadata: `"runtimeProfile":true`, field: "metadata.runtimeProfile"},
		{name: "padded string", metadata: `"authMode":" mtls "`, field: "metadata.authMode"},
		{name: "unsupported enum", metadata: `"expectedEnvironment":"prod"`, field: "metadata.expectedEnvironment"},
		{name: "bool as string", metadata: `"requireMTLS":"true"`, field: "metadata.requireMTLS"},
		{name: "mtls with insecure http", metadata: `"authMode":"mtls","requireMTLS":true,"allowInsecureHTTP":true`, field: "metadata.allowInsecureHTTP"},
		{name: "mtls without required mtls flag", metadata: `"authMode":"mtls","requireMTLS":false,"allowInsecureHTTP":false`, field: "metadata.requireMTLS"},
		{name: "zone writer without mtls auth", metadata: `"zoneWriterEnabled":true,"authMode":"bearer","requireMTLS":true`, field: "metadata.authMode"},
		{name: "zone writer without required mtls", metadata: `"zoneWriterEnabled":true,"authMode":"mtls","requireMTLS":false`, field: "metadata.requireMTLS"},
		{name: "production without production environment", metadata: `"runtimeProfile":"production","expectedEnvironment":"staging","authMode":"mtls","requireMTLS":true,"allowInsecureHTTP":false,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"requireZoneDeliveryFences":true,"nodeCredentialRotationEnabled":true,"certificateRenewalEnabled":true,"certificateKeyRotationEnabled":true,"desiredStateSigningPublicKeyConfigured":true`, field: "metadata.expectedEnvironment"},
		{name: "production without mtls auth", metadata: `"runtimeProfile":"production","expectedEnvironment":"production","authMode":"bearer","requireMTLS":true,"allowInsecureHTTP":false,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"requireZoneDeliveryFences":true,"nodeCredentialRotationEnabled":true,"certificateRenewalEnabled":true,"certificateKeyRotationEnabled":true,"desiredStateSigningPublicKeyConfigured":true`, field: "metadata.authMode"},
		{name: "production without desired state signature verification", metadata: `"runtimeProfile":"production","expectedEnvironment":"production","authMode":"mtls","requireMTLS":true,"allowInsecureHTTP":false,"verifyDesiredStateSignature":false,"desiredStateExpiryEnforced":true,"requireZoneDeliveryFences":true,"nodeCredentialRotationEnabled":true,"certificateRenewalEnabled":true,"certificateKeyRotationEnabled":true,"desiredStateSigningPublicKeyConfigured":true`, field: "metadata.verifyDesiredStateSignature"},
		{name: "production without desired state expiry", metadata: `"runtimeProfile":"production","expectedEnvironment":"production","authMode":"mtls","requireMTLS":true,"allowInsecureHTTP":false,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":false,"requireZoneDeliveryFences":true,"nodeCredentialRotationEnabled":true,"certificateRenewalEnabled":true,"certificateKeyRotationEnabled":true,"desiredStateSigningPublicKeyConfigured":true`, field: "metadata.desiredStateExpiryEnforced"},
		{name: "production without zone delivery fences", metadata: `"runtimeProfile":"production","expectedEnvironment":"production","authMode":"mtls","requireMTLS":true,"allowInsecureHTTP":false,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"requireZoneDeliveryFences":false,"nodeCredentialRotationEnabled":true,"certificateRenewalEnabled":true,"certificateKeyRotationEnabled":true,"desiredStateSigningPublicKeyConfigured":true`, field: "metadata.requireZoneDeliveryFences"},
		{name: "production without node credential rotation", metadata: `"runtimeProfile":"production","expectedEnvironment":"production","authMode":"mtls","requireMTLS":true,"allowInsecureHTTP":false,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"requireZoneDeliveryFences":true,"nodeCredentialRotationEnabled":false,"certificateRenewalEnabled":true,"certificateKeyRotationEnabled":true,"desiredStateSigningPublicKeyConfigured":true`, field: "metadata.nodeCredentialRotationEnabled"},
		{name: "production without certificate renewal", metadata: `"runtimeProfile":"production","expectedEnvironment":"production","authMode":"mtls","requireMTLS":true,"allowInsecureHTTP":false,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"requireZoneDeliveryFences":true,"nodeCredentialRotationEnabled":true,"certificateRenewalEnabled":false,"certificateKeyRotationEnabled":true,"desiredStateSigningPublicKeyConfigured":true`, field: "metadata.certificateRenewalEnabled"},
		{name: "production without certificate key rotation", metadata: `"runtimeProfile":"production","expectedEnvironment":"production","authMode":"mtls","requireMTLS":true,"allowInsecureHTTP":false,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"requireZoneDeliveryFences":true,"nodeCredentialRotationEnabled":true,"certificateRenewalEnabled":true,"certificateKeyRotationEnabled":false,"desiredStateSigningPublicKeyConfigured":true`, field: "metadata.certificateKeyRotationEnabled"},
		{name: "production without desired state signing key custody", metadata: `"runtimeProfile":"production","expectedEnvironment":"production","authMode":"mtls","requireMTLS":true,"allowInsecureHTTP":false,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"requireZoneDeliveryFences":true,"nodeCredentialRotationEnabled":true,"certificateRenewalEnabled":true,"certificateKeyRotationEnabled":true,"desiredStateSigningPublicKeyConfigured":false`, field: "metadata.desiredStateSigningPublicKeyConfigured"},
		{name: "production zone writer without dns probes", metadata: `"runtimeProfile":"production","expectedEnvironment":"production","authMode":"mtls","requireMTLS":true,"allowInsecureHTTP":false,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"requireZoneDeliveryFences":true,"zoneWriterEnabled":true,"healthGateEnabled":true,"dnsProbesEnabled":false,"requireDNSProbeSuccess":true,"healthGateFailOnProbeError":true,"nodeCredentialRotationEnabled":true,"certificateRenewalEnabled":true,"certificateKeyRotationEnabled":true,"desiredStateSigningPublicKeyConfigured":true`, field: "metadata.dnsProbesEnabled"},
		{name: "production reload without apply posture", metadata: `"runtimeProfile":"production","expectedEnvironment":"production","authMode":"mtls","requireMTLS":true,"allowInsecureHTTP":false,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"requireZoneDeliveryFences":true,"applyEnabled":false,"serviceReloadEnabled":true,"nodeCredentialRotationEnabled":true,"certificateRenewalEnabled":true,"certificateKeyRotationEnabled":true,"desiredStateSigningPublicKeyConfigured":true`, field: "metadata.applyEnabled"},
		{name: "production reload without service controller posture", metadata: `"runtimeProfile":"production","expectedEnvironment":"production","authMode":"mtls","requireMTLS":true,"allowInsecureHTTP":false,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"requireZoneDeliveryFences":true,"applyEnabled":true,"serviceReloadEnabled":true,"zoneWriterEnabled":true,"healthGateEnabled":true,"dnsProbesEnabled":true,"requireDNSProbeSuccess":true,"healthGateFailOnProbeError":true,"nodeCredentialRotationEnabled":true,"certificateRenewalEnabled":true,"certificateKeyRotationEnabled":true,"desiredStateSigningPublicKeyConfigured":true`, field: "metadata.serviceController"},
		{name: "production automatic rollback without apply posture", metadata: `"runtimeProfile":"production","expectedEnvironment":"production","authMode":"mtls","requireMTLS":true,"allowInsecureHTTP":false,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"requireZoneDeliveryFences":true,"applyEnabled":false,"autoRollbackEnabled":true,"nodeCredentialRotationEnabled":true,"certificateRenewalEnabled":true,"certificateKeyRotationEnabled":true,"desiredStateSigningPublicKeyConfigured":true`, field: "metadata.applyEnabled"},
		{name: "production automatic rollback without rollback execution posture", metadata: `"runtimeProfile":"production","expectedEnvironment":"production","authMode":"mtls","requireMTLS":true,"allowInsecureHTTP":false,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"requireZoneDeliveryFences":true,"applyEnabled":true,"autoRollbackEnabled":true,"zoneWriterEnabled":true,"healthGateEnabled":true,"dnsProbesEnabled":true,"requireDNSProbeSuccess":true,"healthGateFailOnProbeError":true,"nodeCredentialRotationEnabled":true,"certificateRenewalEnabled":true,"certificateKeyRotationEnabled":true,"desiredStateSigningPublicKeyConfigured":true`, field: "metadata.allowRollbackEnabled"},
		{name: "production apply without health gate posture", metadata: `"runtimeProfile":"production","expectedEnvironment":"production","authMode":"mtls","requireMTLS":true,"allowInsecureHTTP":false,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"requireZoneDeliveryFences":true,"applyEnabled":true,"zoneWriterEnabled":true,"dnsProbesEnabled":true,"requireDNSProbeSuccess":true,"healthGateFailOnProbeError":true,"nodeCredentialRotationEnabled":true,"certificateRenewalEnabled":true,"certificateKeyRotationEnabled":true,"desiredStateSigningPublicKeyConfigured":true`, field: "metadata.healthGateEnabled"},
		{name: "production apply without required probe success posture", metadata: `"runtimeProfile":"production","expectedEnvironment":"production","authMode":"mtls","requireMTLS":true,"allowInsecureHTTP":false,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"requireZoneDeliveryFences":true,"applyEnabled":true,"zoneWriterEnabled":true,"healthGateEnabled":true,"dnsProbesEnabled":true,"healthGateFailOnProbeError":true,"nodeCredentialRotationEnabled":true,"certificateRenewalEnabled":true,"certificateKeyRotationEnabled":true,"desiredStateSigningPublicKeyConfigured":true`, field: "metadata.requireDNSProbeSuccess"},
		{name: "production apply without probe error fail closed posture", metadata: `"runtimeProfile":"production","expectedEnvironment":"production","authMode":"mtls","requireMTLS":true,"allowInsecureHTTP":false,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"requireZoneDeliveryFences":true,"applyEnabled":true,"zoneWriterEnabled":true,"healthGateEnabled":true,"dnsProbesEnabled":true,"requireDNSProbeSuccess":true,"nodeCredentialRotationEnabled":true,"certificateRenewalEnabled":true,"certificateKeyRotationEnabled":true,"desiredStateSigningPublicKeyConfigured":true`, field: "metadata.healthGateFailOnProbeError"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := fmt.Sprintf(`{"hostname":"heartbeat-metadata-boundary","roles":["resolver"],"agentVersion":"test","metadata":{%s},"serviceHealth":[{"service":"unbound","status":"healthy"}]}`, tc.metadata)
			req := httptest.NewRequest(http.MethodPost, "/api/v1/agent/heartbeat", bytes.NewBufferString(body))
			authorize(req, credential)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "AGENT_HEARTBEAT_INVALID" {
				t.Fatalf("unsupported heartbeat metadata = %d body=%s, want 400 invalid heartbeat", rec.Code, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), fmt.Sprintf(`"field":%q`, tc.field)) {
				t.Fatalf("unsupported heartbeat metadata did not identify field %s: %s", tc.field, rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), "secret-value") {
				t.Fatalf("unsupported heartbeat metadata exposed rejected value: %s", rec.Body.String())
			}
		})
	}

	health, err := st.GetNodeHealth(context.Background(), node.ID)
	if err != nil {
		t.Fatalf("GetNodeHealth after invalid heartbeat metadata: %v", err)
	}
	if health.Heartbeat != nil {
		t.Fatalf("invalid heartbeat metadata mutated node health: %#v", health)
	}

	valid := httptest.NewRequest(http.MethodPost, "/api/v1/agent/heartbeat", bytes.NewBufferString(`{"hostname":"heartbeat-metadata-boundary","roles":["resolver"],"agentVersion":"test","metadata":{"serviceController":"systemd","applyEnabled":true,"serviceReloadEnabled":true,"serviceRestartEnabled":false,"healthGateEnabled":true,"autoRollbackEnabled":true,"allowRollbackEnabled":true,"dnsProbesEnabled":true,"validationEnabled":true,"requireDNSProbeSuccess":true,"healthGateFailOnProbeError":true,"runtimeProfile":"production","expectedEnvironment":"production","authMode":"mtls","requireMTLS":true,"allowInsecureHTTP":false,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"requireZoneDeliveryFences":true,"zoneWriterEnabled":true,"nodeCredentialRotationEnabled":true,"certificateRenewalEnabled":true,"certificateKeyRotationEnabled":true,"nodeCredentialFileConfigured":true,"desiredStateSigningPublicKeyConfigured":true},"serviceHealth":[{"service":"unbound","status":"healthy"}]}`))
	authorize(valid, credential)
	validRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(validRec, valid)
	if validRec.Code != http.StatusOK {
		t.Fatalf("valid heartbeat metadata = %d body=%s, want 200", validRec.Code, validRec.Body.String())
	}
	health, err = st.GetNodeHealth(context.Background(), node.ID)
	if err != nil {
		t.Fatalf("GetNodeHealth after valid heartbeat metadata: %v", err)
	}
	if health.Heartbeat == nil || health.Heartbeat.Metadata["runtimeProfile"] != "production" ||
		health.Heartbeat.Metadata["authMode"] != "mtls" ||
		health.Heartbeat.Metadata["requireMTLS"] != true ||
		health.Heartbeat.Metadata["applyEnabled"] != true ||
		health.Heartbeat.Metadata["serviceReloadEnabled"] != true ||
		health.Heartbeat.Metadata["autoRollbackEnabled"] != true ||
		health.Heartbeat.Metadata["allowRollbackEnabled"] != true ||
		health.Heartbeat.Metadata["nodeCredentialFileConfigured"] != true {
		t.Fatalf("valid heartbeat metadata was not retained exactly: %#v", health.Heartbeat)
	}
}

func TestAgentHeartbeatRejectsUnsupportedServiceHealthStatus(t *testing.T) {
	srv, adminToken, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	node, credential := enrollTestNode(t, srv, adminToken, "heartbeat-service-health-boundary")

	for _, tc := range []struct {
		name  string
		item  string
		field string
	}{
		{name: "unsupported status", item: `{"service":"unbound","status":"compromised"}`, field: "serviceHealth[0].status"},
		{name: "missing status", item: `{"service":"unbound"}`, field: "serviceHealth[0].status"},
		{name: "padded status", item: `{"service":"unbound","status":" healthy "}`, field: "serviceHealth[0].status"},
		{name: "blank service", item: `{"service":" ","status":"healthy"}`, field: "serviceHealth[0].service"},
		{name: "control detail", item: `{"service":"unbound","status":"failed","detail":"line\nbreak"}`, field: "serviceHealth[0].detail"},
		{name: "form-feed detail", item: "{\"service\":\"unbound\",\"status\":\"failed\",\"detail\":\"line\\fbreak\"}", field: "serviceHealth[0].detail"},
		{name: "invalid utf8 detail", item: `{"service":"unbound","status":"failed","detail":` + string(append([]byte{'"', 'b', 'a', 'd', '-'}, 0xff, '"')) + `}`, field: "serviceHealth[0].detail"},
		{name: "bad timestamp", item: `{"service":"unbound","status":"healthy","checkedAt":"not-a-time"}`, field: "serviceHealth[0].checkedAt"},
		{name: "offset timestamp", item: `{"service":"unbound","status":"healthy","checkedAt":"2026-07-21T17:30:00+05:30"}`, field: "serviceHealth[0].checkedAt"},
		{name: "padded timestamp", item: `{"service":"unbound","status":"healthy","checkedAt":"2026-07-21T12:00:00.000Z"}`, field: "serviceHealth[0].checkedAt"},
		{name: "whitespace timestamp", item: `{"service":"unbound","status":"healthy","checkedAt":" 2026-07-21T12:00:00Z"}`, field: "serviceHealth[0].checkedAt"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			invalid := httptest.NewRequest(http.MethodPost, "/api/v1/agent/heartbeat", bytes.NewBufferString(fmt.Sprintf(`{"hostname":"heartbeat-service-health-boundary","roles":["resolver"],"agentVersion":"test","serviceHealth":[%s]}`, tc.item)))
			authorize(invalid, credential)
			invalidRec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(invalidRec, invalid)
			if invalidRec.Code != http.StatusBadRequest || responseErrorCode(t, invalidRec) != "AGENT_HEARTBEAT_INVALID" {
				t.Fatalf("malformed heartbeat service health = %d body=%s, want 400 invalid heartbeat", invalidRec.Code, invalidRec.Body.String())
			}
			if !strings.Contains(invalidRec.Body.String(), fmt.Sprintf(`"field":%q`, tc.field)) {
				t.Fatalf("malformed heartbeat service health did not identify field %s: %s", tc.field, invalidRec.Body.String())
			}
		})
	}
	health, err := st.GetNodeHealth(context.Background(), node.ID)
	if err != nil {
		t.Fatalf("GetNodeHealth after invalid heartbeat service health: %v", err)
	}
	if health.Heartbeat != nil {
		t.Fatalf("invalid heartbeat service health mutated node health: %#v", health)
	}

	valid := httptest.NewRequest(http.MethodPost, "/api/v1/agent/heartbeat", bytes.NewBufferString(`{"hostname":"heartbeat-service-health-boundary","roles":["resolver"],"agentVersion":"test","serviceHealth":[{"service":" unbound ","status":"healthy","detail":" reload passed ","checkedAt":"2026-07-21T12:00:00Z"},{"service":"dns_probe:activation","status":"warning"}]}`))
	authorize(valid, credential)
	validRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(validRec, valid)
	if validRec.Code != http.StatusOK {
		t.Fatalf("valid heartbeat service health = %d body=%s, want 200", validRec.Code, validRec.Body.String())
	}
	health, err = st.GetNodeHealth(context.Background(), node.ID)
	if err != nil {
		t.Fatalf("GetNodeHealth after valid heartbeat service health: %v", err)
	}
	if health.Heartbeat == nil || len(health.Heartbeat.ServiceHealth) != 2 ||
		health.Heartbeat.ServiceHealth[0].Service != "unbound" || health.Heartbeat.ServiceHealth[0].Status != "healthy" ||
		health.Heartbeat.ServiceHealth[0].Detail != "reload passed" || health.Heartbeat.ServiceHealth[0].CheckedAt != "2026-07-21T12:00:00Z" ||
		health.Heartbeat.ServiceHealth[1].Status != "warning" {
		t.Fatalf("valid heartbeat service health was not retained normalized: %#v", health.Heartbeat)
	}
}

func TestAgentServiceHealthRejectsUnsupportedStatus(t *testing.T) {
	srv, adminToken, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	node, credential := enrollTestNode(t, srv, adminToken, "service-health-status-boundary")

	for _, tc := range []struct {
		name  string
		item  string
		field string
	}{
		{name: "unsupported status", item: `{"service":"unbound","status":"compromised"}`, field: "serviceHealth[0].status"},
		{name: "missing status", item: `{"service":"unbound"}`, field: "serviceHealth[0].status"},
		{name: "padded status", item: `{"service":"unbound","status":" skipped "}`, field: "serviceHealth[0].status"},
		{name: "blank service", item: `{"service":" ","status":"healthy"}`, field: "serviceHealth[0].service"},
		{name: "control detail", item: `{"service":"unbound","status":"failed","detail":"line\nbreak"}`, field: "serviceHealth[0].detail"},
		{name: "form-feed detail", item: "{\"service\":\"unbound\",\"status\":\"failed\",\"detail\":\"line\\fbreak\"}", field: "serviceHealth[0].detail"},
		{name: "invalid utf8 detail", item: `{"service":"unbound","status":"failed","detail":` + string(append([]byte{'"', 'b', 'a', 'd', '-'}, 0xff, '"')) + `}`, field: "serviceHealth[0].detail"},
		{name: "bad timestamp", item: `{"service":"unbound","status":"healthy","checkedAt":"not-a-time"}`, field: "serviceHealth[0].checkedAt"},
		{name: "offset timestamp", item: `{"service":"unbound","status":"healthy","checkedAt":"2026-07-21T17:30:00+05:30"}`, field: "serviceHealth[0].checkedAt"},
		{name: "padded timestamp", item: `{"service":"unbound","status":"healthy","checkedAt":"2026-07-21T12:00:00.000Z"}`, field: "serviceHealth[0].checkedAt"},
		{name: "whitespace timestamp", item: `{"service":"unbound","status":"healthy","checkedAt":"2026-07-21T12:00:00Z "}`, field: "serviceHealth[0].checkedAt"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			invalid := httptest.NewRequest(http.MethodPost, "/api/v1/agent/service-health", bytes.NewBufferString(fmt.Sprintf(`{"serviceHealth":[%s]}`, tc.item)))
			authorize(invalid, credential)
			invalidRec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(invalidRec, invalid)
			if invalidRec.Code != http.StatusBadRequest || responseErrorCode(t, invalidRec) != "AGENT_SERVICE_HEALTH_INVALID" {
				t.Fatalf("malformed service health = %d body=%s, want 400 invalid service health", invalidRec.Code, invalidRec.Body.String())
			}
			if !strings.Contains(invalidRec.Body.String(), fmt.Sprintf(`"field":%q`, tc.field)) {
				t.Fatalf("malformed service health did not identify field %s: %s", tc.field, invalidRec.Body.String())
			}
		})
	}
	health, err := st.GetNodeHealth(context.Background(), node.ID)
	if err != nil {
		t.Fatalf("GetNodeHealth after invalid service health: %v", err)
	}
	if len(health.ServiceHealth) != 0 {
		t.Fatalf("invalid service health mutated node health: %#v", health.ServiceHealth)
	}

	duplicateServiceHealth := httptest.NewRequest(http.MethodPost, "/api/v1/agent/service-health", bytes.NewBufferString(`{"serviceHealth":[{"service":"ambiguous-first","status":"healthy"}],"serviceHealth":[{"service":"ambiguous-last","status":"healthy"}]}`))
	authorize(duplicateServiceHealth, credential)
	duplicateServiceHealthRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(duplicateServiceHealthRec, duplicateServiceHealth)
	if duplicateServiceHealthRec.Code != http.StatusBadRequest || responseErrorCode(t, duplicateServiceHealthRec) != "INVALID_JSON" {
		t.Fatalf("duplicate service health JSON = %d body=%s, want invalid JSON", duplicateServiceHealthRec.Code, duplicateServiceHealthRec.Body.String())
	}
	if strings.Contains(duplicateServiceHealthRec.Body.String(), "ambiguous-first") || strings.Contains(duplicateServiceHealthRec.Body.String(), "ambiguous-last") {
		t.Fatalf("duplicate service health response reflected submitted health material: %s", duplicateServiceHealthRec.Body.String())
	}
	health, err = st.GetNodeHealth(context.Background(), node.ID)
	if err != nil {
		t.Fatalf("GetNodeHealth after duplicate service health JSON: %v", err)
	}
	if len(health.ServiceHealth) != 0 {
		t.Fatalf("duplicate service health JSON mutated node health: %#v", health.ServiceHealth)
	}

	valid := httptest.NewRequest(http.MethodPost, "/api/v1/agent/service-health", bytes.NewBufferString(`{"serviceHealth":[{"service":" unbound ","status":"warning","detail":" reload degraded ","checkedAt":"2026-07-21T12:00:00Z"},{"service":"powerdns-auth","status":"not_reloaded"}]}`))
	authorize(valid, credential)
	validRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(validRec, valid)
	if validRec.Code != http.StatusOK {
		t.Fatalf("valid service health = %d body=%s, want 200", validRec.Code, validRec.Body.String())
	}
	health, err = st.GetNodeHealth(context.Background(), node.ID)
	if err != nil {
		t.Fatalf("GetNodeHealth after valid service health: %v", err)
	}
	if len(health.ServiceHealth) != 2 || health.ServiceHealth[0].Service != "unbound" || health.ServiceHealth[0].Status != "warning" ||
		health.ServiceHealth[0].Detail != "reload degraded" || health.ServiceHealth[0].CheckedAt != "2026-07-21T12:00:00Z" ||
		health.ServiceHealth[1].Status != "not_reloaded" {
		t.Fatalf("valid service health was not retained normalized: %#v", health.ServiceHealth)
	}
}

func newTestServerWithStore(st store.Store, allowDirectApply bool) *Server {
	return newTestServerWithConfig(st, dns.NewMockProvider(nil), allowDirectApply, false)
}

func newTestServerWithConfig(st store.Store, provider dns.Provider, allowDirectApply bool, enableWorkflowExecution bool) *Server {
	return newTestServerWithSlice7Config(st, provider, ServerConfig{
		Version:                    "test",
		AllowDirectDNSApply:        allowDirectApply,
		EnableWorkflowDNSExecution: enableWorkflowExecution,
	})
}

func newTestServerWithSlice7Config(st store.Store, provider dns.Provider, cfg ServerConfig) *Server {
	cfg.Version = "test"
	cfg.Store = st
	cfg.DNSProvider = provider
	cfg.Logger = slog.New(slog.NewTextHandler(testDiscard{}, nil))
	return NewServer(cfg)
}

func newAuthenticatedTestServer(t *testing.T, allowDirectApply bool) (*Server, string) {
	return newAuthenticatedTestServerWithRoles(t, allowDirectApply, []string{rbac.RolePlatformAdmin})
}

func newAuthenticatedTestServerWithRoles(t *testing.T, allowDirectApply bool, roles []string) (*Server, string) {
	srv, token, _ := newAuthenticatedSeedServer(t, allowDirectApply, roles)
	return srv, token
}

func newAuthenticatedSeedServer(t *testing.T, allowDirectApply bool, roles []string) (*Server, string, *store.SeedStore) {
	t.Helper()
	st := store.NewSeedStore()
	rawToken := addAuthenticatedUser(t, st, "admin", roles)
	return newTestServerWithStore(st, allowDirectApply), rawToken, st
}

func addAuthenticatedUser(t *testing.T, st *store.SeedStore, username string, roles []string) string {
	t.Helper()
	hash, algorithm, err := auth.HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatalf("HashPassword returned error: %v", err)
	}
	user, err := st.CreateUser(context.Background(), store.UserCreate{
		Username:          username,
		DisplayName:       strings.Title(username),
		PasswordHash:      hash,
		PasswordAlgorithm: algorithm,
		Status:            "active",
		Roles:             roles,
	}, audit.Event{EventType: "test", Action: "test.user", ObjectType: "user", Result: "success"})
	if err != nil {
		t.Fatalf("CreateUser returned error: %v", err)
	}
	rawToken, tokenHash, prefix, err := auth.NewSessionToken()
	if err != nil {
		t.Fatalf("NewSessionToken returned error: %v", err)
	}
	if _, err := st.CreateSession(context.Background(), store.SessionCreate{
		TokenHash:   tokenHash,
		TokenPrefix: prefix,
		UserID:      user.ID,
		ExpiresAt:   time.Now().UTC().Add(time.Hour),
	}); err != nil {
		t.Fatalf("CreateSession returned error: %v", err)
	}
	return rawToken
}

func authorize(req *http.Request, token string) {
	req.Header.Set("Authorization", "Bearer "+token)
}

func assertResponseRequestID(t *testing.T, rec *httptest.ResponseRecorder, want string) {
	t.Helper()
	if got := responseRequestID(t, rec); got != want {
		t.Fatalf("response request id=%q, want %q body=%s", got, want, rec.Body.String())
	}
}

func responseRequestID(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	header := rec.Header().Get("X-Request-ID")
	var envelope responseEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode response envelope: %v body=%s", err, rec.Body.String())
	}
	if envelope.Meta.RequestID != header {
		t.Fatalf("response request id header=%q meta=%q body=%s", header, envelope.Meta.RequestID, rec.Body.String())
	}
	return header
}

func hasAuditEvent(events []audit.Event, action string, result string) bool {
	for _, event := range events {
		if event.Action == action && event.Result == result && event.ActorID != "" && event.ErrorCode != "" {
			return true
		}
	}
	return false
}

func hasAuditEventWithCode(events []audit.Event, action string, result string, errorCode string) bool {
	for _, event := range events {
		if event.Action == action && event.Result == result && event.ErrorCode == errorCode {
			return true
		}
	}
	return false
}

func fmtAny(value any) string {
	data, _ := json.Marshal(value)
	return string(data)
}

func createWorkflowRecordRequest(t *testing.T, srv *Server, token string, zoneID string, name string, value string) models.ChangeRequest {
	t.Helper()
	body := fmt.Sprintf(`{
		"title":"Create %s",
		"description":"test workflow request",
		"reason":"test",
		"zoneId":"%s",
		"items":[{
			"operation":"upsert_record",
			"zoneId":"%s",
			"record":{"name":"%s","type":"A","ttl":300,"value":"%s","owner":"qa"}
		}]
	}`, name, zoneID, zoneID, name, value)
	return createWorkflowRequestFromBody(t, srv, token, body, name)
}

func createWorkflowRequestFromBody(t *testing.T, srv *Server, token string, body string, keySuffix string) models.ChangeRequest {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/change-requests", bytes.NewBufferString(body))
	req.Header.Set("Idempotency-Key", "test-workflow-create-"+keySuffix)
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("unexpected create change request status: %d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data models.ChangeRequest `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode change request response: %v", err)
	}
	return envelope.Data
}

func submitWorkflowRequest(t *testing.T, srv *Server, token string, id string) models.ChangeRequest {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/change-requests/"+id+"/submit", nil)
	req.Header.Set("Idempotency-Key", "test-workflow-submit-"+id)
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("unexpected submit status: %d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data models.ChangeRequest `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode submit response: %v", err)
	}
	return envelope.Data
}

func approveWorkflowRequest(t *testing.T, srv *Server, token string, id string) models.ChangeRequest {
	t.Helper()
	return approveWorkflowRequestWithKey(t, srv, token, id, "test-workflow-approve-"+id)
}

func approveWorkflowRequestWithKey(t *testing.T, srv *Server, token string, id string, key string) models.ChangeRequest {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/change-requests/"+id+"/approve", bytes.NewBufferString(`{"note":"approved"}`))
	req.Header.Set("Idempotency-Key", key)
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("unexpected approve status: %d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data models.ChangeRequest `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode approve response: %v", err)
	}
	return envelope.Data
}

func executeWorkflowRequest(t *testing.T, srv *Server, token string, id string, key string) models.ChangeRequest {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/change-requests/"+id+"/execute", nil)
	req.Header.Set("Idempotency-Key", key)
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("unexpected execute status: %d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data models.ChangeRequest `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode execute response: %v", err)
	}
	return envelope.Data
}

func enrollTestNode(t *testing.T, srv *Server, adminToken string, hostname string) (models.Node, string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/enrollment-tokens", bytes.NewBufferString(`{"allowedRoles":["resolver","edge"],"allowedSite":"DC1"}`))
	req.Header.Set("Idempotency-Key", "test-node-enrollment-token-"+hostname)
	authorize(req, adminToken)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("unexpected enrollment token status: %d body=%s", rec.Code, rec.Body.String())
	}
	var tokenEnvelope struct {
		Data nodeEnrollmentTokenResponse `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &tokenEnvelope); err != nil {
		t.Fatalf("decode enrollment token: %v", err)
	}
	body := fmt.Sprintf(`{"token":%q,"hostname":%q,"site":"DC1","roles":["resolver"],"agentVersion":"test"}`, tokenEnvelope.Data.Token, hostname)
	enroll := httptest.NewRequest(http.MethodPost, "/api/v1/agent/enroll", bytes.NewBufferString(body))
	enrollRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(enrollRec, enroll)
	if enrollRec.Code != http.StatusCreated {
		t.Fatalf("unexpected enroll status: %d body=%s", enrollRec.Code, enrollRec.Body.String())
	}
	var enrollEnvelope struct {
		Data agentEnrollResponse `json:"data"`
	}
	if err := json.Unmarshal(enrollRec.Body.Bytes(), &enrollEnvelope); err != nil {
		t.Fatalf("decode enroll: %v", err)
	}
	return enrollEnvelope.Data.Node, enrollEnvelope.Data.NodeCredential
}

type testDiscard struct{}

func (testDiscard) Write(p []byte) (int, error) {
	return len(p), nil
}
