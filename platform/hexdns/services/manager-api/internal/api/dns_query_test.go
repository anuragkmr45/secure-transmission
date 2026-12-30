package api

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hexdns.local/manager-api/internal/dns"
	"hexdns.local/manager-api/internal/rbac"
	"hexdns.local/manager-api/internal/store"
)

func TestDNSQueryRejectsUnsupportedQueryBeforeProbeOrAudit(t *testing.T) {
	const querySecret = "query-dns-diagnostic-secret"
	st := store.NewSeedStore()
	token := addAuthenticatedUser(t, st, "dns-query-admin", []string{rbac.RolePlatformAdmin})
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{})
	auditsBefore := len(st.AuditEvents())

	body := `{"queryName":"query-diagnostic.example","queryType":"A","server":"127.0.0.1","port":1,"protocol":"udp","timeoutMs":500}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/dns/query?server="+querySecret, bytes.NewBufferString(body))
	authorize(req, token)
	rec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_QUERY_PARAMETER" {
		t.Fatalf("query-bearing DNS diagnostic status/code=%d/%s body=%s, want query rejection", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), querySecret) || strings.Contains(rec.Body.String(), "query-diagnostic.example") {
		t.Fatalf("query-bearing DNS diagnostic exposed query or probe material: %s", rec.Body.String())
	}
	if len(st.AuditEvents()) != auditsBefore {
		t.Fatalf("query-bearing DNS diagnostic appended audit events: before=%d after=%d events=%#v",
			auditsBefore, len(st.AuditEvents()), st.AuditEvents()[auditsBefore:])
	}
}
