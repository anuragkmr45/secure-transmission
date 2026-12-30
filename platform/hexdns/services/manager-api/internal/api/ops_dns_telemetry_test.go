package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hexdns.local/manager-api/internal/telemetry"
)

func TestParseDNSTelemetryRequestDefaultsAndRejectsUnknownParameters(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/api/v1/ops/dns/query-volume?plane=recursive&step=1m&siteId=dc1", nil)
	parsed, err := parseDNSTelemetryRequest(req)
	if err != nil {
		t.Fatalf("parse request: %v", err)
	}
	if parsed.Step != time.Minute || parsed.SiteID != "dc1" || parsed.Plane != "recursive" || parsed.To.Sub(parsed.From) != 24*time.Hour {
		t.Fatalf("unexpected parsed request: %#v", parsed)
	}

	for _, query := range []string{"expression=up", "siteId=dc1&siteId=dc2", "step=garbage"} {
		req = httptest.NewRequest(http.MethodGet, "/api/v1/ops/dns/query-volume?"+query, nil)
		if _, err := parseDNSTelemetryRequest(req); err == nil {
			t.Fatalf("query %q was accepted", query)
		}
	}
}

func TestDNSTelemetryDisabledUsesSanitizedUnavailableEnvelope(t *testing.T) {
	srv, token := newAuthenticatedTestServer(t, false)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/ops/dns/query-volume", nil)
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "DNS_TELEMETRY_UNAVAILABLE") || strings.Contains(rec.Body.String(), "prometheus") {
		t.Fatalf("unexpected error envelope: %s", rec.Body.String())
	}
}

func TestDNSTelemetryErrorStatusMapping(t *testing.T) {
	for _, item := range []struct {
		err    error
		status int
		code   string
	}{
		{telemetry.ErrInvalid, http.StatusUnprocessableEntity, "DNS_TELEMETRY_REQUEST_UNPROCESSABLE"},
		{telemetry.ErrRateLimited, http.StatusTooManyRequests, "DNS_TELEMETRY_RATE_LIMITED"},
		{telemetry.ErrDisabled, http.StatusServiceUnavailable, "DNS_TELEMETRY_DISABLED"},
	} {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/ops/dns/query-volume", nil)
		rec := httptest.NewRecorder()
		writeDNSTelemetryError(rec, req, item.err)
		if rec.Code != item.status || !strings.Contains(rec.Body.String(), item.code) {
			t.Fatalf("error %v mapped to %d %s", item.err, rec.Code, rec.Body.String())
		}
	}
}
