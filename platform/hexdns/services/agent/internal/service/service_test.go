package service

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hexdns.local/agent/internal/config"
	"hexdns.local/agent/internal/state"
)

func TestMetricsHTTPEndpointIsOptIn(t *testing.T) {
	cfg := config.Default()
	cfg.StateDir = t.TempDir()
	if err := state.Save(cfg.StateDir, state.State{ActiveConfigVersion: "v1"}); err != nil {
		t.Fatalf("save state: %v", err)
	}

	server := New(cfg, slog.New(slog.NewTextHandler(testDiscard{}, nil)))
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	server.Handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("default metrics status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec.Body.String() != "404 page not found\n" {
		t.Fatalf("default metrics exposed diagnostic body: %q", rec.Body.String())
	}
}

func TestMetricsHTTPEndpointCanBeExplicitlyEnabled(t *testing.T) {
	cfg := config.Default()
	cfg.MetricsHTTPEndpointEnabled = true
	cfg.StateDir = t.TempDir()
	if err := state.Save(cfg.StateDir, state.State{ActiveConfigVersion: "v1"}); err != nil {
		t.Fatalf("save state: %v", err)
	}

	server := New(cfg, slog.New(slog.NewTextHandler(testDiscard{}, nil)))
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	server.Handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("enabled metrics status=%d body=%s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Content-Type"); got != "text/plain; version=0.0.4" {
		t.Fatalf("enabled metrics content type=%q", got)
	}
	if body := rec.Body.String(); body == "" || !strings.Contains(body, "hexdns_agent_allow_apply") {
		t.Fatalf("enabled metrics body missing expected metric: %q", body)
	}
}

type testDiscard struct{}

func (testDiscard) Write(p []byte) (int, error) {
	return len(p), nil
}
