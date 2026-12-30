package service

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"time"

	"hexdns.local/agent/internal/config"
	"hexdns.local/agent/internal/diagnostics"
	"hexdns.local/agent/internal/health"
	"hexdns.local/agent/internal/preflight"
	"hexdns.local/agent/internal/state"
)

func New(cfg config.Config, logger *slog.Logger) *http.Server {
	if logger == nil {
		logger = slog.Default()
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, health.Local())
	})
	mux.HandleFunc("GET /preflightz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, preflight.RunDefault(cfg.ManagerPort()))
	})
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		if !cfg.MetricsHTTPEndpointEnabled {
			http.NotFound(w, r)
			return
		}
		st, _ := state.Load(cfg.StateDir)
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		_, _ = w.Write([]byte(diagnostics.Metrics(cfg, st)))
	})

	return &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           requestLogger(logger, mux),
		ReadHeaderTimeout: 5 * time.Second,
	}
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func requestLogger(logger *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		next.ServeHTTP(w, r)
		logger.Info("agent request", "method", r.Method, "path", r.URL.Path, "duration_ms", time.Since(start).Milliseconds())
	})
}
