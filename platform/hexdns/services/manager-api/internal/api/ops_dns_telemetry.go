package api

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hexdns.local/manager-api/internal/auth"
	"hexdns.local/manager-api/internal/telemetry"
)

func (s *Server) opsDNSQueryVolume(w http.ResponseWriter, r *http.Request) {
	s.opsDNSTelemetry(w, r, telemetry.KindQueryVolume)
}

func (s *Server) opsDNSResponseCodes(w http.ResponseWriter, r *http.Request) {
	s.opsDNSTelemetry(w, r, telemetry.KindResponseCodes)
}

func (s *Server) opsDNSCache(w http.ResponseWriter, r *http.Request) {
	s.opsDNSTelemetry(w, r, telemetry.KindCache)
}

func (s *Server) opsDNSDataQuality(w http.ResponseWriter, r *http.Request) {
	s.opsDNSTelemetry(w, r, telemetry.KindDataQuality)
}

func (s *Server) opsDNSTelemetry(w http.ResponseWriter, r *http.Request, kind string) {
	if s.dnsTelemetry == nil {
		writeError(w, r, http.StatusServiceUnavailable, "DNS_TELEMETRY_UNAVAILABLE", "DNS telemetry is not configured")
		return
	}
	request, err := parseDNSTelemetryRequest(r)
	if err != nil {
		writeFieldError(w, r, http.StatusBadRequest, "DNS_TELEMETRY_REQUEST_INVALID", "from, to, step, and filters must be within the documented bounds", "query")
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	principal := actor.PrincipalID
	if principal == "" {
		principal = actor.ID
	}
	response, err := s.dnsTelemetry.Query(r.Context(), principal, kind, request)
	if err != nil {
		writeDNSTelemetryError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "private, max-age=15")
	writeJSON(w, r, http.StatusOK, response)
}

func parseDNSTelemetryRequest(r *http.Request) (telemetry.Request, error) {
	values := r.URL.Query()
	allowed := map[string]bool{"from": true, "to": true, "step": true, "environmentId": true, "siteId": true, "nodeId": true, "plane": true}
	for key, entries := range values {
		if !allowed[key] || len(entries) != 1 {
			return telemetry.Request{}, telemetry.ErrInvalid
		}
	}
	to := time.Now().UTC()
	if value := values.Get("to"); value != "" {
		parsed, err := time.Parse(time.RFC3339, value)
		if err != nil {
			return telemetry.Request{}, err
		}
		to = parsed
	}
	from := to.Add(-24 * time.Hour)
	if value := values.Get("from"); value != "" {
		parsed, err := time.Parse(time.RFC3339, value)
		if err != nil {
			return telemetry.Request{}, err
		}
		from = parsed
	}
	var step time.Duration
	if value := values.Get("step"); value != "" {
		parsed, err := parseTelemetryStep(value)
		if err != nil {
			return telemetry.Request{}, err
		}
		step = parsed
	}
	return telemetry.Request{From: from, To: to, Step: step, EnvironmentID: values.Get("environmentId"), SiteID: values.Get("siteId"), NodeID: values.Get("nodeId"), Plane: values.Get("plane")}, nil
}

func parseTelemetryStep(value string) (time.Duration, error) {
	value = strings.TrimSpace(value)
	if seconds, err := strconv.Atoi(value); err == nil {
		return time.Duration(seconds) * time.Second, nil
	}
	return time.ParseDuration(value)
}

func writeDNSTelemetryError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, telemetry.ErrInvalid):
		writeError(w, r, http.StatusUnprocessableEntity, "DNS_TELEMETRY_REQUEST_UNPROCESSABLE", "DNS telemetry request exceeds the supported range or point budget")
	case errors.Is(err, telemetry.ErrRateLimited):
		w.Header().Set("Retry-After", "2")
		writeError(w, r, http.StatusTooManyRequests, "DNS_TELEMETRY_RATE_LIMITED", "DNS telemetry request rate exceeded")
	case errors.Is(err, telemetry.ErrDisabled):
		writeError(w, r, http.StatusServiceUnavailable, "DNS_TELEMETRY_DISABLED", "DNS telemetry is disabled")
	case errors.Is(err, context.DeadlineExceeded):
		writeError(w, r, http.StatusGatewayTimeout, "DNS_TELEMETRY_TIMEOUT", "DNS telemetry provider timed out")
	default:
		writeError(w, r, http.StatusBadGateway, "DNS_TELEMETRY_PROVIDER_ERROR", "DNS telemetry provider request failed")
	}
}
