package api

import (
	"net/http"
	"net/url"
	"sort"
	"strings"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/auth"
	"hexdns.local/manager-api/internal/dnsprobe"
	"hexdns.local/manager-api/internal/models"
)

const dnsQueryUnsupportedQueryMessage = "DNS diagnostic query does not support URL query parameters; supply query fields in the JSON body"

type dnsQueryRequest struct {
	QueryName       string   `json:"queryName"`
	QueryType       string   `json:"queryType"`
	ExpectedAnswers []string `json:"expectedAnswers,omitempty"`
	ExpectedValue   string   `json:"expectedValue,omitempty"`
	Server          string   `json:"server,omitempty"`
	Port            int      `json:"port,omitempty"`
	Protocol        string   `json:"protocol,omitempty"`
	TimeoutMS       int      `json:"timeoutMs,omitempty"`
}

func (s *Server) queryDNS(w http.ResponseWriter, r *http.Request) {
	if rejectDNSDiagnosticQuery(w, r) {
		return
	}
	var payload dnsQueryRequest
	if !decodeJSON(w, r, &payload) {
		return
	}
	queryName := ensureDNSQueryDot(payload.QueryName)
	if queryName == "." {
		writeFieldError(w, r, http.StatusBadRequest, "DNS_QUERY_NAME_REQUIRED", "queryName is required", "queryName")
		return
	}
	queryType := strings.ToUpper(strings.TrimSpace(payload.QueryType))
	if queryType == "" {
		queryType = "A"
	}
	if !validRecordType(models.RecordType(queryType)) {
		writeFieldError(w, r, http.StatusBadRequest, "DNS_QUERY_TYPE_INVALID", "queryType must be a supported DNS record type", "queryType")
		return
	}
	server := strings.TrimSpace(payload.Server)
	if server == "" {
		server = s.dnsProbeServer
	}
	port := payload.Port
	if port <= 0 {
		port = s.dnsProbePort
	}
	protocol := strings.ToLower(strings.TrimSpace(payload.Protocol))
	if protocol == "" {
		protocol = s.dnsProbeProtocol
	}
	if protocol != "udp" && protocol != "tcp" {
		writeFieldError(w, r, http.StatusBadRequest, "DNS_QUERY_PROTOCOL_INVALID", "protocol must be udp or tcp", "protocol")
		return
	}
	timeoutMS := payload.TimeoutMS
	if timeoutMS <= 0 {
		timeoutMS = int(s.dnsProbeTimeout.Milliseconds())
	}
	if timeoutMS < 500 || timeoutMS > 10000 {
		writeFieldError(w, r, http.StatusBadRequest, "DNS_QUERY_TIMEOUT_INVALID", "timeoutMs must be between 500 and 10000", "timeoutMs")
		return
	}
	expected := append([]string{}, payload.ExpectedAnswers...)
	if strings.TrimSpace(payload.ExpectedValue) != "" {
		expected = append(expected, strings.TrimSpace(payload.ExpectedValue))
	}

	result := dnsprobe.Run(r.Context(), dnsprobe.Probe{
		Server:          server,
		Port:            port,
		Protocol:        protocol,
		QueryName:       queryName,
		QueryType:       queryType,
		ExpectedAnswers: expected,
		TimeoutMS:       timeoutMS,
	})
	if s.metrics != nil {
		s.metrics.IncDNSOperation("query", result.Status)
	}
	actor, _ := auth.ActorFromContext(r.Context())
	_, _ = s.store.AppendAudit(r.Context(), s.dnsQueryAuditEvent(r, actor, result))
	writeJSON(w, r, http.StatusOK, result)
}

func rejectDNSDiagnosticQuery(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.RawQuery == "" {
		return false
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", "query parameters must be valid URL-encoded values", "query")
		return true
	}
	names := make([]string, 0, len(query))
	for name := range query {
		names = append(names, name)
	}
	sort.Strings(names)
	field := "query"
	if len(names) > 0 {
		field = names[0]
	}
	writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", dnsQueryUnsupportedQueryMessage, field)
	return true
}

func ensureDNSQueryDot(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return "."
	}
	if strings.HasSuffix(value, ".") {
		return value
	}
	return value + "."
}

func (s *Server) dnsQueryAuditEvent(r *http.Request, actor auth.Actor, result dnsprobe.Result) audit.Event {
	return audit.Event{
		CorrelationID:    requestID(r),
		EventType:        "manager_api.dns",
		ActorUserID:      actorUserID(actor),
		ActorID:          actor.ID,
		ActorType:        actor.Type,
		ActorDisplayName: actor.DisplayName,
		SourceIP:         r.RemoteAddr,
		UserAgent:        r.UserAgent(),
		Action:           "dns.query",
		ObjectType:       "dns_query",
		ObjectID:         result.QueryName,
		AfterValue: map[string]any{
			"queryName": result.QueryName,
			"queryType": result.QueryType,
			"server":    result.Server,
			"port":      result.Port,
			"protocol":  result.Protocol,
			"rcode":     result.RCode,
			"answers":   result.Answers,
		},
		Result:       result.Status,
		ErrorCode:    dnsQueryAuditErrorCode(result),
		ErrorMessage: safeAuditMessage(result.Message),
	}
}

func dnsQueryAuditErrorCode(result dnsprobe.Result) string {
	if result.Status == "passed" {
		return ""
	}
	if result.RCode != "" && result.RCode != "NOERROR" {
		return "DNS_QUERY_" + result.RCode
	}
	return "DNS_QUERY_FAILED"
}
