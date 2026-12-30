package api

import (
	"net/http"
	"net/url"
	"sort"
	"strings"

	"hexdns.local/manager-api/internal/auth"
	"hexdns.local/manager-api/internal/models"
	"hexdns.local/manager-api/internal/store"
)

var secureDNSCertificateLifecycle = models.SecureDNSCertificateLifecycle{
	Owner:              "approved-site-pki-or-securecommkit-hexshield",
	HexDNSRole:         "certificate-metadata-and-temporary-acme-dns01-proof-only",
	SupportsIssue:      false,
	SupportsRenewal:    false,
	SupportsRevocation: false,
	ACMEDNS01TXTOnly:   true,
}

type secureDNSPolicyRequest struct {
	Name              string   `json:"name"`
	Enabled           bool     `json:"enabled"`
	Mode              string   `json:"mode"`
	Site              string   `json:"site"`
	Protocols         []string `json:"protocols"`
	CAMode            string   `json:"caMode"`
	MinTLSVersion     string   `json:"minTlsVersion"`
	RequireClientAuth bool     `json:"requireClientAuth"`
}

type secureDNSListenerRequest struct {
	PolicyID string `json:"policyId"`
	Name     string `json:"name"`
	NodeID   string `json:"nodeId"`
	Site     string `json:"site"`
	Service  string `json:"service"`
	Protocol string `json:"protocol"`
	Address  string `json:"address"`
	Port     int    `json:"port"`
	CertID   string `json:"certId"`
	CertFile string `json:"certFile"`
	KeyFile  string `json:"keyFile"`
	CAFile   string `json:"caFile"`
	Path     string `json:"path"`
	Enabled  bool   `json:"enabled"`
}

const maxSecureDNSPolicyBodyBytes int64 = 16 * 1024
const maxSecureDNSListenerBodyBytes int64 = 16 * 1024

func (s *Server) listSecureDNSPolicies(w http.ResponseWriter, r *http.Request) {
	if rejectSecureDNSReadQuery(w, r, "secure DNS policy inventory") {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	policies, err := s.store.ListSecureDNSPolicies(r.Context())
	if err != nil {
		s.writeStoreError(w, r, err, "SECURE_DNS_POLICY_LIST_FAILED", "could not list secure DNS policies")
		return
	}
	writeJSON(w, r, http.StatusOK, policies)
}

func (s *Server) createSecureDNSPolicy(w http.ResponseWriter, r *http.Request) {
	if rejectSecureDNSMutationQuery(w, r, "secure DNS policy creation") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	var payload secureDNSPolicyRequest
	if !decodeRequiredJSON(w, r, &payload, maxSecureDNSPolicyBodyBytes) {
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	if payload.Enabled && !s.secureDNSEnabled {
		event := s.auditEventForActor(r, actor, idempotencyKey, "secure_dns.policy.denied", "secure_dns_policy", "")
		event.Result = "denied"
		event.ErrorCode = "SECURE_DNS_DISABLED"
		event.ErrorMessage = "secure DNS transports are disabled by default"
		_, _ = s.store.AppendAudit(r.Context(), event)
		writeError(w, r, http.StatusConflict, "SECURE_DNS_DISABLED", "secure DNS transports are disabled by default; set HEXDNS_SECURE_DNS_ENABLED=true before enabling listeners")
		return
	}
	warnings := secureDNSProtocolWarnings(payload.Protocols)
	if !s.secureDNSEnabled {
		warnings = append(warnings, "secure DNS transport execution is disabled by default")
	}
	policy, err := s.store.SaveSecureDNSPolicy(r.Context(), store.SecureDNSPolicySet{
		Name:              payload.Name,
		Enabled:           payload.Enabled,
		Mode:              firstNonEmpty(payload.Mode, "planning"),
		Site:              payload.Site,
		Protocols:         payload.Protocols,
		CAMode:            firstNonEmpty(payload.CAMode, "internal-ca"),
		MinTLSVersion:     firstNonEmpty(payload.MinTLSVersion, "1.2"),
		RequireClientAuth: payload.RequireClientAuth,
		Status:            secureDNSStatus(payload.Enabled, s.secureDNSEnabled),
		Warnings:          warnings,
	}, s.auditEventForActor(r, actor, idempotencyKey, "secure_dns.policy.created", "secure_dns_policy", ""))
	if err != nil {
		s.writeStoreError(w, r, err, "SECURE_DNS_POLICY_CREATE_FAILED", "could not create secure DNS policy")
		return
	}
	writeJSON(w, r, http.StatusCreated, policy)
}

func (s *Server) listSecureDNSListeners(w http.ResponseWriter, r *http.Request) {
	if rejectSecureDNSReadQuery(w, r, "secure DNS listener inventory") {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	listeners, err := s.store.ListSecureDNSListeners(r.Context())
	if err != nil {
		s.writeStoreError(w, r, err, "SECURE_DNS_LISTENER_LIST_FAILED", "could not list secure DNS listeners")
		return
	}
	writeJSON(w, r, http.StatusOK, listeners)
}

func (s *Server) createSecureDNSListener(w http.ResponseWriter, r *http.Request) {
	if rejectSecureDNSMutationQuery(w, r, "secure DNS listener creation") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	var payload secureDNSListenerRequest
	if !decodeRequiredJSON(w, r, &payload, maxSecureDNSListenerBodyBytes) {
		return
	}
	if strings.TrimSpace(payload.Protocol) == "" {
		writeFieldError(w, r, http.StatusBadRequest, "SECURE_DNS_PROTOCOL_REQUIRED", "protocol is required", "protocol")
		return
	}
	if !secureDNSPathReferencesSafe(payload.CertFile, payload.KeyFile, payload.CAFile) {
		writeFieldError(w, r, http.StatusBadRequest, "SECURE_DNS_SECRET_MATERIAL_REJECTED", "certificate fields must be file paths, not PEM or private key material", "keyFile")
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	if payload.Enabled && !s.secureDNSEnabled {
		event := s.auditEventForActor(r, actor, idempotencyKey, "secure_dns.listener.denied", "secure_dns_listener", "")
		event.Result = "denied"
		event.ErrorCode = "SECURE_DNS_DISABLED"
		event.ErrorMessage = "secure DNS transports are disabled by default"
		_, _ = s.store.AppendAudit(r.Context(), event)
		writeError(w, r, http.StatusConflict, "SECURE_DNS_DISABLED", "secure DNS transports are disabled by default; set HEXDNS_SECURE_DNS_ENABLED=true before enabling listeners")
		return
	}
	protocol := normalizeSecureDNSProtocolAPI(payload.Protocol)
	warnings := secureDNSProtocolWarnings([]string{protocol})
	if !s.secureDNSEnabled {
		warnings = append(warnings, "secure DNS listener is stored for planning/rendering only")
	}
	listener, err := s.store.SaveSecureDNSListener(r.Context(), store.SecureDNSListenerSet{
		PolicyID: payload.PolicyID,
		Name:     payload.Name,
		NodeID:   payload.NodeID,
		Site:     payload.Site,
		Service:  firstNonEmpty(payload.Service, "dnsdist"),
		Protocol: protocol,
		Address:  firstNonEmpty(payload.Address, "0.0.0.0"),
		Port:     payload.Port,
		CertID:   payload.CertID,
		CertFile: payload.CertFile,
		KeyFile:  payload.KeyFile,
		CAFile:   payload.CAFile,
		Path:     firstNonEmpty(payload.Path, "/dns-query"),
		Enabled:  payload.Enabled,
		Status:   secureDNSListenerStatusAPI(payload.Enabled, s.secureDNSEnabled, protocol),
		Warnings: warnings,
	}, s.auditEventForActor(r, actor, idempotencyKey, "secure_dns.listener.created", "secure_dns_listener", ""))
	if err != nil {
		s.writeStoreError(w, r, err, "SECURE_DNS_LISTENER_CREATE_FAILED", "could not create secure DNS listener")
		return
	}
	writeJSON(w, r, http.StatusCreated, listener)
}

func (s *Server) validateSecureDNSListener(w http.ResponseWriter, r *http.Request) {
	if rejectSecureDNSMutationQuery(w, r, "secure DNS listener validation") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	listener, err := s.store.GetSecureDNSListener(r.Context(), r.PathValue("id"))
	if err != nil {
		s.writeStoreError(w, r, err, "SECURE_DNS_LISTENER_GET_FAILED", "could not get secure DNS listener")
		return
	}
	status := "planned"
	message := "secure DNS listener is planned; live encrypted transport validation is deferred until explicitly enabled"
	if !listener.Supported || strings.EqualFold(listener.Protocol, "doq") {
		status = "unsupported"
		message = "listener protocol is not proven by the current dnsdist runtime foundation"
	} else if !s.secureDNSEnabled {
		status = "disabled"
		message = "secure DNS transports are disabled by default"
	} else if !listener.Enabled {
		status = "disabled"
		message = "listener is disabled"
	}
	result, err := s.store.RecordSecureDNSProbeResult(r.Context(), store.SecureDNSProbeResultSet{
		ListenerID: listener.ID,
		Protocol:   listener.Protocol,
		Status:     status,
		Supported:  listener.Supported,
		Message:    message,
	}, s.auditEventForActor(r, actor, idempotencyKey, "secure_dns.listener.validated", "secure_dns_listener", listener.ID))
	if err != nil {
		s.writeStoreError(w, r, err, "SECURE_DNS_VALIDATE_FAILED", "could not record secure DNS validation result")
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"listener": listener,
		"result":   result,
	})
}

func rejectSecureDNSMutationQuery(w http.ResponseWriter, r *http.Request, operation string) bool {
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
	writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", operation+" does not support query parameters; supply secure DNS fields in the JSON body when required", field)
	return true
}

func (s *Server) getSecureDNSStatus(w http.ResponseWriter, r *http.Request) {
	if rejectSecureDNSReadQuery(w, r, "secure DNS status read") {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	policies, err := s.store.ListSecureDNSPolicies(r.Context())
	if err != nil {
		s.writeStoreError(w, r, err, "SECURE_DNS_POLICY_LIST_FAILED", "could not list secure DNS policies")
		return
	}
	listeners, err := s.store.ListSecureDNSListeners(r.Context())
	if err != nil {
		s.writeStoreError(w, r, err, "SECURE_DNS_LISTENER_LIST_FAILED", "could not list secure DNS listeners")
		return
	}
	certs, err := s.store.ListSecureDNSCertificates(r.Context())
	if err != nil {
		s.writeStoreError(w, r, err, "SECURE_DNS_CERT_LIST_FAILED", "could not list secure DNS certificates")
		return
	}
	probes, err := s.store.ListSecureDNSProbeResults(r.Context(), "", 25)
	if err != nil {
		s.writeStoreError(w, r, err, "SECURE_DNS_PROBE_LIST_FAILED", "could not list secure DNS probe results")
		return
	}
	warnings := []string{}
	if !s.secureDNSEnabled {
		warnings = append(warnings, "secure DNS transports are disabled by default")
	}
	writeJSON(w, r, http.StatusOK, models.SecureDNSStatus{
		Enabled:              s.secureDNSEnabled,
		Policies:             policies,
		Listeners:            listeners,
		Certificates:         certs,
		CertificateLifecycle: secureDNSCertificateLifecycle,
		RecentProbeResults:   probes,
		SupportedProtocols:   []string{"dot", "doh"},
		UnsupportedProtocols: []string{"doq"},
		Warnings:             warnings,
	})
}

func rejectSecureDNSReadQuery(w http.ResponseWriter, r *http.Request, operation string) bool {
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
	writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", operation+" does not support query parameters", field)
	return true
}

func secureDNSStatus(enabled bool, configEnabled bool) string {
	if !configEnabled || !enabled {
		return "disabled"
	}
	return "planned"
}

func secureDNSListenerStatusAPI(enabled bool, configEnabled bool, protocol string) string {
	if strings.EqualFold(protocol, "doq") {
		return "unsupported"
	}
	if !configEnabled || !enabled {
		return "disabled"
	}
	return "planned"
}

func secureDNSProtocolWarnings(protocols []string) []string {
	warnings := []string{}
	for _, protocol := range protocols {
		if strings.EqualFold(normalizeSecureDNSProtocolAPI(protocol), "doq") {
			warnings = append(warnings, "DoQ is modeled but unsupported unless a future dnsdist QUIC-capable build is validated")
		}
	}
	return warnings
}

func normalizeSecureDNSProtocolAPI(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "dot", "tls":
		return "dot"
	case "doh", "https":
		return "doh"
	case "doq", "quic":
		return "doq"
	default:
		return strings.ToLower(strings.TrimSpace(value))
	}
}

func secureDNSPathReferencesSafe(values ...string) bool {
	for _, value := range values {
		lower := strings.ToLower(value)
		if strings.Contains(lower, "begin ") && strings.Contains(lower, "private key") {
			return false
		}
		if strings.Contains(lower, "private_key") || strings.Contains(lower, "cert private") {
			return false
		}
	}
	return true
}
