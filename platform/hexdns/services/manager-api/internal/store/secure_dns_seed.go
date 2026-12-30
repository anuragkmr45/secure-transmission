package store

import (
	"context"
	"strings"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/models"
)

func (s *SeedStore) ListSecureDNSPolicies(ctx context.Context) ([]models.SecureDNSPolicy, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]models.SecureDNSPolicy, 0, len(s.secureDNSPolicies))
	for _, policy := range s.secureDNSPolicies {
		out = append(out, cloneSecureDNSPolicy(policy))
	}
	return out, nil
}

func (s *SeedStore) SaveSecureDNSPolicy(ctx context.Context, input SecureDNSPolicySet, event audit.Event) (models.SecureDNSPolicy, error) {
	if err := ctx.Err(); err != nil {
		return models.SecureDNSPolicy{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := nowString()
	policy := models.SecureDNSPolicy{
		ID:                nextID("secure-dns-policy", len(s.secureDNSPolicies)+1),
		Name:              firstNonEmptyStore(strings.TrimSpace(input.Name), "default-secure-dns-policy"),
		Enabled:           input.Enabled,
		Mode:              firstNonEmptyStore(strings.TrimSpace(input.Mode), "planning"),
		Site:              strings.TrimSpace(input.Site),
		Protocols:         normalizeSecureDNSProtocols(input.Protocols),
		CAMode:            firstNonEmptyStore(strings.TrimSpace(input.CAMode), "internal-ca"),
		MinTLSVersion:     firstNonEmptyStore(strings.TrimSpace(input.MinTLSVersion), "1.2"),
		RequireClientAuth: input.RequireClientAuth,
		Status:            firstNonEmptyStore(strings.TrimSpace(input.Status), statusForEnabled(input.Enabled)),
		Warnings:          append([]string(nil), input.Warnings...),
		CreatedAt:         now,
		UpdatedAt:         now,
	}
	if len(policy.Protocols) == 0 {
		policy.Protocols = []string{"dot", "doh"}
	}
	if containsString(policy.Protocols, "doq") {
		policy.Warnings = append(policy.Warnings, "DoQ is tracked as unsupported unless the runtime dnsdist build proves QUIC support")
	}
	s.secureDNSPolicies = append(s.secureDNSPolicies, policy)
	event.ObjectID = policy.ID
	event.AfterValue = policy
	s.appendAuditLocked(event)
	return cloneSecureDNSPolicy(policy), nil
}

func (s *SeedStore) ListSecureDNSListeners(ctx context.Context) ([]models.SecureDNSListener, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]models.SecureDNSListener, 0, len(s.secureDNSListeners))
	for _, listener := range s.secureDNSListeners {
		out = append(out, cloneSecureDNSListener(listener))
	}
	return out, nil
}

func (s *SeedStore) GetSecureDNSListener(ctx context.Context, id string) (models.SecureDNSListener, error) {
	if err := ctx.Err(); err != nil {
		return models.SecureDNSListener{}, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, listener := range s.secureDNSListeners {
		if listener.ID == id {
			return cloneSecureDNSListener(listener), nil
		}
	}
	return models.SecureDNSListener{}, ErrNotFound
}

func (s *SeedStore) SaveSecureDNSListener(ctx context.Context, input SecureDNSListenerSet, event audit.Event) (models.SecureDNSListener, error) {
	if err := ctx.Err(); err != nil {
		return models.SecureDNSListener{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := nowString()
	protocol := normalizeSecureDNSProtocol(input.Protocol)
	supported := secureDNSProtocolSupported(protocol)
	listener := models.SecureDNSListener{
		ID:        nextID("secure-dns-listener", len(s.secureDNSListeners)+1),
		PolicyID:  strings.TrimSpace(input.PolicyID),
		Name:      firstNonEmptyStore(strings.TrimSpace(input.Name), protocol+"-listener"),
		NodeID:    strings.TrimSpace(input.NodeID),
		Site:      strings.TrimSpace(input.Site),
		Service:   firstNonEmptyStore(strings.ToLower(strings.TrimSpace(input.Service)), "dnsdist"),
		Protocol:  protocol,
		Address:   firstNonEmptyStore(strings.TrimSpace(input.Address), "0.0.0.0"),
		Port:      secureDNSPort(input.Port, protocol),
		CertID:    strings.TrimSpace(input.CertID),
		CertFile:  strings.TrimSpace(input.CertFile),
		KeyFile:   strings.TrimSpace(input.KeyFile),
		CAFile:    strings.TrimSpace(input.CAFile),
		Path:      firstNonEmptyStore(strings.TrimSpace(input.Path), "/dns-query"),
		Enabled:   input.Enabled,
		Supported: supported,
		Status:    firstNonEmptyStore(strings.TrimSpace(input.Status), secureDNSListenerStatus(input.Enabled, supported)),
		Warnings:  append([]string(nil), input.Warnings...),
		CreatedAt: now,
		UpdatedAt: now,
	}
	if !supported {
		listener.Warnings = append(listener.Warnings, strings.ToUpper(protocol)+" is not proven in the current lab/runtime foundation")
	}
	s.secureDNSListeners = append(s.secureDNSListeners, listener)
	event.ObjectID = listener.ID
	event.AfterValue = listener
	s.appendAuditLocked(event)
	return cloneSecureDNSListener(listener), nil
}

func (s *SeedStore) ListSecureDNSCertificates(ctx context.Context) ([]models.SecureDNSCertificate, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]models.SecureDNSCertificate, 0, len(s.secureDNSCerts))
	for _, cert := range s.secureDNSCerts {
		out = append(out, cloneSecureDNSCertificate(cert))
	}
	return out, nil
}

func (s *SeedStore) SaveSecureDNSCertificate(ctx context.Context, input SecureDNSCertificateSet, event audit.Event) (models.SecureDNSCertificate, error) {
	if err := ctx.Err(); err != nil {
		return models.SecureDNSCertificate{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := nowString()
	cert := models.SecureDNSCertificate{
		ID:          nextID("secure-dns-cert", len(s.secureDNSCerts)+1),
		Name:        firstNonEmptyStore(strings.TrimSpace(input.Name), "secure-dns-certificate"),
		CommonName:  strings.TrimSpace(input.CommonName),
		SANs:        append([]string(nil), input.SANs...),
		Issuer:      strings.TrimSpace(input.Issuer),
		CAMode:      firstNonEmptyStore(strings.TrimSpace(input.CAMode), "internal-ca"),
		CertFile:    strings.TrimSpace(input.CertFile),
		KeyFile:     strings.TrimSpace(input.KeyFile),
		CAFile:      strings.TrimSpace(input.CAFile),
		Fingerprint: strings.TrimSpace(input.Fingerprint),
		NotAfter:    strings.TrimSpace(input.NotAfter),
		Status:      firstNonEmptyStore(strings.TrimSpace(input.Status), "planned"),
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	s.secureDNSCerts = append(s.secureDNSCerts, cert)
	event.ObjectID = cert.ID
	event.AfterValue = cert
	s.appendAuditLocked(event)
	return cloneSecureDNSCertificate(cert), nil
}

func (s *SeedStore) RecordSecureDNSProbeResult(ctx context.Context, input SecureDNSProbeResultSet, event audit.Event) (models.SecureDNSProbeResult, error) {
	if err := ctx.Err(); err != nil {
		return models.SecureDNSProbeResult{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	result := models.SecureDNSProbeResult{
		ID:         nextID("secure-dns-probe", len(s.secureDNSProbes)+1),
		ListenerID: strings.TrimSpace(input.ListenerID),
		Protocol:   normalizeSecureDNSProtocol(input.Protocol),
		Status:     firstNonEmptyStore(strings.TrimSpace(input.Status), "unknown"),
		Supported:  input.Supported,
		Message:    strings.TrimSpace(input.Message),
		LatencyMs:  input.LatencyMs,
		CheckedAt:  nowString(),
	}
	s.secureDNSProbes = append(s.secureDNSProbes, result)
	event.ObjectID = result.ID
	event.AfterValue = result
	s.appendAuditLocked(event)
	return result, nil
}

func (s *SeedStore) ListSecureDNSProbeResults(ctx context.Context, listenerID string, limit int) ([]models.SecureDNSProbeResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if limit <= 0 {
		limit = 25
	}
	out := []models.SecureDNSProbeResult{}
	for i := len(s.secureDNSProbes) - 1; i >= 0 && len(out) < limit; i-- {
		if listenerID == "" || s.secureDNSProbes[i].ListenerID == listenerID {
			out = append(out, s.secureDNSProbes[i])
		}
	}
	return out, nil
}

func normalizeSecureDNSProtocols(input []string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, value := range input {
		protocol := normalizeSecureDNSProtocol(value)
		if protocol == "" || seen[protocol] {
			continue
		}
		seen[protocol] = true
		out = append(out, protocol)
	}
	return out
}

func normalizeSecureDNSProtocol(value string) string {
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

func secureDNSProtocolSupported(protocol string) bool {
	return protocol == "dot" || protocol == "doh"
}

func secureDNSPort(port int, protocol string) int {
	if port > 0 {
		return port
	}
	switch protocol {
	case "dot":
		return 853
	case "doh":
		return 443
	case "doq":
		return 853
	default:
		return 0
	}
}

func secureDNSListenerStatus(enabled bool, supported bool) string {
	if !supported {
		return "unsupported"
	}
	return statusForEnabled(enabled)
}

func statusForEnabled(enabled bool) string {
	if enabled {
		return "planned"
	}
	return "disabled"
}

func containsString(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}

func cloneSecureDNSPolicy(policy models.SecureDNSPolicy) models.SecureDNSPolicy {
	policy.Protocols = append([]string(nil), policy.Protocols...)
	policy.Warnings = append([]string(nil), policy.Warnings...)
	return policy
}

func cloneSecureDNSListener(listener models.SecureDNSListener) models.SecureDNSListener {
	listener.Warnings = append([]string(nil), listener.Warnings...)
	return listener
}

func cloneSecureDNSCertificate(cert models.SecureDNSCertificate) models.SecureDNSCertificate {
	cert.SANs = append([]string(nil), cert.SANs...)
	return cert
}
