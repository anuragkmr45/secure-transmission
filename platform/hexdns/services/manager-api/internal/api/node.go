package api

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/auth"
	"hexdns.local/manager-api/internal/models"
	"hexdns.local/manager-api/internal/pki"
	"hexdns.local/manager-api/internal/signing"
	"hexdns.local/manager-api/internal/store"
	"hexdns.local/manager-api/internal/validation"
)

type nodeCredentialContextKey struct{}

const agentDesiredStateClaimLease = 5 * time.Minute

type desiredStatePrepareContext struct {
	Actor          auth.Actor
	IdempotencyKey string
	CorrelationID  string
}

const (
	maxNodeEnrollmentTokenBodyBytes           int64 = 4 * 1024
	maxAgentEnrollBodyBytes                   int64 = 128 * 1024
	maxNodePatchBodyBytes                     int64 = 16 * 1024
	maxNodeDesiredStateBodyBytes              int64 = 1024 * 1024
	maxNodeDeliveryDispositionBodyBytes       int64 = 4 * 1024
	maxAgentDesiredStateClaimRenewalBodyBytes int64 = 512
	maxAgentConfigApplyResultBodyBytes        int64 = 1024 * 1024
	maxNodeCertificateRevokeBodyBytes         int64 = 512
	maxAgentCertificateRenewBodyBytes         int64 = 16 * 1024
	maxAgentHeartbeatBodyBytes                int64 = 1024 * 1024
	maxAgentPreflightBodyBytes                int64 = 512 * 1024
	maxAgentServiceHealthBodyBytes            int64 = 512 * 1024
	maxAgentPreflightChecks                         = 64
	maxAgentPreflightCheckNameBytes                 = 128
	maxAgentPreflightCheckStatusBytes               = 32
	maxAgentPreflightCheckDetailBytes               = 4096
	maxAgentServiceHealthEntries                    = 128
	maxAgentServiceHealthNameBytes                  = 128
	maxAgentServiceHealthDetailBytes                = 4096
	maxAgentHeartbeatMessages                       = 32
	maxAgentHeartbeatMessageBytes                   = 4096
)

var errAgentZoneDeliveryFenceScope = errors.New("required zone delivery fences do not cover the desired-state zone scope")

type agentDesiredStateClaimRenewalRequest struct {
	TaskID     string `json:"taskId"`
	ClaimToken string `json:"claimToken"`
}

func withNodeCredential(ctx context.Context, credential store.NodeCredential) context.Context {
	return context.WithValue(ctx, nodeCredentialContextKey{}, credential)
}

func nodeCredentialFromContext(ctx context.Context) (store.NodeCredential, bool) {
	credential, ok := ctx.Value(nodeCredentialContextKey{}).(store.NodeCredential)
	return credential, ok
}

type nodeEnrollmentTokenRequest struct {
	AllowedRoles []models.NodeRole `json:"allowedRoles"`
	AllowedSite  string            `json:"allowedSite"`
	ExpiresAt    string            `json:"expiresAt"`
}

type nodeEnrollmentTokenResponse struct {
	Token           string                     `json:"token"`
	EnrollmentToken models.NodeEnrollmentToken `json:"enrollmentToken"`
}

type agentEnrollRequest struct {
	Token        string            `json:"token"`
	Hostname     string            `json:"hostname"`
	Site         string            `json:"site"`
	ManagementIP string            `json:"managementIp"`
	Roles        []models.NodeRole `json:"roles"`
	Capabilities []string          `json:"capabilities,omitempty"`
	AgentVersion string            `json:"agentVersion"`
	CSRPem       string            `json:"csrPem"`
}

type agentEnrollResponse struct {
	Node                   models.Node `json:"node"`
	NodeCredential         string      `json:"nodeCredential"`
	CredentialPrefix       string      `json:"credentialPrefix"`
	NodeCertificate        string      `json:"nodeCertificate,omitempty"`
	CACertificate          string      `json:"caCertificate,omitempty"`
	CertificateFingerprint string      `json:"certificateFingerprint,omitempty"`
	CertificateExpiresAt   string      `json:"certificateExpiresAt,omitempty"`
}

type agentCredentialRotateResponse struct {
	Node                        models.Node `json:"node"`
	NodeCredential              string      `json:"nodeCredential"`
	CredentialPrefix            string      `json:"credentialPrefix"`
	CredentialExpiresAt         string      `json:"credentialExpiresAt,omitempty"`
	PreviousCredentialExpiresAt string      `json:"previousCredentialExpiresAt"`
}

type agentCertificateRenewRequest struct {
	CSRPem string `json:"csrPem"`
}

type agentCertificateRenewResponse struct {
	NodeCertificate        string `json:"nodeCertificate"`
	CACertificate          string `json:"caCertificate"`
	CertificateFingerprint string `json:"certificateFingerprint"`
	CertificateExpiresAt   string `json:"certificateExpiresAt"`
}

type nodeCertificateRevokeRequest struct {
	Fingerprint string `json:"fingerprint"`
}

type nodePatchRequest struct {
	Hostname     *string            `json:"hostname"`
	Site         *string            `json:"site"`
	ManagementIP *string            `json:"managementIp"`
	Roles        *[]models.NodeRole `json:"roles"`
	Status       *models.NodeStatus `json:"status"`
}

type nodeDesiredStateRequest struct {
	ConfigVersion      string                               `json:"configVersion"`
	Roles              []models.NodeRole                    `json:"roles"`
	Site               string                               `json:"site"`
	InternalZones      []string                             `json:"internalZones"`
	TrustedCIDRs       []string                             `json:"trustedCidrs"`
	AuthServers        []string                             `json:"authServers"`
	ResolverPool       []string                             `json:"resolverPool"`
	TrustAnchors       []models.TrustAnchor                 `json:"trustAnchors"`
	SecureDNSListeners []models.SecureDNSListener           `json:"secureDnsListeners"`
	ActivationProbes   []models.DesiredStateActivationProbe `json:"activationProbes"`
	ZoneIDs            []string                             `json:"zoneIds"`
	ServicePorts       map[string]int                       `json:"servicePorts"`
	StrictAirgap       *bool                                `json:"strictAirgap"`
	RenderedConfig     map[string]string                    `json:"renderedConfig"`
	Checksum           string                               `json:"checksum"`
}

func (s *Server) requireNodeAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		credential, ok := s.authenticateNodeRequest(w, r)
		if !ok {
			return
		}
		actor := auth.Actor{
			ID:          credential.Node.ID,
			Type:        auth.ActorTypeNode,
			PrincipalID: credential.Node.ID,
			DisplayName: credential.Node.Hostname,
		}
		ctx := auth.WithActor(r.Context(), actor)
		ctx = withNodeCredential(ctx, credential)
		next(w, r.WithContext(ctx))
	}
}

func (s *Server) authenticateNodeRequest(w http.ResponseWriter, r *http.Request) (store.NodeCredential, bool) {
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		fingerprint := pki.FingerprintCertificate(r.TLS.PeerCertificates[0])
		node, err := s.store.GetNodeByCertificateFingerprint(r.Context(), fingerprint)
		if err == nil {
			return store.NodeCredential{NodeID: node.ID, Node: node}, true
		}
		if s.tlsRequireClientCertForAgent {
			writeError(w, r, http.StatusUnauthorized, "NODE_UNAUTHENTICATED", "invalid node client certificate")
			return store.NodeCredential{}, false
		}
	}
	if s.tlsRequireClientCertForAgent {
		writeError(w, r, http.StatusUnauthorized, "NODE_UNAUTHENTICATED", "node client certificate is required")
		return store.NodeCredential{}, false
	}
	return s.authenticateNodeBearerRequest(w, r)
}

func (s *Server) authenticateNodeBearerRequest(w http.ResponseWriter, r *http.Request) (store.NodeCredential, bool) {
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		writeError(w, r, http.StatusUnauthorized, "NODE_UNAUTHENTICATED", "invalid node credential")
		return store.NodeCredential{}, false
	}
	header := values[0]
	if header == "" || !strings.HasPrefix(strings.ToLower(header), "bearer ") {
		writeError(w, r, http.StatusUnauthorized, "NODE_UNAUTHENTICATED", "missing node bearer credential")
		return store.NodeCredential{}, false
	}
	rawToken := header[len("Bearer "):]
	if !validNodeTokenText(rawToken) {
		writeError(w, r, http.StatusUnauthorized, "NODE_UNAUTHENTICATED", "invalid node credential")
		return store.NodeCredential{}, false
	}
	credential, err := s.store.GetNodeCredentialByHash(r.Context(), auth.HashBearerToken(rawToken))
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "NODE_UNAUTHENTICATED", "invalid node credential")
		return store.NodeCredential{}, false
	}
	return credential, true
}

func validNodeTokenText(value string) bool {
	if value == "" || len(value) > 512 || value != strings.TrimSpace(value) || !utf8.ValidString(value) || strings.ContainsRune(value, utf8.RuneError) || strings.ContainsFunc(value, unicode.IsControl) {
		return false
	}
	return true
}

func (s *Server) createNodeEnrollmentToken(w http.ResponseWriter, r *http.Request) {
	if rejectNodeEnrollmentTokenCreatePostQuery(w, r) {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	var payload nodeEnrollmentTokenRequest
	if !decodeRequiredJSON(w, r, &payload, maxNodeEnrollmentTokenBodyBytes) {
		return
	}
	expiresAt, ok := parseOptionalFutureTime(w, r, payload.ExpiresAt, "expiresAt")
	if !ok {
		return
	}
	rawToken, tokenHash, tokenPrefix, err := auth.NewEnrollmentToken()
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "ENROLLMENT_TOKEN_CREATE_FAILED", "could not create enrollment token")
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	token, err := s.store.CreateNodeEnrollmentToken(r.Context(), store.NodeEnrollmentTokenCreate{
		TokenHash:    tokenHash,
		TokenPrefix:  tokenPrefix,
		AllowedRoles: payload.AllowedRoles,
		AllowedSite:  payload.AllowedSite,
		ExpiresAt:    expiresAt,
		CreatedBy:    actor.ID,
	}, s.auditEventForActor(r, actor, idempotencyKey, "node.enrollment_token.create", "node_enrollment_token", ""))
	if err != nil {
		s.writeStoreError(w, r, err, "ENROLLMENT_TOKEN_CREATE_FAILED", "could not create enrollment token")
		return
	}
	writeJSON(w, r, http.StatusCreated, nodeEnrollmentTokenResponse{Token: rawToken, EnrollmentToken: token})
}

func rejectNodeEnrollmentTokenCreatePostQuery(w http.ResponseWriter, r *http.Request) bool {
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
	writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", "node enrollment-token creation does not support query parameters; supply token constraints in the JSON body", field)
	return true
}

func (s *Server) listNodeEnrollmentTokens(w http.ResponseWriter, r *http.Request) {
	if rejectNodeEnrollmentTokenListQuery(w, r) {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	tokens, err := s.store.ListNodeEnrollmentTokens(r.Context())
	if err != nil {
		s.writeStoreError(w, r, err, "ENROLLMENT_TOKEN_LIST_FAILED", "could not list enrollment tokens")
		return
	}
	writeJSON(w, r, http.StatusOK, tokens)
}

func rejectNodeEnrollmentTokenListQuery(w http.ResponseWriter, r *http.Request) bool {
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
	writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", "node enrollment-token inventory does not support query parameters", field)
	return true
}

func (s *Server) revokeNodeEnrollmentToken(w http.ResponseWriter, r *http.Request) {
	if rejectNodeEnrollmentTokenRevokeQuery(w, r) {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	token, err := s.store.RevokeNodeEnrollmentToken(r.Context(), r.PathValue("id"), s.auditEventForActor(r, actor, idempotencyKey, "node.enrollment_token.revoke", "node_enrollment_token", r.PathValue("id")))
	if err != nil {
		s.writeStoreError(w, r, err, "ENROLLMENT_TOKEN_REVOKE_FAILED", "could not revoke enrollment token")
		return
	}
	writeJSON(w, r, http.StatusOK, token)
}

func rejectNodeEnrollmentTokenRevokeQuery(w http.ResponseWriter, r *http.Request) bool {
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
	writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", "node enrollment-token revocation does not support query parameters", field)
	return true
}

func (s *Server) enrollAgent(w http.ResponseWriter, r *http.Request) {
	if rejectAgentEnrollmentPostQuery(w, r) {
		return
	}
	var payload agentEnrollRequest
	if !decodeRequiredJSON(w, r, &payload, maxAgentEnrollBodyBytes) {
		return
	}
	if strings.TrimSpace(payload.Token) == "" {
		writeFieldError(w, r, http.StatusBadRequest, "ENROLLMENT_TOKEN_REQUIRED", "enrollment token is required", "token")
		return
	}
	if !validNodeTokenText(payload.Token) {
		writeFieldError(w, r, http.StatusBadRequest, "ENROLLMENT_TOKEN_INVALID", "enrollment token is invalid", "token")
		return
	}
	if strings.TrimSpace(payload.Hostname) == "" {
		writeFieldError(w, r, http.StatusBadRequest, "NODE_HOSTNAME_REQUIRED", "hostname is required", "hostname")
		return
	}
	if field, code, message, ok := validateAgentEnrollRequest(payload); !ok {
		writeFieldError(w, r, http.StatusBadRequest, code, message, field)
		return
	}
	rawCredential, credentialHash, credentialPrefix, err := auth.NewNodeCredential()
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "NODE_CREDENTIAL_CREATE_FAILED", "could not create node credential")
		return
	}
	var credentialExpiresAt *time.Time
	if s.nodeCredentialTTL > 0 {
		expiresAt := time.Now().UTC().Add(s.nodeCredentialTTL)
		credentialExpiresAt = &expiresAt
	}
	var signed agentEnrollResponse
	var certExpiresAt *time.Time
	var certFingerprint string
	var certSubject string
	if s.pkiManager != nil && s.pkiManager.Enabled() && strings.TrimSpace(payload.CSRPem) != "" {
		hostname := strings.TrimSpace(payload.Hostname)
		cert, err := s.pkiManager.SignCSRForIdentity(payload.CSRPem, 0, pki.CSRIdentity{
			CommonName: hostname,
			DNSNames:   []string{hostname},
		})
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "NODE_CSR_INVALID", "could not sign node CSR")
			return
		}
		certExpiresAt = &cert.ExpiresAt
		certFingerprint = cert.Fingerprint
		certSubject = cert.Subject
		signed.NodeCertificate = cert.CertificatePEM
		signed.CACertificate = cert.CACertificatePEM
		signed.CertificateFingerprint = cert.Fingerprint
		signed.CertificateExpiresAt = cert.ExpiresAt.UTC().Format(time.RFC3339Nano)
	}
	node, credential, err := s.store.EnrollNode(r.Context(), store.NodeEnroll{
		TokenHash:           auth.HashBearerToken(payload.Token),
		CredentialHash:      credentialHash,
		CredentialPrefix:    credentialPrefix,
		Hostname:            payload.Hostname,
		Site:                payload.Site,
		ManagementIP:        payload.ManagementIP,
		Roles:               payload.Roles,
		AgentVersion:        payload.AgentVersion,
		Capabilities:        append([]string(nil), payload.Capabilities...),
		CredentialExpiresAt: credentialExpiresAt,
		CertFingerprint:     certFingerprint,
		CertSubject:         certSubject,
		CertExpiresAt:       certExpiresAt,
	}, s.nodeAuditEvent(r, auth.Actor{ID: "enrollment", Type: auth.ActorTypeSystem, DisplayName: "Enrollment"}, "", "node.enrolled", "", "success", "", ""))
	if err != nil {
		s.writeStoreError(w, r, err, "NODE_ENROLL_FAILED", "could not enroll node")
		return
	}
	signed.Node = node
	signed.NodeCredential = rawCredential
	signed.CredentialPrefix = credential.TokenPrefix
	writeJSON(w, r, http.StatusCreated, signed)
}

func validateAgentEnrollRequest(payload agentEnrollRequest) (string, string, string, bool) {
	if !validAgentEnrollHostname(payload.Hostname) {
		return "hostname", "NODE_HOSTNAME_INVALID", "hostname is invalid", false
	}
	if payload.Site != "" && !validAgentTelemetryText(payload.Site, 128) {
		return "site", "NODE_SITE_INVALID", "site is invalid", false
	}
	if len(payload.Roles) > 32 {
		return "roles", "NODE_ROLES_INVALID", "roles are invalid", false
	}
	seenRoles := map[models.NodeRole]struct{}{}
	for _, role := range payload.Roles {
		if !validAgentEnrollRole(role) {
			return "roles", "NODE_ROLES_INVALID", "roles are invalid", false
		}
		if _, ok := seenRoles[role]; ok {
			return "roles", "NODE_ROLES_INVALID", "roles are invalid", false
		}
		seenRoles[role] = struct{}{}
	}
	if payload.ManagementIP != "" && !validAgentEnrollManagementIP(payload.ManagementIP) {
		return "managementIp", "NODE_MANAGEMENT_IP_INVALID", "management IP is invalid", false
	}
	if payload.AgentVersion != "" && !validAgentTelemetryText(payload.AgentVersion, 128) {
		return "agentVersion", "NODE_AGENT_VERSION_INVALID", "agent version is invalid", false
	}
	if !validAgentCapabilities(payload.Capabilities) {
		return "capabilities", "NODE_CAPABILITIES_INVALID", "capabilities are invalid", false
	}
	if payload.CSRPem != "" && !validAgentEnrollCSR(payload.CSRPem) {
		return "csrPem", "NODE_CSR_INVALID", "csrPem is invalid", false
	}
	return "", "", "", true
}

func validAgentCapabilities(values []string) bool {
	if len(values) > 32 {
		return false
	}
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		if value == "" || len(value) > 128 || value != strings.TrimSpace(value) || !validAgentTelemetryText(value, 128) {
			return false
		}
		for _, r := range value {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
		if _, ok := seen[value]; ok {
			return false
		}
		seen[value] = struct{}{}
	}
	return true
}

func validAgentEnrollRole(value models.NodeRole) bool {
	switch value {
	case models.NodeRoleAuthPrimary, models.NodeRoleAuthSecondary, models.NodeRoleResolver, models.NodeRoleEdge:
		return true
	default:
		return false
	}
}

func validAgentEnrollManagementIP(value string) bool {
	if value == "" || value != strings.TrimSpace(value) || !utf8.ValidString(value) || strings.ContainsRune(value, utf8.RuneError) || strings.ContainsFunc(value, unicode.IsControl) {
		return false
	}
	addr, err := netip.ParseAddr(value)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	return !addr.IsUnspecified() && !addr.IsMulticast() && addr.String() == value
}

func validAgentEnrollHostname(value string) bool {
	if value == "" || value != strings.TrimSpace(value) || len(value) > 253 || !utf8.ValidString(value) || strings.ContainsRune(value, utf8.RuneError) || strings.ContainsFunc(value, unicode.IsControl) {
		return false
	}
	canonical := strings.TrimSuffix(strings.ToLower(value), ".")
	if canonical == "" || value != canonical || strings.ContainsAny(value, "* ") {
		return false
	}
	for _, label := range strings.Split(canonical, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, char := range label {
			if (char >= 'a' && char <= 'z') || (char >= '0' && char <= '9') || char == '-' {
				continue
			}
			return false
		}
	}
	return true
}

func validAgentEnrollCSR(value string) bool {
	if value == "" || len(value) > 16*1024 || !utf8.ValidString(value) || strings.ContainsRune(value, utf8.RuneError) {
		return false
	}
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return false
	}
	block, rest := pem.Decode([]byte(trimmed))
	if block == nil || block.Type != "CERTIFICATE REQUEST" || len(block.Headers) != 0 || strings.TrimSpace(string(rest)) != "" {
		return false
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return false
	}
	return csr.CheckSignature() == nil
}

func rejectAgentEnrollmentPostQuery(w http.ResponseWriter, r *http.Request) bool {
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
	writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", "Agent enrollment does not support query parameters; supply enrollment fields in the JSON body", field)
	return true
}

func (s *Server) agentCredentialRotate(w http.ResponseWriter, r *http.Request) {
	if rejectAgentCredentialRotatePostQuery(w, r) {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	credential, ok := nodeCredentialFromContext(r.Context())
	if !ok || credential.ID == "" {
		if ok {
			bearerCredential, bearerOK := s.authenticateNodeBearerRequest(w, r)
			if !bearerOK {
				return
			}
			if credential.NodeID != "" && bearerCredential.NodeID != credential.NodeID {
				writeError(w, r, http.StatusUnauthorized, "NODE_UNAUTHENTICATED", "node bearer credential does not match client certificate")
				return
			}
			credential = bearerCredential
		}
		if !ok || credential.ID == "" {
			writeError(w, r, http.StatusConflict, "NODE_CREDENTIAL_ROTATION_REQUIRES_BEARER", "node credential rotation requires the current bearer credential")
			return
		}
	}
	if !s.requireActiveNodeCertificateForAgentOperation(w, r, credential, "credential rotation") {
		return
	}
	rawCredential, credentialHash, credentialPrefix, err := auth.NewNodeCredential()
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "NODE_CREDENTIAL_CREATE_FAILED", "could not create node credential")
		return
	}
	now := time.Now().UTC()
	var credentialExpiresAt *time.Time
	if s.nodeCredentialTTL > 0 {
		expiresAt := now.Add(s.nodeCredentialTTL)
		credentialExpiresAt = &expiresAt
	}
	overlap := s.nodeCredentialRotationOverlap
	if overlap <= 0 {
		overlap = 15 * time.Minute
	}
	previousExpiresAt := now.Add(overlap)
	if credential.ExpiresAt != "" {
		if currentExpiresAt, err := time.Parse(time.RFC3339Nano, credential.ExpiresAt); err == nil && currentExpiresAt.Before(previousExpiresAt) {
			previousExpiresAt = currentExpiresAt
		}
	}
	actor, _ := auth.ActorFromContext(r.Context())
	rotated, err := s.store.RotateNodeCredential(r.Context(), store.NodeCredentialRotate{
		NodeID:              credential.NodeID,
		CurrentCredentialID: credential.ID,
		CredentialHash:      credentialHash,
		CredentialPrefix:    credentialPrefix,
		CredentialExpiresAt: credentialExpiresAt,
		PreviousExpiresAt:   previousExpiresAt,
	}, s.nodeAuditEvent(r, actor, "", "node.credential.rotate", credential.NodeID, "success", "", ""))
	if err != nil {
		s.writeStoreError(w, r, err, "NODE_CREDENTIAL_ROTATE_FAILED", "could not rotate node credential")
		return
	}
	writeJSON(w, r, http.StatusOK, agentCredentialRotateResponse{
		Node:                        rotated.Node,
		NodeCredential:              rawCredential,
		CredentialPrefix:            rotated.TokenPrefix,
		CredentialExpiresAt:         rotated.ExpiresAt,
		PreviousCredentialExpiresAt: previousExpiresAt.UTC().Format(time.RFC3339Nano),
	})
}

func rejectAgentCredentialRotatePostQuery(w http.ResponseWriter, r *http.Request) bool {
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
	writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", "Agent credential rotation does not support query parameters", field)
	return true
}

func (s *Server) listNodes(w http.ResponseWriter, r *http.Request) {
	if rejectNodeIdentityReadQuery(w, r, "node identity inventory") {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	nodes, err := s.store.ListNodes(r.Context())
	if err != nil {
		s.writeStoreError(w, r, err, "NODE_LIST_FAILED", "could not list nodes")
		return
	}
	writeJSON(w, r, http.StatusOK, nodes)
}

func (s *Server) getNode(w http.ResponseWriter, r *http.Request) {
	if rejectNodeIdentityReadQuery(w, r, "node identity read") {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	node, err := s.store.GetNode(r.Context(), r.PathValue("id"))
	if err != nil {
		s.writeStoreError(w, r, err, "NODE_GET_FAILED", "could not get node")
		return
	}
	writeJSON(w, r, http.StatusOK, node)
}

func rejectNodeIdentityReadQuery(w http.ResponseWriter, r *http.Request, endpoint string) bool {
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
	writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", endpoint+" does not support query parameters", field)
	return true
}

func (s *Server) updateNode(w http.ResponseWriter, r *http.Request) {
	if rejectNodeIdentityMutationQuery(w, r, "node identity update") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	var payload nodePatchRequest
	if !decodeRequiredJSON(w, r, &payload, maxNodePatchBodyBytes) {
		return
	}
	if payload.Hostname != nil && !validAgentEnrollHostname(*payload.Hostname) {
		writeFieldError(w, r, http.StatusBadRequest, "NODE_HOSTNAME_INVALID", "hostname is invalid", "hostname")
		return
	}
	if payload.Site != nil && *payload.Site != "" && !validAgentTelemetryText(*payload.Site, 128) {
		writeFieldError(w, r, http.StatusBadRequest, "NODE_SITE_INVALID", "site is invalid", "site")
		return
	}
	if payload.ManagementIP != nil && *payload.ManagementIP != "" && !validAgentEnrollManagementIP(*payload.ManagementIP) {
		writeFieldError(w, r, http.StatusBadRequest, "NODE_MANAGEMENT_IP_INVALID", "management IP is invalid", "managementIp")
		return
	}
	if payload.Roles != nil && !validNodeUpdateRoles(*payload.Roles) {
		writeFieldError(w, r, http.StatusBadRequest, "NODE_ROLES_INVALID", "roles are invalid", "roles")
		return
	}
	if payload.Status != nil && !validNodeUpdateStatus(*payload.Status) {
		writeFieldError(w, r, http.StatusBadRequest, "NODE_STATUS_INVALID", "status is invalid", "status")
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	node, err := s.store.UpdateNode(r.Context(), r.PathValue("id"), store.NodeUpdate{
		Hostname:     payload.Hostname,
		Site:         payload.Site,
		ManagementIP: payload.ManagementIP,
		Roles:        payload.Roles,
		Status:       payload.Status,
	}, s.auditEventForActor(r, actor, idempotencyKey, "node.update", "node", r.PathValue("id")))
	if err != nil {
		s.writeStoreError(w, r, err, "NODE_UPDATE_FAILED", "could not update node")
		return
	}
	writeJSON(w, r, http.StatusOK, node)
}

func validNodeUpdateRoles(values []models.NodeRole) bool {
	if len(values) > 32 {
		return false
	}
	seenRoles := map[models.NodeRole]struct{}{}
	for _, role := range values {
		if !validNodeUpdateRole(role) {
			return false
		}
		if _, ok := seenRoles[role]; ok {
			return false
		}
		seenRoles[role] = struct{}{}
	}
	return true
}

func validNodeUpdateRole(value models.NodeRole) bool {
	switch value {
	case models.NodeRoleManager, models.NodeRoleAuthPrimary, models.NodeRoleAuthSecondary, models.NodeRoleResolver, models.NodeRoleEdge:
		return true
	default:
		return false
	}
}

func validNodeUpdateStatus(value models.NodeStatus) bool {
	switch value {
	case models.NodeStatusPending, models.NodeStatusEnrolling, models.NodeStatusHealthy, models.NodeStatusWarning, models.NodeStatusCritical, models.NodeStatusOffline, models.NodeStatusDisabled:
		return true
	default:
		return false
	}
}

func (s *Server) disableNode(w http.ResponseWriter, r *http.Request) {
	if rejectNodeIdentityMutationQuery(w, r, "node disable") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	node, err := s.store.DisableNode(r.Context(), r.PathValue("id"), s.auditEventForActor(r, actor, idempotencyKey, "node.disable", "node", r.PathValue("id")))
	if err != nil {
		s.writeStoreError(w, r, err, "NODE_DISABLE_FAILED", "could not disable node")
		return
	}
	writeJSON(w, r, http.StatusOK, node)
}

func (s *Server) listNodeCertificateOverlaps(w http.ResponseWriter, r *http.Request) {
	if rejectNodeIdentityReadQuery(w, r, "node certificate overlap inventory") {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	overlaps, err := s.store.ListNodeCertificateOverlaps(r.Context(), r.PathValue("id"))
	if err != nil {
		s.writeStoreError(w, r, err, "CERTIFICATE_OVERLAP_LIST_FAILED", "could not list node certificate overlaps")
		return
	}
	writeJSON(w, r, http.StatusOK, overlaps)
}

func rejectNodeIdentityMutationQuery(w http.ResponseWriter, r *http.Request, endpoint string) bool {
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
	writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", endpoint+" does not support query parameters; supply mutation fields in the JSON body when required", field)
	return true
}

func (s *Server) revokeNodeCertificateOverlap(w http.ResponseWriter, r *http.Request) {
	if rejectNodeCertificateRevokePostQuery(w, r) {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	var payload nodeCertificateRevokeRequest
	if !decodeRequiredJSON(w, r, &payload, maxNodeCertificateRevokeBodyBytes) {
		return
	}
	fingerprint := payload.Fingerprint
	if !validCanonicalCertificateFingerprint(fingerprint) {
		writeFieldError(w, r, http.StatusBadRequest, "CERTIFICATE_FINGERPRINT_INVALID", "fingerprint must be a SHA-256 certificate fingerprint", "fingerprint")
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	nodeID := r.PathValue("id")
	node, err := s.store.RevokeNodeCertificateOverlap(r.Context(), nodeID, fingerprint,
		s.auditEventForActor(r, actor, idempotencyKey, "node.certificate.overlap_revoked", "node", nodeID))
	if err != nil {
		s.writeStoreError(w, r, err, "CERTIFICATE_REVOKE_FAILED", "could not revoke node certificate overlap")
		return
	}
	writeJSON(w, r, http.StatusOK, node)
}

func rejectNodeCertificateRevokePostQuery(w http.ResponseWriter, r *http.Request) bool {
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
	writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", "node certificate overlap revocation does not support query parameters; supply certificate fields in the JSON body", field)
	return true
}

func validCanonicalCertificateFingerprint(fingerprint string) bool {
	if len(fingerprint) != sha256.Size*2 || strings.TrimSpace(fingerprint) != fingerprint || strings.ToUpper(fingerprint) != fingerprint {
		return false
	}
	_, err := hex.DecodeString(fingerprint)
	return err == nil
}

func (s *Server) setNodeDesiredState(w http.ResponseWriter, r *http.Request) {
	if rejectNodeDesiredStateSetPostQuery(w, r) {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	var payload nodeDesiredStateRequest
	if !decodeRequiredJSON(w, r, &payload, maxNodeDesiredStateBodyBytes) {
		return
	}
	if strings.TrimSpace(payload.ConfigVersion) == "" {
		writeFieldError(w, r, http.StatusBadRequest, "CONFIG_VERSION_REQUIRED", "configVersion is required", "configVersion")
		return
	}
	if !validNodeDesiredStateConfigVersion(payload.ConfigVersion) {
		writeFieldError(w, r, http.StatusBadRequest, "CONFIG_VERSION_INVALID", "configVersion must be a bounded path-safe identifier", "configVersion")
		return
	}
	if err := validateDesiredStateActivationProbes(payload.ActivationProbes); err != nil {
		writeFieldError(w, r, http.StatusBadRequest, "ACTIVATION_PROBES_INVALID", err.Error(), "activationProbes")
		return
	}
	zoneFenceRequests, ok := s.validateNodeDesiredStateZoneDeliveryFenceRequest(w, r, payload)
	if !ok {
		return
	}
	strictAirgap := true
	if payload.StrictAirgap != nil {
		strictAirgap = *payload.StrictAirgap
	}
	actor, _ := auth.ActorFromContext(r.Context())
	input := store.NodeDesiredStateSet{
		ConfigVersion:      payload.ConfigVersion,
		Roles:              payload.Roles,
		Site:               payload.Site,
		InternalZones:      payload.InternalZones,
		TrustedCIDRs:       payload.TrustedCIDRs,
		AuthServers:        payload.AuthServers,
		ResolverPool:       payload.ResolverPool,
		TrustAnchors:       payload.TrustAnchors,
		SecureDNSListeners: payload.SecureDNSListeners,
		ActivationProbes:   payload.ActivationProbes,
		ServicePorts:       payload.ServicePorts,
		StrictAirgap:       strictAirgap,
		RenderedConfig:     payload.RenderedConfig,
		Checksum:           payload.Checksum,
		CreatedBy:          actor.ID,
	}
	input, err := s.prepareDesiredStateForStorageWithZoneDeliveryFences(r.Context(), r.PathValue("id"), input, zoneFenceRequests, desiredStatePrepareContext{
		Actor: actor, IdempotencyKey: idempotencyKey, CorrelationID: requestID(r),
	})
	if err != nil {
		if s.writeNodeDesiredStateZoneDeliveryFenceError(w, r, err) {
			return
		}
		s.writeStoreError(w, r, err, "NODE_DESIRED_STATE_PREPARE_FAILED", "could not prepare node desired state")
		return
	}
	desired, err := s.store.SetNodeDesiredState(r.Context(), r.PathValue("id"), input, s.auditEventForActor(r, actor, idempotencyKey, "node.desired_state.set", "node", r.PathValue("id")))
	if err != nil {
		if s.writeNodeDesiredStateZoneDeliveryFenceError(w, r, err) {
			return
		}
		s.writeStoreError(w, r, err, "NODE_DESIRED_STATE_SET_FAILED", "could not set node desired state")
		return
	}
	writeJSON(w, r, http.StatusOK, desired)
}

func rejectNodeDesiredStateSetPostQuery(w http.ResponseWriter, r *http.Request) bool {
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
	writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", "node desired-state mutation does not support query parameters; supply desired-state fields in the JSON body", field)
	return true
}

func validNodeDesiredStateConfigVersion(value string) bool {
	return utf8.ValidString(value) &&
		!strings.ContainsRune(value, utf8.RuneError) &&
		value == strings.TrimSpace(value) &&
		len(value) <= 128 &&
		value != "." &&
		value != ".." &&
		!strings.ContainsAny(value, "/\\\x00") &&
		!strings.ContainsFunc(value, unicode.IsControl)
}

func (s *Server) prepareDesiredStateForStorage(ctx context.Context, nodeID string, input store.NodeDesiredStateSet) (store.NodeDesiredStateSet, error) {
	return s.prepareDesiredStateForStorageWithZoneDeliveryFences(ctx, nodeID, input, nil, desiredStatePrepareContext{})
}

func (s *Server) prepareDesiredStateForStorageWithZoneDeliveryFences(ctx context.Context, nodeID string, input store.NodeDesiredStateSet, zoneFenceRequests []store.NodeDesiredStateZoneDeliveryFenceRequest, prepareContext desiredStatePrepareContext) (store.NodeDesiredStateSet, error) {
	// The database requires activationProbes to be a JSON array. Normalize an
	// omitted optional request field before signing so the signed envelope and
	// persisted representation are identical.
	if input.ActivationProbes == nil {
		input.ActivationProbes = []models.DesiredStateActivationProbe{}
	}
	node, err := s.store.GetNode(ctx, nodeID)
	if err != nil {
		return store.NodeDesiredStateSet{}, err
	}
	input.Site = strings.TrimSpace(node.Site)
	if input.Site == "" {
		return store.NodeDesiredStateSet{}, fmt.Errorf("desired-state node site is unavailable")
	}
	input.SchemaVersion = models.NodeDesiredStateSchemaVersion
	input.ContractVersion = models.NodeDesiredStateContractVersion
	input.Environment = s.desiredStateEnvironment
	now := time.Now().UTC().Truncate(time.Microsecond)
	if input.IssuedAt == "" {
		input.IssuedAt = now.Format(time.RFC3339Nano)
	}
	input.NotBefore = input.IssuedAt
	if input.ExpiresAt == "" && s.desiredStateMaxAge > 0 {
		input.ExpiresAt = now.Add(s.desiredStateMaxAge).Format(time.RFC3339Nano)
	}
	var issuedAt time.Time
	if input.IssuedAt != "" {
		parsed, err := parseDesiredStateEnvelopeTime(input.IssuedAt)
		if err != nil {
			return store.NodeDesiredStateSet{}, fmt.Errorf("desired-state issuedAt is invalid")
		}
		issuedAt = parsed
	}
	var expiresAt time.Time
	if input.ExpiresAt != "" {
		parsed, err := parseDesiredStateEnvelopeTime(input.ExpiresAt)
		if err != nil {
			return store.NodeDesiredStateSet{}, fmt.Errorf("desired-state expiresAt is invalid")
		}
		expiresAt = parsed
	}
	if err := validateDesiredStateEnvelopeWindow(issuedAt, expiresAt, s.desiredStateMaxAge); err != nil {
		return store.NodeDesiredStateSet{}, err
	}
	if input.Nonce == "" {
		nonce, err := newUUID()
		if err != nil {
			return store.NodeDesiredStateSet{}, err
		}
		input.Nonce = nonce
	}
	generation, err := s.store.AllocateNodeDesiredStateGeneration(ctx, nodeID)
	if err != nil {
		return store.NodeDesiredStateSet{}, err
	}
	input.Generation = generation
	if s.enableAgentZoneRecordSets {
		if err := s.compileACMEDNS01IntentsForDesiredState(ctx, input, prepareContext); err != nil {
			return store.NodeDesiredStateSet{}, fmt.Errorf("compile ACME DNS-01 desired-state intents: %w", err)
		}
	}
	if s.enableAgentZoneRecordSets {
		zones, err := s.deriveAgentZoneRecordSets(ctx, input)
		if err != nil {
			return store.NodeDesiredStateSet{}, fmt.Errorf("derive Agent zone record sets: %w", err)
		}
		input.ZoneRecordSets = zones
	}
	if required, err := s.requiredAgentZoneDeliveryFenceRequests(ctx, input); err != nil {
		return store.NodeDesiredStateSet{}, err
	} else if len(required) > 0 {
		if len(zoneFenceRequests) > 0 && !sameZoneDeliveryFenceScope(zoneFenceRequests, required) {
			return store.NodeDesiredStateSet{}, errAgentZoneDeliveryFenceScope
		}
		zoneFenceRequests = required
	}
	if len(zoneFenceRequests) > 0 {
		issuedAt, err := parseDesiredStateEnvelopeTime(input.IssuedAt)
		if err != nil {
			return store.NodeDesiredStateSet{}, err
		}
		expiresAt, err := parseDesiredStateEnvelopeTime(input.ExpiresAt)
		if err != nil {
			return store.NodeDesiredStateSet{}, err
		}
		fences, err := s.store.AllocateNodeDesiredStateZoneDeliveryFences(ctx, nodeID, zoneFenceRequests, issuedAt, expiresAt)
		if err != nil {
			return store.NodeDesiredStateSet{}, fmt.Errorf("allocate Agent zone delivery fences: %w", err)
		}
		input.ZoneDeliveryFences = fences
	}
	input.ZoneEpochs = desiredStateZoneEpochsFromFences(input.ZoneDeliveryFences)
	input.RecoveryEpochs = desiredStateRecoveryEpochsFromFences(input.ZoneDeliveryFences)
	input.FencingTokens = desiredStateFencingTokensFromFences(input.ZoneDeliveryFences)
	input.ZoneDigests = desiredStateZoneDigestsFromRecordSets(input.ZoneRecordSets)
	input.RecordSetDigests = desiredStateRecordSetDigestsFromRecordSets(input.ZoneRecordSets)
	if s.desiredStateSigner != nil && s.desiredStateSigner.Enabled() {
		signingInfo := s.desiredStateSigner.Info()
		if signingInfo.ActiveKeyID == "" {
			return store.NodeDesiredStateSet{}, fmt.Errorf("desired-state signing key id is unavailable")
		}
		input.SigningKeyID = signingInfo.ActiveKeyID
		draft := desiredStateSetAsModel(nodeID, input)
		draft.Signature = nil
		draft.PayloadHash = ""
		signedAt, err := parseDesiredStateEnvelopeTime(input.IssuedAt)
		if err != nil {
			return store.NodeDesiredStateSet{}, err
		}
		metadata, err := s.desiredStateSigner.SignAt(draft, signedAt)
		if err != nil {
			return store.NodeDesiredStateSet{}, fmt.Errorf("sign desired-state envelope: %w", err)
		}
		if metadata.KeyID != input.SigningKeyID {
			return store.NodeDesiredStateSet{}, fmt.Errorf("desired-state signing key id mismatch")
		}
		input.PayloadHash = metadata.PayloadHash
		input.Signature = signatureMetadataToModel(metadata)
	}
	return input, nil
}

func desiredStateZoneEpochsFromFences(fences []models.DesiredStateZoneDeliveryFence) []models.DesiredStateZoneEpoch {
	if len(fences) == 0 {
		return nil
	}
	epochs := make([]models.DesiredStateZoneEpoch, len(fences))
	for index, fence := range fences {
		epochs[index] = models.DesiredStateZoneEpoch{
			ZoneID:         fence.ZoneID,
			ZoneName:       fence.ZoneName,
			ZoneGeneration: fence.ZoneGeneration,
			ZoneEpoch:      fence.ZoneEpoch,
		}
	}
	return epochs
}

func desiredStateRecoveryEpochsFromFences(fences []models.DesiredStateZoneDeliveryFence) []models.DesiredStateRecoveryEpoch {
	if len(fences) == 0 {
		return nil
	}
	epochs := make([]models.DesiredStateRecoveryEpoch, len(fences))
	for index, fence := range fences {
		epochs[index] = models.DesiredStateRecoveryEpoch{
			ZoneID:         fence.ZoneID,
			ZoneName:       fence.ZoneName,
			ZoneGeneration: fence.ZoneGeneration,
			RecoveryEpoch:  fence.RecoveryEpoch,
		}
	}
	return epochs
}

func desiredStateFencingTokensFromFences(fences []models.DesiredStateZoneDeliveryFence) []models.DesiredStateFencingToken {
	if len(fences) == 0 {
		return nil
	}
	tokens := make([]models.DesiredStateFencingToken, len(fences))
	for index, fence := range fences {
		tokens[index] = models.DesiredStateFencingToken{
			ZoneID:         fence.ZoneID,
			ZoneName:       fence.ZoneName,
			ZoneGeneration: fence.ZoneGeneration,
			FencingToken:   fence.FencingToken,
		}
	}
	return tokens
}

func desiredStateZoneDigestsFromRecordSets(zones []models.NodeDesiredStateZone) []models.DesiredStateZoneDigest {
	if len(zones) == 0 {
		return nil
	}
	digests := make([]models.DesiredStateZoneDigest, len(zones))
	for index, zone := range zones {
		digests[index] = models.DesiredStateZoneDigest{
			ZoneID:          zone.ZoneID,
			ZoneName:        zone.ZoneName,
			ZoneGeneration:  zone.ZoneGeneration,
			DesiredZoneHash: zone.DesiredZoneHash,
		}
	}
	return digests
}

func desiredStateRecordSetDigestsFromRecordSets(zones []models.NodeDesiredStateZone) []models.DesiredStateRecordSetDigest {
	if len(zones) == 0 {
		return nil
	}
	total := 0
	for _, zone := range zones {
		total += len(zone.RecordSets)
	}
	digests := make([]models.DesiredStateRecordSetDigest, 0, total)
	for _, zone := range zones {
		for _, recordSet := range zone.RecordSets {
			digests = append(digests, models.DesiredStateRecordSetDigest{
				ZoneID:          zone.ZoneID,
				ZoneName:        zone.ZoneName,
				ZoneGeneration:  zone.ZoneGeneration,
				Name:            recordSet.Name,
				Type:            recordSet.Type,
				RecordSetHash:   recordSet.RecordSetHash,
				DesiredZoneHash: zone.DesiredZoneHash,
			})
		}
	}
	return digests
}

func (s *Server) compileACMEDNS01IntentsForDesiredState(ctx context.Context, input store.NodeDesiredStateSet, prepareContext desiredStatePrepareContext) error {
	if !s.acmeDNS01AgentIntentRecordingEnabled() || !containsNodeRole(input.Roles, models.NodeRoleAuthPrimary) || len(input.InternalZones) == 0 {
		return nil
	}
	if input.Generation <= 0 || input.Nonce == "" {
		return store.ErrConflict
	}
	zones, err := s.store.ListZones(ctx)
	if err != nil {
		return err
	}
	zoneByName := make(map[string]models.Zone, len(zones))
	for _, zone := range zones {
		normalized, normalizeErr := validation.NormalizeZoneName(zone.Name)
		if normalizeErr == nil {
			zoneByName[normalized.Name] = zone
		}
	}
	for _, zoneName := range input.InternalZones {
		normalized, normalizeErr := validation.NormalizeZoneName(zoneName)
		if normalizeErr != nil {
			return store.ErrZoneDeliveryFenceStale
		}
		zone, ok := zoneByName[normalized.Name]
		if !ok {
			return store.ErrZoneDeliveryFenceStale
		}
		protectedValues, err := s.store.ListRequestedACMEDNS01ChallengeIntentProtectedValues(ctx, zone.ID, time.Now().UTC())
		if err != nil {
			return err
		}
		if len(protectedValues) > 0 {
			values := make([]store.ACMEDNS01ChallengeIntentDesiredValue, 0, len(protectedValues))
			for _, protected := range protectedValues {
				value, err := s.secretsManager.Decrypt(protected.ProtectedValue)
				if err != nil {
					return err
				}
				normalizedValue, err := normalizeACMEDNS01Value(value)
				if err != nil {
					return err
				}
				fingerprint := acmeDNS01ValueFingerprint(normalizedValue)
				if fingerprint != protected.ValueFingerprint {
					return store.ErrConflict
				}
				values = append(values, store.ACMEDNS01ChallengeIntentDesiredValue{
					ID:               protected.ID,
					ChallengeFQDN:    protected.ChallengeFQDN,
					ValueFingerprint: fingerprint,
					Value:            normalizedValue,
					TTL:              protected.TTL,
				})
			}
			_, _, err = s.store.CompileACMEDNS01ChallengeIntentDesiredState(ctx, zone.ID, store.ACMEDNS01ChallengeIntentDesiredStateCompile{
				DesiredGeneration: input.Generation,
				DeliveryID:        input.Nonce,
				Values:            values,
			}, acmeDNS01DesiredStateCompileAuditEvent(prepareContext))
			if err != nil {
				return err
			}
		}
		cleanupProtectedValues, err := s.store.ListCleanupRequestedACMEDNS01ChallengeIntentProtectedValues(ctx, zone.ID, time.Now().UTC())
		if err != nil {
			return err
		}
		if len(cleanupProtectedValues) == 0 {
			continue
		}
		cleanupValues := make([]store.ACMEDNS01ChallengeIntentDesiredValue, 0, len(cleanupProtectedValues))
		for _, protected := range cleanupProtectedValues {
			value, err := s.secretsManager.Decrypt(protected.ProtectedValue)
			if err != nil {
				return err
			}
			normalizedValue, err := normalizeACMEDNS01Value(value)
			if err != nil {
				return err
			}
			fingerprint := acmeDNS01ValueFingerprint(normalizedValue)
			if fingerprint != protected.ValueFingerprint {
				return store.ErrConflict
			}
			cleanupValues = append(cleanupValues, store.ACMEDNS01ChallengeIntentDesiredValue{
				ID:               protected.ID,
				ChallengeFQDN:    protected.ChallengeFQDN,
				ValueFingerprint: fingerprint,
				Value:            normalizedValue,
				TTL:              protected.TTL,
			})
		}
		_, _, err = s.store.CompileACMEDNS01ChallengeIntentCleanupDesiredState(ctx, zone.ID, store.ACMEDNS01ChallengeIntentDesiredStateCompile{
			DesiredGeneration: input.Generation,
			DeliveryID:        input.Nonce,
			Values:            cleanupValues,
		}, acmeDNS01CleanupDesiredStateCompileAuditEvent(prepareContext))
		if err != nil {
			return err
		}
	}
	return nil
}

func acmeDNS01ValueFingerprint(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func acmeDNS01DesiredStateCompileAuditEvent(ctx desiredStatePrepareContext) audit.Event {
	actor := ctx.Actor
	if actor.ID == "" {
		actor = auth.SystemActor()
	}
	return audit.Event{
		CorrelationID:    ctx.CorrelationID,
		EventType:        "manager_api.mutation",
		ActorUserID:      actorUserID(actor),
		ActorID:          actor.ID,
		ActorType:        actor.Type,
		ActorDisplayName: actor.DisplayName,
		Action:           "acme_dns01.intent.desired",
		ObjectType:       "acme_dns01_challenge_intent",
		IdempotencyKey:   ctx.IdempotencyKey,
		Result:           "success",
	}
}

func acmeDNS01CleanupDesiredStateCompileAuditEvent(ctx desiredStatePrepareContext) audit.Event {
	event := acmeDNS01DesiredStateCompileAuditEvent(ctx)
	event.Action = "acme_dns01.intent.cleanup_desired"
	return event
}

func parseDesiredStateEnvelopeTime(value string) (time.Time, error) {
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil || parsed.UTC().Format(time.RFC3339Nano) != value {
		return time.Time{}, fmt.Errorf("desired-state timestamp must be canonical UTC RFC3339Nano")
	}
	return parsed.UTC(), nil
}

func validateDesiredStateEnvelopeWindow(issuedAt time.Time, expiresAt time.Time, maxAge time.Duration) error {
	if issuedAt.IsZero() || expiresAt.IsZero() {
		return nil
	}
	if maxAge <= 0 {
		return fmt.Errorf("desired-state validity maximum age is invalid")
	}
	if !expiresAt.After(issuedAt) {
		return fmt.Errorf("desired-state validity expiry must follow issue time")
	}
	if expiresAt.Sub(issuedAt) > maxAge {
		return fmt.Errorf("desired-state validity exceeds configured maximum age")
	}
	return nil
}

// deriveAgentZoneRecordSets snapshots the Manager's canonical zone projection
// into the desired-state envelope. It is deliberately opt-in and requires the
// signed per-zone fence policy; a payload without the matching fence would be
// an unfenced serving-state mutation candidate.
func (s *Server) deriveAgentZoneRecordSets(ctx context.Context, input store.NodeDesiredStateSet) ([]models.NodeDesiredStateZone, error) {
	if !s.requireAgentZoneDeliveryFences || !containsNodeRole(input.Roles, models.NodeRoleAuthPrimary) || len(input.InternalZones) == 0 {
		return nil, errors.New("agent zone record-set delivery requires signed auth-primary zone fences")
	}
	zones, err := s.store.ListZones(ctx)
	if err != nil {
		return nil, err
	}
	zoneByName := make(map[string]models.Zone, len(zones))
	for _, zone := range zones {
		normalized, normalizeErr := validation.NormalizeZoneName(zone.Name)
		if normalizeErr == nil {
			zoneByName[normalized.Name] = zone
		}
	}
	seen := make(map[string]struct{}, len(input.InternalZones))
	result := make([]models.NodeDesiredStateZone, 0, len(input.InternalZones))
	for _, zoneName := range input.InternalZones {
		normalized, normalizeErr := validation.NormalizeZoneName(zoneName)
		if normalizeErr != nil {
			return nil, store.ErrZoneDeliveryFenceStale
		}
		zone, ok := zoneByName[normalized.Name]
		if !ok {
			return nil, store.ErrZoneDeliveryFenceStale
		}
		if _, duplicate := seen[zone.ID]; duplicate {
			return nil, errAgentZoneDeliveryFenceScope
		}
		seen[zone.ID] = struct{}{}
		desired, desiredErr := s.store.GetZoneDesiredState(ctx, zone.ID)
		if desiredErr != nil {
			return nil, desiredErr
		}
		if !desired.Managed || desired.ZoneGeneration <= 0 || desired.ZoneName != normalized.Name {
			return nil, store.ErrZoneDeliveryFenceStale
		}
		result = append(result, models.NodeDesiredStateZone{
			ZoneID:          desired.ZoneID,
			ZoneName:        desired.ZoneName,
			ZoneGeneration:  desired.ZoneGeneration,
			DesiredZoneHash: desired.DesiredZoneHash,
			RecordSets:      append([]models.ZoneDesiredRecordSet(nil), desired.RecordSets...),
		})
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ZoneID < result[j].ZoneID })
	return result, nil
}

// requiredAgentZoneDeliveryFenceRequests derives the complete managed-zone
// fence scope for a production auth-primary desired state. The topology path
// does not carry request-level zone IDs, so deriving from the canonical zone
// names keeps every Manager writer path under the same signed fence contract.
func (s *Server) requiredAgentZoneDeliveryFenceRequests(ctx context.Context, input store.NodeDesiredStateSet) ([]store.NodeDesiredStateZoneDeliveryFenceRequest, error) {
	if !s.requireAgentZoneDeliveryFences || !containsNodeRole(input.Roles, models.NodeRoleAuthPrimary) {
		return nil, nil
	}
	if len(input.InternalZones) == 0 {
		return nil, errAgentZoneDeliveryFenceScope
	}
	zones, err := s.store.ListZones(ctx)
	if err != nil {
		return nil, err
	}
	zoneByName := make(map[string]models.Zone, len(zones))
	for _, zone := range zones {
		normalized, normalizeErr := validation.NormalizeZoneName(zone.Name)
		if normalizeErr == nil {
			zoneByName[normalized.Name] = zone
		}
	}
	seen := make(map[string]struct{}, len(input.InternalZones))
	requests := make([]store.NodeDesiredStateZoneDeliveryFenceRequest, 0, len(input.InternalZones))
	for _, zoneName := range input.InternalZones {
		normalized, normalizeErr := validation.NormalizeZoneName(zoneName)
		if normalizeErr != nil {
			return nil, store.ErrZoneDeliveryFenceStale
		}
		zone, ok := zoneByName[normalized.Name]
		if !ok {
			return nil, store.ErrZoneDeliveryFenceStale
		}
		if _, duplicate := seen[zone.ID]; duplicate {
			return nil, errAgentZoneDeliveryFenceScope
		}
		seen[zone.ID] = struct{}{}
		desired, desiredErr := s.store.GetZoneDesiredState(ctx, zone.ID)
		if desiredErr != nil {
			return nil, desiredErr
		}
		if !desired.Managed || desired.ZoneGeneration <= 0 {
			return nil, store.ErrZoneDeliveryFenceStale
		}
		requests = append(requests, store.NodeDesiredStateZoneDeliveryFenceRequest{
			ZoneID: zone.ID, ZoneName: desired.ZoneName,
			ZoneGeneration: desired.ZoneGeneration, DesiredZoneHash: desired.DesiredZoneHash,
		})
	}
	sort.Slice(requests, func(i, j int) bool { return requests[i].ZoneID < requests[j].ZoneID })
	return requests, nil
}

func sameZoneDeliveryFenceScope(left, right []store.NodeDesiredStateZoneDeliveryFenceRequest) bool {
	if len(left) != len(right) {
		return false
	}
	leftIDs := make(map[string]struct{}, len(left))
	rightIDs := make(map[string]struct{}, len(right))
	for _, request := range left {
		leftIDs[request.ZoneID] = struct{}{}
	}
	for _, request := range right {
		rightIDs[request.ZoneID] = struct{}{}
	}
	if len(leftIDs) != len(rightIDs) {
		return false
	}
	for zoneID := range leftIDs {
		if _, ok := rightIDs[zoneID]; !ok {
			return false
		}
	}
	return true
}

func desiredStateSetAsModel(nodeID string, input store.NodeDesiredStateSet) models.NodeDesiredState {
	return models.NodeDesiredState{
		NodeID:             nodeID,
		SchemaVersion:      input.SchemaVersion,
		ContractVersion:    input.ContractVersion,
		Environment:        input.Environment,
		ConfigVersion:      input.ConfigVersion,
		Generation:         input.Generation,
		Roles:              append([]models.NodeRole(nil), input.Roles...),
		Site:               input.Site,
		InternalZones:      append([]string(nil), input.InternalZones...),
		TrustedCIDRs:       append([]string(nil), input.TrustedCIDRs...),
		AuthServers:        append([]string(nil), input.AuthServers...),
		ResolverPool:       append([]string(nil), input.ResolverPool...),
		TrustAnchors:       append([]models.TrustAnchor(nil), input.TrustAnchors...),
		SecureDNSListeners: append([]models.SecureDNSListener(nil), input.SecureDNSListeners...),
		ActivationProbes:   cloneDesiredStateActivationProbes(input.ActivationProbes),
		ZoneEpochs:         append([]models.DesiredStateZoneEpoch(nil), input.ZoneEpochs...),
		RecoveryEpochs:     append([]models.DesiredStateRecoveryEpoch(nil), input.RecoveryEpochs...),
		FencingTokens:      append([]models.DesiredStateFencingToken(nil), input.FencingTokens...),
		ZoneDigests:        append([]models.DesiredStateZoneDigest(nil), input.ZoneDigests...),
		RecordSetDigests:   append([]models.DesiredStateRecordSetDigest(nil), input.RecordSetDigests...),
		ZoneDeliveryFences: append([]models.DesiredStateZoneDeliveryFence(nil), input.ZoneDeliveryFences...),
		ZoneRecordSets:     cloneNodeDesiredStateZones(input.ZoneRecordSets),
		ServicePorts:       input.ServicePorts,
		StrictAirgap:       input.StrictAirgap,
		RenderedConfig:     input.RenderedConfig,
		Checksum:           input.Checksum,
		IssuedAt:           input.IssuedAt,
		NotBefore:          input.NotBefore,
		ExpiresAt:          input.ExpiresAt,
		Nonce:              input.Nonce,
		SigningKeyID:       input.SigningKeyID,
		PayloadHash:        input.PayloadHash,
		Signature:          input.Signature,
	}
}

func cloneNodeDesiredStateZones(input []models.NodeDesiredStateZone) []models.NodeDesiredStateZone {
	if input == nil {
		return nil
	}
	out := make([]models.NodeDesiredStateZone, len(input))
	for index, zone := range input {
		out[index] = zone
		out[index].RecordSets = make([]models.ZoneDesiredRecordSet, len(zone.RecordSets))
		for recordIndex, recordSet := range zone.RecordSets {
			out[index].RecordSets[recordIndex] = recordSet
			out[index].RecordSets[recordIndex].Values = append([]string(nil), recordSet.Values...)
		}
	}
	return out
}

func (s *Server) validateNodeDesiredStateZoneDeliveryFenceRequest(w http.ResponseWriter, r *http.Request, payload nodeDesiredStateRequest) ([]store.NodeDesiredStateZoneDeliveryFenceRequest, bool) {
	if len(payload.ZoneIDs) == 0 {
		return nil, true
	}
	if len(payload.ZoneIDs) > store.MaxNodeDesiredStateZoneDeliveryFences {
		writeFieldError(w, r, http.StatusBadRequest, "NODE_ZONE_DELIVERY_FENCE_ZONES_INVALID", "zoneIds exceeds the maximum supported entries", "zoneIds")
		return nil, false
	}
	if s.desiredStateSigner == nil || !s.desiredStateSigner.Enabled() || !s.desiredStateExpiryEnforced {
		writeError(w, r, http.StatusConflict, "NODE_ZONE_DELIVERY_FENCE_SECURITY_REQUIRED", "zone delivery fences require Manager signing and expiry enforcement")
		return nil, false
	}
	if !containsNodeRole(payload.Roles, models.NodeRoleAuthPrimary) {
		writeFieldError(w, r, http.StatusBadRequest, "NODE_ZONE_DELIVERY_FENCE_ROLE_REQUIRED", "zone delivery fences require auth-primary in desired roles", "roles")
		return nil, false
	}
	internalZones := make(map[string]struct{}, len(payload.InternalZones))
	for _, zoneName := range payload.InternalZones {
		internalZones[zoneName] = struct{}{}
	}
	zoneIDs := append([]string(nil), payload.ZoneIDs...)
	sort.Strings(zoneIDs)
	requests := make([]store.NodeDesiredStateZoneDeliveryFenceRequest, 0, len(zoneIDs))
	previousZoneID := ""
	for index, zoneID := range zoneIDs {
		if zoneID == "" || zoneID != strings.TrimSpace(zoneID) || len(zoneID) > 128 || zoneID == previousZoneID {
			writeFieldError(w, r, http.StatusBadRequest, "NODE_ZONE_DELIVERY_FENCE_ZONES_INVALID", "zoneIds must contain unique trimmed identities", fmt.Sprintf("zoneIds[%d]", index))
			return nil, false
		}
		previousZoneID = zoneID
		state, err := s.store.GetZoneDesiredState(r.Context(), zoneID)
		if err != nil {
			s.writeStoreError(w, r, err, "NODE_ZONE_DELIVERY_FENCE_ZONE_GET_FAILED", "could not resolve zone delivery fence state")
			return nil, false
		}
		if !state.Managed || state.ZoneGeneration <= 0 {
			writeError(w, r, http.StatusConflict, "NODE_ZONE_DELIVERY_FENCE_STALE", "zone delivery fences require an existing managed zone generation")
			return nil, false
		}
		if _, ok := internalZones[state.ZoneName]; !ok {
			writeFieldError(w, r, http.StatusBadRequest, "NODE_ZONE_DELIVERY_FENCE_SCOPE_INVALID", "every fenced zone must be present in internalZones", "internalZones")
			return nil, false
		}
		requests = append(requests, store.NodeDesiredStateZoneDeliveryFenceRequest{
			ZoneID: state.ZoneID, ZoneName: state.ZoneName,
			ZoneGeneration: state.ZoneGeneration, DesiredZoneHash: state.DesiredZoneHash,
		})
	}
	return requests, true
}

func (s *Server) writeNodeDesiredStateZoneDeliveryFenceError(w http.ResponseWriter, r *http.Request, err error) bool {
	switch {
	case errors.Is(err, store.ErrZoneDeliveryFenceNodeRole):
		writeError(w, r, http.StatusConflict, "NODE_ZONE_DELIVERY_FENCE_NODE_ROLE", "zone delivery fences require an enrolled auth-primary node")
	case errors.Is(err, store.ErrZoneDeliveryFenceStale):
		writeError(w, r, http.StatusConflict, "NODE_ZONE_DELIVERY_FENCE_STALE", "zone desired state changed before delivery-fence issuance")
	case errors.Is(err, store.ErrZoneDeliveryFenceOwnership):
		writeError(w, r, http.StatusConflict, "NODE_ZONE_DELIVERY_FENCE_OWNERSHIP", "zone delivery fence is assigned to another node; explicit promotion is required")
	case errors.Is(err, errAgentZoneDeliveryFenceScope):
		writeError(w, r, http.StatusConflict, "NODE_ZONE_DELIVERY_FENCE_SCOPE_REQUIRED", "every managed zone in an auth-primary desired state must have a delivery fence")
	default:
		return false
	}
	return true
}

func containsNodeRole(roles []models.NodeRole, expected models.NodeRole) bool {
	for _, role := range roles {
		if role == expected {
			return true
		}
	}
	return false
}

func signatureMetadataToModel(metadata signing.Metadata) *models.DesiredStateSignature {
	return &models.DesiredStateSignature{
		Algorithm:   metadata.Algorithm,
		KeyID:       metadata.KeyID,
		Signature:   metadata.Signature,
		PayloadHash: metadata.PayloadHash,
		SignedAt:    metadata.SignedAt,
		PublicKey:   metadata.PublicKey,
	}
}

func (s *Server) getNodeDesiredState(w http.ResponseWriter, r *http.Request) {
	if rejectNodeStateReadQuery(w, r, "node desired-state read") {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	desired, err := s.store.GetNodeDesiredState(r.Context(), r.PathValue("id"))
	if err != nil {
		s.writeStoreError(w, r, err, "NODE_DESIRED_STATE_GET_FAILED", "could not get node desired state")
		return
	}
	writeJSON(w, r, http.StatusOK, desired)
}

func (s *Server) listNodeDesiredStateDeliveries(w http.ResponseWriter, r *http.Request) {
	if !requireNoRequestBody(w, r) {
		return
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		writeFieldError(w, r, http.StatusBadRequest, "NODE_DESIRED_STATE_DELIVERY_QUERY_INVALID", "query parameters are malformed", "status")
		return
	}
	for name := range query {
		if name != "status" {
			writeFieldError(w, r, http.StatusBadRequest, "NODE_DESIRED_STATE_DELIVERY_QUERY_INVALID", "only the status query parameter is supported", name)
			return
		}
	}
	statuses := query["status"]
	if len(statuses) > 1 {
		writeFieldError(w, r, http.StatusBadRequest, "NODE_DESIRED_STATE_DELIVERY_STATUS_INVALID", "status must be supplied at most once", "status")
		return
	}
	var status store.NodeDesiredStateDeliveryTaskStatus
	if len(statuses) == 1 {
		if statuses[0] == "" {
			writeFieldError(w, r, http.StatusBadRequest, "NODE_DESIRED_STATE_DELIVERY_STATUS_INVALID", "status must not be empty when supplied", "status")
			return
		}
		if statuses[0] != strings.TrimSpace(statuses[0]) {
			writeFieldError(w, r, http.StatusBadRequest, "NODE_DESIRED_STATE_DELIVERY_STATUS_INVALID", "status must not contain surrounding whitespace", "status")
			return
		}
		status = store.NodeDesiredStateDeliveryTaskStatus(statuses[0])
		if status != "" && !status.Valid() {
			writeFieldError(w, r, http.StatusBadRequest, "NODE_DESIRED_STATE_DELIVERY_STATUS_INVALID", "status is not a supported desired-state delivery status", "status")
			return
		}
	}
	tasks, err := s.store.ListNodeDesiredStateDeliveryTasks(r.Context(), r.PathValue("id"), store.NodeDesiredStateDeliveryTaskFilter{Status: status})
	if err != nil {
		s.writeStoreError(w, r, err, "NODE_DESIRED_STATE_DELIVERY_LIST_FAILED", "could not list desired-state deliveries")
		return
	}
	writeJSON(w, r, http.StatusOK, tasks)
}

func (s *Server) dispositionNodeDesiredStateDelivery(w http.ResponseWriter, r *http.Request) {
	if rejectNodeDesiredStateDeliveryDispositionPostQuery(w, r) {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	var payload store.NodeDesiredStateDeliveryDisposition
	if !decodeRequiredJSON(w, r, &payload, maxNodeDeliveryDispositionBodyBytes) {
		return
	}
	if payload.Action != store.NodeDesiredStateDispositionRetry && payload.Action != store.NodeDesiredStateDispositionSupersede {
		writeFieldError(w, r, http.StatusBadRequest, "NODE_DESIRED_STATE_DELIVERY_DISPOSITION_INVALID", "action must be retry or supersede", "action")
		return
	}
	if err := store.ValidateNodeDesiredStateDeliveryDisposition(payload); err != nil {
		writeFieldError(w, r, http.StatusBadRequest, "NODE_DESIRED_STATE_DELIVERY_DISPOSITION_INVALID", err.Error(), "reason")
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	task, err := s.store.DispositionNodeDesiredStateDelivery(
		r.Context(), r.PathValue("id"), r.PathValue("taskId"), payload,
		s.nodeAuditEvent(r, actor, idempotencyKey, "node.desired_state.delivery.dispositioned", r.PathValue("taskId"), "success", "", ""),
	)
	if err != nil {
		if errors.Is(err, store.ErrConflict) || errors.Is(err, store.ErrDuplicate) {
			writeError(w, r, http.StatusConflict, "NODE_DESIRED_STATE_DELIVERY_DISPOSITION_CONFLICT", "only a currently dead-lettered delivery may be retried or superseded")
			return
		}
		s.writeStoreError(w, r, err, "NODE_DESIRED_STATE_DELIVERY_DISPOSITION_FAILED", "could not disposition desired-state delivery")
		return
	}
	writeJSON(w, r, http.StatusOK, task)
}

func rejectNodeDesiredStateDeliveryDispositionPostQuery(w http.ResponseWriter, r *http.Request) bool {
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
	writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", "node desired-state delivery disposition does not support query parameters; supply disposition fields in the JSON body", field)
	return true
}

func rejectNodeStateReadQuery(w http.ResponseWriter, r *http.Request, endpoint string) bool {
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
	writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", endpoint+" does not support query parameters", field)
	return true
}

func (s *Server) getNodeHealth(w http.ResponseWriter, r *http.Request) {
	if rejectNodeStateReadQuery(w, r, "node health read") {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	health, err := s.store.GetNodeHealth(r.Context(), r.PathValue("id"))
	if err != nil {
		s.writeStoreError(w, r, err, "NODE_HEALTH_GET_FAILED", "could not get node health")
		return
	}
	writeJSON(w, r, http.StatusOK, health)
}

func (s *Server) listNodeConfigApplies(w http.ResponseWriter, r *http.Request) {
	if rejectNodeStateReadQuery(w, r, "node config-apply inventory") {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	applies, err := s.store.ListNodeConfigApplies(r.Context(), r.PathValue("id"))
	if err != nil {
		s.writeStoreError(w, r, err, "NODE_CONFIG_APPLY_LIST_FAILED", "could not list node config applies")
		return
	}
	writeJSON(w, r, http.StatusOK, applies)
}

func (s *Server) agentDesiredState(w http.ResponseWriter, r *http.Request) {
	if rejectAgentDeliveryReadQuery(w, r) {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	credential, _ := nodeCredentialFromContext(r.Context())
	event := s.nodeAuditEvent(r, actor, "", "node.desired_state.legacy_denied", credential.NodeID, "denied", "AGENT_LEGACY_DESIRED_STATE_DISABLED", "legacy unleased desired-state fetch is disabled")
	_, _ = s.store.AppendAudit(r.Context(), event)
	w.Header().Set("Cache-Control", "no-store")
	writeError(w, r, http.StatusGone, "AGENT_LEGACY_DESIRED_STATE_DISABLED", "legacy unleased desired-state fetch is disabled; use the claim endpoint")
}

func rejectAgentDeliveryReadQuery(w http.ResponseWriter, r *http.Request) bool {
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
	writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", "Agent desired-state read does not support query parameters; use the claim endpoint", field)
	return true
}

func rejectAgentDeliveryPostQuery(w http.ResponseWriter, r *http.Request) bool {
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
	writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", "Agent desired-state delivery POST endpoints do not support query parameters; supply delivery fields in the JSON body", field)
	return true
}

func (s *Server) agentDesiredStateClaim(w http.ResponseWriter, r *http.Request) {
	if rejectAgentDeliveryPostQuery(w, r) {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	credential, _ := nodeCredentialFromContext(r.Context())
	now, ok := s.agentDesiredStateLeaseTime(w, r, actor, credential.NodeID)
	if !ok {
		return
	}
	claim, err := s.store.ClaimNodeDesiredStateDelivery(
		r.Context(), credential.NodeID, now, agentDesiredStateClaimLease,
		s.nodeAuditEvent(r, actor, "", "node.desired_state.claimed", credential.NodeID, "success", "", ""),
	)
	if errors.Is(err, store.ErrNotFound) {
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if err != nil {
		s.writeStoreError(w, r, err, "AGENT_DESIRED_STATE_CLAIM_FAILED", "could not claim desired state")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, r, http.StatusOK, claim)
}

func (s *Server) agentDesiredStateClaimRenew(w http.ResponseWriter, r *http.Request) {
	if rejectAgentDeliveryPostQuery(w, r) {
		return
	}
	var payload agentDesiredStateClaimRenewalRequest
	if !decodeRequiredJSON(w, r, &payload, maxAgentDesiredStateClaimRenewalBodyBytes) {
		return
	}
	if !validAgentDesiredStateClaimIdentity(payload.TaskID) {
		writeFieldError(w, r, http.StatusBadRequest, "AGENT_DESIRED_STATE_CLAIM_TASK_INVALID", "taskId must be a non-empty trimmed identity no longer than 128 characters", "taskId")
		return
	}
	if !validAgentDesiredStateClaimIdentity(payload.ClaimToken) {
		writeFieldError(w, r, http.StatusBadRequest, "AGENT_DESIRED_STATE_CLAIM_TOKEN_INVALID", "claimToken must be a non-empty trimmed opaque value no longer than 128 characters", "claimToken")
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	credential, _ := nodeCredentialFromContext(r.Context())
	now, ok := s.agentDesiredStateLeaseTime(w, r, actor, credential.NodeID)
	if !ok {
		return
	}
	renewed, err := s.store.RenewNodeDesiredStateDeliveryClaim(
		r.Context(), credential.NodeID, payload.TaskID, payload.ClaimToken, now, agentDesiredStateClaimLease,
		s.nodeAuditEvent(r, actor, "", "node.desired_state.claim_renewed", credential.NodeID, "success", "", ""),
	)
	if errors.Is(err, store.ErrDeliveryClaim) {
		writeError(w, r, http.StatusConflict, "AGENT_DESIRED_STATE_CLAIM_INVALID", "delivery claim is absent, expired, or invalid")
		return
	}
	if err != nil {
		s.writeStoreError(w, r, err, "AGENT_DESIRED_STATE_CLAIM_RENEW_FAILED", "could not renew desired-state claim")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, r, http.StatusOK, renewed)
}

func validAgentDesiredStateClaimIdentity(value string) bool {
	if !utf8.ValidString(value) || strings.ContainsRune(value, utf8.RuneError) || value == "" || value != strings.TrimSpace(value) || utf8.RuneCountInString(value) > 128 {
		return false
	}
	for _, character := range value {
		if unicode.IsControl(character) {
			return false
		}
	}
	return true
}

func (s *Server) agentDesiredStateLeaseTime(w http.ResponseWriter, r *http.Request, actor auth.Actor, nodeID string) (time.Time, bool) {
	now, err := s.agentLeaseClock.Now()
	if err == nil {
		return now, true
	}
	event := s.nodeAuditEvent(
		r, actor, "", "node.desired_state.lease_time_denied", nodeID,
		"denied", "AGENT_LEASE_TIME_UNSAFE", "manager lease time source is unsafe",
	)
	if _, auditErr := s.store.AppendAudit(r.Context(), event); auditErr != nil {
		s.logger.Error("audit agent lease time denial failed", "error", auditErr)
	}
	w.Header().Set("Cache-Control", "no-store")
	writeError(w, r, http.StatusServiceUnavailable, "AGENT_LEASE_TIME_UNSAFE", "manager lease time source is unsafe")
	return time.Time{}, false
}

func (s *Server) agentCertificateRenew(w http.ResponseWriter, r *http.Request) {
	if rejectAgentCertificateRenewPostQuery(w, r) {
		return
	}
	if s.pkiManager == nil || !s.pkiManager.Enabled() {
		writeError(w, r, http.StatusConflict, "PKI_DISABLED", "node certificate renewal is disabled")
		return
	}
	var payload agentCertificateRenewRequest
	if !decodeRequiredJSON(w, r, &payload, maxAgentCertificateRenewBodyBytes) {
		return
	}
	if strings.TrimSpace(payload.CSRPem) == "" {
		writeFieldError(w, r, http.StatusBadRequest, "CSR_REQUIRED", "csrPem is required", "csrPem")
		return
	}
	if !validAgentEnrollCSR(payload.CSRPem) {
		writeFieldError(w, r, http.StatusBadRequest, "CSR_INVALID", "csrPem is invalid", "csrPem")
		return
	}
	credential, _ := nodeCredentialFromContext(r.Context())
	if !s.requireActiveNodeCertificateForAgentOperation(w, r, credential, "certificate renewal") {
		return
	}
	hostname := strings.TrimSpace(credential.Node.Hostname)
	cert, err := s.pkiManager.SignCSRForIdentity(payload.CSRPem, 0, pki.CSRIdentity{
		CommonName: hostname,
		DNSNames:   []string{hostname},
	})
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "CSR_INVALID", "could not sign node CSR")
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	var overlapUntil *time.Time
	if s.nodeCertificateOverlap > 0 {
		value := time.Now().UTC().Add(s.nodeCertificateOverlap)
		overlapUntil = &value
	}
	if _, err := s.store.UpdateNodeCertificate(r.Context(), credential.NodeID, store.NodeCertificateUpdate{
		Fingerprint:  cert.Fingerprint,
		Subject:      cert.Subject,
		ExpiresAt:    &cert.ExpiresAt,
		OverlapUntil: overlapUntil,
	}, s.nodeAuditEvent(r, actor, "", "node.certificate.renewed", credential.NodeID, "success", "", "")); err != nil {
		s.writeStoreError(w, r, err, "CERT_RENEW_FAILED", "could not store renewed certificate metadata")
		return
	}
	writeJSON(w, r, http.StatusOK, agentCertificateRenewResponse{
		NodeCertificate:        cert.CertificatePEM,
		CACertificate:          cert.CACertificatePEM,
		CertificateFingerprint: cert.Fingerprint,
		CertificateExpiresAt:   cert.ExpiresAt.UTC().Format(time.RFC3339Nano),
	})
}

func (s *Server) requireActiveNodeCertificateForAgentOperation(w http.ResponseWriter, r *http.Request, credential store.NodeCredential, operation string) bool {
	if !s.tlsRequireClientCertForAgent {
		return true
	}
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		writeError(w, r, http.StatusUnauthorized, "NODE_CERTIFICATE_CURRENT_IDENTITY_REQUIRED", "active node client certificate is required for "+operation)
		return false
	}
	fingerprint := pki.FingerprintCertificate(r.TLS.PeerCertificates[0])
	if !strings.EqualFold(fingerprint, credential.Node.CertFingerprint) {
		writeError(w, r, http.StatusUnauthorized, "NODE_CERTIFICATE_CURRENT_IDENTITY_REQUIRED", "active node client certificate is required for "+operation)
		return false
	}
	return true
}

func rejectAgentCertificateRenewPostQuery(w http.ResponseWriter, r *http.Request) bool {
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
	writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", "Agent certificate renewal does not support query parameters; supply CSR fields in the JSON body", field)
	return true
}

func (s *Server) agentHeartbeat(w http.ResponseWriter, r *http.Request) {
	if rejectAgentTelemetryPostQuery(w, r) {
		return
	}
	var payload models.NodeHeartbeat
	if !decodeRequiredJSON(w, r, &payload, maxAgentHeartbeatBodyBytes) {
		return
	}
	if field, message, ok := validateAgentHeartbeatTelemetry(payload); !ok {
		writeFieldError(w, r, http.StatusBadRequest, "AGENT_HEARTBEAT_INVALID", message, field)
		return
	}
	if field, message, ok := validateAgentHeartbeatStatusFields(payload); !ok {
		writeFieldError(w, r, http.StatusBadRequest, "AGENT_HEARTBEAT_INVALID", message, field)
		return
	}
	if field, message, ok := validateAgentHeartbeatMetadata(payload); !ok {
		writeFieldError(w, r, http.StatusBadRequest, "AGENT_HEARTBEAT_INVALID", message, field)
		return
	}
	if field, message, ok := validateAgentServiceHealth(payload.ServiceHealth); !ok {
		writeFieldError(w, r, http.StatusBadRequest, "AGENT_HEARTBEAT_INVALID", message, field)
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	credential, _ := nodeCredentialFromContext(r.Context())
	// A heartbeat is telemetry, not a certificate-management operation. Never
	// let a bearer-authenticated payload, or an overlap certificate that has not
	// completed the new-identity reconnect path, rewrite the active identity.
	// Only the current TLS peer fingerprint is trusted, and only when it already
	// matches the Manager's active node identity.
	payload.CertFingerprint = ""
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		fingerprint := pki.FingerprintCertificate(r.TLS.PeerCertificates[0])
		if strings.EqualFold(fingerprint, credential.Node.CertFingerprint) {
			payload.CertFingerprint = fingerprint
		}
	}
	hb, err := s.store.RecordNodeHeartbeat(r.Context(), credential.NodeID, payload, s.nodeAuditEvent(r, actor, "", "node.heartbeat", credential.NodeID, "success", "", ""))
	if err != nil {
		s.writeStoreError(w, r, err, "AGENT_HEARTBEAT_FAILED", "could not record heartbeat")
		return
	}
	writeJSON(w, r, http.StatusOK, hb)
}

func validateAgentHeartbeatTelemetry(input models.NodeHeartbeat) (string, string, bool) {
	if !validAgentCapabilities(input.Capabilities) {
		return "capabilities", "capabilities are invalid", false
	}
	if input.DiskFreeBytes < 0 {
		return "diskFreeBytes", "diskFreeBytes must not be negative", false
	}
	if input.CurrentTime != "" && !validAgentTimestamp(input.CurrentTime) {
		return "currentTime", "currentTime must be canonical UTC RFC3339Nano", false
	}
	if input.CertExpiresAt != "" && !validAgentTimestamp(input.CertExpiresAt) {
		return "certExpiresAt", "certExpiresAt must be canonical UTC RFC3339Nano", false
	}
	if field, message, ok := validateAgentHeartbeatMessages("warnings", input.Warnings); !ok {
		return field, message, false
	}
	if field, message, ok := validateAgentHeartbeatMessages("errors", input.Errors); !ok {
		return field, message, false
	}
	return "", "", true
}

func validateAgentHeartbeatMessages(field string, values []string) (string, string, bool) {
	if len(values) > maxAgentHeartbeatMessages {
		return field, field + " exceed the maximum supported count", false
	}
	for index := range values {
		values[index] = strings.TrimSpace(values[index])
		if !validAgentTelemetryText(values[index], maxAgentHeartbeatMessageBytes) {
			return fmt.Sprintf("%s[%d]", field, index), field + " entries must be non-empty, trimmed, single-line, and bounded", false
		}
	}
	return "", "", true
}

func validateAgentHeartbeatStatusFields(input models.NodeHeartbeat) (string, string, bool) {
	if !validAgentStatusValue(input.SignatureStatus, "verified", "failed", "not_required", "skipped") {
		return "signatureStatus", "signatureStatus is not a supported heartbeat status", false
	}
	if !validAgentStatusValue(input.HealthGateStatus, "passed", "failed", "disabled", "skipped", "skipped_dry_run", "blocked") {
		return "healthGateStatus", "healthGateStatus is not a supported heartbeat status", false
	}
	if !validAgentStatusValue(input.ServiceReloadStatus, "succeeded", "failed", "skipped", "not_run", "blocked", "recovered") {
		return "serviceReloadStatus", "serviceReloadStatus is not a supported heartbeat status", false
	}
	if !validAgentStatusValue(input.RollbackStatus, "succeeded", "failed", "skipped", "blocked", "recovered") {
		return "rollbackStatus", "rollbackStatus is not a supported heartbeat status", false
	}
	return "", "", true
}

func validateAgentHeartbeatMetadata(heartbeat models.NodeHeartbeat) (string, string, bool) {
	metadata := heartbeat.Metadata
	for key, value := range metadata {
		field := "metadata." + key
		switch key {
		case "serviceController":
			if !validAgentMetadataString(value, "noop", "command", "systemd", "container") {
				return field, "metadata serviceController is not supported", false
			}
		case "runtimeProfile":
			if !validAgentMetadataString(value, "lab", "production") {
				return field, "metadata runtimeProfile is not supported", false
			}
		case "expectedEnvironment":
			if !validAgentMetadataString(value, "lab", "staging", "production") {
				return field, "metadata expectedEnvironment is not supported", false
			}
		case "authMode":
			if !validAgentMetadataString(value, "bearer", "auto", "mtls") {
				return field, "metadata authMode is not supported", false
			}
		case "dnsProbesEnabled",
			"validationEnabled",
			"applyEnabled",
			"serviceReloadEnabled",
			"serviceRestartEnabled",
			"healthGateEnabled",
			"autoRollbackEnabled",
			"allowRollbackEnabled",
			"requireDNSProbeSuccess",
			"healthGateFailOnProbeError",
			"requireMTLS",
			"allowInsecureHTTP",
			"verifyDesiredStateSignature",
			"desiredStateExpiryEnforced",
			"requireZoneDeliveryFences",
			"zoneWriterEnabled",
			"resolverCacheInvalidationEnabled",
			"nodeCredentialRotationEnabled",
			"certificateRenewalEnabled",
			"certificateKeyRotationEnabled",
			"nodeCredentialFileConfigured",
			"desiredStateSigningPublicKeyConfigured":
			if _, ok := value.(bool); !ok {
				return field, "metadata posture flags must be booleans", false
			}
		default:
			return field, "metadata field is not supported", false
		}
	}
	authMode, hasAuthMode := agentHeartbeatMetadataString(metadata, "authMode")
	requireMTLS, hasRequireMTLS := agentHeartbeatMetadataBool(metadata, "requireMTLS")
	allowInsecureHTTP, hasAllowInsecureHTTP := agentHeartbeatMetadataBool(metadata, "allowInsecureHTTP")
	if hasAuthMode && authMode == "mtls" && hasAllowInsecureHTTP && allowInsecureHTTP {
		return "metadata.allowInsecureHTTP", "metadata allowInsecureHTTP conflicts with mTLS authentication mode", false
	}
	if hasAuthMode && authMode == "mtls" && hasRequireMTLS && !requireMTLS {
		return "metadata.requireMTLS", "metadata requireMTLS must be true for mTLS authentication mode", false
	}
	if zoneWriterEnabled, ok := agentHeartbeatMetadataBool(metadata, "zoneWriterEnabled"); ok && zoneWriterEnabled {
		if hasAuthMode && authMode != "mtls" {
			return "metadata.authMode", "metadata zone writer posture requires mTLS authentication mode", false
		}
		if hasRequireMTLS && !requireMTLS {
			return "metadata.requireMTLS", "metadata zone writer posture requires mTLS", false
		}
	}
	if runtimeProfile, ok := agentHeartbeatMetadataString(metadata, "runtimeProfile"); ok && runtimeProfile == "production" {
		if expectedEnvironment, ok := agentHeartbeatMetadataString(metadata, "expectedEnvironment"); !ok || expectedEnvironment != "production" {
			return "metadata.expectedEnvironment", "metadata production posture requires production environment", false
		}
		if !hasAuthMode || authMode != "mtls" {
			return "metadata.authMode", "metadata production posture requires mTLS authentication mode", false
		}
		if !hasRequireMTLS || !requireMTLS {
			return "metadata.requireMTLS", "metadata production posture requires mTLS", false
		}
		if !agentHeartbeatMetadataBoolValue(metadata, "verifyDesiredStateSignature") {
			return "metadata.verifyDesiredStateSignature", "metadata production posture requires desired-state signature verification", false
		}
		if !agentHeartbeatMetadataBoolValue(metadata, "desiredStateExpiryEnforced") {
			return "metadata.desiredStateExpiryEnforced", "metadata production posture requires desired-state expiry enforcement", false
		}
		if !agentHeartbeatMetadataBoolValue(metadata, "requireZoneDeliveryFences") {
			return "metadata.requireZoneDeliveryFences", "metadata production posture requires zone delivery fences", false
		}
		if !agentHeartbeatMetadataBoolValue(metadata, "nodeCredentialRotationEnabled") {
			return "metadata.nodeCredentialRotationEnabled", "metadata production posture requires node credential rotation", false
		}
		if !agentHeartbeatMetadataBoolValue(metadata, "certificateRenewalEnabled") {
			return "metadata.certificateRenewalEnabled", "metadata production posture requires certificate renewal", false
		}
		if !agentHeartbeatMetadataBoolValue(metadata, "certificateKeyRotationEnabled") {
			return "metadata.certificateKeyRotationEnabled", "metadata production posture requires certificate key rotation", false
		}
		if !agentHeartbeatMetadataBoolValue(metadata, "desiredStateSigningPublicKeyConfigured") {
			return "metadata.desiredStateSigningPublicKeyConfigured", "metadata production posture requires desired-state signing public key custody", false
		}
		applyEnabled, hasApplyEnabled := agentHeartbeatMetadataBool(metadata, "applyEnabled")
		serviceReloadEnabled, hasServiceReloadEnabled := agentHeartbeatMetadataBool(metadata, "serviceReloadEnabled")
		autoRollbackEnabled, hasAutoRollbackEnabled := agentHeartbeatMetadataBool(metadata, "autoRollbackEnabled")
		rollbackActionStatus := heartbeat.RollbackStatus == "succeeded" || heartbeat.RollbackStatus == "failed" || heartbeat.RollbackStatus == "recovered"
		if serviceRestartEnabled, ok := agentHeartbeatMetadataBool(metadata, "serviceRestartEnabled"); ok && serviceRestartEnabled {
			return "metadata.serviceRestartEnabled", "metadata production posture forbids service restart", false
		}
		if hasServiceReloadEnabled && serviceReloadEnabled {
			if !hasApplyEnabled || !applyEnabled {
				return "metadata.applyEnabled", "metadata production service reload posture requires guarded apply", false
			}
			serviceController, ok := agentHeartbeatMetadataString(metadata, "serviceController")
			if !ok {
				return "metadata.serviceController", "metadata production service reload posture requires systemd service controller", false
			}
			if serviceController != "systemd" {
				return "metadata.serviceController", "metadata production service reload posture requires systemd service controller", false
			}
		}
		if (hasAutoRollbackEnabled && autoRollbackEnabled) || rollbackActionStatus {
			if !hasApplyEnabled || !applyEnabled {
				return "metadata.applyEnabled", "metadata production automatic rollback posture requires guarded apply", false
			}
			if !hasAutoRollbackEnabled || !autoRollbackEnabled {
				return "metadata.autoRollbackEnabled", "metadata production rollback status requires automatic rollback posture", false
			}
			if allowRollbackEnabled, ok := agentHeartbeatMetadataBool(metadata, "allowRollbackEnabled"); !ok || !allowRollbackEnabled {
				return "metadata.allowRollbackEnabled", "metadata production automatic rollback posture requires rollback execution", false
			}
		}
		if (hasApplyEnabled && applyEnabled) || agentHeartbeatMetadataBoolValue(metadata, "zoneWriterEnabled") {
			if !agentHeartbeatMetadataBoolValue(metadata, "zoneWriterEnabled") {
				return "metadata.zoneWriterEnabled", "metadata production apply posture requires zone writer", false
			}
			if healthGateEnabled, ok := agentHeartbeatMetadataBool(metadata, "healthGateEnabled"); !ok || !healthGateEnabled {
				return "metadata.healthGateEnabled", "metadata production apply posture requires health gate", false
			}
			if !agentHeartbeatMetadataBoolValue(metadata, "dnsProbesEnabled") {
				return "metadata.dnsProbesEnabled", "metadata production apply posture requires DNS probes", false
			}
			if requireDNSProbeSuccess, ok := agentHeartbeatMetadataBool(metadata, "requireDNSProbeSuccess"); !ok || !requireDNSProbeSuccess {
				return "metadata.requireDNSProbeSuccess", "metadata production apply posture requires successful DNS probes", false
			}
			if failOnProbeError, ok := agentHeartbeatMetadataBool(metadata, "healthGateFailOnProbeError"); !ok || !failOnProbeError {
				return "metadata.healthGateFailOnProbeError", "metadata production apply posture requires probe errors to fail closed", false
			}
		}
	}
	return "", "", true
}

func validAgentMetadataString(value any, allowed ...string) bool {
	text, ok := value.(string)
	if !ok || text == "" || text != strings.TrimSpace(text) {
		return false
	}
	for _, candidate := range allowed {
		if text == candidate {
			return true
		}
	}
	return false
}

func agentHeartbeatMetadataString(input map[string]any, key string) (string, bool) {
	value, ok := input[key].(string)
	return value, ok
}

func agentHeartbeatMetadataBool(input map[string]any, key string) (bool, bool) {
	value, ok := input[key].(bool)
	return value, ok
}

func agentHeartbeatMetadataBoolValue(input map[string]any, key string) bool {
	value, ok := agentHeartbeatMetadataBool(input, key)
	return ok && value
}

func validateAgentServiceHealth(input []models.NodeServiceHealth) (string, string, bool) {
	if len(input) > maxAgentServiceHealthEntries {
		return "serviceHealth", "service health entries exceed the maximum supported count", false
	}
	for index := range input {
		fieldPrefix := fmt.Sprintf("serviceHealth[%d]", index)
		input[index].Service = strings.TrimSpace(input[index].Service)
		input[index].Detail = strings.TrimSpace(input[index].Detail)
		if !validAgentTelemetryText(input[index].Service, maxAgentServiceHealthNameBytes) {
			return fieldPrefix + ".service", "service health service must be non-empty, trimmed, single-line, and bounded", false
		}
		if input[index].Status == "" || !validAgentStatusValue(input[index].Status, "healthy", "warning", "failed", "skipped", "not_reloaded") {
			return fieldPrefix + ".status", "service health status is not supported", false
		}
		if input[index].Detail != "" && !validAgentTelemetryText(input[index].Detail, maxAgentServiceHealthDetailBytes) {
			return fieldPrefix + ".detail", "service health detail must be trimmed, single-line, and bounded", false
		}
		if input[index].CheckedAt != "" && !validAgentTimestamp(input[index].CheckedAt) {
			return fieldPrefix + ".checkedAt", "service health checkedAt must be canonical UTC RFC3339Nano", false
		}
	}
	return "", "", true
}

func validAgentTelemetryText(value string, maxBytes int) bool {
	return utf8.ValidString(value) && !strings.ContainsRune(value, utf8.RuneError) && strings.TrimSpace(value) != "" && value == strings.TrimSpace(value) && len(value) <= maxBytes && !strings.ContainsFunc(value, unicode.IsControl)
}

func validAgentTimestamp(value string) bool {
	parsed, err := time.Parse(time.RFC3339Nano, value)
	return err == nil && !parsed.IsZero() && parsed.UTC().Format(time.RFC3339Nano) == value && value == strings.TrimSpace(value)
}

func rejectAgentTelemetryPostQuery(w http.ResponseWriter, r *http.Request) bool {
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
	writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", "Agent telemetry POST endpoints do not support query parameters; supply telemetry fields in the JSON body", field)
	return true
}

func (s *Server) agentPreflight(w http.ResponseWriter, r *http.Request) {
	if rejectAgentTelemetryPostQuery(w, r) {
		return
	}
	var payload models.NodePreflightResult
	if !decodeRequiredJSON(w, r, &payload, maxAgentPreflightBodyBytes) {
		return
	}
	if field, message, ok := validateAgentPreflightResult(payload); !ok {
		writeFieldError(w, r, http.StatusBadRequest, "AGENT_PREFLIGHT_INVALID", message, field)
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	credential, _ := nodeCredentialFromContext(r.Context())
	result, err := s.store.RecordNodePreflight(r.Context(), credential.NodeID, payload, s.nodeAuditEvent(r, actor, "", "node.preflight", credential.NodeID, "success", "", ""))
	if err != nil {
		s.writeStoreError(w, r, err, "AGENT_PREFLIGHT_FAILED", "could not record preflight")
		return
	}
	writeJSON(w, r, http.StatusOK, result)
}

func validateAgentPreflightResult(input models.NodePreflightResult) (string, string, bool) {
	if len(input.Checks) == 0 {
		return "checks", "preflight checks are required", false
	}
	if len(input.Checks) > maxAgentPreflightChecks {
		return "checks", "preflight checks exceed the maximum supported entries", false
	}
	for index, check := range input.Checks {
		fieldPrefix := fmt.Sprintf("checks[%d]", index)
		if !validPreflightText(check.Name, maxAgentPreflightCheckNameBytes) {
			return fieldPrefix + ".name", "preflight check name must be non-empty, trimmed, and bounded", false
		}
		if !validPreflightText(check.Status, maxAgentPreflightCheckStatusBytes) || !validPreflightStatus(check.Status) {
			return fieldPrefix + ".status", "preflight check status must be pass, warn, or fail", false
		}
		if !validPreflightText(check.Severity, maxAgentPreflightCheckStatusBytes) || !validPreflightStatus(check.Severity) {
			return fieldPrefix + ".severity", "preflight check severity must be pass, warn, or fail", false
		}
		if check.Detail != "" && (!validPreflightText(check.Detail, maxAgentPreflightCheckDetailBytes) || strings.ContainsFunc(check.Detail, unicode.IsControl)) {
			return fieldPrefix + ".detail", "preflight check detail must be trimmed, single-line, and bounded", false
		}
	}
	return "", "", true
}

func validPreflightText(value string, maxBytes int) bool {
	return utf8.ValidString(value) && !strings.ContainsRune(value, utf8.RuneError) && strings.TrimSpace(value) != "" && value == strings.TrimSpace(value) && len(value) <= maxBytes && !strings.ContainsFunc(value, unicode.IsControl)
}

func validPreflightStatus(value string) bool {
	switch value {
	case "pass", "warn", "fail":
		return true
	default:
		return false
	}
}

func validAgentConfigApplyVersion(value string) bool {
	return utf8.ValidString(value) &&
		!strings.ContainsRune(value, utf8.RuneError) &&
		value == strings.TrimSpace(value) &&
		len(value) <= 256 &&
		value != "." &&
		value != ".." &&
		!strings.ContainsAny(value, `/\`) &&
		!strings.ContainsFunc(value, unicode.IsControl)
}

func validAgentConfigApplyCertFingerprint(value string) bool {
	if len(value) != sha256.Size*2 || value != strings.TrimSpace(value) || strings.ToUpper(value) != value {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func validateAgentConfigApplyTimestamps(input store.NodeConfigApplyResult) (string, bool) {
	start, hasStart := parseOptionalAgentTimestamp(input.StartedAt)
	finish, hasFinish := parseOptionalAgentTimestamp(input.FinishedAt)
	if input.StartedAt != "" && !hasStart {
		return "startedAt", false
	}
	if input.FinishedAt != "" && !hasFinish {
		return "finishedAt", false
	}
	if hasStart && hasFinish && finish.Before(start) {
		return "finishedAt", false
	}
	return "", true
}

func parseOptionalAgentTimestamp(value string) (time.Time, bool) {
	if value == "" || !validAgentTimestamp(value) {
		return time.Time{}, false
	}
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return time.Time{}, false
	}
	return parsed, true
}

func (s *Server) agentConfigApplyResult(w http.ResponseWriter, r *http.Request) {
	if rejectAgentDeliveryPostQuery(w, r) {
		return
	}
	var payload store.NodeConfigApplyResult
	if !decodeRequiredJSON(w, r, &payload, maxAgentConfigApplyResultBodyBytes) {
		return
	}
	rawDeliveryID := payload.DeliveryID
	rawDeliveryClaimToken := payload.DeliveryClaimToken
	rawConfigVersion := payload.ConfigVersion
	rawCertFingerprint := payload.CertFingerprint
	payload.DeliveryID = strings.TrimSpace(payload.DeliveryID)
	payload.DeliveryClaimToken = strings.TrimSpace(payload.DeliveryClaimToken)
	if payload.Status == "" {
		payload.Status = "succeeded"
	}
	if rawDeliveryID != "" && !validAgentDesiredStateClaimIdentity(rawDeliveryID) {
		writeFieldError(w, r, http.StatusBadRequest, "AGENT_CONFIG_APPLY_DELIVERY_ID_INVALID", "deliveryId must be a trimmed identity no longer than 128 characters", "deliveryId")
		return
	}
	if rawDeliveryClaimToken != "" && !validAgentDesiredStateClaimIdentity(rawDeliveryClaimToken) {
		writeFieldError(w, r, http.StatusBadRequest, "AGENT_CONFIG_APPLY_CLAIM_INVALID", "deliveryClaimToken must be a trimmed opaque value no longer than 128 characters", "deliveryClaimToken")
		return
	}
	if rawConfigVersion != "" && !validAgentConfigApplyVersion(rawConfigVersion) {
		writeFieldError(w, r, http.StatusBadRequest, "AGENT_CONFIG_APPLY_CONFIG_VERSION_INVALID", "configVersion must be a trimmed opaque value no longer than 256 characters", "configVersion")
		return
	}
	if rawCertFingerprint != "" && !validAgentConfigApplyCertFingerprint(rawCertFingerprint) {
		writeFieldError(w, r, http.StatusBadRequest, "AGENT_CONFIG_APPLY_CERT_FINGERPRINT_INVALID", "certFingerprint must be a canonical uppercase SHA-256 fingerprint", "certFingerprint")
		return
	}
	if field, ok := validateAgentConfigApplyTimestamps(payload); !ok {
		writeFieldError(w, r, http.StatusBadRequest, "AGENT_CONFIG_APPLY_TIMESTAMP_INVALID", "startedAt and finishedAt must be canonical UTC RFC3339Nano and finishedAt must not precede startedAt", field)
		return
	}
	if payload.DeliveryClaimToken != "" && payload.DeliveryID == "" {
		writeFieldError(w, r, http.StatusBadRequest, "AGENT_CONFIG_APPLY_CLAIM_DELIVERY_REQUIRED", "deliveryId is required when deliveryClaimToken is present", "deliveryId")
		return
	}
	if payload.Status != "succeeded" && payload.Status != "failed" {
		writeFieldError(w, r, http.StatusBadRequest, "AGENT_CONFIG_APPLY_RESULT_INVALID", "status is not a supported apply result status", "status")
		return
	}
	if field, message, ok := validateAgentConfigApplyResultStatusFields(payload); !ok {
		writeFieldError(w, r, http.StatusBadRequest, "AGENT_CONFIG_APPLY_RESULT_INVALID", message, field)
		return
	}
	if field, message, ok := s.validateSignedAgentConfigApplyResultStatus(payload); !ok {
		writeFieldError(w, r, http.StatusBadRequest, "AGENT_CONFIG_APPLY_RESULT_INVALID", message, field)
		return
	}
	if field, message, ok := validateAgentConfigApplyResultEvidence(payload); !ok {
		writeFieldError(w, r, http.StatusBadRequest, "AGENT_CONFIG_APPLY_RESULT_INVALID", message, field)
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	credential, _ := nodeCredentialFromContext(r.Context())
	if payload.DeliveryID == "" || payload.DeliveryClaimToken == "" {
		s.auditNodeApplyResultDenied(r, actor, credential.NodeID, "AGENT_CONFIG_APPLY_CLAIM_REQUIRED", "deliveryId and deliveryClaimToken are required")
		w.Header().Set("Cache-Control", "no-store")
		writeError(w, r, http.StatusConflict, "AGENT_CONFIG_APPLY_CLAIM_REQUIRED", "deliveryId and deliveryClaimToken are required; claim desired state before reporting a result")
		return
	}
	result, err := s.store.RecordNodeConfigApply(r.Context(), credential.NodeID, payload, s.nodeAuditEvent(r, actor, "", "node.config_apply_result", credential.NodeID, "success", "", ""))
	if err != nil {
		if errors.Is(err, store.ErrUnknownDelivery) {
			s.auditNodeApplyResultDenied(r, actor, credential.NodeID, "AGENT_CONFIG_APPLY_DELIVERY_UNKNOWN", "deliveryId was not issued to this node")
			writeError(w, r, http.StatusConflict, "AGENT_CONFIG_APPLY_DELIVERY_UNKNOWN", "deliveryId was not issued to this node")
			return
		}
		if errors.Is(err, store.ErrDeliveryMismatch) {
			s.auditNodeApplyResultDenied(r, actor, credential.NodeID, "AGENT_CONFIG_APPLY_DELIVERY_MISMATCH", "configVersion does not match the issued delivery")
			writeError(w, r, http.StatusConflict, "AGENT_CONFIG_APPLY_DELIVERY_MISMATCH", "configVersion does not match the issued delivery")
			return
		}
		if errors.Is(err, store.ErrDeliveryResultInvalid) {
			s.auditNodeApplyResultDenied(r, actor, credential.NodeID, "AGENT_CONFIG_APPLY_RESULT_INVALID", "apply result does not match the issued delivery")
			writeError(w, r, http.StatusConflict, "AGENT_CONFIG_APPLY_RESULT_INVALID", "apply result does not match the issued delivery")
			return
		}
		if errors.Is(err, store.ErrDeliveryClaim) {
			s.auditNodeApplyResultDenied(r, actor, credential.NodeID, "AGENT_CONFIG_APPLY_CLAIM_INVALID", "delivery claim is absent, stale, or invalid")
			writeError(w, r, http.StatusConflict, "AGENT_CONFIG_APPLY_CLAIM_INVALID", "delivery claim is absent, stale, or invalid")
			return
		}
		if errors.Is(err, store.ErrConflict) {
			s.auditNodeApplyResultDenied(r, actor, credential.NodeID, "AGENT_CONFIG_APPLY_RESULT_CONFLICT", "deliveryId was already used for a different apply result")
			writeError(w, r, http.StatusConflict, "AGENT_CONFIG_APPLY_RESULT_CONFLICT", "deliveryId was already used for a different apply result")
			return
		}
		s.writeStoreError(w, r, err, "AGENT_CONFIG_APPLY_RESULT_FAILED", "could not record config apply result")
		return
	}
	s.enqueueAgentApplyResolverCacheInvalidations(r.Context(), payload, credential.NodeID, requestID(r))
	writeJSON(w, r, http.StatusOK, result)
}

func (s *Server) validateSignedAgentConfigApplyResultStatus(input store.NodeConfigApplyResult) (string, string, bool) {
	if s.desiredStateSigner == nil || !s.desiredStateSigner.Enabled() || input.DeliveryID == "" || input.DeliveryClaimToken == "" {
		return "", "", true
	}
	if input.SignatureStatus == "verified" {
		return "", "", true
	}
	if input.Status == "failed" && input.SignatureStatus == "failed" {
		return "", "", true
	}
	return "signatureStatus", "signatureStatus must be verified for successful signed desired-state apply results", false
}

func validateAgentConfigApplyResultStatusFields(input store.NodeConfigApplyResult) (string, string, bool) {
	if !validAgentStatusValue(input.SignatureStatus, "verified", "failed", "not_required") {
		return "signatureStatus", "signatureStatus is not a supported apply result status", false
	}
	if !validAgentStatusValue(input.HealthGateStatus, "passed", "failed", "disabled", "skipped", "skipped_dry_run") {
		return "healthGateStatus", "healthGateStatus is not a supported apply result status", false
	}
	if !validAgentStatusValue(input.ServiceReloadStatus, "succeeded", "failed", "skipped", "not_run") {
		return "serviceReloadStatus", "serviceReloadStatus is not a supported apply result status", false
	}
	if !validAgentStatusValue(input.RollbackStatus, "succeeded", "failed") {
		return "rollbackStatus", "rollbackStatus is not a supported apply result status", false
	}
	if !validAgentStatusValue(input.ValidationStatus, "passed", "failed", "skipped") {
		return "validationStatus", "validationStatus is not a supported apply result status", false
	}
	if !validAgentStatusValue(input.DNSProbeStatus, "passed", "failed", "skipped", "not_run") {
		return "dnsProbeStatus", "dnsProbeStatus is not a supported apply result status", false
	}
	return "", "", true
}

func validAgentStatusValue(value string, allowed ...string) bool {
	if value == "" {
		return true
	}
	for _, candidate := range allowed {
		if value == candidate {
			return true
		}
	}
	return false
}

func validateAgentConfigApplyResultEvidence(input store.NodeConfigApplyResult) (string, string, bool) {
	if input.Result == nil {
		return "", "", true
	}
	for key := range input.Result {
		if !validAgentConfigApplyResultKey(key) {
			return "result." + key, "apply result evidence contains an unsupported field", false
		}
		if !validAgentConfigApplyResultValue(key, input.Result[key]) {
			return "result." + key, "apply result evidence field has an unsupported type", false
		}
	}
	if rawDryRun, ok := input.Result["dryRun"]; ok {
		dryRun, ok := rawDryRun.(bool)
		if !ok {
			return "result.dryRun", "dryRun evidence must be a boolean", false
		}
		if dryRun && input.Status != "succeeded" {
			return "result.dryRun", "dryRun evidence must use succeeded apply result status", false
		}
	}
	value, ok := input.Result["zoneWriter"]
	if !ok {
		return "", "", true
	}
	report, ok := value.(map[string]any)
	if !ok {
		return "result.zoneWriter", "zoneWriter evidence must be an object", false
	}
	for key := range report {
		if key != "status" && key != "results" && key != "partial" && key != "error" {
			return "result.zoneWriter." + key, "zoneWriter evidence contains an unsupported field", false
		}
	}
	rawStatus, ok := report["status"]
	if !ok {
		return "result.zoneWriter.status", "zoneWriter evidence status is required", false
	}
	status, ok := rawStatus.(string)
	if !ok {
		return "result.zoneWriter.status", "zoneWriter evidence status must be a string", false
	}
	switch status {
	case "skipped", "succeeded", "failed":
	default:
		return "result.zoneWriter.status", "zoneWriter evidence status is not supported", false
	}
	if input.Status == "succeeded" && status == "failed" {
		return "result.zoneWriter.status", "successful apply result cannot contain failed zoneWriter evidence", false
	}

	results, hasResults, field, message, valid := zoneWriterEvidenceResults(report)
	if !valid {
		return field, message, false
	}
	if status == "skipped" && len(results) != 0 {
		return "result.zoneWriter.results", "skipped zoneWriter evidence must not include results", false
	}
	if status == "succeeded" && (!hasResults || len(results) == 0) {
		return "result.zoneWriter.results", "succeeded zoneWriter evidence must include at least one result", false
	}
	partial, hasPartial, field, message, valid := zoneWriterEvidencePartial(report)
	if !valid {
		return field, message, false
	}
	if hasPartial && status != "failed" {
		return "result.zoneWriter.partial", "zoneWriter partial evidence is supported only for failed status", false
	}
	if partial && len(results) == 0 {
		return "result.zoneWriter.partial", "partial zoneWriter evidence must retain at least one applied result", false
	}
	if !partial && status == "failed" && len(results) > 0 {
		return "result.zoneWriter.partial", "failed zoneWriter evidence with retained results must be marked partial", false
	}
	if field, message, valid := zoneWriterEvidenceError(report, status); !valid {
		return field, message, false
	}
	return "", "", true
}

func validAgentConfigApplyResultKey(key string) bool {
	switch key {
	case "message",
		"error",
		"reason",
		"noop",
		"recovered",
		"recoveryStatus",
		"leased",
		"dryRun",
		"manifestChecksum",
		"validation",
		"serviceValidation",
		"servicePlan",
		"serviceActions",
		"rollbackServiceActions",
		"dnsProbes",
		"dnsProbeConfig",
		"serviceReload",
		"rollbackServiceReload",
		"healthGate",
		"rollback",
		"zoneWriter":
		return true
	default:
		return false
	}
}

func validAgentConfigApplyResultValue(key string, value any) bool {
	switch key {
	case "message", "error", "reason", "recoveryStatus", "manifestChecksum", "dnsProbeConfig", "serviceReload", "rollbackServiceReload", "healthGate", "rollback":
		_, ok := value.(string)
		return ok
	case "noop", "recovered", "leased", "dryRun":
		_, ok := value.(bool)
		return ok
	case "validation", "servicePlan":
		_, ok := value.(map[string]any)
		return ok
	case "serviceValidation", "serviceActions", "rollbackServiceActions", "dnsProbes":
		return agentConfigApplyResultObjectArray(value)
	case "zoneWriter":
		_, ok := value.(map[string]any)
		return ok
	default:
		return false
	}
}

func agentConfigApplyResultObjectArray(value any) bool {
	if value == nil {
		return true
	}
	items, ok := value.([]any)
	if !ok {
		return false
	}
	for _, item := range items {
		if _, ok := item.(map[string]any); !ok {
			return false
		}
	}
	return true
}

func zoneWriterEvidencePartial(report map[string]any) (bool, bool, string, string, bool) {
	value, ok := report["partial"]
	if !ok {
		return false, false, "", "", true
	}
	partial, ok := value.(bool)
	if !ok {
		return false, true, "result.zoneWriter.partial", "zoneWriter partial evidence must be a boolean", false
	}
	return partial, true, "", "", true
}

func zoneWriterEvidenceError(report map[string]any, status string) (string, string, bool) {
	value, ok := report["error"]
	if !ok {
		if status == "failed" {
			return "result.zoneWriter.error", "failed zoneWriter evidence must include an error summary", false
		}
		return "", "", true
	}
	message, ok := value.(string)
	if !ok {
		return "result.zoneWriter.error", "zoneWriter error evidence must be a string", false
	}
	if status != "failed" {
		return "result.zoneWriter.error", "zoneWriter error evidence is supported only for failed status", false
	}
	if strings.TrimSpace(message) == "" || message != strings.TrimSpace(message) || len(message) > 512 || strings.ContainsFunc(message, unicode.IsControl) {
		return "result.zoneWriter.error", "zoneWriter error evidence must be a non-empty trimmed summary no longer than 512 bytes without control characters", false
	}
	return "", "", true
}

func zoneWriterEvidenceResults(report map[string]any) ([]any, bool, string, string, bool) {
	value, ok := report["results"]
	if !ok {
		return nil, false, "", "", true
	}
	results, ok := value.([]any)
	if !ok {
		return nil, true, "result.zoneWriter.results", "zoneWriter evidence results must be an array", false
	}
	seenZoneIDs := make(map[string]struct{}, len(results))
	seenZoneNames := make(map[string]struct{}, len(results))
	for index, value := range results {
		result, ok := value.(map[string]any)
		fieldPrefix := fmt.Sprintf("result.zoneWriter.results[%d]", index)
		if !ok {
			return nil, true, fieldPrefix, "zoneWriter evidence result must be an object", false
		}
		if field, message, valid := validateZoneWriterEvidenceResult(fieldPrefix, result); !valid {
			return nil, true, field, message, false
		}
		zoneID := result["zoneId"].(string)
		zoneName := result["zoneName"].(string)
		if _, exists := seenZoneIDs[zoneID]; exists {
			return nil, true, fieldPrefix + ".zoneId", "zoneWriter evidence results must not repeat a zone identity", false
		}
		if _, exists := seenZoneNames[zoneName]; exists {
			return nil, true, fieldPrefix + ".zoneName", "zoneWriter evidence results must not repeat a zone identity", false
		}
		seenZoneIDs[zoneID] = struct{}{}
		seenZoneNames[zoneName] = struct{}{}
	}
	return results, true, "", "", true
}

func validateZoneWriterEvidenceResult(fieldPrefix string, result map[string]any) (string, string, bool) {
	for key := range result {
		switch key {
		case "zoneId", "zoneName", "applied", "idempotent", "desiredStateHash", "observedStateHash", "observedSoaSerial":
		default:
			return fieldPrefix + "." + key, "zoneWriter evidence result contains an unsupported field", false
		}
	}
	zoneID, ok := result["zoneId"].(string)
	if !ok || !validZoneWriterEvidenceIdentity(zoneID) {
		return fieldPrefix + ".zoneId", "zoneWriter evidence result zoneId must be a non-empty trimmed bounded string", false
	}
	zoneName, ok := result["zoneName"].(string)
	if !ok || !validZoneWriterEvidenceZoneName(zoneName) {
		return fieldPrefix + ".zoneName", "zoneWriter evidence result zoneName must be a non-empty trimmed bounded string", false
	}
	normalizedZone, err := validation.NormalizeZoneName(zoneName)
	if err != nil || zoneName != normalizedZone.Name {
		return fieldPrefix + ".zoneName", "zoneWriter evidence result zoneName must be a canonical absolute zone name", false
	}
	applied, ok := result["applied"].(bool)
	if !ok {
		return fieldPrefix + ".applied", "zoneWriter evidence result applied must be a boolean", false
	}
	if !applied {
		return fieldPrefix + ".applied", "zoneWriter evidence result must report an applied change", false
	}
	if idempotent, ok := result["idempotent"]; ok {
		if _, ok := idempotent.(bool); !ok {
			return fieldPrefix + ".idempotent", "zoneWriter evidence result idempotent must be a boolean", false
		}
	}
	desiredHash, ok := result["desiredStateHash"].(string)
	if !ok || !isLowercaseSHA256Hex(desiredHash) {
		return fieldPrefix + ".desiredStateHash", "zoneWriter evidence result desiredStateHash must be a lowercase SHA-256 hex digest", false
	}
	observedHash, ok := result["observedStateHash"].(string)
	if !ok || !isLowercaseSHA256Hex(observedHash) {
		return fieldPrefix + ".observedStateHash", "zoneWriter evidence result observedStateHash must be a lowercase SHA-256 hex digest", false
	}
	if observedHash != desiredHash {
		return fieldPrefix + ".observedStateHash", "zoneWriter evidence result observedStateHash must match desiredStateHash", false
	}
	serial, ok := result["observedSoaSerial"]
	if !ok {
		return fieldPrefix + ".observedSoaSerial", "zoneWriter evidence result observedSoaSerial is required", false
	}
	if !isPositiveUint32JSONNumber(serial) {
		return fieldPrefix + ".observedSoaSerial", "zoneWriter evidence result observedSoaSerial must be a positive uint32", false
	}
	return "", "", true
}

func validZoneWriterEvidenceIdentity(value string) bool {
	if value == "" || value != strings.TrimSpace(value) || !utf8.ValidString(value) || strings.ContainsRune(value, utf8.RuneError) || utf8.RuneCountInString(value) > 128 {
		return false
	}
	for _, character := range value {
		if unicode.IsControl(character) {
			return false
		}
	}
	return true
}

func validZoneWriterEvidenceZoneName(value string) bool {
	return value != "" &&
		value == strings.TrimSpace(value) &&
		utf8.ValidString(value) &&
		!strings.ContainsRune(value, utf8.RuneError) &&
		len(value) <= 253 &&
		!strings.ContainsFunc(value, unicode.IsControl)
}

func isLowercaseSHA256Hex(value string) bool {
	if len(value) != sha256.Size*2 || strings.ToLower(value) != value {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func isPositiveUint32JSONNumber(value any) bool {
	number, ok := value.(json.Number)
	if !ok {
		return false
	}
	_, ok = parsePositiveUint32Decimal(number.String())
	return ok
}

func parsePositiveUint32Decimal(value string) (uint32, bool) {
	if value == "" {
		return 0, false
	}
	for _, character := range value {
		if character < '0' || character > '9' {
			return 0, false
		}
	}
	parsed, err := strconv.ParseUint(value, 10, 32)
	if err != nil || parsed == 0 {
		return 0, false
	}
	return uint32(parsed), true
}

func (s *Server) auditNodeApplyResultDenied(r *http.Request, actor auth.Actor, nodeID string, errorCode string, errorMessage string) {
	event := s.nodeAuditEvent(r, actor, "", "node.config_apply_result.denied", nodeID, "denied", errorCode, errorMessage)
	_, _ = s.store.AppendAudit(r.Context(), event)
}

func (s *Server) agentServiceHealth(w http.ResponseWriter, r *http.Request) {
	if rejectAgentTelemetryPostQuery(w, r) {
		return
	}
	var payload struct {
		ServiceHealth []models.NodeServiceHealth `json:"serviceHealth"`
	}
	if !decodeRequiredJSON(w, r, &payload, maxAgentServiceHealthBodyBytes) {
		return
	}
	if field, message, ok := validateAgentServiceHealth(payload.ServiceHealth); !ok {
		writeFieldError(w, r, http.StatusBadRequest, "AGENT_SERVICE_HEALTH_INVALID", message, field)
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	credential, _ := nodeCredentialFromContext(r.Context())
	result, err := s.store.RecordNodeServiceHealth(r.Context(), credential.NodeID, payload.ServiceHealth, s.nodeAuditEvent(r, actor, "", "node.service_health", credential.NodeID, "success", "", ""))
	if err != nil {
		s.writeStoreError(w, r, err, "AGENT_SERVICE_HEALTH_FAILED", "could not record service health")
		return
	}
	writeJSON(w, r, http.StatusOK, result)
}

func parseOptionalFutureTime(w http.ResponseWriter, r *http.Request, value string, field string) (*time.Time, bool) {
	if value == "" {
		return nil, true
	}
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil || parsed.UTC().Format(time.RFC3339Nano) != value {
		writeFieldError(w, r, http.StatusBadRequest, "TIME_INVALID", field+" must be canonical UTC RFC3339Nano", field)
		return nil, false
	}
	parsed = parsed.UTC()
	if !parsed.After(time.Now().UTC()) {
		writeFieldError(w, r, http.StatusBadRequest, "TIME_INVALID", field+" must be in the future", field)
		return nil, false
	}
	return &parsed, true
}

func (s *Server) nodeAuditEvent(r *http.Request, actor auth.Actor, idempotencyKey string, action string, objectID string, result string, errorCode string, errorMessage string) audit.Event {
	return audit.Event{
		CorrelationID:    requestID(r),
		EventType:        action,
		ActorID:          actor.ID,
		ActorType:        actor.Type,
		ActorDisplayName: actor.DisplayName,
		SourceIP:         r.RemoteAddr,
		Action:           action,
		ObjectType:       "node",
		ObjectID:         objectID,
		IdempotencyKey:   idempotencyKey,
		Result:           result,
		UserAgent:        r.UserAgent(),
		ErrorCode:        errorCode,
		ErrorMessage:     safeAuditMessage(errorMessage),
	}
}
