package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode"

	"hexdns.local/manager-api/internal/auth"
	"hexdns.local/manager-api/internal/observability"
	"hexdns.local/manager-api/internal/security"
	"hexdns.local/manager-api/internal/store"
)

type identityProviderRequest struct {
	ID            string                  `json:"id"`
	Type          string                  `json:"type"`
	Name          string                  `json:"name"`
	Enabled       bool                    `json:"enabled"`
	Profile       string                  `json:"profile"`
	IssuerURL     string                  `json:"issuerUrl"`
	LDAPURL       string                  `json:"ldapUrl"`
	BaseDN        string                  `json:"baseDn"`
	BindDN        string                  `json:"bindDn"`
	BindPassword  string                  `json:"bindPassword"`
	GroupMappings []security.GroupMapping `json:"groupMappings"`
}

type groupMappingValidateRequest struct {
	Mappings []security.GroupMapping `json:"mappings"`
}

type oidcIdentityBindingRequest struct {
	Subject string `json:"subject"`
	UserID  string `json:"userId"`
}

const maxOIDCIdentityBindingBodyBytes int64 = 2 * 1024

func (s *Server) listIdentityProviders(w http.ResponseWriter, r *http.Request) {
	if rejectSecurityReadQuery(w, r, "identity provider inventory") {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	writeJSON(w, r, http.StatusOK, s.identityProviders)
}

func (s *Server) createIdentityProvider(w http.ResponseWriter, r *http.Request) {
	if rejectIdentityPostQuery(w, r, "identity provider creation") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	var payload identityProviderRequest
	if !decodeJSON(w, r, &payload) {
		return
	}
	providerType := strings.ToLower(strings.TrimSpace(payload.Type))
	if providerType == "" {
		providerType = "ldap"
	}
	switch providerType {
	case "local", "ldap", "oidc":
	default:
		writeFieldError(w, r, http.StatusBadRequest, "IDENTITY_PROVIDER_TYPE_INVALID", "provider type must be local, ldap, or oidc", "type")
		return
	}
	if strings.TrimSpace(payload.BindPassword) != "" {
		// Accepted for schema validation, intentionally never stored or echoed.
		payload.BindPassword = ""
	}
	if validation := security.ValidateGroupMappings(payload.GroupMappings); !validation.Valid {
		writeError(w, r, http.StatusBadRequest, "IDENTITY_GROUP_MAPPING_INVALID", "group mappings are invalid")
		return
	}
	id := strings.TrimSpace(payload.ID)
	if id == "" {
		id = "idp-" + time.Now().UTC().Format("20060102150405")
	}
	provider := security.IdentityProvider{
		ID:            id,
		Type:          providerType,
		Name:          firstNonEmpty(strings.TrimSpace(payload.Name), strings.ToUpper(providerType)+" provider"),
		Enabled:       payload.Enabled,
		Profile:       strings.TrimSpace(payload.Profile),
		IssuerURL:     strings.TrimSpace(payload.IssuerURL),
		LDAPURL:       strings.TrimSpace(payload.LDAPURL),
		BaseDN:        strings.TrimSpace(payload.BaseDN),
		BindDN:        strings.TrimSpace(payload.BindDN),
		GroupMappings: payload.GroupMappings,
		Status:        security.IdentityProviderStatusFoundationConfigured,
		Warning:       "identity provider foundation only; runtime login integration remains disabled unless future enterprise auth is enabled",
		CreatedAt:     time.Now().UTC().Format(time.RFC3339Nano),
	}
	if provider.Type == "ldap" && !s.ldapEnabled {
		provider.Enabled = false
		provider.Status = "disabled"
		provider.Warning = "LDAP is disabled by HEXDNS_LDAP_ENABLED=false"
	}
	if provider.Type == "oidc" && !s.oidcEnabled {
		provider.Enabled = false
		provider.Status = "disabled"
		provider.Warning = "OIDC is disabled by HEXDNS_OIDC_ENABLED=false"
	}
	if provider.Enabled {
		if field, message, ok := validateIdentityProviderEndpointShape(provider.Type, identityProviderEndpointSource(payload, provider.Type)); !ok {
			writeFieldError(w, r, http.StatusBadRequest, "IDENTITY_PROVIDER_ENDPOINT_INVALID", message, field)
			return
		}
	}
	s.identityProviders = append(s.identityProviders, provider)
	actor, _ := auth.ActorFromContext(r.Context())
	event := s.auditEventForActor(r, actor, idempotencyKey, "security.identity_provider.created", "identity_provider", provider.ID)
	event.AfterValue = provider
	_, _ = s.store.AppendAudit(r.Context(), event)
	writeJSON(w, r, http.StatusCreated, provider)
}

func (s *Server) testIdentityProvider(w http.ResponseWriter, r *http.Request) {
	if rejectIdentityPostQuery(w, r, "identity provider test") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	provider, found := s.findIdentityProvider(r.PathValue("id"))
	if !found {
		writeError(w, r, http.StatusNotFound, "IDENTITY_PROVIDER_NOT_FOUND", "identity provider was not found")
		return
	}
	status := "skipped"
	message := "provider is disabled; no external network test was attempted"
	warnings := []string{"local auth remains available as fallback"}
	if provider.Enabled {
		status = "shape_validated"
		message = "provider configuration shape is valid; external bind/auth flow is not executed in this slice"
		if _, invalidMessage, ok := validateIdentityProviderEndpointShape(provider.Type, identityProviderEndpointSourceProvider(provider)); !ok {
			status = "failed"
			message = invalidMessage
		}
	}
	result := security.IdentityProviderTestResult{
		ProviderID: provider.ID,
		Type:       provider.Type,
		Status:     status,
		Message:    message,
		Warnings:   warnings,
		TestedAt:   time.Now().UTC().Format(time.RFC3339Nano),
	}
	actor, _ := auth.ActorFromContext(r.Context())
	event := s.auditEventForActor(r, actor, idempotencyKey, "security.identity_provider.tested", "identity_provider", provider.ID)
	event.Result = "success"
	if status == "failed" {
		event.Result = "failure"
		event.ErrorCode = "IDENTITY_PROVIDER_TEST_FAILED"
		event.ErrorMessage = message
	}
	event.AfterValue = result
	_, _ = s.store.AppendAudit(r.Context(), event)
	writeJSON(w, r, http.StatusOK, result)
}

func identityProviderEndpointSource(payload identityProviderRequest, providerType string) string {
	if providerType == "oidc" {
		return payload.IssuerURL
	}
	if providerType == "ldap" {
		return payload.LDAPURL
	}
	return ""
}

func identityProviderEndpointSourceProvider(provider security.IdentityProvider) string {
	if provider.Type == "oidc" {
		return provider.IssuerURL
	}
	if provider.Type == "ldap" {
		return provider.LDAPURL
	}
	return ""
}

func validateIdentityProviderEndpointShape(providerType string, raw string) (string, string, bool) {
	switch providerType {
	case "ldap":
		return validateIdentityProviderURL("ldapUrl", raw, map[string]bool{"ldap": true, "ldaps": true}, "LDAP URL")
	case "oidc":
		return validateIdentityProviderURL("issuerUrl", raw, map[string]bool{"https": true}, "OIDC issuer URL")
	default:
		return "", "", true
	}
}

func validateIdentityProviderURL(field string, raw string, allowedSchemes map[string]bool, label string) (string, string, bool) {
	if raw == "" {
		return field, label + " is required for enabled provider", false
	}
	if raw != strings.TrimSpace(raw) {
		return field, label + " must not include surrounding whitespace", false
	}
	for _, r := range raw {
		if unicode.IsControl(r) {
			return field, label + " must not contain control characters", false
		}
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed == nil || parsed.Scheme == "" || parsed.Host == "" || parsed.Hostname() == "" {
		return field, label + " must be an absolute URL with a host", false
	}
	if parsed.User != nil {
		return field, label + " must not embed credentials", false
	}
	if parsed.Fragment != "" {
		return field, label + " must not include a fragment", false
	}
	if !allowedSchemes[strings.ToLower(parsed.Scheme)] {
		return field, label + " scheme is not supported for enabled providers", false
	}
	return "", "", true
}

func (s *Server) validateGroupMapping(w http.ResponseWriter, r *http.Request) {
	if rejectIdentityPostQuery(w, r, "identity group-mapping validation") {
		return
	}
	var payload groupMappingValidateRequest
	if !decodeJSON(w, r, &payload) {
		return
	}
	writeJSON(w, r, http.StatusOK, security.ValidateGroupMappings(payload.Mappings))
}

func (s *Server) listOIDCIdentityBindings(w http.ResponseWriter, r *http.Request) {
	if rejectSecurityReadQuery(w, r, "OIDC identity binding inventory") {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	bindings, err := s.store.ListOIDCIdentityBindings(r.Context())
	if err != nil {
		s.writeStoreError(w, r, err, "OIDC_BINDING_LIST_FAILED", "could not list OIDC identity bindings")
		return
	}
	writeJSON(w, r, http.StatusOK, bindings)
}

func (s *Server) createOIDCIdentityBinding(w http.ResponseWriter, r *http.Request) {
	if rejectIdentityPostQuery(w, r, "OIDC identity binding creation") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	if s.oidcAuthenticator == nil || strings.TrimSpace(s.oidcAuthenticator.ConfiguredIssuer()) == "" {
		writeError(w, r, http.StatusConflict, "OIDC_NOT_CONFIGURED", "OIDC authentication is not configured")
		return
	}
	var payload oidcIdentityBindingRequest
	if !decodeRequiredJSON(w, r, &payload, maxOIDCIdentityBindingBodyBytes) {
		return
	}
	payload.Subject = strings.TrimSpace(payload.Subject)
	payload.UserID = strings.TrimSpace(payload.UserID)
	if !validOIDCSubject(payload.Subject) {
		writeFieldError(w, r, http.StatusBadRequest, "OIDC_SUBJECT_INVALID", "subject must contain 1 to 512 non-control characters", "subject")
		return
	}
	if payload.UserID == "" || len(payload.UserID) > 128 {
		writeFieldError(w, r, http.StatusBadRequest, "OIDC_USER_ID_INVALID", "userId is required", "userId")
		return
	}
	user, err := s.store.GetUserByID(r.Context(), payload.UserID)
	if err != nil {
		s.writeStoreError(w, r, err, "OIDC_BINDING_CREATE_FAILED", "could not create OIDC identity binding")
		return
	}
	if user.Status != "active" {
		writeError(w, r, http.StatusConflict, "OIDC_USER_INACTIVE", "OIDC identities may be bound only to an active user")
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	binding, err := s.store.CreateOIDCIdentityBinding(r.Context(), store.OIDCIdentityBindingCreate{
		Issuer: s.oidcAuthenticator.ConfiguredIssuer(), Subject: payload.Subject, UserID: user.ID,
	}, s.auditEventForActor(r, actor, idempotencyKey, "security.oidc_binding.created", "oidc_identity_binding", ""))
	if err != nil {
		if errors.Is(err, store.ErrDuplicate) {
			writeError(w, r, http.StatusConflict, "OIDC_BINDING_CONFLICT", "the OIDC subject or local user is already bound for this issuer")
			return
		}
		s.writeStoreError(w, r, err, "OIDC_BINDING_CREATE_FAILED", "could not create OIDC identity binding")
		return
	}
	writeJSON(w, r, http.StatusCreated, binding)
}

func (s *Server) revokeOIDCIdentityBinding(w http.ResponseWriter, r *http.Request) {
	if rejectIdentityPostQuery(w, r, "OIDC identity binding revocation") {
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
	binding, err := s.store.RevokeOIDCIdentityBinding(r.Context(), r.PathValue("id"), s.auditEventForActor(r, actor, idempotencyKey, "security.oidc_binding.revoked", "oidc_identity_binding", r.PathValue("id")))
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, r, http.StatusConflict, "OIDC_BINDING_ALREADY_REVOKED", "OIDC identity binding is already revoked")
			return
		}
		s.writeStoreError(w, r, err, "OIDC_BINDING_REVOKE_FAILED", "could not revoke OIDC identity binding")
		return
	}
	writeJSON(w, r, http.StatusOK, binding)
}

func validOIDCSubject(subject string) bool {
	if len(subject) == 0 || len(subject) > 512 || subject != strings.TrimSpace(subject) {
		return false
	}
	for _, character := range subject {
		if unicode.IsControl(character) {
			return false
		}
	}
	return true
}

func rejectIdentityPostQuery(w http.ResponseWriter, r *http.Request, operation string) bool {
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
	writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", operation+" does not support query parameters; supply identity fields in the JSON body when required", field)
	return true
}

func (s *Server) auditExportJSONL(w http.ResponseWriter, r *http.Request) {
	if rejectSecurityMutationQuery(w, r, "audit export", "creation") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	events, jsonl, exportHash, err := s.auditJSONLExport(r)
	if err != nil {
		s.writeStoreError(w, r, err, "AUDIT_EXPORT_FAILED", "could not export audit events")
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	event := s.auditEventForActor(r, actor, idempotencyKey, "audit.export.created", "audit_export", "")
	event.AfterValue = map[string]any{"format": "jsonl", "lineCount": len(events), "exportHash": exportHash, "hashAlgorithm": "sha256"}
	_, _ = s.store.AppendAudit(r.Context(), event)
	writeJSON(w, r, http.StatusOK, map[string]any{
		"format":        "jsonl",
		"lineCount":     len(events),
		"exportHash":    exportHash,
		"hashAlgorithm": "sha256",
		"integrity":     s.buildAuditIntegrity(r),
		"jsonl":         jsonl,
	})
}

func (s *Server) anchorAuditExport(w http.ResponseWriter, r *http.Request) {
	if rejectSecurityMutationQuery(w, r, "audit anchor", "creation") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	events, _, exportHash, err := s.auditJSONLExport(r)
	if err != nil {
		s.writeStoreError(w, r, err, "AUDIT_ANCHOR_FAILED", "could not export audit events")
		return
	}
	if strings.TrimSpace(s.auditAnchorDir) == "" {
		writeError(w, r, http.StatusConflict, "AUDIT_ANCHOR_DIR_MISSING", "audit anchor directory is not configured")
		return
	}
	if err := os.MkdirAll(s.auditAnchorDir, 0o700); err != nil {
		writeError(w, r, http.StatusInternalServerError, "AUDIT_ANCHOR_FAILED", "could not prepare audit anchor directory")
		return
	}
	anchor := security.AuditAnchor{
		ID:             "ANCH-" + time.Now().UTC().Format("20060102-150405.000000000"),
		ExportHash:     exportHash,
		Algorithm:      "sha256",
		Mode:           "local-file",
		AnchoredAt:     time.Now().UTC().Format(time.RFC3339Nano),
		VerifiedEvents: s.buildAuditIntegrity(r).VerifiedEvents,
		LegacyEvents:   s.buildAuditIntegrity(r).LegacyEvents,
	}
	anchor.Location = filepath.Join(s.auditAnchorDir, anchor.ID+".json")
	data, err := json.MarshalIndent(anchor, "", "  ")
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "AUDIT_ANCHOR_FAILED", "could not encode audit anchor")
		return
	}
	if err := os.WriteFile(anchor.Location, data, 0o600); err != nil {
		writeError(w, r, http.StatusInternalServerError, "AUDIT_ANCHOR_FAILED", "could not write audit anchor")
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	event := s.auditEventForActor(r, actor, idempotencyKey, "audit.anchor.created", "audit_anchor", anchor.ID)
	event.AfterValue = map[string]any{"id": anchor.ID, "exportHash": anchor.ExportHash, "mode": anchor.Mode, "lineCount": len(events)}
	_, _ = s.store.AppendAudit(r.Context(), event)
	writeJSON(w, r, http.StatusCreated, anchor)
}

func (s *Server) listAuditAnchors(w http.ResponseWriter, r *http.Request) {
	if rejectSecurityReadQuery(w, r, "audit anchor inventory") {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	anchors := []security.AuditAnchor{}
	if strings.TrimSpace(s.auditAnchorDir) == "" {
		writeJSON(w, r, http.StatusOK, anchors)
		return
	}
	entries, err := os.ReadDir(s.auditAnchorDir)
	if err != nil {
		if os.IsNotExist(err) {
			writeJSON(w, r, http.StatusOK, anchors)
			return
		}
		writeError(w, r, http.StatusInternalServerError, "AUDIT_ANCHORS_FAILED", "could not list audit anchors")
		return
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(s.auditAnchorDir, entry.Name()))
		if err != nil {
			continue
		}
		var anchor security.AuditAnchor
		if json.Unmarshal(data, &anchor) == nil {
			anchors = append(anchors, anchor)
		}
	}
	writeJSON(w, r, http.StatusOK, anchors)
}

func (s *Server) auditJSONLExport(r *http.Request) ([]any, string, string, error) {
	auditEvents, err := s.store.ListAuditEvents(r.Context(), 5000)
	if err != nil {
		return nil, "", "", err
	}
	lines := make([]string, 0, len(auditEvents))
	redacted := make([]any, 0, len(auditEvents))
	for _, event := range auditEvents {
		value := observability.Redact(event)
		redacted = append(redacted, value)
		data, err := json.Marshal(value)
		if err != nil {
			return nil, "", "", err
		}
		lines = append(lines, string(data))
	}
	jsonl := strings.Join(lines, "\n")
	if jsonl != "" {
		jsonl += "\n"
	}
	sum := sha256.Sum256([]byte(jsonl))
	return redacted, jsonl, hex.EncodeToString(sum[:]), nil
}

func (s *Server) findIdentityProvider(id string) (security.IdentityProvider, bool) {
	for _, provider := range s.identityProviders {
		if provider.ID == id {
			return provider, true
		}
	}
	return security.IdentityProvider{}, false
}
