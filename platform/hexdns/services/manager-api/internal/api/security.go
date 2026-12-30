package api

import (
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/auth"
	"hexdns.local/manager-api/internal/observability"
	"hexdns.local/manager-api/internal/security"
	"hexdns.local/manager-api/internal/signing"
	"hexdns.local/manager-api/internal/store"
)

type passwordPolicyPatchRequest struct {
	MinLength     *int    `json:"minLength"`
	RequireUpper  *bool   `json:"requireUpper"`
	RequireLower  *bool   `json:"requireLower"`
	RequireDigit  *bool   `json:"requireDigit"`
	RequireSymbol *bool   `json:"requireSymbol"`
	BlockUsername *bool   `json:"blockUsername"`
	MaxAgeDays    *int    `json:"maxAgeDays"`
	HistoryCount  *int    `json:"historyCount"`
	Mode          *string `json:"mode"`
}

type changePasswordRequest struct {
	CurrentPassword string `json:"currentPassword"`
	NewPassword     string `json:"newPassword"`
}

type resetPasswordRequest struct {
	NewPassword string `json:"newPassword"`
}

const maxPasswordResetBodyBytes int64 = 4 * 1024

type revokeRequest struct {
	Reason string `json:"reason"`
}

type breakGlassRequest struct {
	Reason string `json:"reason"`
}

func (s *Server) getPasswordPolicy(w http.ResponseWriter, r *http.Request) {
	if rejectSecurityReadQuery(w, r, "password policy read") {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	writeJSON(w, r, http.StatusOK, s.passwordPolicy.Normalize())
}

func (s *Server) updatePasswordPolicy(w http.ResponseWriter, r *http.Request) {
	if rejectSecurityMutationQuery(w, r, "password policy", "update") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	var payload passwordPolicyPatchRequest
	if !decodeJSON(w, r, &payload) {
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	before := s.passwordPolicy.Normalize()
	policy := before
	if payload.MinLength != nil {
		policy.MinLength = *payload.MinLength
	}
	if payload.RequireUpper != nil {
		policy.RequireUpper = *payload.RequireUpper
	}
	if payload.RequireLower != nil {
		policy.RequireLower = *payload.RequireLower
	}
	if payload.RequireDigit != nil {
		policy.RequireDigit = *payload.RequireDigit
	}
	if payload.RequireSymbol != nil {
		policy.RequireSymbol = *payload.RequireSymbol
	}
	if payload.BlockUsername != nil {
		policy.BlockUsername = *payload.BlockUsername
	}
	if payload.MaxAgeDays != nil {
		policy.MaxAgeDays = *payload.MaxAgeDays
	}
	if payload.HistoryCount != nil {
		policy.HistoryCount = *payload.HistoryCount
	}
	if payload.Mode != nil {
		mode := strings.TrimSpace(*payload.Mode)
		if err := security.ValidatePolicyMode(mode); err != nil {
			writeFieldError(w, r, http.StatusBadRequest, "PASSWORD_POLICY_INVALID", err.Error(), "mode")
			return
		}
		policy.Mode = mode
	}
	s.passwordPolicy = policy.Normalize()
	event := s.auditEventForActor(r, actor, idempotencyKey, "security.password_policy.update", "security_policy", "password")
	event.BeforeValue = before
	event.AfterValue = s.passwordPolicy
	_, _ = s.store.AppendAudit(r.Context(), event)
	writeJSON(w, r, http.StatusOK, s.passwordPolicy)
}

func (s *Server) changePassword(w http.ResponseWriter, r *http.Request) {
	if rejectSecurityMutationQuery(w, r, "current user password", "change") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	user, err := s.store.GetUserByID(r.Context(), userIDForActor(actor))
	if err != nil {
		s.writeStoreError(w, r, err, "USER_GET_FAILED", "could not get current user")
		return
	}
	var payload changePasswordRequest
	if !decodeJSON(w, r, &payload) {
		return
	}
	if auth.VerifyPassword(payload.CurrentPassword, user.PasswordHash, user.PasswordAlgorithm) != nil {
		s.auditDenied(r, actor, "auth.password_change.denied", "user", user.ID, "INVALID_CREDENTIALS", "current password is invalid")
		writeError(w, r, http.StatusUnauthorized, "INVALID_CREDENTIALS", "current password is invalid")
		return
	}
	if !s.validatePasswordOrWrite(w, r, user.Username, payload.NewPassword) {
		return
	}
	hash, algorithm, err := auth.HashPassword(payload.NewPassword)
	if err != nil {
		writeFieldError(w, r, http.StatusBadRequest, "PASSWORD_INVALID", err.Error(), "newPassword")
		return
	}
	updated, err := s.store.ChangeUserPassword(r.Context(), user.ID, hash, algorithm, s.auditEventForActor(r, actor, idempotencyKey, "auth.password.change", "user", user.ID))
	if err != nil {
		s.writeStoreError(w, r, err, "PASSWORD_CHANGE_FAILED", "could not change password")
		return
	}
	writeJSON(w, r, http.StatusOK, userResponse(updated))
}

func (s *Server) resetUserPassword(w http.ResponseWriter, r *http.Request) {
	if rejectSecurityUserMutationQuery(w, r, "password reset") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	target, err := s.store.GetUserByID(r.Context(), r.PathValue("id"))
	if err != nil {
		s.writeStoreError(w, r, err, "USER_GET_FAILED", "could not get target user")
		return
	}
	var payload resetPasswordRequest
	if !decodeRequiredJSON(w, r, &payload, maxPasswordResetBodyBytes) {
		return
	}
	if !s.validatePasswordOrWrite(w, r, target.Username, payload.NewPassword) {
		return
	}
	hash, algorithm, err := auth.HashPassword(payload.NewPassword)
	if err != nil {
		writeFieldError(w, r, http.StatusBadRequest, "PASSWORD_INVALID", err.Error(), "newPassword")
		return
	}
	updated, err := s.store.ChangeUserPassword(r.Context(), target.ID, hash, algorithm, s.auditEventForActor(r, actor, idempotencyKey, "security.user.password_reset", "user", target.ID))
	if err != nil {
		s.writeStoreError(w, r, err, "PASSWORD_RESET_FAILED", "could not reset password")
		return
	}
	writeJSON(w, r, http.StatusOK, userResponse(updated))
}

func (s *Server) unlockUser(w http.ResponseWriter, r *http.Request) {
	if rejectSecurityUserMutationQuery(w, r, "user unlock") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	user, err := s.store.UnlockUser(r.Context(), r.PathValue("id"), s.auditEventForActor(r, actor, idempotencyKey, "security.user.unlock", "user", r.PathValue("id")))
	if err != nil {
		s.writeStoreError(w, r, err, "USER_UNLOCK_FAILED", "could not unlock user")
		return
	}
	writeJSON(w, r, http.StatusOK, userResponse(user))
}

func rejectSecurityUserMutationQuery(w http.ResponseWriter, r *http.Request, operation string) bool {
	return rejectSecurityMutationQuery(w, r, "security user", operation)
}

func rejectSecurityCredentialMutationQuery(w http.ResponseWriter, r *http.Request, operation string) bool {
	return rejectSecurityMutationQuery(w, r, "API token credential", operation)
}

func rejectSecurityReadQuery(w http.ResponseWriter, r *http.Request, operation string) bool {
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
	if len(names) > 0 && names[0] != "" {
		field = names[0]
	}
	writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", operation+" does not support query parameters", field)
	return true
}

func rejectSecurityMutationQuery(w http.ResponseWriter, r *http.Request, subject string, operation string) bool {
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
	writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", subject+" "+operation+" does not support query parameters; supply mutation fields in the JSON body when required", field)
	return true
}

func (s *Server) listSessions(w http.ResponseWriter, r *http.Request) {
	if rejectSecurityReadQuery(w, r, "security session inventory") {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	sessions, err := s.store.ListSessions(r.Context())
	if err != nil {
		s.writeStoreError(w, r, err, "SESSION_LIST_FAILED", "could not list sessions")
		return
	}
	writeJSON(w, r, http.StatusOK, sessions)
}

func (s *Server) revokeSession(w http.ResponseWriter, r *http.Request) {
	if rejectSecurityMutationQuery(w, r, "security session", "revocation") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	var payload revokeRequest
	if r.Body != nil && r.ContentLength != 0 {
		if !decodeJSON(w, r, &payload) {
			return
		}
	}
	actor, _ := auth.ActorFromContext(r.Context())
	session, err := s.store.RevokeSession(r.Context(), r.PathValue("id"), payload.Reason, s.auditEventForActor(r, actor, idempotencyKey, "security.session.revoke", "session", r.PathValue("id")))
	if err != nil {
		s.writeStoreError(w, r, err, "SESSION_REVOKE_FAILED", "could not revoke session")
		return
	}
	writeJSON(w, r, http.StatusOK, session)
}

func (s *Server) rotateAPIToken(w http.ResponseWriter, r *http.Request) {
	if rejectSecurityCredentialMutationQuery(w, r, "rotation") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	rawToken, tokenHash, tokenPrefix, err := auth.NewAPIToken()
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "TOKEN_ROTATE_FAILED", "could not rotate API token")
		return
	}
	expiresAt := time.Now().UTC().Add(s.apiTokenDefaultTTL)
	token, err := s.store.RotateAPIToken(r.Context(), r.PathValue("id"), store.APITokenRotate{
		TokenHash:   tokenHash,
		TokenPrefix: tokenPrefix,
		ExpiresAt:   &expiresAt,
		Reason:      "rotation",
	}, s.auditEventForActor(r, actor, idempotencyKey, "auth.api_token.rotate", "api_token", r.PathValue("id")))
	if err != nil {
		s.writeStoreError(w, r, err, "TOKEN_ROTATE_FAILED", "could not rotate API token")
		return
	}
	writeJSON(w, r, http.StatusOK, apiTokenCreateResponse{Token: rawToken, APIToken: token})
}

func (s *Server) apiTokenReport(w http.ResponseWriter, r *http.Request) {
	if rejectSecurityReadQuery(w, r, "API token report") {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	tokens, err := s.store.ListAPITokens(r.Context())
	if err != nil {
		s.writeStoreError(w, r, err, "TOKEN_REPORT_FAILED", "could not build API token report")
		return
	}
	now := time.Now().UTC()
	report := map[string]any{
		"total":               len(tokens),
		"revoked":             0,
		"expired":             0,
		"expiringSoon":        0,
		"inactivityDays":      int(s.apiTokenInactivityTTL.Hours() / 24),
		"rotationWarningDays": int(s.apiTokenRotationWarning.Hours() / 24),
	}
	for _, token := range tokens {
		if token.RevokedAt != "" {
			report["revoked"] = report["revoked"].(int) + 1
			continue
		}
		if token.ExpiresAt == "" {
			continue
		}
		expiresAt, err := time.Parse(time.RFC3339Nano, token.ExpiresAt)
		if err != nil {
			continue
		}
		if now.After(expiresAt) {
			report["expired"] = report["expired"].(int) + 1
		} else if time.Until(expiresAt) <= s.apiTokenRotationWarning {
			report["expiringSoon"] = report["expiringSoon"].(int) + 1
		}
	}
	writeJSON(w, r, http.StatusOK, report)
}

func (s *Server) listAuthEvents(w http.ResponseWriter, r *http.Request) {
	if rejectSecurityReadQuery(w, r, "authentication event inventory") {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	events, err := s.store.ListAuditEvents(r.Context(), 200)
	if err != nil {
		s.writeStoreError(w, r, err, "AUTH_EVENTS_FAILED", "could not list auth events")
		return
	}
	filtered := []audit.Event{}
	for _, event := range events {
		if strings.HasPrefix(event.Action, "auth.") || strings.HasPrefix(event.Action, "security.") || strings.HasPrefix(event.Action, "authn.") {
			filtered = append(filtered, event)
		}
	}
	writeJSON(w, r, http.StatusOK, filtered)
}

func (s *Server) breakGlassStatus(w http.ResponseWriter, r *http.Request) {
	if rejectSecurityReadQuery(w, r, "break-glass status read") {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	writeJSON(w, r, http.StatusOK, s.currentBreakGlassStatus())
}

func (s *Server) activateBreakGlass(w http.ResponseWriter, r *http.Request) {
	if rejectSecurityMutationQuery(w, r, "break-glass access", "activation") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	if !s.breakGlassEnabled {
		s.auditDenied(r, actor, "security.break_glass.activate.denied", "break_glass", "", "BREAK_GLASS_DISABLED", "break-glass access is disabled")
		writeError(w, r, http.StatusForbidden, "BREAK_GLASS_DISABLED", "break-glass access is disabled")
		return
	}
	if s.breakGlassRequireLocal && !isLocalRemote(r.RemoteAddr) {
		s.auditDenied(r, actor, "security.break_glass.activate.denied", "break_glass", "", "BREAK_GLASS_LOCAL_ONLY", "break-glass activation requires a local client")
		writeError(w, r, http.StatusForbidden, "BREAK_GLASS_LOCAL_ONLY", "break-glass activation requires a local client")
		return
	}
	now := time.Now().UTC()
	s.breakGlassActive = true
	s.breakGlassActivatedBy = actor.ID
	s.breakGlassActivatedAt = now
	s.breakGlassExpiresAt = now.Add(s.breakGlassTTL)
	event := s.auditEventForActor(r, actor, idempotencyKey, "security.break_glass.activate", "break_glass", "")
	event.AfterValue = s.currentBreakGlassStatus()
	_, _ = s.store.AppendAudit(r.Context(), event)
	writeJSON(w, r, http.StatusOK, s.currentBreakGlassStatus())
}

func (s *Server) deactivateBreakGlass(w http.ResponseWriter, r *http.Request) {
	if rejectSecurityMutationQuery(w, r, "break-glass access", "deactivation") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	before := s.currentBreakGlassStatus()
	s.breakGlassActive = false
	s.breakGlassActivatedBy = ""
	s.breakGlassActivatedAt = time.Time{}
	s.breakGlassExpiresAt = time.Time{}
	event := s.auditEventForActor(r, actor, idempotencyKey, "security.break_glass.deactivate", "break_glass", "")
	event.BeforeValue = before
	event.AfterValue = s.currentBreakGlassStatus()
	_, _ = s.store.AppendAudit(r.Context(), event)
	writeJSON(w, r, http.StatusOK, s.currentBreakGlassStatus())
}

func (s *Server) auditIntegrityStatus(w http.ResponseWriter, r *http.Request) {
	if rejectSecurityReadQuery(w, r, "audit integrity status read") {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	writeJSON(w, r, http.StatusOK, s.buildAuditIntegrity(r))
}

func (s *Server) verifyAuditIntegrity(w http.ResponseWriter, r *http.Request) {
	if rejectSecurityMutationQuery(w, r, "audit integrity", "verification") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	result := s.buildAuditIntegrity(r)
	event := s.auditEventForActor(r, actor, idempotencyKey, "audit.integrity.verify", "audit", "")
	event.AfterValue = result
	if result.Status == security.AuditIntegrityBroken {
		event.Result = "failure"
		event.ErrorCode = "AUDIT_INTEGRITY_FAILED"
		event.ErrorMessage = result.Message
	}
	_, _ = s.store.AppendAudit(r.Context(), event)
	writeJSON(w, r, http.StatusOK, result)
}

func (s *Server) auditExport(w http.ResponseWriter, r *http.Request) {
	if rejectSecurityReadQuery(w, r, "audit export read") {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	events, err := s.store.ListAuditEvents(r.Context(), 5000)
	if err != nil {
		s.writeStoreError(w, r, err, "AUDIT_EXPORT_FAILED", "could not export audit events")
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"integrity": s.buildAuditIntegrity(r),
		"events":    observability.Redact(events),
	})
}

func (s *Server) complianceSummary(w http.ResponseWriter, r *http.Request) {
	if rejectSecurityReadQuery(w, r, "compliance summary read") {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	writeJSON(w, r, http.StatusOK, s.buildComplianceSummary(r))
}

func (s *Server) complianceReport(w http.ResponseWriter, r *http.Request) {
	if rejectSecurityMutationQuery(w, r, "compliance report", "creation") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	summary := s.buildComplianceSummary(r)
	event := s.auditEventForActor(r, actor, idempotencyKey, "security.compliance.report", "compliance_report", "")
	event.AfterValue = summary
	_, _ = s.store.AppendAudit(r.Context(), event)
	writeJSON(w, r, http.StatusCreated, summary)
}

func (s *Server) validatePasswordOrWrite(w http.ResponseWriter, r *http.Request, username string, password string) bool {
	result := s.passwordPolicy.Validate(username, password)
	if !result.Valid {
		message := "password does not satisfy policy"
		if len(result.Errors) > 0 {
			message = result.Errors[0]
		}
		writeFieldError(w, r, http.StatusBadRequest, "PASSWORD_POLICY_FAILED", message, "password")
		return false
	}
	return true
}

func (s *Server) buildAuditIntegrity(r *http.Request) security.AuditIntegrityResult {
	events, err := s.store.ListAuditEvents(r.Context(), 5000)
	if err != nil {
		return security.AuditIntegrityResult{
			Status:      security.AuditIntegrityBroken,
			Message:     "could not read audit events",
			GeneratedAt: time.Now().UTC().Format(time.RFC3339Nano),
		}
	}
	return security.VerifyAuditChain(events)
}

func (s *Server) currentBreakGlassStatus() security.BreakGlassStatus {
	now := time.Now().UTC()
	active := s.breakGlassActive && !s.breakGlassExpiresAt.IsZero() && now.Before(s.breakGlassExpiresAt)
	status := security.BreakGlassStatus{
		Enabled:       s.breakGlassEnabled,
		Active:        active,
		LocalRequired: s.breakGlassRequireLocal,
	}
	if s.breakGlassEnabled && !active {
		status.Warning = "break-glass access is enabled but inactive"
	}
	if active {
		status.ActivatedBy = s.breakGlassActivatedBy
		status.ActivatedAt = s.breakGlassActivatedAt.Format(time.RFC3339Nano)
		status.ExpiresAt = s.breakGlassExpiresAt.Format(time.RFC3339Nano)
		status.RemainingSecs = int64(time.Until(s.breakGlassExpiresAt).Seconds())
		status.Warning = "break-glass access is active"
	}
	return status
}

func (s *Server) buildComplianceSummary(r *http.Request) security.ComplianceSummary {
	nodes, _ := s.store.ListNodes(r.Context())
	expiringCerts := 0
	for _, node := range nodes {
		if node.CertExpiresAt == "" {
			continue
		}
		if expiresAt, err := time.Parse(time.RFC3339Nano, node.CertExpiresAt); err == nil && time.Until(expiresAt) < 30*24*time.Hour {
			expiringCerts++
		}
	}
	tsigKeys, _ := s.store.ListTSIGKeys(r.Context())
	unencryptedTSIG := 0
	for _, key := range tsigKeys {
		if key.EncryptionStatus != "encrypted" {
			unencryptedTSIG++
		}
	}
	activeTOTPUsers, _ := s.store.CountActiveTOTPUsers(r.Context())
	knownGaps := []string{
		"password policy persistence is configuration-backed in this slice",
		"LDAP/OIDC providers require explicit runtime configuration; production identity-provider acceptance remains external",
		"external audit anchoring is local-file only; offline notarization remains operator-run",
	}
	if s.mfaEnabled {
		knownGaps = append(knownGaps, "WebAuthn enrollment remains external/browser-bound; HexDNS-owned TOTP enrollment and runtime step-up are available")
	}
	return security.ComplianceSummary{
		GeneratedAt:    time.Now().UTC().Format(time.RFC3339Nano),
		PasswordPolicy: s.passwordPolicy.Normalize(),
		LockoutPolicy: map[string]any{
			"maxFailedAttempts": s.loginMaxFailedAttempts,
			"lockoutMinutes":    int(s.loginLockoutDuration.Minutes()),
		},
		SessionPolicy: map[string]any{
			"ttlMinutes":                        int(s.sessionTTL.Minutes()),
			"idleTimeoutMinutes":                int(s.sessionIdleTimeout.Minutes()),
			"absoluteTimeoutHours":              int(s.sessionAbsoluteTimeout.Hours()),
			"actionAuthenticationMaxAgeSeconds": int(s.actionAuthenticationMaxAge.Seconds()),
		},
		APITokenPolicy: map[string]any{
			"defaultTtlDays":      int(s.apiTokenDefaultTTL.Hours() / 24),
			"maxTtlDays":          int(s.apiTokenMaxTTL.Hours() / 24),
			"inactivityDays":      int(s.apiTokenInactivityTTL.Hours() / 24),
			"rotationWarningDays": int(s.apiTokenRotationWarning.Hours() / 24),
		},
		Identity: map[string]any{
			"activeProvider": s.identityProvider,
			"ldapEnabled":    s.ldapEnabled,
			"oidcEnabled":    s.oidcEnabled,
			"providers":      s.identityProviders,
			"localFallback":  s.localPasswordLoginAvailable(),
		},
		MFA:                 security.MFAPolicyStatus(s.mfaEnabled, s.mfaRequiredForAdmins, activeTOTPUsers),
		AuditIntegrity:      s.buildAuditIntegrity(r),
		BackupEncryption:    security.EvaluateBackupEncryption(s.backupEncryptionMode, s.backupRequireEncryption, s.backupEncryptionKeyFile),
		BreakGlass:          s.currentBreakGlassStatus(),
		DesiredStateSigning: signingInfoMap(s.desiredStateSigningInfo()),
		TSIGCustody: map[string]any{
			"totalKeys":          len(tsigKeys),
			"unencryptedSecrets": unencryptedTSIG,
			"encryptionRequired": s.secretsRequireTSIGEncryption,
		},
		NodeCertificates: map[string]any{
			"nodes":        len(nodes),
			"expiringSoon": expiringCerts,
		},
		SupportBundleRedaction:    map[string]any{"enabled": true, "mode": "default-sanitized"},
		OfflineBundleVerification: map[string]any{"status": "operator-run", "note": "offline bundle verification is performed by local airgap scripts"},
		KnownGaps:                 knownGaps,
	}
}

func (s *Server) desiredStateSigningInfo() signing.Info {
	if s.desiredStateSigner == nil {
		return signing.Info{Enabled: false, Status: "disabled"}
	}
	return s.desiredStateSigner.Info()
}

func signingInfoMap(info signing.Info) map[string]any {
	result := map[string]any{
		"enabled":               info.Enabled,
		"status":                info.Status,
		"trustedPublicKeyCount": info.TrustedPublicKeyCount,
		"overlapKeyCount":       info.OverlapKeyCount,
	}
	if info.ActiveKeyID != "" {
		result["activeKeyId"] = info.ActiveKeyID
	}
	return result
}

func positiveOrDefault(value int, fallback int) int {
	if value <= 0 {
		return fallback
	}
	return value
}

func positiveDurationOrDefault(value time.Duration, fallback time.Duration) time.Duration {
	if value <= 0 {
		return fallback
	}
	return value
}
