package api

import (
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"hexdns.local/manager-api/internal/auth"
	"hexdns.local/manager-api/internal/security"
	"hexdns.local/manager-api/internal/store"
)

const maxMFABodyBytes int64 = 8 * 1024
const maxMFADisplayNameRunes = 128

type totpEnrollRequest struct {
	DisplayName string `json:"displayName"`
}

type totpEnrollResponse struct {
	Credential store.MFACredential `json:"credential"`
	Secret     string              `json:"secret"`
	URI        string              `json:"uri"`
}

type totpVerifyRequest struct {
	CredentialID string `json:"credentialId"`
	Code         string `json:"code"`
}

type totpVerifyResponse struct {
	Status     string              `json:"status"`
	Credential store.MFACredential `json:"credential"`
	Session    store.AuthSession   `json:"session"`
}

func (s *Server) enrollTOTP(w http.ResponseWriter, r *http.Request) {
	if rejectSecurityMutationQuery(w, r, "TOTP MFA", "enrollment") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	if s.secretsManager == nil || !s.secretsManager.Enabled() {
		writeError(w, r, http.StatusConflict, "MFA_SECRET_ENCRYPTION_REQUIRED", "TOTP enrollment requires configured secrets encryption")
		return
	}
	var payload totpEnrollRequest
	if !decodeRequiredJSON(w, r, &payload, maxMFABodyBytes) {
		return
	}
	if !validMFADisplayName(payload.DisplayName) {
		writeFieldError(w, r, http.StatusBadRequest, "INVALID_MFA_DISPLAY_NAME", "MFA displayName must be exact bounded non-control text", "displayName")
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	user, err := s.store.GetUserByID(r.Context(), userIDForActor(actor))
	if err != nil {
		s.writeStoreError(w, r, err, "USER_GET_FAILED", "could not get current user")
		return
	}
	secret, err := security.GenerateTOTPSecret()
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "MFA_ENROLLMENT_FAILED", "could not create TOTP secret")
		return
	}
	ciphertext, err := s.secretsManager.Encrypt(secret)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "MFA_ENROLLMENT_FAILED", "could not protect TOTP secret")
		return
	}
	credential, err := s.store.CreateTOTPEnrollment(r.Context(), store.TOTPEnrollmentCreate{
		UserID:           user.ID,
		SecretCiphertext: ciphertext,
		SecretKeyID:      s.secretsManager.KeyID(),
		DisplayName:      payload.DisplayName,
	}, s.auditEventForActor(r, actor, idempotencyKey, "security.mfa.totp.enroll", "mfa_credential", ""))
	if err != nil {
		s.writeStoreError(w, r, err, "MFA_ENROLLMENT_FAILED", "could not create TOTP enrollment")
		return
	}
	writeJSON(w, r, http.StatusCreated, totpEnrollResponse{
		Credential: credential,
		Secret:     secret,
		URI:        security.TOTPURI("HexDNS", user.Username, secret),
	})
}

func validMFADisplayName(value string) bool {
	if value == "" {
		return true
	}
	if value != strings.TrimSpace(value) || !utf8.ValidString(value) || strings.ContainsRune(value, utf8.RuneError) || utf8.RuneCountInString(value) > maxMFADisplayNameRunes {
		return false
	}
	return !strings.ContainsFunc(value, unicode.IsControl)
}

func (s *Server) verifyTOTP(w http.ResponseWriter, r *http.Request) {
	if rejectSecurityMutationQuery(w, r, "TOTP MFA", "verification") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	if s.secretsManager == nil || !s.secretsManager.Enabled() {
		writeError(w, r, http.StatusConflict, "MFA_SECRET_ENCRYPTION_REQUIRED", "TOTP verification requires configured secrets encryption")
		return
	}
	var payload totpVerifyRequest
	if !decodeRequiredJSON(w, r, &payload, maxMFABodyBytes) {
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	credentials, err := s.totpVerificationCandidates(r, actor, payload.CredentialID)
	if err != nil {
		s.writeStoreError(w, r, err, "MFA_CREDENTIAL_GET_FAILED", "could not get TOTP credential")
		return
	}
	now := time.Now().UTC()
	for _, credential := range credentials {
		secret, err := s.secretsManager.Decrypt(credential.SecretCiphertext)
		if err != nil {
			writeError(w, r, http.StatusConflict, "MFA_SECRET_UNAVAILABLE", "TOTP secret could not be decrypted")
			return
		}
		if !security.VerifyTOTP(secret, payload.Code, now) {
			continue
		}
		if credential.Status == "pending" {
			credential, err = s.store.ActivateTOTPEnrollment(r.Context(), credential.ID, s.auditEventForActor(r, actor, idempotencyKey, "security.mfa.totp.activate", "mfa_credential", credential.ID))
			if err != nil {
				s.writeStoreError(w, r, err, "MFA_ACTIVATION_FAILED", "could not activate TOTP credential")
				return
			}
		}
		session, ok := s.recordCurrentSessionMFAVerification(w, r, now)
		if !ok {
			return
		}
		writeJSON(w, r, http.StatusOK, totpVerifyResponse{
			Status:     "verified",
			Credential: credential,
			Session:    safeSession(session),
		})
		return
	}
	s.auditDenied(r, actor, "security.mfa.totp.verify.denied", "mfa_credential", strings.TrimSpace(payload.CredentialID), "MFA_CODE_INVALID", "TOTP code is invalid")
	writeError(w, r, http.StatusUnauthorized, "MFA_CODE_INVALID", "TOTP code is invalid")
}

func (s *Server) listMFA(w http.ResponseWriter, r *http.Request) {
	if rejectSecurityReadQuery(w, r, "MFA credential inventory") {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	credentials, err := s.store.ListUserMFACredentials(r.Context(), userIDForActor(actor))
	if err != nil {
		s.writeStoreError(w, r, err, "MFA_CREDENTIAL_LIST_FAILED", "could not list MFA credentials")
		return
	}
	writeJSON(w, r, http.StatusOK, credentials)
}

func (s *Server) totpVerificationCandidates(r *http.Request, actor auth.Actor, credentialID string) ([]store.MFACredential, error) {
	credentialID = strings.TrimSpace(credentialID)
	if credentialID != "" {
		credential, err := s.store.GetTOTPEnrollment(r.Context(), credentialID)
		if err != nil {
			return nil, err
		}
		if credential.UserID != userIDForActor(actor) || (credential.Status != "pending" && credential.Status != "active") {
			return nil, store.ErrNotFound
		}
		return []store.MFACredential{credential}, nil
	}
	credentials, err := s.store.ListUserMFACredentials(r.Context(), userIDForActor(actor))
	if err != nil {
		return nil, err
	}
	active := []store.MFACredential{}
	for _, credential := range credentials {
		if credential.Method == "totp" && credential.Status == "active" {
			full, err := s.store.GetTOTPEnrollment(r.Context(), credential.ID)
			if err != nil {
				return nil, err
			}
			active = append(active, full)
		}
	}
	if len(active) == 0 {
		return nil, store.ErrNotFound
	}
	return active, nil
}

func (s *Server) recordCurrentSessionMFAVerification(w http.ResponseWriter, r *http.Request, verifiedAt time.Time) (store.AuthSession, bool) {
	rawToken := bearerTokenFromRequest(r)
	if rawToken == "" {
		writeError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "missing bearer token")
		return store.AuthSession{}, false
	}
	session, err := s.store.RecordSessionMFAVerification(r.Context(), auth.HashBearerToken(rawToken), verifiedAt)
	if err != nil {
		s.writeStoreError(w, r, err, "MFA_SESSION_UPDATE_FAILED", "could not update session MFA verification")
		return store.AuthSession{}, false
	}
	return session, true
}

func bearerTokenFromRequest(r *http.Request) string {
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		return ""
	}
	header := values[0]
	if header == "" || !strings.HasPrefix(strings.ToLower(header), "bearer ") {
		return ""
	}
	rawToken := header[len("Bearer "):]
	if !validDirectBearerToken(rawToken) {
		return ""
	}
	return rawToken
}

func safeSession(session store.AuthSession) store.AuthSession {
	session.TokenHash = ""
	session.User.PasswordHash = ""
	session.User.PasswordAlgorithm = ""
	return session
}
