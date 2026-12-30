package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hexdns.local/manager-api/internal/auth"
	"hexdns.local/manager-api/internal/dns"
	"hexdns.local/manager-api/internal/rbac"
	"hexdns.local/manager-api/internal/secrets"
	"hexdns.local/manager-api/internal/security"
	"hexdns.local/manager-api/internal/store"
)

func TestTOTPEnrollmentRequiresSecretEncryptionBeforeDisclosure(t *testing.T) {
	st := store.NewSeedStore()
	token := addAuthenticatedUser(t, st, "mfa-no-secrets-admin", []string{rbac.RolePlatformAdmin})
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{
		MFAEnabled:           true,
		MFARequiredForAdmins: true,
	})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/security/mfa/totp/enroll", bytes.NewBufferString(`{"displayName":"primary"}`))
	req.Header.Set("Idempotency-Key", "mfa-no-secrets")
	authorize(req, token)
	rec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusConflict || responseErrorCode(t, rec) != "MFA_SECRET_ENCRYPTION_REQUIRED" {
		t.Fatalf("unencrypted enrollment status/code=%d/%s body=%s", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	if strings.Contains(strings.ToLower(rec.Body.String()), "secret") && strings.Contains(rec.Body.String(), "otpauth://") {
		t.Fatalf("failed enrollment disclosed TOTP material: %s", rec.Body.String())
	}
	credentials, err := st.ListUserMFACredentials(context.Background(), userIDForTokenOwner(t, st, "mfa-no-secrets-admin"))
	if err != nil {
		t.Fatalf("ListUserMFACredentials: %v", err)
	}
	if len(credentials) != 0 {
		t.Fatalf("failed enrollment retained credentials: %#v", credentials)
	}
}

func TestTOTPEnrollmentDoesNotRetainRawSecretInGenericIdempotencyReplay(t *testing.T) {
	manager := testMFAManager(t)
	st := store.NewSeedStore()
	token := addAuthenticatedUser(t, st, "mfa-replay-admin", []string{rbac.RolePlatformAdmin})
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{
		SecretsManager:       manager,
		MFAEnabled:           true,
		MFARequiredForAdmins: true,
	})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/security/mfa/totp/enroll", bytes.NewBufferString(`{"displayName":"primary"}`))
	req.Header.Set("Idempotency-Key", "mfa-enroll-no-replay")
	authorize(req, token)
	rec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("enroll status=%d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data totpEnrollResponse `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode enrollment: %v", err)
	}
	if envelope.Data.Secret == "" {
		t.Fatalf("enrollment did not return one-time secret: %s", rec.Body.String())
	}
	replay, err := st.GetIdempotencyReplay(context.Background(), idempotencyReplayScope, "mfa-enroll-no-replay")
	if err == nil {
		if strings.Contains(string(replay.ResponseBody), envelope.Data.Secret) || strings.Contains(string(replay.ResponseBody), "otpauth://") {
			t.Fatalf("generic idempotency replay retained one-time TOTP secret material: %s", string(replay.ResponseBody))
		}
		t.Fatalf("generic idempotency replay retained TOTP enrollment response without secret match: %#v", replay)
	}
	if !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("GetIdempotencyReplay error=%v, want ErrNotFound", err)
	}
}

func TestTOTPEnrollmentRejectsUnsafeDisplayNameBeforeSecretDisclosure(t *testing.T) {
	manager := testMFAManager(t)
	st := store.NewSeedStore()
	token := addAuthenticatedUser(t, st, "mfa-display-admin", []string{rbac.RolePlatformAdmin})
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{
		SecretsManager:       manager,
		MFAEnabled:           true,
		MFARequiredForAdmins: true,
	})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/security/mfa/totp/enroll", bytes.NewBufferString("{\"displayName\":\"primary\\napp\"}"))
	req.Header.Set("Idempotency-Key", "mfa-display-invalid")
	authorize(req, token)
	rec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_MFA_DISPLAY_NAME" {
		t.Fatalf("unsafe displayName status/code=%d/%s body=%s", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "otpauth://") {
		t.Fatalf("failed displayName validation disclosed TOTP material: %s", rec.Body.String())
	}
	credentials, err := st.ListUserMFACredentials(context.Background(), userIDForTokenOwner(t, st, "mfa-display-admin"))
	if err != nil {
		t.Fatalf("ListUserMFACredentials: %v", err)
	}
	if len(credentials) != 0 {
		t.Fatalf("failed displayName validation retained credentials: %#v", credentials)
	}
}

func TestTOTPEnrollmentActivationAndRuntimeStepUp(t *testing.T) {
	manager := testMFAManager(t)
	st := store.NewSeedStore()
	firstToken := addAuthenticatedUser(t, st, "mfa-admin", []string{rbac.RolePlatformAdmin})
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{
		SecretsManager:       manager,
		MFAEnabled:           true,
		MFARequiredForAdmins: true,
	})

	enrollment := enrollTOTPForTest(t, srv, firstToken)
	full, err := st.GetTOTPEnrollment(context.Background(), enrollment.Credential.ID)
	if err != nil {
		t.Fatalf("GetTOTPEnrollment: %v", err)
	}
	if full.SecretCiphertext == "" || full.SecretCiphertext == enrollment.Secret || !secrets.IsEncryptedPayload(full.SecretCiphertext) {
		t.Fatalf("stored TOTP secret was not encrypted: %#v secret=%q", full, enrollment.Secret)
	}
	if strings.Contains(mustJSON(t, enrollment.Credential), "SecretCiphertext") || strings.Contains(mustJSON(t, enrollment.Credential), enrollment.Secret) {
		t.Fatalf("credential response disclosed protected secret: %#v", enrollment.Credential)
	}

	verifyTOTPForTest(t, srv, firstToken, enrollment.Credential.ID, enrollment.Secret, "mfa-activate")

	secondToken := createSessionForUser(t, st, "mfa-admin")
	blocked := createAPITokenForTest(t, srv, secondToken, "mfa-stepup-blocked")
	if blocked.Code != http.StatusPreconditionRequired || responseErrorCode(t, blocked) != "MFA_REQUIRED" {
		t.Fatalf("unverified second session status/code=%d/%s body=%s", blocked.Code, responseErrorCode(t, blocked), blocked.Body.String())
	}

	verifyTOTPForTest(t, srv, secondToken, "", enrollment.Secret, "mfa-session-verify")

	allowed := createAPITokenForTest(t, srv, secondToken, "mfa-stepup-allowed")
	if allowed.Code != http.StatusCreated {
		t.Fatalf("verified second session token creation status=%d body=%s", allowed.Code, allowed.Body.String())
	}

	complianceReq := httptest.NewRequest(http.MethodGet, "/api/v1/security/compliance/summary", nil)
	authorize(complianceReq, secondToken)
	complianceRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(complianceRec, complianceReq)
	if complianceRec.Code != http.StatusOK {
		t.Fatalf("compliance status=%d body=%s", complianceRec.Code, complianceRec.Body.String())
	}
	var complianceEnvelope struct {
		Data security.ComplianceSummary `json:"data"`
	}
	if err := json.Unmarshal(complianceRec.Body.Bytes(), &complianceEnvelope); err != nil {
		t.Fatalf("decode compliance: %v", err)
	}
	if complianceEnvelope.Data.MFA.Status != "configured" || complianceEnvelope.Data.MFA.EnrolledUsers != 1 {
		t.Fatalf("compliance MFA = %#v, want configured with one enrolled user", complianceEnvelope.Data.MFA)
	}
	for _, gap := range complianceEnvelope.Data.KnownGaps {
		if strings.Contains(gap, "readiness placeholder") {
			t.Fatalf("compliance retained placeholder MFA gap: %#v", complianceEnvelope.Data.KnownGaps)
		}
	}
}

func enrollTOTPForTest(t *testing.T, srv *Server, token string) totpEnrollResponse {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/security/mfa/totp/enroll", bytes.NewBufferString(`{"displayName":"primary"}`))
	req.Header.Set("Idempotency-Key", "mfa-enroll")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("enroll status=%d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data totpEnrollResponse `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode enrollment: %v", err)
	}
	if envelope.Data.Credential.ID == "" || envelope.Data.Secret == "" || !strings.HasPrefix(envelope.Data.URI, "otpauth://totp/") {
		t.Fatalf("enrollment response incomplete: %#v", envelope.Data)
	}
	return envelope.Data
}

func verifyTOTPForTest(t *testing.T, srv *Server, token string, credentialID string, secret string, idempotencyKey string) {
	t.Helper()
	code, err := security.TOTPCodeAt(secret, time.Now().UTC())
	if err != nil {
		t.Fatalf("TOTPCodeAt: %v", err)
	}
	body := `{"code":"` + code + `"}`
	if credentialID != "" {
		body = `{"credentialId":"` + credentialID + `","code":"` + code + `"}`
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/security/mfa/totp/verify", bytes.NewBufferString(body))
	req.Header.Set("Idempotency-Key", idempotencyKey)
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("verify TOTP status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func createAPITokenForTest(t *testing.T, srv *Server, token string, idempotencyKey string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/api-tokens", bytes.NewBufferString(`{"displayName":"mfa regression","scopes":["security:read"]}`))
	req.Header.Set("Idempotency-Key", idempotencyKey)
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func createSessionForUser(t *testing.T, st *store.SeedStore, username string) string {
	t.Helper()
	user, err := st.GetUserByUsername(context.Background(), username)
	if err != nil {
		t.Fatalf("GetUserByUsername: %v", err)
	}
	rawToken, tokenHash, prefix, err := auth.NewSessionToken()
	if err != nil {
		t.Fatalf("NewSessionToken: %v", err)
	}
	if _, err := st.CreateSession(context.Background(), store.SessionCreate{
		TokenHash:   tokenHash,
		TokenPrefix: prefix,
		UserID:      user.ID,
		ExpiresAt:   time.Now().UTC().Add(time.Hour),
	}); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	return rawToken
}

func userIDForTokenOwner(t *testing.T, st *store.SeedStore, username string) string {
	t.Helper()
	user, err := st.GetUserByUsername(context.Background(), username)
	if err != nil {
		t.Fatalf("GetUserByUsername: %v", err)
	}
	return user.ID
}

func testMFAManager(t *testing.T) *secrets.Manager {
	t.Helper()
	manager, err := secrets.New(secrets.Config{
		Mode:          secrets.ModeDevAuto,
		KeyFile:       filepath.Join(t.TempDir(), "mfa.key"),
		KeyID:         "mfa-test",
		DevAutoCreate: true,
	})
	if err != nil {
		t.Fatalf("new MFA secrets manager: %v", err)
	}
	return manager
}

func mustJSON(t *testing.T, value any) string {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal JSON: %v", err)
	}
	return string(data)
}
