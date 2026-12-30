package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/auth"
	"hexdns.local/manager-api/internal/dns"
	"hexdns.local/manager-api/internal/models"
	"hexdns.local/manager-api/internal/rbac"
	"hexdns.local/manager-api/internal/secrets"
	"hexdns.local/manager-api/internal/security"
	"hexdns.local/manager-api/internal/store"
)

type securityEndpointFailureStore struct {
	store.Store
	passwordResetErr error
	unlockErr        error
	authEventsErr    error
}

func (s *securityEndpointFailureStore) ChangeUserPassword(ctx context.Context, id string, passwordHash string, passwordAlgorithm string, event audit.Event) (store.AuthUser, error) {
	if s.passwordResetErr != nil {
		return store.AuthUser{}, s.passwordResetErr
	}
	return s.Store.ChangeUserPassword(ctx, id, passwordHash, passwordAlgorithm, event)
}

func (s *securityEndpointFailureStore) UnlockUser(ctx context.Context, id string, event audit.Event) (store.AuthUser, error) {
	if s.unlockErr != nil {
		return store.AuthUser{}, s.unlockErr
	}
	return s.Store.UnlockUser(ctx, id, event)
}

func (s *securityEndpointFailureStore) ListAuditEvents(ctx context.Context, limit int) ([]audit.Event, error) {
	if s.authEventsErr != nil {
		return nil, s.authEventsErr
	}
	return s.Store.ListAuditEvents(ctx, limit)
}

func TestPasswordPolicyAndChangePassword(t *testing.T) {
	st := store.NewSeedStore()
	rawToken := addAuthenticatedUser(t, st, "admin", []string{rbac.RolePlatformAdmin})
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{
		PasswordPolicy: security.PasswordPolicy{
			MinLength:     14,
			RequireUpper:  true,
			RequireLower:  true,
			RequireDigit:  true,
			RequireSymbol: true,
			Mode:          security.PolicyModeEnforce,
		},
	})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/security/password-policy", nil)
	authorize(req, rawToken)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("policy status=%d body=%s", rec.Code, rec.Body.String())
	}

	body := `{"currentPassword":"correct horse battery staple","newPassword":"weak"}`
	req = httptest.NewRequest(http.MethodPost, "/api/v1/auth/change-password", bytes.NewBufferString(body))
	req.Header.Set("Idempotency-Key", "change-password-weak")
	authorize(req, rawToken)
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected weak password rejection, got %d body=%s", rec.Code, rec.Body.String())
	}

	body = `{"currentPassword":"correct horse battery staple","newPassword":"Correct-Horse-7!"}`
	req = httptest.NewRequest(http.MethodPost, "/api/v1/auth/change-password", bytes.NewBufferString(body))
	req.Header.Set("Idempotency-Key", "change-password-strong")
	authorize(req, rawToken)
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected password change success, got %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestPasswordChangeRevokesEveryExistingUserSession(t *testing.T) {
	const replacementPassword = "Correct-Horse-7!"
	st := store.NewSeedStore()
	currentRaw := addAuthenticatedUser(t, st, "session-revocation-user", []string{rbac.RolePlatformAdmin})
	user, err := st.GetUserByUsername(context.Background(), "session-revocation-user")
	if err != nil {
		t.Fatalf("GetUserByUsername: %v", err)
	}
	secondRaw, secondHash, secondPrefix, err := auth.NewSessionToken()
	if err != nil {
		t.Fatalf("NewSessionToken: %v", err)
	}
	if _, err := st.CreateSession(context.Background(), store.SessionCreate{
		TokenHash: secondHash, TokenPrefix: secondPrefix, UserID: user.ID, ExpiresAt: time.Now().UTC().Add(time.Hour),
	}); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{
		PasswordPolicy: security.PasswordPolicy{MinLength: 14, RequireUpper: true, RequireLower: true, RequireDigit: true, RequireSymbol: true, Mode: security.PolicyModeEnforce},
	})
	request := httptest.NewRequest(http.MethodPost, "/api/v1/auth/change-password", bytes.NewBufferString(
		`{"currentPassword":"correct horse battery staple","newPassword":"`+replacementPassword+`"}`,
	))
	request.Header.Set("Idempotency-Key", "password-change-revoke-sessions")
	authorize(request, currentRaw)
	response := httptest.NewRecorder()
	srv.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("password change status=%d body=%s", response.Code, response.Body.String())
	}

	for _, raw := range []string{currentRaw, secondRaw} {
		check := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
		authorize(check, raw)
		checkResponse := httptest.NewRecorder()
		srv.Handler().ServeHTTP(checkResponse, check)
		if checkResponse.Code != http.StatusUnauthorized {
			t.Errorf("session %q remained usable after password change: status=%d body=%s", raw[:8], checkResponse.Code, checkResponse.Body.String())
		}
	}
	sessions, err := st.ListSessions(context.Background())
	if err != nil {
		t.Fatalf("ListSessions: %v", err)
	}
	matched := 0
	for _, session := range sessions {
		if session.User.ID != user.ID {
			continue
		}
		matched++
		if session.RevokedAt == nil || session.RevokeReason != "password_changed" {
			t.Errorf("user session was not revoked with the password-change reason: %#v", session)
		}
	}
	if matched != 2 {
		t.Fatalf("matched %d sessions for user, want 2", matched)
	}
}

func TestSecuritySessionListRejectsUnknownLengthBodyBeforeDisclosure(t *testing.T) {
	st := store.NewSeedStore()
	adminToken := addAuthenticatedUser(t, st, "session-list-admin", []string{rbac.RolePlatformAdmin})
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/security/sessions", io.NopCloser(strings.NewReader(`{"unexpected":true}`)))
	if req.ContentLength != -1 {
		t.Fatalf("test request ContentLength=%d, want unknown length", req.ContentLength)
	}
	authorize(req, adminToken)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "REQUEST_BODY_NOT_ALLOWED" {
		t.Fatalf("body-bearing session list status/code=%d/%s body=%s, want body rejection", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "session-list-admin") {
		t.Fatalf("body-bearing session list exposed session data: %s", rec.Body.String())
	}
}

func TestSecurityAuditReadEndpointsRejectRequestBodiesBeforeDisclosure(t *testing.T) {
	st := store.NewSeedStore()
	adminToken := addAuthenticatedUser(t, st, "security-read-admin", []string{rbac.RolePlatformAdmin})
	admin, err := st.GetUserByUsername(context.Background(), "security-read-admin")
	if err != nil {
		t.Fatalf("get admin user: %v", err)
	}
	if _, err := st.CreateAPIToken(context.Background(), store.APITokenCreate{
		TokenHash:   "security-read-body-token-hash",
		TokenPrefix: "security-read-body-token-prefix",
		DisplayName: "security-read-body-token",
		OwnerUserID: admin.ID,
		Scopes:      []string{"zones:read"},
	}, audit.Event{Action: "auth.api_token.create", ObjectType: "api_token", Result: "success"}); err != nil {
		t.Fatalf("seed api token: %v", err)
	}
	oidcUser, err := st.CreateUser(context.Background(), store.UserCreate{
		Username: "security-read-oidc-user", DisplayName: "Security Read OIDC User", Status: "active", Roles: []string{rbac.RoleAuditor},
	}, audit.Event{})
	if err != nil {
		t.Fatalf("create oidc target: %v", err)
	}
	if _, err := st.CreateOIDCIdentityBinding(context.Background(), store.OIDCIdentityBindingCreate{
		Issuer: "https://keycloak.test/realms/hexdns", Subject: "security-read-body-subject", UserID: oidcUser.ID,
	}, audit.Event{Action: "security.oidc_binding.created", ObjectType: "oidc_identity_binding", Result: "success"}); err != nil {
		t.Fatalf("seed oidc binding: %v", err)
	}
	if _, err := st.AppendAudit(context.Background(), audit.Event{
		Action: "auth.security_read_body_marker", ObjectType: "auth_event", Result: "success",
	}); err != nil {
		t.Fatalf("seed audit event: %v", err)
	}
	anchorDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(anchorDir, "security-read-body-anchor.json"), []byte(`{"id":"security-read-body-anchor","exportHash":"security-read-body-hash","algorithm":"sha256","mode":"local-file","anchoredAt":"2026-07-23T00:00:00Z"}`), 0o600); err != nil {
		t.Fatalf("seed audit anchor: %v", err)
	}
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{
		AuditAnchorDir: anchorDir,
	})

	for _, test := range []struct {
		name      string
		path      string
		forbidden string
	}{
		{name: "api tokens", path: "/api/v1/auth/api-tokens", forbidden: "security-read-body-token-prefix"},
		{name: "password policy", path: "/api/v1/security/password-policy", forbidden: "minLength"},
		{name: "auth events", path: "/api/v1/security/auth-events", forbidden: "auth.security_read_body_marker"},
		{name: "api token report", path: "/api/v1/security/api-token-report", forbidden: "total"},
		{name: "identity providers", path: "/api/v1/security/identity/providers", forbidden: "local"},
		{name: "oidc bindings", path: "/api/v1/security/identity/oidc-bindings", forbidden: "security-read-body-subject"},
		{name: "break glass status", path: "/api/v1/security/break-glass/status", forbidden: "enabled"},
		{name: "compliance summary", path: "/api/v1/security/compliance/summary", forbidden: "localFallback"},
		{name: "audit integrity", path: "/api/v1/audit/integrity/status", forbidden: "verifiedEvents"},
		{name: "audit export", path: "/api/v1/audit/export", forbidden: "auth.security_read_body_marker"},
		{name: "audit anchors", path: "/api/v1/audit/anchors", forbidden: "security-read-body-anchor"},
	} {
		t.Run(test.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, test.path, io.NopCloser(strings.NewReader(`{"unexpected":true}`)))
			if req.ContentLength != -1 {
				t.Fatalf("test request ContentLength=%d, want unknown length", req.ContentLength)
			}
			authorize(req, adminToken)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)

			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "REQUEST_BODY_NOT_ALLOWED" {
				t.Fatalf("body-bearing %s status/code=%d/%s body=%s, want body rejection", test.path, rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), test.forbidden) {
				t.Fatalf("body-bearing %s exposed %q: %s", test.path, test.forbidden, rec.Body.String())
			}
		})
	}
}

func TestSecurityReadEndpointsRejectUnsupportedQueryBeforeDisclosure(t *testing.T) {
	const querySecret = "security-read-query-secret"
	st := store.NewSeedStore()
	adminToken := addAuthenticatedUser(t, st, "security-read-query-admin", []string{rbac.RolePlatformAdmin})
	admin, err := st.GetUserByUsername(context.Background(), "security-read-query-admin")
	if err != nil {
		t.Fatalf("get admin user: %v", err)
	}
	if _, err := st.CreateAPIToken(context.Background(), store.APITokenCreate{
		TokenHash:   "security-read-query-token-hash",
		TokenPrefix: "security-read-query-token-prefix",
		DisplayName: "security-read-query-token",
		OwnerUserID: admin.ID,
		Scopes:      []string{"zones:read"},
	}, audit.Event{Action: "auth.api_token.create", ObjectType: "api_token", Result: "success"}); err != nil {
		t.Fatalf("seed api token: %v", err)
	}
	oidcUser, err := st.CreateUser(context.Background(), store.UserCreate{
		Username: "security-read-query-oidc-user", DisplayName: "Security Read Query OIDC User", Status: "active", Roles: []string{rbac.RoleAuditor},
	}, audit.Event{})
	if err != nil {
		t.Fatalf("create oidc target: %v", err)
	}
	if _, err := st.CreateOIDCIdentityBinding(context.Background(), store.OIDCIdentityBindingCreate{
		Issuer: "https://keycloak.test/realms/hexdns", Subject: "security-read-query-subject", UserID: oidcUser.ID,
	}, audit.Event{Action: "security.oidc_binding.created", ObjectType: "oidc_identity_binding", Result: "success"}); err != nil {
		t.Fatalf("seed oidc binding: %v", err)
	}
	if _, err := st.AppendAudit(context.Background(), audit.Event{
		Action: "auth.security_read_query_marker", ObjectType: "auth_event", Result: "success",
	}); err != nil {
		t.Fatalf("seed audit event: %v", err)
	}
	anchorDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(anchorDir, "security-read-query-anchor.json"), []byte(`{"id":"security-read-query-anchor","exportHash":"security-read-query-hash","algorithm":"sha256","mode":"local-file","anchoredAt":"2026-07-24T00:00:00Z"}`), 0o600); err != nil {
		t.Fatalf("seed audit anchor: %v", err)
	}
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{
		AuditAnchorDir: anchorDir,
	})
	auditsBefore := len(st.AuditEvents())

	for _, test := range []struct {
		name      string
		path      string
		forbidden string
	}{
		{name: "api tokens", path: "/api/v1/auth/api-tokens", forbidden: "security-read-query-token-prefix"},
		{name: "password policy", path: "/api/v1/security/password-policy", forbidden: "minLength"},
		{name: "sessions", path: "/api/v1/security/sessions", forbidden: "security-read-query-admin"},
		{name: "auth events", path: "/api/v1/security/auth-events", forbidden: "auth.security_read_query_marker"},
		{name: "api token report", path: "/api/v1/security/api-token-report", forbidden: "total"},
		{name: "identity providers", path: "/api/v1/security/identity/providers", forbidden: "local"},
		{name: "oidc bindings", path: "/api/v1/security/identity/oidc-bindings", forbidden: "security-read-query-subject"},
		{name: "break glass status", path: "/api/v1/security/break-glass/status", forbidden: "enabled"},
		{name: "compliance summary", path: "/api/v1/security/compliance/summary", forbidden: "localFallback"},
		{name: "audit integrity", path: "/api/v1/audit/integrity/status", forbidden: "verifiedEvents"},
		{name: "audit export", path: "/api/v1/audit/export", forbidden: "auth.security_read_query_marker"},
		{name: "audit anchors", path: "/api/v1/audit/anchors", forbidden: "security-read-query-anchor"},
	} {
		t.Run(test.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, test.path+"?marker="+querySecret, nil)
			authorize(req, adminToken)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)

			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_QUERY_PARAMETER" {
				t.Fatalf("query-bearing %s status/code=%d/%s body=%s, want query rejection", test.path, rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
			for _, forbidden := range []string{querySecret, test.forbidden} {
				if strings.Contains(rec.Body.String(), forbidden) {
					t.Fatalf("query-bearing %s exposed %q: %s", test.path, forbidden, rec.Body.String())
				}
			}
		})
	}
	if len(st.AuditEvents()) != auditsBefore {
		t.Fatalf("query-bearing security reads appended audit events: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents()[auditsBefore:])
	}
}

func TestSecurityControlPostEndpointsRejectUnsupportedQueryBeforeMutation(t *testing.T) {
	const querySecret = "query-security-control-secret"
	tests := []struct {
		name      string
		method    string
		body      string
		configure func(*testing.T, *store.SeedStore, *Server, string) (string, func(*testing.T))
		path      func(string) string
	}{
		{
			name:   "password policy update",
			method: http.MethodPatch,
			body:   `{"minLength":32}`,
			path:   func(string) string { return "/api/v1/security/password-policy?minLength=4&secret=" + querySecret },
			configure: func(t *testing.T, st *store.SeedStore, srv *Server, token string) (string, func(*testing.T)) {
				before := srv.passwordPolicy.Normalize()
				return "", func(t *testing.T) {
					after := srv.passwordPolicy.Normalize()
					if after.MinLength != before.MinLength {
						t.Fatalf("query-bearing password policy update changed MinLength from %d to %d", before.MinLength, after.MinLength)
					}
				}
			},
		},
		{
			name:   "current password change",
			method: http.MethodPost,
			body:   `{"currentPassword":"correct horse battery staple","newPassword":"Correct-Horse-7!"}`,
			path:   func(string) string { return "/api/v1/auth/change-password?newPassword=" + querySecret },
			configure: func(t *testing.T, st *store.SeedStore, srv *Server, token string) (string, func(*testing.T)) {
				before, err := st.GetUserByUsername(context.Background(), "admin")
				if err != nil {
					t.Fatalf("GetUserByUsername before password change: %v", err)
				}
				return "", func(t *testing.T) {
					after, err := st.GetUserByUsername(context.Background(), "admin")
					if err != nil {
						t.Fatalf("GetUserByUsername after password change denial: %v", err)
					}
					if after.PasswordHash != before.PasswordHash || after.PasswordAlgorithm != before.PasswordAlgorithm {
						t.Fatal("query-bearing password change modified the stored password hash")
					}
					if err := auth.VerifyPassword("Correct-Horse-7!", after.PasswordHash, after.PasswordAlgorithm); err == nil {
						t.Fatal("query-bearing password change made the replacement password valid")
					}
					if err := auth.VerifyPassword("correct horse battery staple", after.PasswordHash, after.PasswordAlgorithm); err != nil {
						t.Fatalf("original password no longer verifies after query denial: %v", err)
					}
				}
			},
		},
		{
			name:   "session revoke",
			method: http.MethodDelete,
			body:   `{"reason":"operator request"}`,
			path:   func(id string) string { return "/api/v1/security/sessions/" + id + "?reason=" + querySecret },
			configure: func(t *testing.T, st *store.SeedStore, srv *Server, token string) (string, func(*testing.T)) {
				sessions, err := st.ListSessions(context.Background())
				if err != nil {
					t.Fatalf("ListSessions before revoke: %v", err)
				}
				if len(sessions) == 0 {
					t.Fatal("expected seeded session")
				}
				sessionID := sessions[0].ID
				return sessionID, func(t *testing.T) {
					sessions, err := st.ListSessions(context.Background())
					if err != nil {
						t.Fatalf("ListSessions after revoke denial: %v", err)
					}
					for _, session := range sessions {
						if session.ID == sessionID {
							if session.RevokedAt != nil || session.RevokeReason != "" {
								t.Fatalf("query-bearing session revoke changed session state: %#v", session)
							}
							break
						}
					}
					me := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
					authorize(me, token)
					meRec := httptest.NewRecorder()
					srv.Handler().ServeHTTP(meRec, me)
					if meRec.Code != http.StatusOK {
						t.Fatalf("query-bearing session revoke invalidated active session: status=%d body=%s", meRec.Code, meRec.Body.String())
					}
				}
			},
		},
		{
			name:   "break glass activate",
			method: http.MethodPost,
			body:   `{"reason":"operator request"}`,
			path:   func(string) string { return "/api/v1/security/break-glass/activate?reason=" + querySecret },
			configure: func(t *testing.T, st *store.SeedStore, srv *Server, token string) (string, func(*testing.T)) {
				return "", func(t *testing.T) {
					if srv.currentBreakGlassStatus().Active {
						t.Fatal("query-bearing break-glass activation made break-glass active")
					}
				}
			},
		},
		{
			name:   "break glass deactivate",
			method: http.MethodPost,
			body:   `{"reason":"operator request"}`,
			path:   func(string) string { return "/api/v1/security/break-glass/deactivate?reason=" + querySecret },
			configure: func(t *testing.T, st *store.SeedStore, srv *Server, token string) (string, func(*testing.T)) {
				srv.breakGlassEnabled = true
				srv.breakGlassActive = true
				srv.breakGlassActivatedBy = "operator"
				srv.breakGlassActivatedAt = time.Now().UTC()
				srv.breakGlassExpiresAt = time.Now().UTC().Add(time.Hour)
				return "", func(t *testing.T) {
					if !srv.currentBreakGlassStatus().Active || srv.breakGlassActivatedBy != "operator" {
						t.Fatalf("query-bearing break-glass deactivation changed active state: %#v", srv.currentBreakGlassStatus())
					}
				}
			},
		},
		{
			name:   "audit integrity verify",
			method: http.MethodPost,
			path:   func(string) string { return "/api/v1/audit/integrity/verify?include=" + querySecret },
		},
		{
			name:   "compliance report",
			method: http.MethodPost,
			path:   func(string) string { return "/api/v1/security/compliance/report?format=" + querySecret },
		},
		{
			name:   "audit export",
			method: http.MethodPost,
			path:   func(string) string { return "/api/v1/audit/export?format=jsonl&secret=" + querySecret },
		},
		{
			name:   "audit anchor",
			method: http.MethodPost,
			path:   func(string) string { return "/api/v1/audit/anchor?mode=local-file&secret=" + querySecret },
			configure: func(t *testing.T, st *store.SeedStore, srv *Server, token string) (string, func(*testing.T)) {
				anchorDir := t.TempDir()
				srv.auditAnchorDir = anchorDir
				return "", func(t *testing.T) {
					entries, err := os.ReadDir(anchorDir)
					if err != nil {
						t.Fatalf("ReadDir audit anchor directory after query denial: %v", err)
					}
					if len(entries) != 0 {
						t.Fatalf("query-bearing audit anchor wrote %d anchor file(s)", len(entries))
					}
				}
			},
		},
	}

	for _, test := range tests {
		for _, withIDKey := range []bool{true, false} {
			name := test.name + " without idempotency"
			if withIDKey {
				name = test.name + " with idempotency"
			}
			t.Run(name, func(t *testing.T) {
				st := store.NewSeedStore()
				token := addAuthenticatedUser(t, st, "admin", []string{rbac.RolePlatformAdmin})
				srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{})
				targetID := ""
				assertState := func(*testing.T) {}
				if test.configure != nil {
					targetID, assertState = test.configure(t, st, srv, token)
				}
				auditsBefore := len(st.AuditEvents())
				req := httptest.NewRequest(test.method, test.path(targetID), bytes.NewBufferString(test.body))
				if withIDKey {
					req.Header.Set("Idempotency-Key", "security-control-query-"+strings.ReplaceAll(test.name, " ", "-"))
				}
				authorize(req, token)
				rec := httptest.NewRecorder()

				srv.Handler().ServeHTTP(rec, req)

				if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_QUERY_PARAMETER" {
					t.Fatalf("query-bearing %s status/code=%d/%s body=%s, want query rejection", test.name, rec.Code, responseErrorCode(t, rec), rec.Body.String())
				}
				if strings.Contains(rec.Body.String(), querySecret) || strings.Contains(rec.Body.String(), "Correct-Horse-7!") ||
					strings.Contains(rec.Body.String(), `"jsonl"`) || strings.Contains(rec.Body.String(), "IDEMPOTENCY_KEY_REQUIRED") {
					t.Fatalf("query denial exposed request or generated material: %s", rec.Body.String())
				}
				if len(st.AuditEvents()) != auditsBefore {
					t.Fatalf("query-bearing %s appended audit events: before=%d after=%d events=%#v",
						test.name, auditsBefore, len(st.AuditEvents()), st.AuditEvents()[auditsBefore:])
				}
				assertState(t)
			})
		}
	}
}

func TestSecurityUserAdministrationAndAuthEventContracts(t *testing.T) {
	st := store.NewSeedStore()
	adminToken := addAuthenticatedUser(t, st, "admin", []string{rbac.RolePlatformAdmin})
	auditorToken := addAuthenticatedUser(t, st, "auditor", []string{rbac.RoleAuditor})
	_ = addAuthenticatedUser(t, st, "target", []string{rbac.RoleAuditor})
	target, err := st.GetUserByUsername(context.Background(), "target")
	if err != nil {
		t.Fatalf("get target user: %v", err)
	}
	for range 2 {
		if err := st.UpdateUserLogin(context.Background(), target.ID, false); err != nil {
			t.Fatalf("seed target failed attempts: %v", err)
		}
	}
	target, err = st.GetUserByID(context.Background(), target.ID)
	if err != nil || target.FailedAttempts != 2 {
		t.Fatalf("target failed-attempt precondition not established: user=%#v err=%v", target, err)
	}
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{
		PasswordPolicy: security.PasswordPolicy{
			MinLength:     14,
			RequireUpper:  true,
			RequireLower:  true,
			RequireDigit:  true,
			RequireSymbol: true,
			Mode:          security.PolicyModeEnforce,
		},
	})
	serveWithHandler := func(handler http.Handler, method string, path string, body string, token string, key string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
		if token != "" {
			authorize(req, token)
		}
		if key != "" {
			req.Header.Set("Idempotency-Key", key)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	serve := func(method string, path string, body string, token string, key string) *httptest.ResponseRecorder {
		t.Helper()
		return serveWithHandler(srv.Handler(), method, path, body, token, key)
	}
	assertError := func(rec *httptest.ResponseRecorder, status int, code string) {
		t.Helper()
		if rec.Code != status || !bytes.Contains(rec.Body.Bytes(), []byte(`"code":"`+code+`"`)) {
			t.Fatalf("expected %d %s, got %d body=%s", status, code, rec.Code, rec.Body.String())
		}
	}

	assertError(
		serve(http.MethodGet, "/api/v1/security/auth-events", "", "", ""),
		http.StatusUnauthorized,
		"UNAUTHENTICATED",
	)
	assertError(
		serve(http.MethodPost, "/api/v1/security/users/"+target.ID+"/reset-password", `{"newPassword":"Correct-Password-9!"}`, auditorToken, "auditor-reset-denied"),
		http.StatusForbidden,
		"FORBIDDEN",
	)
	assertError(
		serve(http.MethodPost, "/api/v1/security/users/"+target.ID+"/reset-password", `{"newPassword":"Correct-Password-9!"}`, adminToken, ""),
		http.StatusBadRequest,
		"IDEMPOTENCY_KEY_REQUIRED",
	)
	assertError(
		serve(http.MethodPost, "/api/v1/security/users/"+target.ID+"/reset-password", `{"newPassword":"Correct-Password-9!","unexpected":true}`, adminToken, "reset-invalid-json"),
		http.StatusBadRequest,
		"INVALID_JSON",
	)
	assertError(
		serve(http.MethodPost, "/api/v1/security/users/"+target.ID+"/reset-password", `{"newPassword":"Correct-Password-9!"}{}`, adminToken, "reset-trailing-json"),
		http.StatusBadRequest,
		"INVALID_JSON",
	)
	assertError(
		serve(http.MethodPost, "/api/v1/security/users/"+target.ID+"/reset-password", `null`, adminToken, "reset-null-body"),
		http.StatusBadRequest,
		"INVALID_JSON",
	)
	assertError(
		serve(http.MethodPost, "/api/v1/security/users/"+target.ID+"/reset-password", `{"newPassword":"Correct-Password-9!"}`+strings.Repeat(" ", int(maxPasswordResetBodyBytes)), adminToken, "reset-oversized-body"),
		http.StatusRequestEntityTooLarge,
		"REQUEST_BODY_TOO_LARGE",
	)
	assertError(
		serve(http.MethodPost, "/api/v1/security/users/"+target.ID+"/reset-password", `{"newPassword":"weak"}`, adminToken, "reset-weak-password"),
		http.StatusBadRequest,
		"PASSWORD_POLICY_FAILED",
	)
	assertError(
		serve(http.MethodPost, "/api/v1/security/users/missing/reset-password", `{"newPassword":"Correct-Password-9!"}`, adminToken, "reset-missing-user"),
		http.StatusNotFound,
		"NOT_FOUND",
	)

	newPassword := "Correct-Password-9!"
	reset := serve(
		http.MethodPost,
		"/api/v1/security/users/"+target.ID+"/reset-password",
		`{"newPassword":"`+newPassword+`"}`,
		adminToken,
		"reset-target-password",
	)
	if reset.Code != http.StatusOK {
		t.Fatalf("reset password failed: %d body=%s", reset.Code, reset.Body.String())
	}
	var userEnvelope struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(reset.Body.Bytes(), &userEnvelope); err != nil {
		t.Fatalf("decode reset response: %v", err)
	}
	if userEnvelope.Data["username"] != "target" {
		t.Fatalf("unexpected reset user response: %#v", userEnvelope.Data)
	}
	allowedUserFields := map[string]bool{
		"id": true, "username": true, "displayName": true, "email": true, "roles": true,
	}
	for field := range userEnvelope.Data {
		if !allowedUserFields[field] {
			t.Fatalf("reset response exposed non-contract field %s: %#v", field, userEnvelope.Data)
		}
	}
	for _, required := range []string{"id", "username", "displayName", "roles"} {
		if _, exists := userEnvelope.Data[required]; !exists {
			t.Fatalf("reset response omitted required field %s: %#v", required, userEnvelope.Data)
		}
	}
	updated, err := st.GetUserByID(context.Background(), target.ID)
	if err != nil || auth.VerifyPassword(newPassword, updated.PasswordHash, updated.PasswordAlgorithm) != nil {
		t.Fatalf("reset password was not stored: %v", err)
	}

	unlock := serve(
		http.MethodPost,
		"/api/v1/security/users/"+target.ID+"/unlock",
		`{"ignoredByCurrentHandler":true}`,
		adminToken,
		"unlock-target-user",
	)
	if unlock.Code != http.StatusOK {
		t.Fatalf("unlock failed: %d body=%s", unlock.Code, unlock.Body.String())
	}
	unlocked, err := st.GetUserByID(context.Background(), target.ID)
	if err != nil || unlocked.FailedAttempts != 0 || unlocked.LockedUntil != "" {
		t.Fatalf("unlock did not clear failed/locked state: user=%#v err=%v", unlocked, err)
	}
	assertError(
		serve(http.MethodPost, "/api/v1/security/users/missing/unlock", "", adminToken, "unlock-missing-user"),
		http.StatusNotFound,
		"NOT_FOUND",
	)

	eventsResponse := serve(http.MethodGet, "/api/v1/security/auth-events", "", auditorToken, "")
	if eventsResponse.Code != http.StatusOK {
		t.Fatalf("list auth events failed: %d body=%s", eventsResponse.Code, eventsResponse.Body.String())
	}
	if bytes.Contains(eventsResponse.Body.Bytes(), []byte(newPassword)) {
		t.Fatal("auth events leaked the reset password")
	}
	var eventsEnvelope struct {
		Data []audit.Event `json:"data"`
	}
	if err := json.Unmarshal(eventsResponse.Body.Bytes(), &eventsEnvelope); err != nil {
		t.Fatalf("decode auth events: %v", err)
	}
	foundReset := false
	foundUnlock := false
	for _, event := range eventsEnvelope.Data {
		switch event.Action {
		case "security.user.password_reset":
			foundReset = true
		case "security.user.unlock":
			foundUnlock = true
		case "test.user":
			t.Fatalf("auth-events response included unrelated event: %#v", event)
		}
	}
	if !foundReset || !foundUnlock {
		t.Fatalf("auth-events response missing security actions: %#v", eventsEnvelope.Data)
	}

	failureStore := &securityEndpointFailureStore{
		Store:            st,
		passwordResetErr: context.DeadlineExceeded,
		unlockErr:        context.DeadlineExceeded,
		authEventsErr:    context.DeadlineExceeded,
	}
	failureServer := newTestServerWithSlice7Config(failureStore, dns.NewMockProvider(nil), ServerConfig{
		PasswordPolicy: security.PasswordPolicy{
			MinLength:     14,
			RequireUpper:  true,
			RequireLower:  true,
			RequireDigit:  true,
			RequireSymbol: true,
			Mode:          security.PolicyModeEnforce,
		},
	})
	serveFailure := func(method string, path string, body string, token string, key string) *httptest.ResponseRecorder {
		t.Helper()
		return serveWithHandler(failureServer.Handler(), method, path, body, token, key)
	}
	assertError(
		serveFailure(http.MethodPost, "/api/v1/security/users/"+target.ID+"/reset-password", `{"newPassword":"Correct-Password-9!"}`, adminToken, "reset-store-timeout"),
		http.StatusInternalServerError,
		"PASSWORD_RESET_FAILED",
	)
	assertError(
		serveFailure(http.MethodPost, "/api/v1/security/users/"+target.ID+"/unlock", "", adminToken, "unlock-store-timeout"),
		http.StatusInternalServerError,
		"USER_UNLOCK_FAILED",
	)
	assertError(
		serveFailure(http.MethodGet, "/api/v1/security/auth-events", "", auditorToken, ""),
		http.StatusInternalServerError,
		"AUTH_EVENTS_FAILED",
	)
}

func TestSecurityUserMutationsRejectUnsupportedQueryBeforeStateMutation(t *testing.T) {
	const replacementPassword = "Query-Selected-Password-9!"
	st := store.NewSeedStore()
	adminToken := addAuthenticatedUser(t, st, "query-security-admin", []string{rbac.RolePlatformAdmin})
	_ = addAuthenticatedUser(t, st, "query-security-target", []string{rbac.RoleAuditor})
	targetBefore, err := st.GetUserByUsername(context.Background(), "query-security-target")
	if err != nil {
		t.Fatalf("get target user: %v", err)
	}
	for range 2 {
		if err := st.UpdateUserLogin(context.Background(), targetBefore.ID, false); err != nil {
			t.Fatalf("seed target failed attempts: %v", err)
		}
	}
	targetBefore, err = st.GetUserByID(context.Background(), targetBefore.ID)
	if err != nil {
		t.Fatalf("reload target user: %v", err)
	}
	if targetBefore.FailedAttempts == 0 {
		t.Fatalf("target failed-attempt precondition not established: %#v", targetBefore)
	}

	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{
		PasswordPolicy: security.PasswordPolicy{
			MinLength:     14,
			RequireUpper:  true,
			RequireLower:  true,
			RequireDigit:  true,
			RequireSymbol: true,
			Mode:          security.PolicyModeEnforce,
		},
	})
	auditsBefore := len(st.AuditEvents())

	reset := httptest.NewRequest(
		http.MethodPost,
		"/api/v1/security/users/"+targetBefore.ID+"/reset-password?newPassword="+replacementPassword,
		bytes.NewBufferString(`{"newPassword":`),
	)
	reset.Header.Set("Idempotency-Key", "security-user-reset-query")
	authorize(reset, adminToken)
	resetResponse := httptest.NewRecorder()
	srv.Handler().ServeHTTP(resetResponse, reset)
	if resetResponse.Code != http.StatusBadRequest || responseErrorCode(t, resetResponse) != "INVALID_QUERY_PARAMETER" {
		t.Fatalf("reset query status/code=%d/%s body=%s, want query rejection", resetResponse.Code, responseErrorCode(t, resetResponse), resetResponse.Body.String())
	}
	for _, forbidden := range []string{replacementPassword, targetBefore.ID, targetBefore.Username} {
		if strings.Contains(resetResponse.Body.String(), forbidden) {
			t.Fatalf("reset query response exposed %q: %s", forbidden, resetResponse.Body.String())
		}
	}
	resetWithoutIDKey := httptest.NewRequest(
		http.MethodPost,
		"/api/v1/security/users/"+targetBefore.ID+"/reset-password?newPassword="+replacementPassword,
		bytes.NewBufferString(`{"newPassword":`),
	)
	authorize(resetWithoutIDKey, adminToken)
	resetWithoutIDKeyResponse := httptest.NewRecorder()
	srv.Handler().ServeHTTP(resetWithoutIDKeyResponse, resetWithoutIDKey)
	if resetWithoutIDKeyResponse.Code != http.StatusBadRequest || responseErrorCode(t, resetWithoutIDKeyResponse) != "INVALID_QUERY_PARAMETER" {
		t.Fatalf("reset query without idempotency status/code=%d/%s body=%s, want query rejection",
			resetWithoutIDKeyResponse.Code, responseErrorCode(t, resetWithoutIDKeyResponse), resetWithoutIDKeyResponse.Body.String())
	}
	if strings.Contains(resetWithoutIDKeyResponse.Body.String(), "IDEMPOTENCY_KEY_REQUIRED") {
		t.Fatalf("reset query without idempotency returned idempotency error before query rejection: %s", resetWithoutIDKeyResponse.Body.String())
	}

	unlock := httptest.NewRequest(
		http.MethodPost,
		"/api/v1/security/users/"+targetBefore.ID+"/unlock?reason=query-unlock-secret",
		bytes.NewBufferString(`{"reason":`),
	)
	unlock.Header.Set("Idempotency-Key", "security-user-unlock-query")
	authorize(unlock, adminToken)
	unlockResponse := httptest.NewRecorder()
	srv.Handler().ServeHTTP(unlockResponse, unlock)
	if unlockResponse.Code != http.StatusBadRequest || responseErrorCode(t, unlockResponse) != "INVALID_QUERY_PARAMETER" {
		t.Fatalf("unlock query status/code=%d/%s body=%s, want query rejection", unlockResponse.Code, responseErrorCode(t, unlockResponse), unlockResponse.Body.String())
	}
	for _, forbidden := range []string{"query-unlock-secret", targetBefore.ID, targetBefore.Username} {
		if strings.Contains(unlockResponse.Body.String(), forbidden) {
			t.Fatalf("unlock query response exposed %q: %s", forbidden, unlockResponse.Body.String())
		}
	}
	unlockWithoutIDKey := httptest.NewRequest(
		http.MethodPost,
		"/api/v1/security/users/"+targetBefore.ID+"/unlock?reason=query-unlock-secret",
		bytes.NewBufferString(`{"reason":`),
	)
	authorize(unlockWithoutIDKey, adminToken)
	unlockWithoutIDKeyResponse := httptest.NewRecorder()
	srv.Handler().ServeHTTP(unlockWithoutIDKeyResponse, unlockWithoutIDKey)
	if unlockWithoutIDKeyResponse.Code != http.StatusBadRequest || responseErrorCode(t, unlockWithoutIDKeyResponse) != "INVALID_QUERY_PARAMETER" {
		t.Fatalf("unlock query without idempotency status/code=%d/%s body=%s, want query rejection",
			unlockWithoutIDKeyResponse.Code, responseErrorCode(t, unlockWithoutIDKeyResponse), unlockWithoutIDKeyResponse.Body.String())
	}
	if strings.Contains(unlockWithoutIDKeyResponse.Body.String(), "IDEMPOTENCY_KEY_REQUIRED") {
		t.Fatalf("unlock query without idempotency returned idempotency error before query rejection: %s", unlockWithoutIDKeyResponse.Body.String())
	}

	targetAfter, err := st.GetUserByID(context.Background(), targetBefore.ID)
	if err != nil {
		t.Fatalf("reload target after query denials: %v", err)
	}
	if targetAfter.PasswordHash != targetBefore.PasswordHash ||
		targetAfter.PasswordAlgorithm != targetBefore.PasswordAlgorithm ||
		targetAfter.PasswordChangedAt != targetBefore.PasswordChangedAt {
		t.Fatalf("target password state changed after query denial: before=%#v after=%#v", targetBefore, targetAfter)
	}
	if targetAfter.FailedAttempts != targetBefore.FailedAttempts || targetAfter.LockedUntil != targetBefore.LockedUntil {
		t.Fatalf("target unlock state changed after query denial: before=%#v after=%#v", targetBefore, targetAfter)
	}
	for _, event := range st.AuditEvents()[auditsBefore:] {
		if event.Action == "security.user.password_reset" || event.Action == "security.user.unlock" {
			t.Fatalf("query denial appended success audit: %#v", st.AuditEvents()[auditsBefore:])
		}
	}
	if err := auth.VerifyPassword(replacementPassword, targetAfter.PasswordHash, targetAfter.PasswordAlgorithm); err == nil {
		t.Fatal("query-supplied replacement password verifies after reset denial")
	}
}

func TestLoginLockout(t *testing.T) {
	st := store.NewSeedStore()
	_ = addAuthenticatedUser(t, st, "admin", []string{rbac.RolePlatformAdmin})
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{LoginMaxFailedAttempts: 1})

	body := `{"username":"admin","password":"wrong password"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewBufferString(body))
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected failed login, got %d body=%s", rec.Code, rec.Body.String())
	}
	req = httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewBufferString(`{"username":"admin","password":"correct horse battery staple"}`))
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusLocked {
		t.Fatalf("expected locked account, got %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestLocalLoginFailsClosedWhenEnterpriseIdentityProviderIsActive(t *testing.T) {
	st := store.NewSeedStore()
	_ = addAuthenticatedUser(t, st, "enterprise-admin", []string{rbac.RolePlatformAdmin})
	sessionsBefore, err := st.ListSessions(context.Background())
	if err != nil {
		t.Fatalf("ListSessions before login: %v", err)
	}
	userBefore, err := st.GetUserByUsername(context.Background(), "enterprise-admin")
	if err != nil {
		t.Fatalf("GetUserByUsername before login: %v", err)
	}
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{
		IdentityProvider: "ldap",
		LDAPEnabled:      true,
	})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewBufferString(`{"username":"enterprise-admin","password":"correct horse battery staple"}`))
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusConflict || responseErrorCode(t, rec) != "IDENTITY_PROVIDER_LOGIN_UNAVAILABLE" {
		t.Fatalf("enterprise-provider local login status/code=%d/%s body=%s", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "Bearer") || strings.Contains(rec.Body.String(), "token") {
		t.Fatalf("failed enterprise-provider login disclosed token material: %s", rec.Body.String())
	}
	sessionsAfter, err := st.ListSessions(context.Background())
	if err != nil {
		t.Fatalf("ListSessions after login: %v", err)
	}
	if len(sessionsAfter) != len(sessionsBefore) {
		t.Fatalf("enterprise-provider local login created session: before=%d after=%d", len(sessionsBefore), len(sessionsAfter))
	}
	userAfter, err := st.GetUserByUsername(context.Background(), "enterprise-admin")
	if err != nil {
		t.Fatalf("GetUserByUsername after login: %v", err)
	}
	if userAfter.FailedAttempts != userBefore.FailedAttempts || userAfter.LastLoginAt != userBefore.LastLoginAt {
		t.Fatalf("enterprise-provider local login mutated local auth state: before=%#v after=%#v", userBefore, userAfter)
	}
}

func TestSessionListRevokeAndTokenRotate(t *testing.T) {
	srv, token, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	req := httptest.NewRequest(http.MethodGet, "/api/v1/security/sessions", nil)
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("session list failed: %d %s", rec.Code, rec.Body.String())
	}
	var sessionsEnvelope struct {
		Data []store.AuthSession `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &sessionsEnvelope); err != nil {
		t.Fatalf("decode sessions: %v", err)
	}
	if len(sessionsEnvelope.Data) == 0 || sessionsEnvelope.Data[0].TokenHash != "" {
		t.Fatalf("expected redacted sessions, got %#v", sessionsEnvelope.Data)
	}

	create := httptest.NewRequest(http.MethodPost, "/api/v1/auth/api-tokens", bytes.NewBufferString(`{"displayName":"rotate me","scopes":["zones:read"]}`))
	create.Header.Set("Idempotency-Key", "token-create-rotate-test")
	authorize(create, token)
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, create)
	if rec.Code != http.StatusCreated {
		t.Fatalf("token create failed: %d %s", rec.Code, rec.Body.String())
	}
	var tokenEnvelope struct {
		Data apiTokenCreateResponse `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &tokenEnvelope); err != nil {
		t.Fatalf("decode token: %v", err)
	}
	if tokenEnvelope.Data.Token == "" || tokenEnvelope.Data.APIToken.TokenHash != "" {
		t.Fatalf("token response should return raw once and redact hash: %#v", tokenEnvelope.Data)
	}
	rotate := httptest.NewRequest(http.MethodPost, "/api/v1/auth/api-tokens/"+tokenEnvelope.Data.APIToken.ID+"/rotate", nil)
	rotate.Header.Set("Idempotency-Key", "token-rotate-test")
	authorize(rotate, token)
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, rotate)
	if rec.Code != http.StatusOK {
		t.Fatalf("token rotate failed: %d %s", rec.Code, rec.Body.String())
	}
	if len(st.AuditEvents()) == 0 {
		t.Fatal("expected audit events")
	}
}

func TestAPITokenCredentialMutationsRejectUnsupportedQueryBeforeMutation(t *testing.T) {
	tests := []struct {
		name      string
		method    string
		path      func(string) string
		body      string
		operation string
	}{
		{
			name:      "create",
			method:    http.MethodPost,
			path:      func(string) string { return "/api/v1/auth/api-tokens?token=query-credential-secret" },
			body:      `{"displayName":"query-created credential","scopes":["zones:read"]}`,
			operation: "create",
		},
		{
			name:   "rotate",
			method: http.MethodPost,
			path: func(id string) string {
				return "/api/v1/auth/api-tokens/" + id + "/rotate?token=query-credential-secret"
			},
			operation: "rotate",
		},
		{
			name:   "post revoke",
			method: http.MethodPost,
			path: func(id string) string {
				return "/api/v1/auth/api-tokens/" + id + "/revoke?token=query-credential-secret"
			},
			operation: "post-revoke",
		},
		{
			name:      "delete revoke",
			method:    http.MethodDelete,
			path:      func(id string) string { return "/api/v1/auth/api-tokens/" + id + "?token=query-credential-secret" },
			operation: "delete-revoke",
		},
	}

	for _, test := range tests {
		for _, withIDKey := range []bool{true, false} {
			name := test.name + " without idempotency"
			if withIDKey {
				name = test.name + " with idempotency"
			}
			t.Run(name, func(t *testing.T) {
				srv, token, st := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
				user, err := st.GetUserByUsername(context.Background(), "admin")
				if err != nil {
					t.Fatalf("GetUserByUsername: %v", err)
				}

				targetID := ""
				targetRaw := ""
				targetHash := ""
				if test.name != "create" {
					var targetPrefix string
					targetRaw, targetHash, targetPrefix, err = auth.NewAPIToken()
					if err != nil {
						t.Fatalf("NewAPIToken for target: %v", err)
					}
					target, err := st.CreateAPIToken(context.Background(), store.APITokenCreate{
						TokenHash:   targetHash,
						TokenPrefix: targetPrefix,
						DisplayName: "query-protected credential",
						OwnerUserID: user.ID,
						Scopes:      []string{string(rbac.PermissionZonesRead)},
					}, audit.Event{EventType: "test", Action: "test.api_token", ObjectType: "api_token", Result: "success"})
					if err != nil {
						t.Fatalf("CreateAPIToken target: %v", err)
					}
					targetID = target.ID
				}

				tokensBefore, err := st.ListAPITokens(context.Background())
				if err != nil {
					t.Fatalf("ListAPITokens before request: %v", err)
				}
				auditsBefore := len(st.AuditEvents())

				req := httptest.NewRequest(test.method, test.path(targetID), bytes.NewBufferString(test.body))
				if withIDKey {
					req.Header.Set("Idempotency-Key", "query-api-token-"+test.operation)
				}
				authorize(req, token)
				rec := httptest.NewRecorder()
				srv.Handler().ServeHTTP(rec, req)

				if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_QUERY_PARAMETER" {
					t.Fatalf("query-bearing API-token mutation status/code=%d/%s body=%s, want query rejection",
						rec.Code, responseErrorCode(t, rec), rec.Body.String())
				}
				if bytes.Contains(rec.Body.Bytes(), []byte(`"token":`)) || bytes.Contains(rec.Body.Bytes(), []byte("query-credential-secret")) ||
					bytes.Contains(rec.Body.Bytes(), []byte("IDEMPOTENCY_KEY_REQUIRED")) {
					t.Fatalf("query denial exposed credential material: %s", rec.Body.String())
				}
				if len(st.AuditEvents()) != auditsBefore {
					t.Fatalf("query-bearing API-token mutation appended audit events: before=%d after=%d events=%#v",
						auditsBefore, len(st.AuditEvents()), st.AuditEvents()[auditsBefore:])
				}

				tokensAfter, err := st.ListAPITokens(context.Background())
				if err != nil {
					t.Fatalf("ListAPITokens after request: %v", err)
				}
				if len(tokensAfter) != len(tokensBefore) {
					t.Fatalf("API-token inventory changed after query denial: before=%d after=%d", len(tokensBefore), len(tokensAfter))
				}
				if test.name != "create" {
					loadedTarget, err := st.GetAPITokenByHash(context.Background(), targetHash)
					if err != nil {
						t.Fatalf("target credential changed or became unusable after query denial: %v", err)
					}
					if loadedTarget.ID != targetID || loadedTarget.TokenHash != targetHash || loadedTarget.RevokedAt != "" {
						t.Fatalf("target credential state changed after query denial: %#v", loadedTarget)
					}
					targetMe := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
					authorize(targetMe, targetRaw)
					targetMeRec := httptest.NewRecorder()
					srv.Handler().ServeHTTP(targetMeRec, targetMe)
					if targetMeRec.Code != http.StatusOK {
						t.Fatalf("target credential /auth/me status=%d body=%s, want 200", targetMeRec.Code, targetMeRec.Body.String())
					}
				}
			})
		}
	}
}

func TestAPITokenCannotAdministerAPITokenCredentials(t *testing.T) {
	tests := []struct {
		name   string
		method string
		path   func(string) string
		body   string
	}{
		{
			name:   "create",
			method: http.MethodPost,
			path:   func(string) string { return "/api/v1/auth/api-tokens" },
			body:   `{"displayName":"nested machine credential","scopes":["zones:read"]}`,
		},
		{
			name:   "rotate",
			method: http.MethodPost,
			path:   func(id string) string { return "/api/v1/auth/api-tokens/" + id + "/rotate" },
		},
		{
			name:   "post revoke",
			method: http.MethodPost,
			path:   func(id string) string { return "/api/v1/auth/api-tokens/" + id + "/revoke" },
		},
		{
			name:   "delete revoke",
			method: http.MethodDelete,
			path:   func(id string) string { return "/api/v1/auth/api-tokens/" + id },
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			seed := store.NewSeedStore()
			_ = addAuthenticatedUser(t, seed, "credential-admin", []string{rbac.RolePlatformAdmin})
			owner, err := seed.GetUserByUsername(context.Background(), "credential-admin")
			if err != nil {
				t.Fatalf("GetUserByUsername: %v", err)
			}

			machineRaw, machineHash, machinePrefix, err := auth.NewAPIToken()
			if err != nil {
				t.Fatalf("NewAPIToken for machine administrator: %v", err)
			}
			machine, err := seed.CreateAPIToken(context.Background(), store.APITokenCreate{
				TokenHash: machineHash, TokenPrefix: machinePrefix, DisplayName: "machine credential administrator",
				OwnerUserID: owner.ID,
				Scopes:      []string{string(rbac.PermissionSecurityRead), string(rbac.PermissionSecurityWrite)},
			}, audit.Event{EventType: "test", Action: "test.api_token", ObjectType: "api_token", Result: "success"})
			if err != nil {
				t.Fatalf("CreateAPIToken for machine administrator: %v", err)
			}

			targetRaw, targetHash, targetPrefix, err := auth.NewAPIToken()
			if err != nil {
				t.Fatalf("NewAPIToken for target: %v", err)
			}
			target, err := seed.CreateAPIToken(context.Background(), store.APITokenCreate{
				TokenHash: targetHash, TokenPrefix: targetPrefix, DisplayName: "protected machine credential",
				OwnerUserID: owner.ID, Scopes: []string{string(rbac.PermissionZonesRead)},
			}, audit.Event{EventType: "test", Action: "test.api_token", ObjectType: "api_token", Result: "success"})
			if err != nil {
				t.Fatalf("CreateAPIToken for target: %v", err)
			}

			srv := newTestServerWithStore(seed, false)
			auditsBefore := len(seed.AuditEvents())
			tokensBefore, err := seed.ListAPITokens(context.Background())
			if err != nil {
				t.Fatalf("ListAPITokens before request: %v", err)
			}
			req := httptest.NewRequest(test.method, test.path(target.ID), bytes.NewBufferString(test.body))
			req.Header.Set("Idempotency-Key", "machine-credential-administration-"+test.name)
			authorize(req, machineRaw)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)

			if rec.Code != http.StatusForbidden {
				t.Errorf("status = %d response_bytes=%d, want 403 without logging a possible raw token", rec.Code, rec.Body.Len())
			}
			if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Pragma") != "no-cache" {
				t.Errorf("denial cache headers = Cache-Control %q Pragma %q, want no-store and no-cache",
					rec.Header().Get("Cache-Control"), rec.Header().Get("Pragma"))
			}
			var envelope responseEnvelope
			if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
				t.Errorf("decode denial envelope: %v", err)
			} else if len(envelope.Errors) != 1 || envelope.Errors[0].Code != "FORBIDDEN" {
				t.Errorf("denial errors = %#v, want generic FORBIDDEN", envelope.Errors)
			}
			if bytes.Contains(rec.Body.Bytes(), []byte(`"token":`)) {
				t.Error("denial response exposed a replacement raw-token field")
			}
			if bytes.Contains(rec.Body.Bytes(), []byte(machineRaw)) || bytes.Contains(rec.Body.Bytes(), []byte(targetRaw)) {
				t.Error("denial response exposed a request or target credential")
			}

			loadedTarget, err := seed.GetAPITokenByHash(context.Background(), targetHash)
			if err != nil {
				t.Errorf("target credential changed or became unusable: %v", err)
			} else if loadedTarget.ID != target.ID || loadedTarget.TokenHash != targetHash || loadedTarget.RevokedAt != "" {
				t.Errorf("target credential state changed after denial: id_match=%t hash_match=%t revoked=%t",
					loadedTarget.ID == target.ID, loadedTarget.TokenHash == targetHash, loadedTarget.RevokedAt != "")
			}
			tokensAfter, err := seed.ListAPITokens(context.Background())
			if err != nil {
				t.Fatalf("ListAPITokens after request: %v", err)
			}
			if len(tokensAfter) != len(tokensBefore) {
				t.Errorf("token count changed after denial: got %d want %d", len(tokensAfter), len(tokensBefore))
			}

			targetMe := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
			authorize(targetMe, targetRaw)
			targetMeRecorder := httptest.NewRecorder()
			srv.Handler().ServeHTTP(targetMeRecorder, targetMe)
			if targetMeRecorder.Code != http.StatusOK {
				t.Errorf("target credential /auth/me status = %d, want 200", targetMeRecorder.Code)
			}

			inventory := httptest.NewRequest(http.MethodGet, "/api/v1/auth/api-tokens", nil)
			authorize(inventory, machineRaw)
			inventoryRecorder := httptest.NewRecorder()
			srv.Handler().ServeHTTP(inventoryRecorder, inventory)
			if inventoryRecorder.Code != http.StatusOK {
				t.Errorf("scoped machine inventory status = %d, want 200", inventoryRecorder.Code)
			}
			for _, forbidden := range [][]byte{[]byte(machineRaw), []byte(targetRaw), []byte(machineHash), []byte(targetHash)} {
				if bytes.Contains(inventoryRecorder.Body.Bytes(), forbidden) {
					t.Error("prefix-only inventory exposed credential material")
				}
			}

			newEvents := seed.AuditEvents()[auditsBefore:]
			if len(newEvents) != 1 || newEvents[0].Action != "authz.human_principal_required" ||
				newEvents[0].Result != "denied" || newEvents[0].ActorType != auth.ActorTypeAPIToken ||
				newEvents[0].ActorID != machine.ID {
				t.Errorf("denial audit = %#v, want one redacted machine-principal denial", newEvents)
			}
			auditJSON, err := json.Marshal(newEvents)
			if err != nil {
				t.Fatalf("marshal denial audits: %v", err)
			}
			for _, forbidden := range [][]byte{[]byte(machineRaw), []byte(targetRaw), []byte(machineHash), []byte(targetHash)} {
				if bytes.Contains(auditJSON, forbidden) {
					t.Error("denial audit exposed credential material")
				}
			}
		})
	}
}

func TestBreakGlassMutationsRejectMachinePrincipalBeforeStateChange(t *testing.T) {
	tests := []struct {
		name      string
		path      string
		configure func(*Server)
		assert    func(*testing.T, *Server)
	}{
		{
			name: "activate",
			path: "/api/v1/security/break-glass/activate",
			assert: func(t *testing.T, srv *Server) {
				t.Helper()
				if srv.currentBreakGlassStatus().Active {
					t.Fatal("machine break-glass activation changed inactive state")
				}
			},
		},
		{
			name: "deactivate",
			path: "/api/v1/security/break-glass/deactivate",
			configure: func(srv *Server) {
				now := time.Now().UTC()
				srv.breakGlassActive = true
				srv.breakGlassActivatedBy = "human-operator"
				srv.breakGlassActivatedAt = now
				srv.breakGlassExpiresAt = now.Add(time.Hour)
			},
			assert: func(t *testing.T, srv *Server) {
				t.Helper()
				status := srv.currentBreakGlassStatus()
				if !status.Active || srv.breakGlassActivatedBy != "human-operator" {
					t.Fatalf("machine break-glass deactivation changed active state: %#v", status)
				}
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			seed := store.NewSeedStore()
			_ = addAuthenticatedUser(t, seed, "break-glass-owner", []string{rbac.RolePlatformAdmin})
			owner, err := seed.GetUserByUsername(context.Background(), "break-glass-owner")
			if err != nil {
				t.Fatalf("GetUserByUsername: %v", err)
			}
			machineRaw, machineHash, machinePrefix, err := auth.NewAPIToken()
			if err != nil {
				t.Fatalf("NewAPIToken for machine break-glass administrator: %v", err)
			}
			machine, err := seed.CreateAPIToken(context.Background(), store.APITokenCreate{
				TokenHash: machineHash, TokenPrefix: machinePrefix, DisplayName: "machine break-glass administrator",
				OwnerUserID: owner.ID,
				Scopes:      []string{string(rbac.PermissionSecurityRead), string(rbac.PermissionSecurityWrite)},
			}, audit.Event{EventType: "test", Action: "test.api_token", ObjectType: "api_token", Result: "success"})
			if err != nil {
				t.Fatalf("CreateAPIToken for machine break-glass administrator: %v", err)
			}

			srv := newTestServerWithSlice7Config(seed, dns.NewMockProvider(nil), ServerConfig{BreakGlassEnabled: true})
			if test.configure != nil {
				test.configure(srv)
			}
			auditsBefore := len(seed.AuditEvents())
			req := httptest.NewRequest(http.MethodPost, test.path, bytes.NewBufferString(`{"reason":"machine-requested-break-glass"}`))
			req.Header.Set("Idempotency-Key", "machine-break-glass-"+test.name)
			authorize(req, machineRaw)
			rec := httptest.NewRecorder()

			srv.Handler().ServeHTTP(rec, req)

			if rec.Code != http.StatusForbidden {
				t.Fatalf("machine break-glass %s status=%d body=%s, want 403", test.name, rec.Code, rec.Body.String())
			}
			if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Pragma") != "no-cache" {
				t.Fatalf("denial cache headers = Cache-Control %q Pragma %q, want no-store and no-cache",
					rec.Header().Get("Cache-Control"), rec.Header().Get("Pragma"))
			}
			var envelope responseEnvelope
			if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
				t.Fatalf("decode denial envelope: %v", err)
			}
			if len(envelope.Errors) != 1 || envelope.Errors[0].Code != "FORBIDDEN" {
				t.Fatalf("denial errors = %#v, want generic FORBIDDEN", envelope.Errors)
			}
			for _, forbidden := range [][]byte{[]byte(machineRaw), []byte(machineHash), []byte("machine-requested-break-glass")} {
				if bytes.Contains(rec.Body.Bytes(), forbidden) {
					t.Fatalf("denial response exposed forbidden marker %q: %s", string(forbidden), rec.Body.String())
				}
			}
			test.assert(t, srv)

			newEvents := seed.AuditEvents()[auditsBefore:]
			if len(newEvents) != 1 || newEvents[0].Action != "authz.human_principal_required" ||
				newEvents[0].Result != "denied" || newEvents[0].ActorType != auth.ActorTypeAPIToken ||
				newEvents[0].ActorID != machine.ID {
				t.Fatalf("denial audit = %#v, want one redacted machine-principal denial", newEvents)
			}
			auditJSON, err := json.Marshal(newEvents)
			if err != nil {
				t.Fatalf("marshal denial audits: %v", err)
			}
			for _, forbidden := range [][]byte{[]byte(machineRaw), []byte(machineHash), []byte("machine-requested-break-glass")} {
				if bytes.Contains(auditJSON, forbidden) {
					t.Fatalf("denial audit exposed forbidden marker %q: %s", string(forbidden), string(auditJSON))
				}
			}
		})
	}
}

func TestIdempotencyReplayRetainsSuccessfulSecurityMutationResponse(t *testing.T) {
	seed := store.NewSeedStore()
	token := addAuthenticatedUser(t, seed, "idempotency-replay-admin", []string{rbac.RolePlatformAdmin})
	srv := newTestServerWithSlice7Config(seed, dns.NewMockProvider(nil), ServerConfig{BreakGlassEnabled: true})

	first := httptest.NewRequest(http.MethodPost, "/api/v1/security/break-glass/activate", nil)
	first.Header.Set("Idempotency-Key", "break-glass-replay-0001")
	authorize(first, token)
	firstRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(firstRec, first)
	if firstRec.Code != http.StatusOK {
		t.Fatalf("first activation status=%d body=%s", firstRec.Code, firstRec.Body.String())
	}
	auditsAfterFirst := len(seed.AuditEvents())

	second := httptest.NewRequest(http.MethodPost, "/api/v1/security/break-glass/activate", nil)
	second.Header.Set("Idempotency-Key", "break-glass-replay-0001")
	authorize(second, token)
	secondRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(secondRec, second)

	if secondRec.Code != firstRec.Code {
		t.Fatalf("replay status=%d body=%s, want status %d", secondRec.Code, secondRec.Body.String(), firstRec.Code)
	}
	if secondRec.Header().Get("Idempotency-Replayed") != "true" {
		t.Fatalf("replay header Idempotency-Replayed=%q, want true", secondRec.Header().Get("Idempotency-Replayed"))
	}
	if secondRec.Body.String() != firstRec.Body.String() {
		t.Fatalf("replay body mismatch\nfirst=%s\nsecond=%s", firstRec.Body.String(), secondRec.Body.String())
	}
	if got := len(seed.AuditEvents()); got != auditsAfterFirst {
		t.Fatalf("replay appended audit events: before=%d after=%d events=%#v", auditsAfterFirst, got, seed.AuditEvents())
	}
}

func TestIdempotencyReplayRejectsMismatchedRetriedSecurityMutation(t *testing.T) {
	seed := store.NewSeedStore()
	token := addAuthenticatedUser(t, seed, "idempotency-conflict-admin", []string{rbac.RolePlatformAdmin})
	srv := newTestServerWithSlice7Config(seed, dns.NewMockProvider(nil), ServerConfig{BreakGlassEnabled: true})

	first := httptest.NewRequest(http.MethodPost, "/api/v1/security/break-glass/activate", nil)
	first.Header.Set("Idempotency-Key", "break-glass-conflict-0001")
	authorize(first, token)
	firstRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(firstRec, first)
	if firstRec.Code != http.StatusOK {
		t.Fatalf("first activation status=%d body=%s", firstRec.Code, firstRec.Body.String())
	}
	auditsAfterFirst := len(seed.AuditEvents())

	retry := httptest.NewRequest(http.MethodPost, "/api/v1/security/break-glass/activate", bytes.NewBufferString(`{"reason":"body-conflict-secret"}`))
	retry.Header.Set("Idempotency-Key", "break-glass-conflict-0001")
	authorize(retry, token)
	retryRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(retryRec, retry)

	if retryRec.Code != http.StatusConflict || responseErrorCode(t, retryRec) != "IDEMPOTENCY_KEY_CONFLICT" {
		t.Fatalf("mismatched retry status/code=%d/%s body=%s, want idempotency conflict", retryRec.Code, responseErrorCode(t, retryRec), retryRec.Body.String())
	}
	if strings.Contains(retryRec.Body.String(), "body-conflict-secret") {
		t.Fatalf("mismatched retry disclosed request body marker: %s", retryRec.Body.String())
	}
	if got := len(seed.AuditEvents()); got != auditsAfterFirst {
		t.Fatalf("mismatched retry appended audit events: before=%d after=%d events=%#v", auditsAfterFirst, got, seed.AuditEvents())
	}
}

func TestIdempotencyReplayDoesNotRetainCredentialIssuingMutationResponses(t *testing.T) {
	seed := store.NewSeedStore()
	token := addAuthenticatedUser(t, seed, "idempotency-secret-admin", []string{rbac.RolePlatformAdmin})
	srv := newTestServerWithSlice7Config(seed, dns.NewMockProvider(nil), ServerConfig{})
	body := `{"displayName":"no-retain-token","scopes":["zones:read"]}`

	first := httptest.NewRequest(http.MethodPost, "/api/v1/auth/api-tokens", bytes.NewBufferString(body))
	first.Header.Set("Idempotency-Key", "api-token-no-retain-0001")
	authorize(first, token)
	firstRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(firstRec, first)
	if firstRec.Code != http.StatusCreated {
		t.Fatalf("first API token create status=%d body=%s", firstRec.Code, firstRec.Body.String())
	}
	firstRaw := responseDataString(t, firstRec, "token")
	if firstRaw == "" {
		t.Fatalf("first API token create did not return a raw token: %s", firstRec.Body.String())
	}

	second := httptest.NewRequest(http.MethodPost, "/api/v1/auth/api-tokens", bytes.NewBufferString(body))
	second.Header.Set("Idempotency-Key", "api-token-no-retain-0001")
	authorize(second, token)
	secondRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(secondRec, second)
	if secondRec.Code != http.StatusCreated {
		t.Fatalf("second API token create status=%d body=%s", secondRec.Code, secondRec.Body.String())
	}
	if secondRec.Header().Get("Idempotency-Replayed") != "" {
		t.Fatalf("credential response was replayed with header %q", secondRec.Header().Get("Idempotency-Replayed"))
	}
	secondRaw := responseDataString(t, secondRec, "token")
	if secondRaw == "" || secondRaw == firstRaw {
		t.Fatalf("second API token raw token=%q, first=%q; want a fresh non-replayed token", secondRaw, firstRaw)
	}
	if _, err := seed.GetIdempotencyReplay(context.Background(), idempotencyReplayScope, "api-token-no-retain-0001"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("credential response retained in generic idempotency replay store: %v", err)
	}
}

func TestSecurityAdministrationMutationsRejectMachinePrincipalBeforeStateChange(t *testing.T) {
	tests := []struct {
		name     string
		method   string
		path     func(string) string
		body     string
		setup    func(*testing.T, *store.SeedStore, *Server) string
		snapshot func(*testing.T, *store.SeedStore, *Server, string) any
	}{
		{
			name:   "password policy",
			method: http.MethodPatch,
			path:   func(string) string { return "/api/v1/security/password-policy" },
			body:   `{"minLength":32}`,
			snapshot: func(t *testing.T, _ *store.SeedStore, srv *Server, _ string) any {
				t.Helper()
				return srv.passwordPolicy.Normalize()
			},
		},
		{
			name:   "session revoke",
			method: http.MethodDelete,
			path:   func(sessionID string) string { return "/api/v1/security/sessions/" + sessionID },
			body:   `{"reason":"machine security session revoke"}`,
			setup: func(t *testing.T, st *store.SeedStore, _ *Server) string {
				t.Helper()
				sessions, err := st.ListSessions(context.Background())
				if err != nil {
					t.Fatalf("ListSessions: %v", err)
				}
				if len(sessions) == 0 {
					t.Fatal("expected seeded session")
				}
				return sessions[0].ID
			},
			snapshot: func(t *testing.T, st *store.SeedStore, _ *Server, _ string) any {
				t.Helper()
				sessions, err := st.ListSessions(context.Background())
				if err != nil {
					t.Fatalf("ListSessions: %v", err)
				}
				return sessions
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			seed := store.NewSeedStore()
			username := "security-admin-owner-" + strings.ReplaceAll(test.name, " ", "-")
			_ = addAuthenticatedUser(t, seed, username, []string{rbac.RolePlatformAdmin})
			owner, err := seed.GetUserByUsername(context.Background(), username)
			if err != nil {
				t.Fatalf("GetUserByUsername: %v", err)
			}
			machineRaw, machineHash, machinePrefix, err := auth.NewAPIToken()
			if err != nil {
				t.Fatalf("NewAPIToken for machine security administrator: %v", err)
			}
			machine, err := seed.CreateAPIToken(context.Background(), store.APITokenCreate{
				TokenHash:   machineHash,
				TokenPrefix: machinePrefix,
				DisplayName: "machine security administrator",
				OwnerUserID: owner.ID,
				Scopes:      []string{string(rbac.PermissionSecurityRead), string(rbac.PermissionSecurityWrite)},
			}, audit.Event{EventType: "test", Action: "test.api_token", ObjectType: "api_token", Result: "success"})
			if err != nil {
				t.Fatalf("CreateAPIToken: %v", err)
			}
			srv := newTestServerWithSlice7Config(seed, dns.NewMockProvider(nil), ServerConfig{})
			targetID := ""
			if test.setup != nil {
				targetID = test.setup(t, seed, srv)
			}
			before := test.snapshot(t, seed, srv, targetID)
			auditsBefore := len(seed.AuditEvents())
			req := httptest.NewRequest(test.method, test.path(targetID), strings.NewReader(test.body))
			req.Header.Set("Idempotency-Key", "security-admin-machine-denial-"+strings.ReplaceAll(test.name, " ", "-"))
			authorize(req, machineRaw)
			rec := httptest.NewRecorder()

			srv.Handler().ServeHTTP(rec, req)

			if rec.Code != http.StatusForbidden || responseErrorCode(t, rec) != "FORBIDDEN" {
				t.Fatalf("machine security admin %s status/code=%d/%s body=%s, want generic forbidden", test.name, rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
			if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Pragma") != "no-cache" {
				t.Fatalf("denial cache headers = Cache-Control %q Pragma %q, want no-store and no-cache",
					rec.Header().Get("Cache-Control"), rec.Header().Get("Pragma"))
			}
			for _, forbidden := range []string{machineRaw, machineHash, "machine security"} {
				if strings.Contains(rec.Body.String(), forbidden) {
					t.Fatalf("machine security admin denial exposed forbidden marker %q: %s", forbidden, rec.Body.String())
				}
			}
			after := test.snapshot(t, seed, srv, targetID)
			if !reflect.DeepEqual(before, after) {
				t.Fatalf("machine security admin %s mutated state before=%#v after=%#v", test.name, before, after)
			}
			newEvents := seed.AuditEvents()[auditsBefore:]
			if len(newEvents) != 1 || newEvents[0].Action != "authz.human_principal_required" ||
				newEvents[0].Result != "denied" || newEvents[0].ActorType != auth.ActorTypeAPIToken ||
				newEvents[0].ActorID != machine.ID {
				t.Fatalf("denial audit = %#v, want one machine-principal denial", newEvents)
			}
		})
	}
}

func TestHumanAPITokenAdministrationGuardPreservesAuthnAndRBACPrecedence(t *testing.T) {
	seed := store.NewSeedStore()
	_ = addAuthenticatedUser(t, seed, "credential-policy-owner", []string{rbac.RolePlatformAdmin})
	owner, err := seed.GetUserByUsername(context.Background(), "credential-policy-owner")
	if err != nil {
		t.Fatalf("GetUserByUsername: %v", err)
	}

	limitedRaw, limitedHash, limitedPrefix, err := auth.NewAPIToken()
	if err != nil {
		t.Fatalf("NewAPIToken for limited machine: %v", err)
	}
	if _, err := seed.CreateAPIToken(context.Background(), store.APITokenCreate{
		TokenHash: limitedHash, TokenPrefix: limitedPrefix, DisplayName: "limited machine",
		OwnerUserID: owner.ID, Scopes: []string{string(rbac.PermissionZonesRead)},
	}, audit.Event{EventType: "test", Action: "test.api_token", ObjectType: "api_token", Result: "success"}); err != nil {
		t.Fatalf("CreateAPIToken for limited machine: %v", err)
	}
	targetRaw, targetHash, targetPrefix, err := auth.NewAPIToken()
	if err != nil {
		t.Fatalf("NewAPIToken for target: %v", err)
	}
	target, err := seed.CreateAPIToken(context.Background(), store.APITokenCreate{
		TokenHash: targetHash, TokenPrefix: targetPrefix, DisplayName: "precedence target",
		OwnerUserID: owner.ID, Scopes: []string{string(rbac.PermissionZonesRead)},
	}, audit.Event{EventType: "test", Action: "test.api_token", ObjectType: "api_token", Result: "success"})
	if err != nil {
		t.Fatalf("CreateAPIToken for target: %v", err)
	}

	srv := newTestServerWithStore(seed, false)
	tests := []struct {
		name      string
		token     string
		wantCode  int
		wantAudit string
	}{
		{name: "missing authentication", wantCode: http.StatusUnauthorized, wantAudit: "authn.missing"},
		{name: "insufficient scope", token: limitedRaw, wantCode: http.StatusForbidden, wantAudit: "authz.denied"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			auditsBefore := len(seed.AuditEvents())
			req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/api-tokens/"+target.ID+"/rotate", nil)
			req.Header.Set("Idempotency-Key", "credential-policy-precedence-"+test.name)
			if test.token != "" {
				authorize(req, test.token)
			}
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != test.wantCode {
				t.Errorf("status = %d response_bytes=%d, want %d", rec.Code, rec.Body.Len(), test.wantCode)
			}
			newEvents := seed.AuditEvents()[auditsBefore:]
			if len(newEvents) != 1 || newEvents[0].Action != test.wantAudit {
				t.Errorf("audit actions = %#v, want only %q", newEvents, test.wantAudit)
			}
			for _, event := range newEvents {
				if event.Action == "authz.human_principal_required" {
					t.Error("human-principal policy ran before authentication and RBAC")
				}
			}
			if _, err := seed.GetAPITokenByHash(context.Background(), targetHash); err != nil {
				t.Errorf("target credential changed during precedence denial: %v", err)
			}
			targetMe := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
			authorize(targetMe, targetRaw)
			targetMeRecorder := httptest.NewRecorder()
			srv.Handler().ServeHTTP(targetMeRecorder, targetMe)
			if targetMeRecorder.Code != http.StatusOK {
				t.Errorf("target credential /auth/me status = %d, want 200", targetMeRecorder.Code)
			}
		})
	}
}

func TestAuditIntegrityAndCompliance(t *testing.T) {
	srv, token := newAuthenticatedTestServer(t, false)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/audit/integrity/verify", nil)
	req.Header.Set("Idempotency-Key", "audit-integrity-test")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("audit integrity failed: %d %s", rec.Code, rec.Body.String())
	}
	var integrity struct {
		Data security.AuditIntegrityResult `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &integrity); err != nil {
		t.Fatalf("decode integrity: %v", err)
	}
	if integrity.Data.Status == security.AuditIntegrityBroken {
		t.Fatalf("expected audit chain to verify or be legacy, got %#v", integrity.Data)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/v1/security/compliance/summary", nil)
	authorize(req, token)
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("compliance summary failed: %d %s", rec.Code, rec.Body.String())
	}
	if bytes.Contains(rec.Body.Bytes(), []byte("correct horse battery staple")) {
		t.Fatal("compliance response leaked password fixture")
	}

	req = httptest.NewRequest(http.MethodPost, "/api/v1/security/compliance/report", nil)
	req.Header.Set("Idempotency-Key", "compliance-report-test")
	authorize(req, token)
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("compliance report failed: %d %s", rec.Code, rec.Body.String())
	}
	if bytes.Contains(rec.Body.Bytes(), []byte("correct horse battery staple")) {
		t.Fatal("compliance report leaked password fixture")
	}
}

func TestComplianceSummaryMFAEnabledReportsEnrollmentRequiredWithoutCredentials(t *testing.T) {
	st := store.NewSeedStore()
	token := addAuthenticatedUser(t, st, "mfa-compliance-auditor", []string{rbac.RolePlatformAdmin})
	srv := newTestServerWithSlice7Config(st, nil, ServerConfig{
		MFAEnabled:           true,
		MFARequiredForAdmins: true,
	})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/security/compliance/summary", nil)
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("compliance summary failed: %d %s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data struct {
			MFA       security.MFAPolicy `json:"mfa"`
			KnownGaps []string           `json:"knownGaps"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode compliance summary: %v", err)
	}
	if envelope.Data.MFA.Status != "enrollment_required" {
		t.Fatalf("enabled MFA compliance status = %q, want enrollment_required", envelope.Data.MFA.Status)
	}
	if envelope.Data.MFA.Warning == "" || !strings.Contains(strings.ToLower(envelope.Data.MFA.Warning), "no active") {
		t.Fatalf("enabled MFA compliance warning did not preserve enrollment gap: %#v", envelope.Data.MFA)
	}
	for _, gap := range envelope.Data.KnownGaps {
		if strings.Contains(strings.ToLower(gap), "readiness placeholder") {
			t.Fatalf("compliance summary retained stale placeholder gap: %#v", envelope.Data.KnownGaps)
		}
	}
}

func TestComplianceSummaryDoesNotReportLocalFallbackWhenEnterpriseProviderIsActive(t *testing.T) {
	st := store.NewSeedStore()
	token := addAuthenticatedUser(t, st, "identity-compliance-auditor", []string{rbac.RolePlatformAdmin})
	srv := newTestServerWithSlice7Config(st, nil, ServerConfig{
		IdentityProvider: "ldap",
		LDAPEnabled:      true,
	})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/security/compliance/summary", nil)
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("compliance summary failed: %d %s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data security.ComplianceSummary `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode compliance summary: %v", err)
	}
	if envelope.Data.Identity["localFallback"] != false {
		t.Fatalf("localFallback = %#v, want false for active LDAP provider", envelope.Data.Identity["localFallback"])
	}
}

func TestAuditComplianceEvidenceMutationsRejectMachinePrincipalBeforeSideEffects(t *testing.T) {
	tests := []struct {
		name        string
		method      string
		path        string
		body        string
		forbidden   []string
		assertState func(t *testing.T, srv *Server, anchorDir string, auditsBefore int)
	}{
		{
			name:      "audit integrity verify",
			method:    http.MethodPost,
			path:      "/api/v1/audit/integrity/verify",
			forbidden: []string{"audit.integrity.verify"},
		},
		{
			name:      "compliance report",
			method:    http.MethodPost,
			path:      "/api/v1/security/compliance/report",
			forbidden: []string{"security.compliance.report", "compliance_report"},
		},
		{
			name:      "audit export",
			method:    http.MethodPost,
			path:      "/api/v1/audit/export",
			forbidden: []string{"audit.export.created", "audit_export", "jsonl", "exportHash"},
		},
		{
			name:      "audit anchor",
			method:    http.MethodPost,
			path:      "/api/v1/audit/anchor",
			forbidden: []string{"audit.anchor.created", "audit_anchor", "ANCH-", "local-file"},
			assertState: func(t *testing.T, srv *Server, anchorDir string, auditsBefore int) {
				t.Helper()
				entries, err := os.ReadDir(anchorDir)
				if err != nil {
					t.Fatalf("ReadDir audit anchor directory after machine denial: %v", err)
				}
				if len(entries) != 0 {
					t.Fatalf("machine audit anchor denial wrote %d anchor file(s)", len(entries))
				}
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			st := store.NewSeedStore()
			_ = addAuthenticatedUser(t, st, "audit-compliance-machine-owner-"+strings.ReplaceAll(test.name, " ", "-"), []string{rbac.RolePlatformAdmin})
			owner, err := st.GetUserByUsername(context.Background(), "audit-compliance-machine-owner-"+strings.ReplaceAll(test.name, " ", "-"))
			if err != nil {
				t.Fatalf("GetUserByUsername: %v", err)
			}
			machineRaw, machineHash, machinePrefix, err := auth.NewAPIToken()
			if err != nil {
				t.Fatalf("NewAPIToken: %v", err)
			}
			machine, err := st.CreateAPIToken(context.Background(), store.APITokenCreate{
				TokenHash:   machineHash,
				TokenPrefix: machinePrefix,
				DisplayName: "machine audit compliance principal",
				OwnerUserID: owner.ID,
				Scopes:      []string{string(rbac.PermissionAuditRead), string(rbac.PermissionSecurityWrite)},
			}, audit.Event{EventType: "test", Action: "test.api_token", ObjectType: "api_token", Result: "success"})
			if err != nil {
				t.Fatalf("CreateAPIToken: %v", err)
			}
			anchorDir := t.TempDir()
			srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{AuditAnchorDir: anchorDir})
			auditsBefore := len(st.AuditEvents())
			req := httptest.NewRequest(test.method, test.path, strings.NewReader(test.body))
			req.Header.Set("Idempotency-Key", "audit-compliance-machine-denial-"+strings.ReplaceAll(test.name, " ", "-"))
			authorize(req, machineRaw)
			rec := httptest.NewRecorder()

			srv.Handler().ServeHTTP(rec, req)

			if rec.Code != http.StatusForbidden || responseErrorCode(t, rec) != "FORBIDDEN" {
				t.Fatalf("machine %s status/code=%d/%s body=%s, want generic forbidden", test.name, rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
			if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Pragma") != "no-cache" {
				t.Fatalf("denial cache headers = Cache-Control %q Pragma %q, want no-store and no-cache",
					rec.Header().Get("Cache-Control"), rec.Header().Get("Pragma"))
			}
			for _, forbidden := range append([]string{machineRaw, machineHash, "machine audit compliance"}, test.forbidden...) {
				if strings.Contains(rec.Body.String(), forbidden) {
					t.Fatalf("machine %s denial exposed forbidden marker %q: %s", test.name, forbidden, rec.Body.String())
				}
			}
			newEvents := st.AuditEvents()[auditsBefore:]
			if len(newEvents) != 1 || newEvents[0].Action != "authz.human_principal_required" ||
				newEvents[0].Result != "denied" || newEvents[0].ActorType != auth.ActorTypeAPIToken ||
				newEvents[0].ActorID != machine.ID {
				t.Fatalf("denial audit = %#v, want one machine-principal denial", newEvents)
			}
			auditJSON, err := json.Marshal(newEvents)
			if err != nil {
				t.Fatalf("marshal denial audit: %v", err)
			}
			for _, forbidden := range append([]string{machineRaw, machineHash}, test.forbidden...) {
				if strings.Contains(string(auditJSON), forbidden) {
					t.Fatalf("machine %s denial audit exposed forbidden marker %q: %s", test.name, forbidden, string(auditJSON))
				}
			}
			if test.assertState != nil {
				test.assertState(t, srv, anchorDir, auditsBefore)
			}
		})
	}
}

func TestAPITokenReportExpiring(t *testing.T) {
	srv, token := newAuthenticatedTestServer(t, false)
	expiresAt := time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339)
	body := `{"displayName":"short token","scopes":["zones:read"],"expiresAt":"` + expiresAt + `"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/api-tokens", bytes.NewBufferString(body))
	req.Header.Set("Idempotency-Key", "token-expiring-report")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("token create failed: %d %s", rec.Code, rec.Body.String())
	}
	req = httptest.NewRequest(http.MethodGet, "/api/v1/security/api-token-report", nil)
	authorize(req, token)
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("token report failed: %d %s", rec.Code, rec.Body.String())
	}
	if bytes.Contains(rec.Body.Bytes(), []byte("token_hash")) {
		t.Fatal("token report leaked token hash")
	}
}

func TestIdentityProvidersAndAuditAnchoring(t *testing.T) {
	st := store.NewSeedStore()
	token := addAuthenticatedUser(t, st, "identity-admin", []string{rbac.RolePlatformAdmin})
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{AuditAnchorDir: t.TempDir()})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/security/identity/providers", nil)
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("identity providers failed: %d %s", rec.Code, rec.Body.String())
	}
	if bytes.Contains(rec.Body.Bytes(), []byte("bindPassword")) {
		t.Fatal("identity provider response leaked bind password field")
	}

	create := httptest.NewRequest(http.MethodPost, "/api/v1/security/identity/providers", bytes.NewBufferString(`{"type":"ldap","name":"Corp LDAP","ldapUrl":"ldap://ldap.corp.internal","bindDn":"cn=hexdns,dc=corp,dc=internal","bindPassword":"do-not-store"}`))
	create.Header.Set("Idempotency-Key", "identity-create")
	authorize(create, token)
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, create)
	if rec.Code != http.StatusCreated {
		t.Fatalf("identity create failed: %d %s", rec.Code, rec.Body.String())
	}
	if bytes.Contains(rec.Body.Bytes(), []byte("do-not-store")) {
		t.Fatal("identity provider response leaked bind password")
	}

	validate := httptest.NewRequest(http.MethodPost, "/api/v1/security/identity/group-mapping/validate", bytes.NewBufferString(`{"mappings":[{"externalGroup":"dns-admins","role":"DNS Admin"}]}`))
	authorize(validate, token)
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, validate)
	if rec.Code != http.StatusOK || !bytes.Contains(rec.Body.Bytes(), []byte(`"valid":true`)) {
		t.Fatalf("group mapping validation failed: %d %s", rec.Code, rec.Body.String())
	}
	invalidMapping := httptest.NewRequest(http.MethodPost, "/api/v1/security/identity/group-mapping/validate", bytes.NewBufferString(`{"mappings":[{"externalGroup":"dns-admins","role":"Unknown Role"}]}`))
	authorize(invalidMapping, token)
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, invalidMapping)
	if rec.Code != http.StatusOK || !bytes.Contains(rec.Body.Bytes(), []byte(`"valid":false`)) || !bytes.Contains(rec.Body.Bytes(), []byte("role is unknown")) {
		t.Fatalf("unknown-role group mapping validation failed: %d %s", rec.Code, rec.Body.String())
	}

	exportReq := httptest.NewRequest(http.MethodPost, "/api/v1/audit/export", nil)
	exportReq.Header.Set("Idempotency-Key", "audit-export")
	authorize(exportReq, token)
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, exportReq)
	if rec.Code != http.StatusOK || !bytes.Contains(rec.Body.Bytes(), []byte(`"format":"jsonl"`)) {
		t.Fatalf("audit export failed: %d %s", rec.Code, rec.Body.String())
	}

	anchorReq := httptest.NewRequest(http.MethodPost, "/api/v1/audit/anchor", nil)
	anchorReq.Header.Set("Idempotency-Key", "audit-anchor")
	authorize(anchorReq, token)
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, anchorReq)
	if rec.Code != http.StatusCreated || !bytes.Contains(rec.Body.Bytes(), []byte(`"mode":"local-file"`)) {
		t.Fatalf("audit anchor failed: %d %s", rec.Code, rec.Body.String())
	}
}

func TestIdentityProviderTestDoesNotOverclaimExternalValidation(t *testing.T) {
	st := store.NewSeedStore()
	token := addAuthenticatedUser(t, st, "identity-shape-admin", []string{rbac.RolePlatformAdmin})
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{LDAPEnabled: true})

	create := httptest.NewRequest(http.MethodPost, "/api/v1/security/identity/providers", bytes.NewBufferString(`{"id":"ldap-shape","type":"ldap","name":"LDAP Shape","enabled":true,"ldapUrl":"ldap://ldap.corp.internal"}`))
	create.Header.Set("Idempotency-Key", "identity-shape-provider-create")
	authorize(create, token)
	createRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createRec, create)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("identity provider setup failed: %d body=%s", createRec.Code, createRec.Body.String())
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/security/identity/providers/ldap-shape/test", nil)
	req.Header.Set("Idempotency-Key", "identity-shape-provider-test")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("identity provider test failed: %d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data security.IdentityProviderTestResult `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode identity provider test result: %v", err)
	}
	if envelope.Data.Status != "shape_validated" {
		t.Fatalf("identity provider test status = %q, want shape_validated", envelope.Data.Status)
	}
	message := strings.ToLower(envelope.Data.Message)
	for _, fragment := range []string{"configuration shape", "external", "not executed"} {
		if !strings.Contains(message, fragment) {
			t.Fatalf("identity provider test message missing %q: %q", fragment, envelope.Data.Message)
		}
	}
}

func TestIdentityProviderCreateReportsFoundationConfigured(t *testing.T) {
	st := store.NewSeedStore()
	token := addAuthenticatedUser(t, st, "identity-foundation-admin", []string{rbac.RolePlatformAdmin})
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{LDAPEnabled: true})

	create := httptest.NewRequest(http.MethodPost, "/api/v1/security/identity/providers", bytes.NewBufferString(`{"id":"ldap-foundation","type":"ldap","name":"LDAP Foundation","enabled":true,"ldapUrl":"ldap://ldap.corp.internal"}`))
	create.Header.Set("Idempotency-Key", "identity-foundation-provider-create")
	authorize(create, token)
	rec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(rec, create)

	if rec.Code != http.StatusCreated {
		t.Fatalf("identity provider create failed: %d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data security.IdentityProvider `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode identity provider create response: %v", err)
	}
	if !envelope.Data.Enabled {
		t.Fatalf("enabled provider should preserve enabled flag when LDAP feature is enabled, got %#v", envelope.Data)
	}
	if envelope.Data.Status != "foundation_configured" {
		t.Fatalf("identity provider create status = %q, want foundation_configured", envelope.Data.Status)
	}
	warning := strings.ToLower(envelope.Data.Warning)
	for _, fragment := range []string{"foundation", "runtime", "disabled"} {
		if !strings.Contains(warning, fragment) {
			t.Fatalf("identity provider create warning missing %q: %q", fragment, envelope.Data.Warning)
		}
	}
}

func TestIdentityProviderCreateRejectsUnsafeEnabledEndpointBeforeAppend(t *testing.T) {
	cases := []struct {
		name     string
		config   ServerConfig
		body     string
		wantCode string
	}{
		{
			name:     "ldap credentials and fragment",
			config:   ServerConfig{LDAPEnabled: true},
			body:     `{"id":"ldap-unsafe","type":"ldap","name":"LDAP Unsafe","enabled":true,"ldapUrl":"ldap://bind:secret@ldap.corp.internal#fragment"}`,
			wantCode: "IDENTITY_PROVIDER_ENDPOINT_INVALID",
		},
		{
			name:     "oidc non-https issuer",
			config:   ServerConfig{OIDCEnabled: true},
			body:     `{"id":"oidc-unsafe","type":"oidc","name":"OIDC Unsafe","enabled":true,"issuerUrl":"http://keycloak.test/realms/hexdns"}`,
			wantCode: "IDENTITY_PROVIDER_ENDPOINT_INVALID",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := store.NewSeedStore()
			token := addAuthenticatedUser(t, st, "identity-endpoint-admin", []string{rbac.RolePlatformAdmin})
			srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), tc.config)
			providersBefore := len(srv.identityProviders)
			auditsBefore := len(st.AuditEvents())

			create := httptest.NewRequest(http.MethodPost, "/api/v1/security/identity/providers", bytes.NewBufferString(tc.body))
			create.Header.Set("Idempotency-Key", "identity-unsafe-endpoint-create")
			authorize(create, token)
			rec := httptest.NewRecorder()

			srv.Handler().ServeHTTP(rec, create)

			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != tc.wantCode {
				t.Fatalf("identity provider create status/code=%d/%s body=%s, want unsafe endpoint rejection",
					rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
			if len(srv.identityProviders) != providersBefore {
				t.Fatalf("unsafe endpoint changed provider count from %d to %d: %#v", providersBefore, len(srv.identityProviders), srv.identityProviders)
			}
			if len(st.AuditEvents()) != auditsBefore {
				t.Fatalf("unsafe endpoint appended audit events: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents())
			}
			for _, forbidden := range []string{"bind:secret", "keycloak.test"} {
				if strings.Contains(rec.Body.String(), forbidden) {
					t.Fatalf("unsafe endpoint rejection exposed forbidden marker %q: %s", forbidden, rec.Body.String())
				}
			}
		})
	}
}

func TestIdentityProviderTestRejectsUnsafeRetainedEndpointShape(t *testing.T) {
	st := store.NewSeedStore()
	token := addAuthenticatedUser(t, st, "identity-retained-endpoint-admin", []string{rbac.RolePlatformAdmin})
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{LDAPEnabled: true})
	srv.identityProviders = append(srv.identityProviders, security.IdentityProvider{
		ID:      "ldap-retained-unsafe",
		Type:    "ldap",
		Name:    "Retained LDAP Unsafe",
		Enabled: true,
		LDAPURL: "ldap://bind:secret@ldap.corp.internal#fragment",
		Status:  security.IdentityProviderStatusFoundationConfigured,
	})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/security/identity/providers/ldap-retained-unsafe/test", nil)
	req.Header.Set("Idempotency-Key", "identity-retained-endpoint-test")
	authorize(req, token)
	rec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("identity provider test failed: %d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data security.IdentityProviderTestResult `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode identity provider test result: %v", err)
	}
	if envelope.Data.Status != "failed" {
		t.Fatalf("identity provider test status = %q, want failed for unsafe retained endpoint", envelope.Data.Status)
	}
	if strings.Contains(rec.Body.String(), "bind:secret") || strings.Contains(envelope.Data.Message, "bind:secret") {
		t.Fatalf("identity provider test exposed retained endpoint credentials: %s", rec.Body.String())
	}
}

func TestIdentityProviderTestRejectsRequestBodyBeforeAudit(t *testing.T) {
	st := store.NewSeedStore()
	token := addAuthenticatedUser(t, st, "identity-test-body-admin", []string{rbac.RolePlatformAdmin})
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{LDAPEnabled: true})
	create := httptest.NewRequest(http.MethodPost, "/api/v1/security/identity/providers", bytes.NewBufferString(`{"id":"ldap-body-test","type":"ldap","name":"LDAP Body Test","enabled":true,"ldapUrl":"ldaps://ldap.corp.internal"}`))
	create.Header.Set("Idempotency-Key", "identity-test-body-provider-create")
	authorize(create, token)
	createRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createRec, create)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("identity provider setup failed: %d body=%s", createRec.Code, createRec.Body.String())
	}
	auditsBefore := len(st.AuditEvents())

	req := httptest.NewRequest(http.MethodPost, "/api/v1/security/identity/providers/ldap-body-test/test", bytes.NewBufferString(`{"probe":"ignored-body"}`))
	req.Header.Set("Idempotency-Key", "identity-test-body-rejected")
	authorize(req, token)
	rec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "REQUEST_BODY_NOT_ALLOWED" {
		t.Fatalf("identity provider test with body status/code=%d/%s body=%s, want request-body rejection",
			rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "ignored-body") {
		t.Fatalf("identity provider test body rejection reflected body material: %s", rec.Body.String())
	}
	if len(st.AuditEvents()) != auditsBefore {
		t.Fatalf("identity provider body rejection appended audit events: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents())
	}
}

func TestIdentityProviderCreateRejectsUnknownGroupMappingRoleBeforeAppend(t *testing.T) {
	st := store.NewSeedStore()
	token := addAuthenticatedUser(t, st, "identity-mapping-role-admin", []string{rbac.RolePlatformAdmin})
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{OIDCEnabled: true})
	providersBefore := len(srv.identityProviders)
	auditsBefore := len(st.AuditEvents())

	create := httptest.NewRequest(http.MethodPost, "/api/v1/security/identity/providers", bytes.NewBufferString(`{"id":"oidc-invalid-mapping","type":"oidc","name":"OIDC Invalid Mapping","enabled":true,"issuerUrl":"https://keycloak.test/realms/hexdns","groupMappings":[{"externalGroup":"dns-admins","role":"Unknown Role"}]}`))
	create.Header.Set("Idempotency-Key", "identity-invalid-mapping-provider-create")
	authorize(create, token)
	rec := httptest.NewRecorder()

	srv.Handler().ServeHTTP(rec, create)

	if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "IDENTITY_GROUP_MAPPING_INVALID" {
		t.Fatalf("identity provider create status/code=%d/%s body=%s, want invalid mapping rejection", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	if len(srv.identityProviders) != providersBefore {
		t.Fatalf("invalid group mapping changed provider count from %d to %d", providersBefore, len(srv.identityProviders))
	}
	if len(st.AuditEvents()) != auditsBefore {
		t.Fatalf("invalid group mapping appended audit events: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents())
	}
}

func TestIdentityProviderPostEndpointsRejectUnsupportedQueryBeforeMutation(t *testing.T) {
	t.Run("create provider", func(t *testing.T) {
		st := store.NewSeedStore()
		token := addAuthenticatedUser(t, st, "identity-query-admin", []string{rbac.RolePlatformAdmin})
		srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{})
		providersBefore := len(srv.identityProviders)
		auditsBefore := len(st.AuditEvents())
		req := httptest.NewRequest(http.MethodPost, "/api/v1/security/identity/providers?type=query-identity-secret", bytes.NewBufferString(`{"type":"ldap","name":"Query LDAP","bindPassword":"do-not-store"}`))
		req.Header.Set("Idempotency-Key", "identity-query-provider-create")
		authorize(req, token)
		rec := httptest.NewRecorder()

		srv.Handler().ServeHTTP(rec, req)

		assertIdentityQueryRejected(t, rec, "query-identity-secret", "Query LDAP", "do-not-store")
		if len(srv.identityProviders) != providersBefore {
			t.Fatalf("query-bearing identity provider create changed provider count from %d to %d: %#v", providersBefore, len(srv.identityProviders), srv.identityProviders)
		}
		if len(st.AuditEvents()) != auditsBefore {
			t.Fatalf("query-bearing identity provider create appended audit events: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents())
		}

		reqWithoutIDKey := httptest.NewRequest(http.MethodPost, "/api/v1/security/identity/providers?type=query-identity-secret", bytes.NewBufferString(`{"type":"ldap","name":"Query LDAP","bindPassword":"do-not-store"}`))
		authorize(reqWithoutIDKey, token)
		recWithoutIDKey := httptest.NewRecorder()

		srv.Handler().ServeHTTP(recWithoutIDKey, reqWithoutIDKey)

		assertIdentityQueryRejected(t, recWithoutIDKey, "query-identity-secret", "Query LDAP", "do-not-store")
		if len(srv.identityProviders) != providersBefore {
			t.Fatalf("query-bearing identity provider create without idempotency changed provider count from %d to %d: %#v", providersBefore, len(srv.identityProviders), srv.identityProviders)
		}
		if len(st.AuditEvents()) != auditsBefore {
			t.Fatalf("query-bearing identity provider create without idempotency appended audit events: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents())
		}
	})

	t.Run("test provider", func(t *testing.T) {
		st := store.NewSeedStore()
		token := addAuthenticatedUser(t, st, "identity-test-query-admin", []string{rbac.RolePlatformAdmin})
		srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{})
		create := httptest.NewRequest(http.MethodPost, "/api/v1/security/identity/providers", bytes.NewBufferString(`{"id":"query-provider","type":"ldap","name":"Query Provider","enabled":false}`))
		create.Header.Set("Idempotency-Key", "identity-query-provider-setup")
		authorize(create, token)
		createRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(createRec, create)
		if createRec.Code != http.StatusCreated {
			t.Fatalf("identity provider setup failed: %d body=%s", createRec.Code, createRec.Body.String())
		}
		auditsBefore := len(st.AuditEvents())
		req := httptest.NewRequest(http.MethodPost, "/api/v1/security/identity/providers/query-provider/test?probe=query-identity-secret", nil)
		req.Header.Set("Idempotency-Key", "identity-query-provider-test")
		authorize(req, token)
		rec := httptest.NewRecorder()

		srv.Handler().ServeHTTP(rec, req)

		assertIdentityQueryRejected(t, rec, "query-identity-secret", "query-provider")
		if len(st.AuditEvents()) != auditsBefore {
			t.Fatalf("query-bearing identity provider test appended audit events: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents())
		}

		reqWithoutIDKey := httptest.NewRequest(http.MethodPost, "/api/v1/security/identity/providers/query-provider/test?probe=query-identity-secret", nil)
		authorize(reqWithoutIDKey, token)
		recWithoutIDKey := httptest.NewRecorder()

		srv.Handler().ServeHTTP(recWithoutIDKey, reqWithoutIDKey)

		assertIdentityQueryRejected(t, recWithoutIDKey, "query-identity-secret", "query-provider")
		if len(st.AuditEvents()) != auditsBefore {
			t.Fatalf("query-bearing identity provider test without idempotency appended audit events: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents())
		}
	})

	t.Run("group mapping validate", func(t *testing.T) {
		st := store.NewSeedStore()
		token := addAuthenticatedUser(t, st, "identity-mapping-query-admin", []string{rbac.RolePlatformAdmin})
		srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{})
		auditsBefore := len(st.AuditEvents())
		req := httptest.NewRequest(http.MethodPost, "/api/v1/security/identity/group-mapping/validate?externalGroup=query-identity-secret", bytes.NewBufferString(`{"mappings":[{"externalGroup":"query-identity-secret","role":"DNS Admin"}]}`))
		authorize(req, token)
		rec := httptest.NewRecorder()

		srv.Handler().ServeHTTP(rec, req)

		assertIdentityQueryRejected(t, rec, "query-identity-secret", "DNS Admin")
		if len(st.AuditEvents()) != auditsBefore {
			t.Fatalf("query-bearing group mapping validation appended audit events: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents())
		}
	})
}

func TestIdentityProviderMutationsRejectMachinePrincipalBeforeMutation(t *testing.T) {
	t.Run("create provider", func(t *testing.T) {
		st := store.NewSeedStore()
		_ = addAuthenticatedUser(t, st, "identity-machine-owner", []string{rbac.RolePlatformAdmin})
		owner, err := st.GetUserByUsername(context.Background(), "identity-machine-owner")
		if err != nil {
			t.Fatalf("GetUserByUsername: %v", err)
		}
		machineRaw, machineHash, machinePrefix, err := auth.NewAPIToken()
		if err != nil {
			t.Fatalf("NewAPIToken: %v", err)
		}
		machine, err := st.CreateAPIToken(context.Background(), store.APITokenCreate{
			TokenHash: machineHash, TokenPrefix: machinePrefix, DisplayName: "machine identity administrator",
			OwnerUserID: owner.ID,
			Scopes:      []string{string(rbac.PermissionSecurityRead), string(rbac.PermissionSecurityWrite)},
		}, audit.Event{EventType: "test", Action: "test.api_token", ObjectType: "api_token", Result: "success"})
		if err != nil {
			t.Fatalf("CreateAPIToken: %v", err)
		}
		srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{})
		providersBefore := len(srv.identityProviders)
		auditsBefore := len(st.AuditEvents())
		req := httptest.NewRequest(http.MethodPost, "/api/v1/security/identity/providers", bytes.NewBufferString(`{"type":"ldap","name":"Machine LDAP","bindPassword":"do-not-store"}`))
		req.Header.Set("Idempotency-Key", "machine-identity-provider-create")
		authorize(req, machineRaw)
		rec := httptest.NewRecorder()

		srv.Handler().ServeHTTP(rec, req)

		assertMachineIdentityProviderDenied(t, rec, st.AuditEvents()[auditsBefore:], machine, [][]byte{
			[]byte(machineRaw),
			[]byte(machineHash),
			[]byte("Machine LDAP"),
			[]byte("do-not-store"),
		})
		if len(srv.identityProviders) != providersBefore {
			t.Fatalf("machine identity provider create changed provider count from %d to %d: %#v", providersBefore, len(srv.identityProviders), srv.identityProviders)
		}
	})

	t.Run("test provider", func(t *testing.T) {
		st := store.NewSeedStore()
		humanToken := addAuthenticatedUser(t, st, "identity-human-owner", []string{rbac.RolePlatformAdmin})
		owner, err := st.GetUserByUsername(context.Background(), "identity-human-owner")
		if err != nil {
			t.Fatalf("GetUserByUsername: %v", err)
		}
		machineRaw, machineHash, machinePrefix, err := auth.NewAPIToken()
		if err != nil {
			t.Fatalf("NewAPIToken: %v", err)
		}
		machine, err := st.CreateAPIToken(context.Background(), store.APITokenCreate{
			TokenHash: machineHash, TokenPrefix: machinePrefix, DisplayName: "machine identity tester",
			OwnerUserID: owner.ID,
			Scopes:      []string{string(rbac.PermissionSecurityRead), string(rbac.PermissionSecurityWrite)},
		}, audit.Event{EventType: "test", Action: "test.api_token", ObjectType: "api_token", Result: "success"})
		if err != nil {
			t.Fatalf("CreateAPIToken: %v", err)
		}
		srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{})
		create := httptest.NewRequest(http.MethodPost, "/api/v1/security/identity/providers", bytes.NewBufferString(`{"id":"machine-test-provider","type":"ldap","name":"Machine Test Provider","enabled":false}`))
		create.Header.Set("Idempotency-Key", "machine-identity-provider-setup")
		authorize(create, humanToken)
		createRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(createRec, create)
		if createRec.Code != http.StatusCreated {
			t.Fatalf("identity provider setup failed: %d body=%s", createRec.Code, createRec.Body.String())
		}
		providersBefore := append([]security.IdentityProvider(nil), srv.identityProviders...)
		auditsBefore := len(st.AuditEvents())
		req := httptest.NewRequest(http.MethodPost, "/api/v1/security/identity/providers/machine-test-provider/test", bytes.NewBufferString(`{"probe":"machine-requested-test"}`))
		req.Header.Set("Idempotency-Key", "machine-identity-provider-test")
		authorize(req, machineRaw)
		rec := httptest.NewRecorder()

		srv.Handler().ServeHTTP(rec, req)

		assertMachineIdentityProviderDenied(t, rec, st.AuditEvents()[auditsBefore:], machine, [][]byte{
			[]byte(machineRaw),
			[]byte(machineHash),
			[]byte("machine-requested-test"),
		})
		if !reflect.DeepEqual(srv.identityProviders, providersBefore) {
			t.Fatalf("machine identity provider test changed providers before=%#v after=%#v", providersBefore, srv.identityProviders)
		}
	})
}

func assertMachineIdentityProviderDenied(t *testing.T, rec *httptest.ResponseRecorder, events []audit.Event, machine store.APIToken, forbidden [][]byte) {
	t.Helper()
	if rec.Code != http.StatusForbidden {
		t.Fatalf("machine identity provider status=%d body=%s, want 403", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Pragma") != "no-cache" {
		t.Fatalf("denial cache headers = Cache-Control %q Pragma %q, want no-store and no-cache",
			rec.Header().Get("Cache-Control"), rec.Header().Get("Pragma"))
	}
	var envelope responseEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode denial envelope: %v", err)
	}
	if len(envelope.Errors) != 1 || envelope.Errors[0].Code != "FORBIDDEN" {
		t.Fatalf("denial errors = %#v, want generic FORBIDDEN", envelope.Errors)
	}
	for _, marker := range forbidden {
		if bytes.Contains(rec.Body.Bytes(), marker) {
			t.Fatalf("denial response exposed forbidden marker %q: %s", string(marker), rec.Body.String())
		}
	}
	if len(events) != 1 || events[0].Action != "authz.human_principal_required" ||
		events[0].Result != "denied" || events[0].ActorType != auth.ActorTypeAPIToken ||
		events[0].ActorID != machine.ID {
		t.Fatalf("denial audit = %#v, want one redacted machine-principal denial", events)
	}
	auditJSON, err := json.Marshal(events)
	if err != nil {
		t.Fatalf("marshal denial audits: %v", err)
	}
	for _, marker := range forbidden {
		if bytes.Contains(auditJSON, marker) {
			t.Fatalf("denial audit exposed forbidden marker %q: %s", string(marker), string(auditJSON))
		}
	}
}

func assertIdentityQueryRejected(t *testing.T, rec *httptest.ResponseRecorder, forbidden ...string) {
	t.Helper()
	if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_QUERY_PARAMETER" {
		t.Fatalf("query-bearing identity POST status/code=%d/%s body=%s, want query rejection", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "IDEMPOTENCY_KEY_REQUIRED") {
		t.Fatalf("query-bearing identity POST returned idempotency error before query rejection: %s", rec.Body.String())
	}
	for _, marker := range forbidden {
		if marker != "" && strings.Contains(rec.Body.String(), marker) {
			t.Fatalf("query-bearing identity POST reflected forbidden marker %q: %s", marker, rec.Body.String())
		}
	}
}

func TestEncryptedBackupArchive(t *testing.T) {
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "backup.key")
	manager, err := secrets.New(secrets.Config{Mode: secrets.ModeDevAuto, KeyFile: keyFile, KeyID: "backup", DevAutoCreate: true})
	if err != nil {
		t.Fatalf("new backup encryption manager: %v", err)
	}
	st := store.NewSeedStore()
	token := addAuthenticatedUser(t, st, "backup-encryption-admin", []string{rbac.RolePlatformAdmin})
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{
		BackupDir:               dir,
		SupportBundleDir:        t.TempDir(),
		BackupRetentionDays:     30,
		BackupEncryptionMode:    secrets.ModeDevAuto,
		BackupEncryptionKeyFile: keyFile,
		BackupEncryptionManager: manager,
		BackupRequireEncryption: true,
	})

	create := httptest.NewRequest(http.MethodPost, "/api/v1/backups", bytes.NewBufferString(`{"kind":"full"}`))
	create.Header.Set("Idempotency-Key", "encrypted-backup-create")
	authorize(create, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, create)
	if rec.Code != http.StatusCreated {
		t.Fatalf("encrypted backup create failed: %d %s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data models.BackupJob `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode backup: %v", err)
	}
	if envelope.Data.EncryptionStatus != "encrypted" || envelope.Data.StoragePath == "" {
		t.Fatalf("expected encrypted backup metadata, got %#v", envelope.Data)
	}
	if filepath.Ext(envelope.Data.StoragePath) != ".enc" {
		t.Fatalf("expected encrypted archive path, got %s", envelope.Data.StoragePath)
	}
	data, err := os.ReadFile(envelope.Data.StoragePath)
	if err != nil {
		t.Fatalf("read encrypted backup: %v", err)
	}
	if bytes.Contains(data, []byte("manager/zones.json")) || bytes.Contains(data, []byte("corp.internal")) {
		t.Fatal("encrypted backup archive appears to contain plaintext backup content")
	}
}
