package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/auth"
	"hexdns.local/manager-api/internal/identity"
	"hexdns.local/manager-api/internal/rbac"
	"hexdns.local/manager-api/internal/store"
)

type sessionAuthenticationTimeStore struct {
	store.Store
	createdAt string
}

func (s sessionAuthenticationTimeStore) GetSessionByTokenHash(ctx context.Context, tokenHash string) (store.AuthSession, error) {
	session, err := s.Store.GetSessionByTokenHash(ctx, tokenHash)
	if err == nil {
		session.CreatedAt = s.createdAt
	}
	return session, err
}

func TestManagerRejectsStaleDirectLocalHumanActionBeforeHandler(t *testing.T) {
	seed := store.NewSeedStore()
	token := addAuthenticatedUser(t, seed, "stale-direct-admin", []string{rbac.RolePlatformAdmin})
	srv := newTestServerWithStore(sessionAuthenticationTimeStore{
		Store:     seed,
		createdAt: time.Now().UTC().Add(-6 * time.Minute).Format(time.RFC3339Nano),
	}, false)

	handlerCalls := 0
	handler := srv.requirePermission(rbac.PermissionZonesWrite, func(w http.ResponseWriter, _ *http.Request) {
		handlerCalls++
		w.WriteHeader(http.StatusNoContent)
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/protected-action", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("X-HexDNS-Authenticated-At", time.Now().UTC().Format(time.RFC3339Nano))
	rec := httptest.NewRecorder()

	handler(rec, req)

	if rec.Code != http.StatusPreconditionRequired {
		t.Fatalf("status = %d body=%s, want 428", rec.Code, rec.Body.String())
	}
	if handlerCalls != 0 {
		t.Fatalf("protected handler calls = %d, want zero", handlerCalls)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", rec.Header().Get("Cache-Control"))
	}
	var envelope responseEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode error response: %v", err)
	}
	if len(envelope.Errors) != 1 || envelope.Errors[0].Code != "ACTION_REAUTHENTICATION_REQUIRED" {
		t.Fatalf("errors = %#v, want ACTION_REAUTHENTICATION_REQUIRED", envelope.Errors)
	}

	events := seed.AuditEvents()
	if !hasAuditEvent(events, "authn.action_reauthentication_required", "denied") {
		t.Fatalf("missing redacted action-reauthentication denial audit: %#v", events)
	}
	for _, event := range events {
		if event.Action == "authn.action_reauthentication_required" && event.ActorType != auth.ActorTypeUser {
			t.Fatalf("denial actor type = %q, want user", event.ActorType)
		}
	}
}

func TestManagerDirectLocalHumanActionFreshnessMatrix(t *testing.T) {
	tests := []struct {
		name      string
		createdAt string
		method    string
		want      int
	}{
		{name: "fresh mutation", createdAt: time.Now().UTC().Add(-4 * time.Minute).Format(time.RFC3339Nano), method: http.MethodPost, want: http.StatusNoContent},
		{name: "future mutation", createdAt: time.Now().UTC().Add(time.Second).Format(time.RFC3339Nano), method: http.MethodPatch, want: http.StatusPreconditionRequired},
		{name: "missing timestamp mutation", createdAt: "", method: http.MethodDelete, want: http.StatusPreconditionRequired},
		{name: "malformed timestamp mutation", createdAt: "not-a-time", method: http.MethodPost, want: http.StatusPreconditionRequired},
		{name: "stale safe read", createdAt: time.Now().UTC().Add(-time.Hour).Format(time.RFC3339Nano), method: http.MethodGet, want: http.StatusNoContent},
		{name: "stale safe head", createdAt: time.Now().UTC().Add(-time.Hour).Format(time.RFC3339Nano), method: http.MethodHead, want: http.StatusNoContent},
		{name: "stale safe options", createdAt: time.Now().UTC().Add(-time.Hour).Format(time.RFC3339Nano), method: http.MethodOptions, want: http.StatusNoContent},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			seed := store.NewSeedStore()
			token := addAuthenticatedUser(t, seed, "local-matrix-admin", []string{rbac.RolePlatformAdmin})
			srv := newTestServerWithStore(sessionAuthenticationTimeStore{Store: seed, createdAt: tt.createdAt}, false)
			calls := 0
			handler := srv.requirePermission(rbac.PermissionZonesWrite, func(w http.ResponseWriter, _ *http.Request) {
				calls++
				w.WriteHeader(http.StatusNoContent)
			})
			req := httptest.NewRequest(tt.method, "/api/v1/protected-action", nil)
			req.Header.Set("Authorization", "Bearer "+token)
			rec := httptest.NewRecorder()
			handler(rec, req)
			if rec.Code != tt.want {
				t.Fatalf("status = %d body=%s, want %d", rec.Code, rec.Body.String(), tt.want)
			}
			wantCalls := 1
			if tt.want == http.StatusPreconditionRequired {
				wantCalls = 0
			}
			if calls != wantCalls {
				t.Fatalf("handler calls = %d, want %d", calls, wantCalls)
			}
		})
	}
}

func TestManagerActionAuthenticationPreservesAuthnAndRBACPrecedence(t *testing.T) {
	t.Run("invalid bearer remains unauthorized", func(t *testing.T) {
		seed := store.NewSeedStore()
		srv := newTestServerWithStore(seed, false)
		handler := srv.requirePermission(rbac.PermissionZonesWrite, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/protected-action", nil)
		req.Header.Set("Authorization", "Bearer invalid-direct-action-token")
		rec := httptest.NewRecorder()
		handler(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d body=%s, want 401", rec.Code, rec.Body.String())
		}
	})

	t.Run("permission denial precedes freshness", func(t *testing.T) {
		seed := store.NewSeedStore()
		token := addAuthenticatedUser(t, seed, "stale-direct-auditor", []string{rbac.RoleAuditor})
		srv := newTestServerWithStore(sessionAuthenticationTimeStore{
			Store: seed, createdAt: time.Now().UTC().Add(-time.Hour).Format(time.RFC3339Nano),
		}, false)
		handler := srv.requirePermission(rbac.PermissionZonesWrite, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/protected-action", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		handler(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("status = %d body=%s, want 403", rec.Code, rec.Body.String())
		}
	})
}

func TestManagerRejectsMalformedDirectBearerBeforeAuthentication(t *testing.T) {
	for _, test := range []struct {
		name   string
		format string
	}{
		{name: "padded", format: "%s "},
		{name: "control", format: "%s\t"},
		{name: "replacement", format: "%s\ufffd"},
	} {
		t.Run("session/"+test.name, func(t *testing.T) {
			seed := store.NewSeedStore()
			token := addAuthenticatedUser(t, seed, "malformed-bearer-session-"+test.name, []string{rbac.RolePlatformAdmin})
			srv := newTestServerWithStore(seed, false)
			calls := 0
			handler := srv.requirePermission(rbac.PermissionZonesWrite, func(w http.ResponseWriter, _ *http.Request) {
				calls++
				w.WriteHeader(http.StatusNoContent)
			})
			req := httptest.NewRequest(http.MethodPost, "/api/v1/protected-action", nil)
			req.Header.Set("Authorization", "Bearer "+fmt.Sprintf(test.format, token))
			rec := httptest.NewRecorder()
			handler(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("session malformed bearer status=%d body=%s, want 401", rec.Code, rec.Body.String())
			}
			if calls != 0 {
				t.Fatalf("protected handler calls = %d, want zero", calls)
			}
		})

		t.Run("api-token/"+test.name, func(t *testing.T) {
			seed := store.NewSeedStore()
			_ = addAuthenticatedUser(t, seed, "malformed-bearer-token-"+test.name, []string{rbac.RolePlatformAdmin})
			owner, err := seed.GetUserByUsername(context.Background(), "malformed-bearer-token-"+test.name)
			if err != nil {
				t.Fatalf("GetUserByUsername: %v", err)
			}
			rawToken, tokenHash, tokenPrefix, err := auth.NewAPIToken()
			if err != nil {
				t.Fatalf("NewAPIToken: %v", err)
			}
			if _, err := seed.CreateAPIToken(context.Background(), store.APITokenCreate{
				TokenHash: tokenHash, TokenPrefix: tokenPrefix, DisplayName: "malformed direct bearer", OwnerUserID: owner.ID,
				Scopes: []string{string(rbac.PermissionZonesWrite)},
			}, audit.Event{EventType: "test", Action: "test.api_token", ObjectType: "api_token", Result: "success"}); err != nil {
				t.Fatalf("CreateAPIToken: %v", err)
			}
			srv := newTestServerWithStore(seed, false)
			calls := 0
			handler := srv.requirePermission(rbac.PermissionZonesWrite, func(w http.ResponseWriter, _ *http.Request) {
				calls++
				w.WriteHeader(http.StatusNoContent)
			})
			req := httptest.NewRequest(http.MethodPost, "/api/v1/protected-action", nil)
			req.Header.Set("Authorization", "Bearer "+fmt.Sprintf(test.format, rawToken))
			rec := httptest.NewRecorder()
			handler(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("API token malformed bearer status=%d body=%s, want 401", rec.Code, rec.Body.String())
			}
			if calls != 0 {
				t.Fatalf("protected handler calls = %d, want zero", calls)
			}
		})
	}
}

func TestManagerRejectsDuplicateDirectAuthorizationBeforeAuthentication(t *testing.T) {
	t.Run("session", func(t *testing.T) {
		seed := store.NewSeedStore()
		token := addAuthenticatedUser(t, seed, "duplicate-direct-auth-session", []string{rbac.RolePlatformAdmin})
		srv := newTestServerWithStore(seed, false)
		calls := 0
		handler := srv.requirePermission(rbac.PermissionZonesWrite, func(w http.ResponseWriter, _ *http.Request) {
			calls++
			w.WriteHeader(http.StatusNoContent)
		})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/protected-action", nil)
		req.Header["Authorization"] = []string{"Bearer " + token, "Bearer invalid-direct-token"}
		rec := httptest.NewRecorder()
		handler(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("duplicate session Authorization status=%d body=%s, want 401", rec.Code, rec.Body.String())
		}
		if responseErrorCode(t, rec) != "UNAUTHENTICATED" {
			t.Fatalf("duplicate session Authorization code=%s body=%s, want UNAUTHENTICATED", responseErrorCode(t, rec), rec.Body.String())
		}
		if calls != 0 {
			t.Fatalf("protected handler calls = %d, want zero", calls)
		}
	})

	t.Run("api-token", func(t *testing.T) {
		seed := store.NewSeedStore()
		_ = addAuthenticatedUser(t, seed, "duplicate-direct-auth-token", []string{rbac.RolePlatformAdmin})
		owner, err := seed.GetUserByUsername(context.Background(), "duplicate-direct-auth-token")
		if err != nil {
			t.Fatalf("GetUserByUsername: %v", err)
		}
		rawToken, tokenHash, tokenPrefix, err := auth.NewAPIToken()
		if err != nil {
			t.Fatalf("NewAPIToken: %v", err)
		}
		if _, err := seed.CreateAPIToken(context.Background(), store.APITokenCreate{
			TokenHash: tokenHash, TokenPrefix: tokenPrefix, DisplayName: "duplicate direct auth", OwnerUserID: owner.ID,
			Scopes: []string{string(rbac.PermissionZonesWrite)},
		}, audit.Event{EventType: "test", Action: "test.api_token", ObjectType: "api_token", Result: "success"}); err != nil {
			t.Fatalf("CreateAPIToken: %v", err)
		}
		srv := newTestServerWithStore(seed, false)
		calls := 0
		handler := srv.requirePermission(rbac.PermissionZonesWrite, func(w http.ResponseWriter, _ *http.Request) {
			calls++
			w.WriteHeader(http.StatusNoContent)
		})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/protected-action", nil)
		req.Header["Authorization"] = []string{"Bearer " + rawToken, "Bearer invalid-direct-token"}
		rec := httptest.NewRecorder()
		handler(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("duplicate API token Authorization status=%d body=%s, want 401", rec.Code, rec.Body.String())
		}
		if responseErrorCode(t, rec) != "UNAUTHENTICATED" {
			t.Fatalf("duplicate API token Authorization code=%s body=%s, want UNAUTHENTICATED", responseErrorCode(t, rec), rec.Body.String())
		}
		if calls != 0 {
			t.Fatalf("protected handler calls = %d, want zero", calls)
		}
	})
}

func TestManagerStaleDirectLocalHumanCannotChangePasswordButCanLogout(t *testing.T) {
	seed := store.NewSeedStore()
	token := addAuthenticatedUser(t, seed, "stale-password-admin", []string{rbac.RolePlatformAdmin})
	srv := newTestServerWithStore(sessionAuthenticationTimeStore{
		Store: seed, createdAt: time.Now().UTC().Add(-time.Hour).Format(time.RFC3339Nano),
	}, false)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/change-password", bytes.NewBufferString(
		`{"currentPassword":"correct horse battery staple","newPassword":"Changed-Password-9!"}`,
	))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Idempotency-Key", "stale-password-change-0001")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusPreconditionRequired {
		t.Fatalf("change-password status = %d body=%s, want 428", rec.Code, rec.Body.String())
	}
	user, err := seed.GetUserByUsername(context.Background(), "stale-password-admin")
	if err != nil {
		t.Fatalf("GetUserByUsername: %v", err)
	}
	if err := auth.VerifyPassword("correct horse battery staple", user.PasswordHash, user.PasswordAlgorithm); err != nil {
		t.Fatalf("original password changed after denied action: %v", err)
	}
	if err := auth.VerifyPassword("Changed-Password-9!", user.PasswordHash, user.PasswordAlgorithm); err == nil {
		t.Fatal("denied replacement password unexpectedly verifies")
	}

	req = httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("stale logout status = %d body=%s, want 200", rec.Code, rec.Body.String())
	}
}

func TestManagerScopedAPITokenActionIsNotClassifiedAsHumanReauthentication(t *testing.T) {
	seed := store.NewSeedStore()
	_ = addAuthenticatedUser(t, seed, "machine-token-owner", []string{rbac.RolePlatformAdmin})
	owner, err := seed.GetUserByUsername(context.Background(), "machine-token-owner")
	if err != nil {
		t.Fatalf("GetUserByUsername: %v", err)
	}
	rawToken, tokenHash, tokenPrefix, err := auth.NewAPIToken()
	if err != nil {
		t.Fatalf("NewAPIToken: %v", err)
	}
	if _, err := seed.CreateAPIToken(context.Background(), store.APITokenCreate{
		TokenHash: tokenHash, TokenPrefix: tokenPrefix, DisplayName: "machine action", OwnerUserID: owner.ID,
		Scopes: []string{string(rbac.PermissionZonesWrite)},
	}, audit.Event{EventType: "test", Action: "test.api_token", ObjectType: "api_token", Result: "success"}); err != nil {
		t.Fatalf("CreateAPIToken: %v", err)
	}

	srv := newTestServerWithStore(seed, false)
	handler := srv.requirePermission(rbac.PermissionZonesWrite, func(w http.ResponseWriter, r *http.Request) {
		actor, _ := auth.ActorFromContext(r.Context())
		if actor.Type != auth.ActorTypeAPIToken {
			t.Errorf("actor type = %q, want api_token", actor.Type)
		}
		w.WriteHeader(http.StatusNoContent)
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/protected-machine-action", nil)
	req.Header.Set("Authorization", "Bearer "+rawToken)
	rec := httptest.NewRecorder()
	handler(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d body=%s, want 204", rec.Code, rec.Body.String())
	}
}

func TestManagerAPITokenCannotUseHumanPasswordChangeRoute(t *testing.T) {
	seed := store.NewSeedStore()
	_ = addAuthenticatedUser(t, seed, "machine-password-owner", []string{rbac.RolePlatformAdmin})
	owner, err := seed.GetUserByUsername(context.Background(), "machine-password-owner")
	if err != nil {
		t.Fatalf("GetUserByUsername: %v", err)
	}
	rawToken, tokenHash, tokenPrefix, err := auth.NewAPIToken()
	if err != nil {
		t.Fatalf("NewAPIToken: %v", err)
	}
	if _, err := seed.CreateAPIToken(context.Background(), store.APITokenCreate{
		TokenHash: tokenHash, TokenPrefix: tokenPrefix, DisplayName: "machine password", OwnerUserID: owner.ID,
		Scopes: []string{string(rbac.PermissionSecurityWrite)},
	}, audit.Event{EventType: "test", Action: "test.api_token", ObjectType: "api_token", Result: "success"}); err != nil {
		t.Fatalf("CreateAPIToken: %v", err)
	}

	srv := newTestServerWithStore(seed, false)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/change-password", bytes.NewBufferString(
		`{"currentPassword":"correct horse battery staple","newPassword":"Changed-Password-9!"}`,
	))
	req.Header.Set("Authorization", "Bearer "+rawToken)
	req.Header.Set("Idempotency-Key", "machine-password-change-0001")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("change-password status = %d body=%s, want 403", rec.Code, rec.Body.String())
	}
	loaded, err := seed.GetUserByUsername(context.Background(), owner.Username)
	if err != nil {
		t.Fatalf("GetUserByUsername after denial: %v", err)
	}
	if err := auth.VerifyPassword("correct horse battery staple", loaded.PasswordHash, loaded.PasswordAlgorithm); err != nil {
		t.Fatalf("password changed after API-token denial: %v", err)
	}
}

func TestManagerDirectOIDCHumanActionFreshnessMatrix(t *testing.T) {
	tests := []struct {
		name            string
		authenticatedAt time.Time
		method          string
		want            int
	}{
		{name: "fresh mutation", authenticatedAt: time.Now().UTC().Add(-4 * time.Minute), method: http.MethodPost, want: http.StatusNoContent},
		{name: "stale mutation", authenticatedAt: time.Now().UTC().Add(-6 * time.Minute), method: http.MethodPost, want: http.StatusPreconditionRequired},
		{name: "allowed clock skew", authenticatedAt: time.Now().UTC().Add(30 * time.Second), method: http.MethodPost, want: http.StatusNoContent},
		{name: "disallowed future", authenticatedAt: time.Now().UTC().Add(61 * time.Second), method: http.MethodPost, want: http.StatusPreconditionRequired},
		{name: "missing timestamp", authenticatedAt: time.Time{}, method: http.MethodPost, want: http.StatusPreconditionRequired},
		{name: "stale safe read", authenticatedAt: time.Now().UTC().Add(-6 * time.Minute), method: http.MethodGet, want: http.StatusNoContent},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			seed := store.NewSeedStore()
			user, err := seed.CreateUser(context.Background(), store.UserCreate{
				Username: "direct-oidc-admin", DisplayName: "Direct OIDC Admin", Status: "active", Roles: []string{rbac.RolePlatformAdmin},
			}, audit.Event{EventType: "test", Action: "test.user", ObjectType: "user", Result: "success"})
			if err != nil {
				t.Fatalf("CreateUser: %v", err)
			}
			const issuer = "https://keycloak.test/realms/hexdns"
			const subject = "direct-action-subject"
			if _, err := seed.CreateOIDCIdentityBinding(context.Background(), store.OIDCIdentityBindingCreate{
				Issuer: issuer, Subject: subject, UserID: user.ID,
			}, audit.Event{EventType: "test", Action: "test.oidc_binding", ObjectType: "oidc_binding", Result: "success"}); err != nil {
				t.Fatalf("CreateOIDCIdentityBinding: %v", err)
			}
			srv := newTestServerWithSlice7Config(seed, nil, ServerConfig{
				ActionAuthenticationMaxAge: 5 * time.Minute,
				OIDCAuthenticator: stubOIDCAuthenticator{principal: identity.Principal{
					Issuer: issuer, Subject: subject, Username: user.Username, AuthenticatedAt: tt.authenticatedAt,
				}},
			})
			calls := 0
			handler := srv.requirePermission(rbac.PermissionZonesWrite, func(w http.ResponseWriter, _ *http.Request) {
				calls++
				w.WriteHeader(http.StatusNoContent)
			})
			req := httptest.NewRequest(tt.method, "/api/v1/protected-action", nil)
			req.Header.Set("Authorization", "Bearer signed.keycloak.token")
			rec := httptest.NewRecorder()
			handler(rec, req)
			if rec.Code != tt.want {
				t.Fatalf("status = %d body=%s, want %d", rec.Code, rec.Body.String(), tt.want)
			}
			wantCalls := 1
			if tt.want == http.StatusPreconditionRequired {
				wantCalls = 0
			}
			if calls != wantCalls {
				t.Fatalf("handler calls = %d, want %d", calls, wantCalls)
			}
		})
	}
}
