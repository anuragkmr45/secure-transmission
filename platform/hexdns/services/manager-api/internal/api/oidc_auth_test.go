package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/identity"
	"hexdns.local/manager-api/internal/rbac"
	"hexdns.local/manager-api/internal/security"
	"hexdns.local/manager-api/internal/store"
)

func TestOIDCAccessTokenMapsToExistingActiveUserAndDatabaseRoles(t *testing.T) {
	st := store.NewSeedStore()
	user, err := st.CreateUser(context.Background(), store.UserCreate{
		Username: "keycloak-admin", DisplayName: "Keycloak Admin", Status: "active", Roles: []string{rbac.RoleAuditor},
	}, audit.Event{})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	srv := newTestServerWithSlice7Config(st, nil, ServerConfig{
		OIDCAuthenticator: stubOIDCAuthenticator{principal: identity.Principal{
			Issuer: "https://keycloak.test/realms/hexdns", Subject: "subject-1", Username: "untrusted-username-claim",
		}},
	})
	if _, err := st.CreateOIDCIdentityBinding(context.Background(), store.OIDCIdentityBindingCreate{
		Issuer: "https://keycloak.test/realms/hexdns", Subject: "subject-1", UserID: user.ID,
	}, audit.Event{}); err != nil {
		t.Fatalf("create OIDC identity binding: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	req.Header.Set("Authorization", "Bearer signed.keycloak.token")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data struct {
			ID          string   `json:"id"`
			Roles       []string `json:"roles"`
			Permissions []string `json:"permissions"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if envelope.Data.ID != user.ID || len(envelope.Data.Roles) != 1 || envelope.Data.Roles[0] != rbac.RoleAuditor {
		t.Fatalf("actor = %#v", envelope.Data)
	}
	if len(envelope.Data.Permissions) == 0 || envelope.Data.Permissions[0] == "*" {
		t.Fatalf("permissions did not come from local auditor role: %#v", envelope.Data.Permissions)
	}
}

func TestOIDCAccessTokenAppliesConfiguredGroupRoleMappings(t *testing.T) {
	st := store.NewSeedStore()
	user, err := st.CreateUser(context.Background(), store.UserCreate{
		Username: "keycloak-operator", DisplayName: "Keycloak Operator", Status: "active", Roles: []string{rbac.RoleAuditor},
	}, audit.Event{})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	srv := newTestServerWithSlice7Config(st, nil, ServerConfig{
		OIDCAuthenticator: stubOIDCAuthenticator{principal: identity.Principal{
			Issuer: "https://keycloak.test/realms/hexdns", Subject: "subject-2", Username: "operator", Groups: []string{"external-dns-admins", "ignored-group"},
		}},
	})
	for index := range srv.identityProviders {
		if srv.identityProviders[index].Type == "oidc" {
			srv.identityProviders[index].IssuerURL = "https://keycloak.test/realms/hexdns"
			srv.identityProviders[index].GroupMappings = []security.GroupMapping{
				{ExternalGroup: "external-dns-admins", Role: rbac.RoleDNSAdmin},
				{ExternalGroup: "external-app-owners", Role: rbac.RoleAppOwner},
			}
		}
	}
	if _, err := st.CreateOIDCIdentityBinding(context.Background(), store.OIDCIdentityBindingCreate{
		Issuer: "https://keycloak.test/realms/hexdns", Subject: "subject-2", UserID: user.ID,
	}, audit.Event{}); err != nil {
		t.Fatalf("create OIDC identity binding: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	req.Header.Set("Authorization", "Bearer signed.keycloak.token")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data struct {
			Roles       []string `json:"roles"`
			Permissions []string `json:"permissions"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !containsString(envelope.Data.Roles, rbac.RoleAuditor) || !containsString(envelope.Data.Roles, rbac.RoleDNSAdmin) || containsString(envelope.Data.Roles, rbac.RoleAppOwner) {
		t.Fatalf("mapped roles = %#v", envelope.Data.Roles)
	}
	if !containsString(envelope.Data.Permissions, string(rbac.PermissionDNSApply)) {
		t.Fatalf("mapped permissions did not include DNS admin permissions: %#v", envelope.Data.Permissions)
	}
}

func TestOIDCAccessTokenFailsClosedForUnknownDisabledOrInvalidIdentity(t *testing.T) {
	tests := []struct {
		name          string
		username      string
		status        string
		authenticator OIDCAuthenticator
	}{
		{name: "unknown user", username: "missing", authenticator: stubOIDCAuthenticator{principal: identity.Principal{Username: "missing"}}},
		{name: "disabled user", username: "disabled", status: "disabled", authenticator: stubOIDCAuthenticator{principal: identity.Principal{Username: "disabled"}}},
		{name: "invalid token", username: "active", status: "active", authenticator: stubOIDCAuthenticator{err: errors.New("invalid token")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			st := store.NewSeedStore()
			if tt.username != "missing" {
				_, err := st.CreateUser(context.Background(), store.UserCreate{
					Username: tt.username, DisplayName: tt.username, Status: tt.status, Roles: []string{rbac.RolePlatformAdmin},
				}, audit.Event{})
				if err != nil {
					t.Fatalf("create user: %v", err)
				}
			}
			srv := newTestServerWithSlice7Config(st, nil, ServerConfig{OIDCAuthenticator: tt.authenticator})
			req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
			req.Header.Set("Authorization", "Bearer signed.keycloak.token")
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
			}
			if contains := rec.Body.String(); contains == "" || json.Valid(rec.Body.Bytes()) == false {
				t.Fatalf("invalid error response: %q", contains)
			}
		})
	}
}

type stubOIDCAuthenticator struct {
	principal identity.Principal
	err       error
}

func (s stubOIDCAuthenticator) Authenticate(context.Context, string) (identity.Principal, error) {
	return s.principal, s.err
}

func (s stubOIDCAuthenticator) ConfiguredIssuer() string {
	return s.principal.Issuer
}

func containsString(values []string, expected string) bool {
	for _, value := range values {
		if value == expected {
			return true
		}
	}
	return false
}
