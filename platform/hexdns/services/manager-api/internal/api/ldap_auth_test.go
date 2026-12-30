package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/dns"
	"hexdns.local/manager-api/internal/identity"
	"hexdns.local/manager-api/internal/rbac"
	"hexdns.local/manager-api/internal/store"
)

func TestLDAPLoginMapsExternalBindToExistingActiveUser(t *testing.T) {
	st := store.NewSeedStore()
	user, err := st.CreateUser(context.Background(), store.UserCreate{
		Username: "ldap-admin", DisplayName: "LDAP Admin", Status: "active", Roles: []string{rbac.RoleDNSAdmin},
	}, audit.Event{})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{
		IdentityProvider:  "ldap",
		LDAPEnabled:       true,
		LDAPAuthenticator: stubLDAPAuthenticator{principal: identity.Principal{Issuer: "ldaps://ldap.example.test", Username: "ldap-admin"}},
	})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewBufferString(`{"username":"LDAP-ADMIN","password":"correct horse battery staple"}`))
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data loginResponse `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if envelope.Data.User.ID != user.ID || envelope.Data.Token == "" || envelope.Data.TokenType != "Bearer" {
		t.Fatalf("login response = %#v", envelope.Data)
	}
	if !containsString(envelope.Data.Actor.Roles, rbac.RoleDNSAdmin) {
		t.Fatalf("LDAP login did not use local database roles: %#v", envelope.Data.Actor.Roles)
	}
	sessions, err := st.ListSessions(context.Background())
	if err != nil {
		t.Fatalf("ListSessions: %v", err)
	}
	if len(sessions) != 1 || sessions[0].User.ID != user.ID {
		t.Fatalf("sessions = %#v", sessions)
	}
}

func TestLDAPLoginFailsClosedForUnavailableUnknownOrDisabledIdentity(t *testing.T) {
	tests := []struct {
		name          string
		username      string
		status        string
		authenticator LDAPAuthenticator
	}{
		{name: "unavailable authenticator", username: "ldap-admin", status: "active", authenticator: nil},
		{name: "bind failure", username: "ldap-admin", status: "active", authenticator: stubLDAPAuthenticator{err: errors.New("ldap bind failed")}},
		{name: "unknown local user", username: "missing", authenticator: stubLDAPAuthenticator{principal: identity.Principal{Username: "missing"}}},
		{name: "disabled local user", username: "disabled", status: "disabled", authenticator: stubLDAPAuthenticator{principal: identity.Principal{Username: "disabled"}}},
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
			srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{
				IdentityProvider:  "ldap",
				LDAPEnabled:       true,
				LDAPAuthenticator: tt.authenticator,
			})
			req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewBufferString(`{"username":"`+tt.username+`","password":"correct horse battery staple"}`))
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if tt.authenticator == nil {
				if rec.Code != http.StatusConflict || responseErrorCode(t, rec) != "IDENTITY_PROVIDER_LOGIN_UNAVAILABLE" {
					t.Fatalf("status/code=%d/%s body=%s", rec.Code, responseErrorCode(t, rec), rec.Body.String())
				}
			} else if rec.Code != http.StatusUnauthorized || responseErrorCode(t, rec) != "INVALID_CREDENTIALS" {
				t.Fatalf("status/code=%d/%s body=%s", rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
			if rec.Code == http.StatusOK || rec.Body.String() == "" || stringsContainsAny(rec.Body.String(), []string{"Bearer", "correct horse battery staple"}) {
				t.Fatalf("failed LDAP login disclosed sensitive material: %s", rec.Body.String())
			}
			sessions, err := st.ListSessions(context.Background())
			if err != nil {
				t.Fatalf("ListSessions: %v", err)
			}
			if len(sessions) != 0 {
				t.Fatalf("failed LDAP login created sessions: %#v", sessions)
			}
		})
	}
}

type stubLDAPAuthenticator struct {
	principal identity.Principal
	err       error
}

func (s stubLDAPAuthenticator) Authenticate(context.Context, string, string) (identity.Principal, error) {
	return s.principal, s.err
}

func (s stubLDAPAuthenticator) ConfiguredURL() string {
	if s.principal.Issuer == "" {
		return "ldaps://ldap.example.test"
	}
	return s.principal.Issuer
}

func stringsContainsAny(value string, needles []string) bool {
	for _, needle := range needles {
		if bytes.Contains([]byte(value), []byte(needle)) {
			return true
		}
	}
	return false
}
