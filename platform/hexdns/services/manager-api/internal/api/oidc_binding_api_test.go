package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/auth"
	"hexdns.local/manager-api/internal/identity"
	"hexdns.local/manager-api/internal/rbac"
	"hexdns.local/manager-api/internal/store"
)

func TestOIDCAccessRequiresExplicitDurableSubjectBinding(t *testing.T) {
	st := store.NewSeedStore()
	securityAdminToken := addAuthenticatedUser(t, st, "binding-admin", []string{rbac.RolePlatformAdmin})
	target, err := st.CreateUser(context.Background(), store.UserCreate{
		Username: "keycloak-admin", DisplayName: "Keycloak Admin", Status: "active", Roles: []string{rbac.RoleAuditor},
	}, audit.Event{})
	if err != nil {
		t.Fatalf("create target user: %v", err)
	}
	authenticator := stubOIDCAuthenticator{principal: identity.Principal{
		Issuer: "https://keycloak.test/realms/hexdns", Subject: "subject-1", Username: "keycloak-admin",
	}}
	srv := newTestServerWithSlice7Config(st, nil, ServerConfig{OIDCAuthenticator: authenticator})

	assertOIDCStatus(t, srv, http.StatusUnauthorized)

	create := httptest.NewRequest(http.MethodPost, "/api/v1/security/identity/oidc-bindings", bytes.NewBufferString(`{"subject":"subject-1","userId":"`+target.ID+`"}`))
	create.Header.Set("Idempotency-Key", "binding-create-1")
	authorize(create, securityAdminToken)
	created := httptest.NewRecorder()
	srv.Handler().ServeHTTP(created, create)
	if created.Code != http.StatusCreated {
		t.Fatalf("create binding status=%d body=%s", created.Code, created.Body.String())
	}
	var envelope struct {
		Data struct {
			ID      string `json:"id"`
			Issuer  string `json:"issuer"`
			Subject string `json:"subject"`
			UserID  string `json:"userId"`
			Status  string `json:"status"`
		} `json:"data"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode binding: %v", err)
	}
	if envelope.Data.ID == "" || envelope.Data.Issuer != authenticator.principal.Issuer || envelope.Data.Subject != "subject-1" || envelope.Data.UserID != target.ID || envelope.Data.Status != "active" {
		t.Fatalf("binding=%#v", envelope.Data)
	}

	assertOIDCStatus(t, srv, http.StatusOK)

	list := httptest.NewRequest(http.MethodGet, "/api/v1/security/identity/oidc-bindings", nil)
	authorize(list, securityAdminToken)
	listed := httptest.NewRecorder()
	srv.Handler().ServeHTTP(listed, list)
	if listed.Code != http.StatusOK || !bytes.Contains(listed.Body.Bytes(), []byte(`"subject":"subject-1"`)) {
		t.Fatalf("list bindings status=%d body=%s", listed.Code, listed.Body.String())
	}
	for _, forbidden := range []string{"signed.keycloak.token", "accessToken", "refreshToken", "idToken"} {
		if bytes.Contains(listed.Body.Bytes(), []byte(forbidden)) {
			t.Fatalf("binding list leaked forbidden value %q", forbidden)
		}
	}

	revoke := httptest.NewRequest(http.MethodPost, "/api/v1/security/identity/oidc-bindings/"+envelope.Data.ID+"/revoke", nil)
	revoke.Header.Set("Idempotency-Key", "binding-revoke-1")
	authorize(revoke, securityAdminToken)
	revoked := httptest.NewRecorder()
	srv.Handler().ServeHTTP(revoked, revoke)
	if revoked.Code != http.StatusOK || !bytes.Contains(revoked.Body.Bytes(), []byte(`"status":"revoked"`)) {
		t.Fatalf("revoke binding status=%d body=%s", revoked.Code, revoked.Body.String())
	}
	assertOIDCStatus(t, srv, http.StatusUnauthorized)
	for _, action := range []string{"security.oidc_binding.created", "security.oidc_binding.revoked"} {
		if !hasAuditAction(st.AuditEvents(), action) {
			t.Fatalf("missing %s audit event: %#v", action, st.AuditEvents())
		}
	}
}

func TestAPITokenCannotAdministerOIDCIdentityBindings(t *testing.T) {
	const (
		issuer  = "https://keycloak.test/realms/hexdns"
		subject = "machine-administration-subject"
	)
	tests := []struct {
		name              string
		seedActiveBinding bool
	}{
		{name: "create"},
		{name: "revoke", seedActiveBinding: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			seed := store.NewSeedStore()
			_ = addAuthenticatedUser(t, seed, "binding-machine-owner", []string{rbac.RolePlatformAdmin})
			owner, err := seed.GetUserByUsername(context.Background(), "binding-machine-owner")
			if err != nil {
				t.Fatalf("GetUserByUsername: %v", err)
			}
			target, err := seed.CreateUser(context.Background(), store.UserCreate{
				Username: "binding-machine-target", DisplayName: "Binding Machine Target", Status: "active", Roles: []string{rbac.RoleAuditor},
			}, audit.Event{})
			if err != nil {
				t.Fatalf("create target user: %v", err)
			}
			machineRaw, machineHash, machinePrefix, err := auth.NewAPIToken()
			if err != nil {
				t.Fatalf("NewAPIToken: %v", err)
			}
			machine, err := seed.CreateAPIToken(context.Background(), store.APITokenCreate{
				TokenHash: machineHash, TokenPrefix: machinePrefix, DisplayName: "OIDC binding machine administrator",
				OwnerUserID: owner.ID,
				Scopes:      []string{string(rbac.PermissionSecurityRead), string(rbac.PermissionSecurityWrite)},
			}, audit.Event{EventType: "test", Action: "test.api_token", ObjectType: "api_token", Result: "success"})
			if err != nil {
				t.Fatalf("CreateAPIToken: %v", err)
			}

			authenticator := stubOIDCAuthenticator{principal: identity.Principal{
				Issuer: issuer, Subject: subject, Username: "untrusted-claim",
			}}
			var binding store.OIDCIdentityBinding
			if test.seedActiveBinding {
				binding, err = seed.CreateOIDCIdentityBinding(context.Background(), store.OIDCIdentityBindingCreate{
					Issuer: issuer, Subject: subject, UserID: target.ID,
				}, audit.Event{})
				if err != nil {
					t.Fatalf("seed active binding: %v", err)
				}
			}
			srv := newTestServerWithSlice7Config(seed, nil, ServerConfig{OIDCAuthenticator: authenticator})
			if test.seedActiveBinding {
				assertOIDCStatus(t, srv, http.StatusOK)
			} else {
				assertOIDCStatus(t, srv, http.StatusUnauthorized)
			}

			auditsBefore := len(seed.AuditEvents())
			path := "/api/v1/security/identity/oidc-bindings"
			body := `{"subject":"` + subject + `","userId":"` + target.ID + `"}`
			if test.seedActiveBinding {
				path += "/" + binding.ID + "/revoke"
				body = ""
			}
			request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
			request.Header.Set("Idempotency-Key", "machine-oidc-binding-administration-"+test.name)
			authorize(request, machineRaw)
			response := httptest.NewRecorder()
			srv.Handler().ServeHTTP(response, request)

			if response.Code != http.StatusForbidden {
				t.Errorf("status = %d response_bytes=%d, want 403 without logging identity metadata", response.Code, response.Body.Len())
			}
			if response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Pragma") != "no-cache" {
				t.Errorf("denial cache headers = Cache-Control %q Pragma %q, want no-store and no-cache",
					response.Header().Get("Cache-Control"), response.Header().Get("Pragma"))
			}
			var envelope responseEnvelope
			if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
				t.Errorf("decode denial envelope: %v", err)
			} else if len(envelope.Errors) != 1 || envelope.Errors[0].Code != "FORBIDDEN" {
				t.Errorf("denial errors = %#v, want generic FORBIDDEN", envelope.Errors)
			}
			for _, forbidden := range [][]byte{
				[]byte(machineRaw), []byte(machineHash), []byte(issuer), []byte(subject), []byte(target.ID),
			} {
				if bytes.Contains(response.Body.Bytes(), forbidden) {
					t.Error("denial response exposed credential or identity-binding metadata")
				}
			}
			newEvents := seed.AuditEvents()[auditsBefore:]
			if len(newEvents) != 1 || newEvents[0].Action != "authz.human_principal_required" ||
				newEvents[0].Result != "denied" || newEvents[0].ActorType != auth.ActorTypeAPIToken ||
				newEvents[0].ActorID != machine.ID {
				action := ""
				if len(newEvents) == 1 {
					action = newEvents[0].Action
				}
				t.Errorf("denial audit count=%d action=%q, want one redacted machine-principal denial", len(newEvents), action)
			}
			auditJSON, err := json.Marshal(newEvents)
			if err != nil {
				t.Fatalf("marshal denial audit: %v", err)
			}
			for _, forbidden := range [][]byte{
				[]byte(machineRaw), []byte(machineHash), []byte(issuer), []byte(subject), []byte(target.ID),
			} {
				if bytes.Contains(auditJSON, forbidden) {
					t.Error("denial audit exposed credential or identity-binding metadata")
				}
			}

			bindings, err := seed.ListOIDCIdentityBindings(context.Background())
			if err != nil {
				t.Fatalf("ListOIDCIdentityBindings: %v", err)
			}
			wantOIDCStatus := http.StatusUnauthorized
			if test.seedActiveBinding {
				wantOIDCStatus = http.StatusOK
				if len(bindings) != 1 || bindings[0].ID != binding.ID || bindings[0].Status != "active" || bindings[0].RevokedAt != "" {
					t.Errorf("active binding changed after denial: count=%d id_match=%t active=%t revoked=%t",
						len(bindings), len(bindings) == 1 && bindings[0].ID == binding.ID,
						len(bindings) == 1 && bindings[0].Status == "active", len(bindings) == 1 && bindings[0].RevokedAt != "")
				}
			} else if len(bindings) != 0 {
				t.Errorf("binding count = %d, want zero after denied create", len(bindings))
			}
			oidcRequest := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
			oidcRequest.Header.Set("Authorization", "Bearer signed.keycloak.token")
			oidcResponse := httptest.NewRecorder()
			srv.Handler().ServeHTTP(oidcResponse, oidcRequest)
			if oidcResponse.Code != wantOIDCStatus {
				t.Errorf("OIDC status after denied %s = %d, want %d", test.name, oidcResponse.Code, wantOIDCStatus)
			}

			inventory := httptest.NewRequest(http.MethodGet, "/api/v1/security/identity/oidc-bindings", nil)
			authorize(inventory, machineRaw)
			inventoryResponse := httptest.NewRecorder()
			srv.Handler().ServeHTTP(inventoryResponse, inventory)
			if inventoryResponse.Code != http.StatusOK {
				t.Errorf("scoped machine binding inventory status = %d, want 200", inventoryResponse.Code)
			}
			for _, forbidden := range [][]byte{
				[]byte(machineRaw), []byte(machineHash), []byte("signed.keycloak.token"), []byte("accessToken"), []byte("refreshToken"), []byte("idToken"),
			} {
				if bytes.Contains(inventoryResponse.Body.Bytes(), forbidden) {
					t.Error("metadata-only binding inventory exposed credential material")
				}
			}
		})
	}
}

func TestOIDCBindingHumanGuardPreservesAuthenticationAndRBACPrecedence(t *testing.T) {
	seed := store.NewSeedStore()
	_ = addAuthenticatedUser(t, seed, "binding-precedence-owner", []string{rbac.RolePlatformAdmin})
	owner, err := seed.GetUserByUsername(context.Background(), "binding-precedence-owner")
	if err != nil {
		t.Fatalf("GetUserByUsername: %v", err)
	}
	target, err := seed.CreateUser(context.Background(), store.UserCreate{
		Username: "binding-precedence-target", DisplayName: "Binding Precedence Target", Status: "active", Roles: []string{rbac.RoleAuditor},
	}, audit.Event{})
	if err != nil {
		t.Fatalf("create target user: %v", err)
	}
	limitedRaw, limitedHash, limitedPrefix, err := auth.NewAPIToken()
	if err != nil {
		t.Fatalf("NewAPIToken: %v", err)
	}
	if _, err := seed.CreateAPIToken(context.Background(), store.APITokenCreate{
		TokenHash: limitedHash, TokenPrefix: limitedPrefix, DisplayName: "limited binding machine",
		OwnerUserID: owner.ID, Scopes: []string{string(rbac.PermissionZonesRead)},
	}, audit.Event{EventType: "test", Action: "test.api_token", ObjectType: "api_token", Result: "success"}); err != nil {
		t.Fatalf("CreateAPIToken: %v", err)
	}
	srv := newTestServerWithSlice7Config(seed, nil, ServerConfig{OIDCAuthenticator: stubOIDCAuthenticator{principal: identity.Principal{
		Issuer: "https://keycloak.test/realms/hexdns",
	}}})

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
			request := httptest.NewRequest(http.MethodPost, "/api/v1/security/identity/oidc-bindings", strings.NewReader(
				`{"subject":"precedence-subject","userId":"`+target.ID+`"}`))
			request.Header.Set("Idempotency-Key", "binding-precedence-"+test.name)
			if test.token != "" {
				authorize(request, test.token)
			}
			response := httptest.NewRecorder()
			srv.Handler().ServeHTTP(response, request)
			if response.Code != test.wantCode {
				t.Errorf("status = %d response_bytes=%d, want %d", response.Code, response.Body.Len(), test.wantCode)
			}
			newEvents := seed.AuditEvents()[auditsBefore:]
			if len(newEvents) != 1 || newEvents[0].Action != test.wantAudit {
				t.Errorf("audit count=%d, want only %q", len(newEvents), test.wantAudit)
			}
			for _, event := range newEvents {
				if event.Action == "authz.human_principal_required" {
					t.Error("human-principal policy ran before authentication and RBAC")
				}
			}
			bindings, err := seed.ListOIDCIdentityBindings(context.Background())
			if err != nil || len(bindings) != 0 {
				t.Errorf("binding state changed during precedence denial: count=%d err=%v", len(bindings), err)
			}
		})
	}
}

func TestOIDCBindingAdministrationRequiresFreshHumanAuthentication(t *testing.T) {
	const issuer = "https://keycloak.test/realms/hexdns"
	for _, test := range []struct {
		name              string
		seedActiveBinding bool
	}{
		{name: "create"},
		{name: "revoke", seedActiveBinding: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			seed := store.NewSeedStore()
			humanToken := addAuthenticatedUser(t, seed, "stale-binding-admin", []string{rbac.RolePlatformAdmin})
			target, err := seed.CreateUser(context.Background(), store.UserCreate{
				Username: "stale-binding-target", DisplayName: "Stale Binding Target", Status: "active", Roles: []string{rbac.RoleAuditor},
			}, audit.Event{})
			if err != nil {
				t.Fatalf("create target user: %v", err)
			}
			var binding store.OIDCIdentityBinding
			if test.seedActiveBinding {
				binding, err = seed.CreateOIDCIdentityBinding(context.Background(), store.OIDCIdentityBindingCreate{
					Issuer: issuer, Subject: "stale-binding-subject", UserID: target.ID,
				}, audit.Event{})
				if err != nil {
					t.Fatalf("seed active binding: %v", err)
				}
			}
			srv := newTestServerWithSlice7Config(sessionAuthenticationTimeStore{
				Store: seed, createdAt: time.Now().UTC().Add(-6 * time.Minute).Format(time.RFC3339Nano),
			}, nil, ServerConfig{OIDCAuthenticator: stubOIDCAuthenticator{principal: identity.Principal{Issuer: issuer}}})

			path := "/api/v1/security/identity/oidc-bindings"
			body := `{"subject":"stale-binding-subject","userId":"` + target.ID + `"}`
			if test.seedActiveBinding {
				path += "/" + binding.ID + "/revoke"
				body = ""
			}
			request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
			request.Header.Set("Idempotency-Key", "stale-binding-administration-"+test.name)
			authorize(request, humanToken)
			response := httptest.NewRecorder()
			srv.Handler().ServeHTTP(response, request)
			if response.Code != http.StatusPreconditionRequired {
				t.Fatalf("status = %d response_bytes=%d, want 428", response.Code, response.Body.Len())
			}
			if response.Header().Get("Cache-Control") != "no-store" {
				t.Errorf("Cache-Control = %q, want no-store", response.Header().Get("Cache-Control"))
			}
			bindings, err := seed.ListOIDCIdentityBindings(context.Background())
			if err != nil {
				t.Fatalf("ListOIDCIdentityBindings: %v", err)
			}
			if test.seedActiveBinding {
				if len(bindings) != 1 || bindings[0].ID != binding.ID || bindings[0].Status != "active" {
					t.Errorf("stale human changed active binding: count=%d active=%t",
						len(bindings), len(bindings) == 1 && bindings[0].Status == "active")
				}
			} else if len(bindings) != 0 {
				t.Errorf("stale human created %d bindings, want zero", len(bindings))
			}
			if !hasAuditEvent(seed.AuditEvents(), "authn.action_reauthentication_required", "denied") {
				t.Error("missing stale human action denial audit")
			}
		})
	}
}

func TestOIDCBindingRejectsDuplicateSubjectUserAndUnauthorizedMutation(t *testing.T) {
	st := store.NewSeedStore()
	securityAdminToken := addAuthenticatedUser(t, st, "binding-admin-2", []string{rbac.RolePlatformAdmin})
	auditorToken := addAuthenticatedUser(t, st, "binding-auditor", []string{rbac.RoleAuditor})
	first, err := st.CreateUser(context.Background(), store.UserCreate{Username: "first-oidc", DisplayName: "First OIDC", Status: "active", Roles: []string{rbac.RoleAuditor}}, audit.Event{})
	if err != nil {
		t.Fatalf("create first user: %v", err)
	}
	second, err := st.CreateUser(context.Background(), store.UserCreate{Username: "second-oidc", DisplayName: "Second OIDC", Status: "active", Roles: []string{rbac.RoleAuditor}}, audit.Event{})
	if err != nil {
		t.Fatalf("create second user: %v", err)
	}
	srv := newTestServerWithSlice7Config(st, nil, ServerConfig{OIDCAuthenticator: stubOIDCAuthenticator{principal: identity.Principal{
		Issuer: "https://keycloak.test/realms/hexdns", Subject: "subject-1", Username: "first-oidc",
	}}})

	assertBindingCreateStatus(t, srv, securityAdminToken, "subject-1", first.ID, "binding-first", http.StatusCreated)
	assertBindingCreateStatus(t, srv, securityAdminToken, "subject-1", second.ID, "binding-duplicate-subject", http.StatusConflict)
	assertBindingCreateStatus(t, srv, securityAdminToken, "subject-2", first.ID, "binding-duplicate-user", http.StatusConflict)
	assertBindingCreateStatus(t, srv, auditorToken, "subject-3", second.ID, "binding-forbidden", http.StatusForbidden)
}

func TestOIDCBindingValidatesConfiguredIssuerSubjectUserAndBody(t *testing.T) {
	st := store.NewSeedStore()
	securityAdminToken := addAuthenticatedUser(t, st, "binding-validation-admin", []string{rbac.RolePlatformAdmin})
	active, err := st.CreateUser(context.Background(), store.UserCreate{
		Username: "binding-active", DisplayName: "Binding Active", Status: "active", Roles: []string{rbac.RoleAuditor},
	}, audit.Event{})
	if err != nil {
		t.Fatalf("create active user: %v", err)
	}
	inactive, err := st.CreateUser(context.Background(), store.UserCreate{
		Username: "binding-inactive", DisplayName: "Binding Inactive", Status: "disabled", Roles: []string{rbac.RoleAuditor},
	}, audit.Event{})
	if err != nil {
		t.Fatalf("create inactive user: %v", err)
	}
	configured := newTestServerWithSlice7Config(st, nil, ServerConfig{OIDCAuthenticator: stubOIDCAuthenticator{principal: identity.Principal{
		Issuer: "https://keycloak.test/realms/hexdns",
	}}})

	tests := []struct {
		name string
		body string
		want int
	}{
		{name: "empty body", body: "", want: http.StatusBadRequest},
		{name: "null body", body: "null", want: http.StatusBadRequest},
		{name: "unknown field", body: `{"subject":"subject","userId":"` + active.ID + `","issuer":"https://attacker.test"}`, want: http.StatusBadRequest},
		{name: "trailing JSON", body: `{"subject":"subject","userId":"` + active.ID + `"}{}`, want: http.StatusBadRequest},
		{name: "empty subject", body: `{"subject":" ","userId":"` + active.ID + `"}`, want: http.StatusBadRequest},
		{name: "control character", body: `{"subject":"line\nbreak","userId":"` + active.ID + `"}`, want: http.StatusBadRequest},
		{name: "oversized subject", body: `{"subject":"` + strings.Repeat("s", 513) + `","userId":"` + active.ID + `"}`, want: http.StatusBadRequest},
		{name: "oversized body", body: `{"subject":"` + strings.Repeat("s", 3000) + `","userId":"` + active.ID + `"}`, want: http.StatusRequestEntityTooLarge},
		{name: "unknown user", body: `{"subject":"unknown-user-subject","userId":"missing-user"}`, want: http.StatusNotFound},
		{name: "inactive user", body: `{"subject":"inactive-subject","userId":"` + inactive.ID + `"}`, want: http.StatusConflict},
	}
	for index, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/api/v1/security/identity/oidc-bindings", strings.NewReader(test.body))
			request.Header.Set("Idempotency-Key", "binding-validation-"+string(rune('a'+index)))
			authorize(request, securityAdminToken)
			response := httptest.NewRecorder()
			configured.Handler().ServeHTTP(response, request)
			if response.Code != test.want {
				t.Fatalf("status=%d want=%d body=%s", response.Code, test.want, response.Body.String())
			}
		})
	}

	notConfigured := newTestServerWithSlice7Config(st, nil, ServerConfig{})
	request := httptest.NewRequest(http.MethodPost, "/api/v1/security/identity/oidc-bindings", strings.NewReader(`{"subject":"subject","userId":"`+active.ID+`"}`))
	request.Header.Set("Idempotency-Key", "binding-no-oidc")
	authorize(request, securityAdminToken)
	response := httptest.NewRecorder()
	notConfigured.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusConflict {
		t.Fatalf("unconfigured OIDC status=%d want=%d body=%s", response.Code, http.StatusConflict, response.Body.String())
	}
}

func TestOIDCBindingRevokeRejectsBodyAndCannotBeRepeated(t *testing.T) {
	st := store.NewSeedStore()
	securityAdminToken := addAuthenticatedUser(t, st, "binding-revoke-admin", []string{rbac.RolePlatformAdmin})
	target, err := st.CreateUser(context.Background(), store.UserCreate{
		Username: "binding-revoke-target", DisplayName: "Binding Revoke Target", Status: "active", Roles: []string{rbac.RoleAuditor},
	}, audit.Event{})
	if err != nil {
		t.Fatalf("create target user: %v", err)
	}
	authenticator := stubOIDCAuthenticator{principal: identity.Principal{
		Issuer: "https://keycloak.test/realms/hexdns", Subject: "revoke-subject",
	}}
	srv := newTestServerWithSlice7Config(st, nil, ServerConfig{OIDCAuthenticator: authenticator})
	binding, err := st.CreateOIDCIdentityBinding(context.Background(), store.OIDCIdentityBindingCreate{
		Issuer: authenticator.principal.Issuer, Subject: authenticator.principal.Subject, UserID: target.ID,
	}, audit.Event{})
	if err != nil {
		t.Fatalf("create binding: %v", err)
	}

	assertBindingRevokeStatus(t, srv, securityAdminToken, binding.ID, `{}`, "binding-revoke-body", http.StatusBadRequest)
	assertOIDCStatus(t, srv, http.StatusOK)
	assertBindingRevokeStatus(t, srv, securityAdminToken, binding.ID, "", "binding-revoke-success", http.StatusOK)
	assertBindingRevokeStatus(t, srv, securityAdminToken, binding.ID, "", "binding-revoke-repeat", http.StatusConflict)
	assertBindingRevokeStatus(t, srv, securityAdminToken, "missing-binding", "", "binding-revoke-missing", http.StatusNotFound)
}

func TestOIDCBindingMutationsRejectUnsupportedQueryBeforeStateChange(t *testing.T) {
	t.Run("create", func(t *testing.T) {
		st := store.NewSeedStore()
		securityAdminToken := addAuthenticatedUser(t, st, "binding-query-admin", []string{rbac.RolePlatformAdmin})
		target, err := st.CreateUser(context.Background(), store.UserCreate{
			Username: "binding-query-target", DisplayName: "Binding Query Target", Status: "active", Roles: []string{rbac.RoleAuditor},
		}, audit.Event{})
		if err != nil {
			t.Fatalf("create target user: %v", err)
		}
		srv := newTestServerWithSlice7Config(st, nil, ServerConfig{OIDCAuthenticator: stubOIDCAuthenticator{principal: identity.Principal{
			Issuer: "https://keycloak.test/realms/hexdns", Subject: "query-binding-subject",
		}}})
		auditsBefore := len(st.AuditEvents())
		req := httptest.NewRequest(http.MethodPost, "/api/v1/security/identity/oidc-bindings?subject=query-binding-secret", strings.NewReader(`{"subject":"query-binding-subject","userId":"`+target.ID+`"}`))
		req.Header.Set("Idempotency-Key", "binding-query-create")
		authorize(req, securityAdminToken)
		rec := httptest.NewRecorder()

		srv.Handler().ServeHTTP(rec, req)

		assertOIDCBindingQueryRejected(t, rec, "query-binding-secret", "query-binding-subject", target.ID)
		bindings, err := st.ListOIDCIdentityBindings(context.Background())
		if err != nil {
			t.Fatalf("ListOIDCIdentityBindings after query create: %v", err)
		}
		if len(bindings) != 0 {
			t.Fatalf("query-bearing OIDC binding create changed state: %#v", bindings)
		}
		if len(st.AuditEvents()) != auditsBefore {
			t.Fatalf("query-bearing OIDC binding create appended audit events: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents())
		}

		reqWithoutIDKey := httptest.NewRequest(http.MethodPost, "/api/v1/security/identity/oidc-bindings?subject=query-binding-secret", strings.NewReader(`{"subject":"query-binding-subject","userId":"`+target.ID+`"}`))
		authorize(reqWithoutIDKey, securityAdminToken)
		recWithoutIDKey := httptest.NewRecorder()

		srv.Handler().ServeHTTP(recWithoutIDKey, reqWithoutIDKey)

		assertOIDCBindingQueryRejected(t, recWithoutIDKey, "query-binding-secret", "query-binding-subject", target.ID)
		bindings, err = st.ListOIDCIdentityBindings(context.Background())
		if err != nil {
			t.Fatalf("ListOIDCIdentityBindings after query create without idempotency: %v", err)
		}
		if len(bindings) != 0 {
			t.Fatalf("query-bearing OIDC binding create without idempotency changed state: %#v", bindings)
		}
		if len(st.AuditEvents()) != auditsBefore {
			t.Fatalf("query-bearing OIDC binding create without idempotency appended audit events: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents())
		}
	})

	t.Run("revoke", func(t *testing.T) {
		st := store.NewSeedStore()
		securityAdminToken := addAuthenticatedUser(t, st, "binding-revoke-query-admin", []string{rbac.RolePlatformAdmin})
		target, err := st.CreateUser(context.Background(), store.UserCreate{
			Username: "binding-revoke-query-target", DisplayName: "Binding Revoke Query Target", Status: "active", Roles: []string{rbac.RoleAuditor},
		}, audit.Event{})
		if err != nil {
			t.Fatalf("create target user: %v", err)
		}
		authenticator := stubOIDCAuthenticator{principal: identity.Principal{
			Issuer: "https://keycloak.test/realms/hexdns", Subject: "query-revoke-subject",
		}}
		binding, err := st.CreateOIDCIdentityBinding(context.Background(), store.OIDCIdentityBindingCreate{
			Issuer: authenticator.principal.Issuer, Subject: authenticator.principal.Subject, UserID: target.ID,
		}, audit.Event{})
		if err != nil {
			t.Fatalf("seed binding: %v", err)
		}
		srv := newTestServerWithSlice7Config(st, nil, ServerConfig{OIDCAuthenticator: authenticator})
		auditsBefore := len(st.AuditEvents())
		req := httptest.NewRequest(http.MethodPost, "/api/v1/security/identity/oidc-bindings/"+binding.ID+"/revoke?subject=query-binding-secret", nil)
		req.Header.Set("Idempotency-Key", "binding-query-revoke")
		authorize(req, securityAdminToken)
		rec := httptest.NewRecorder()

		srv.Handler().ServeHTTP(rec, req)

		assertOIDCBindingQueryRejected(t, rec, "query-binding-secret", binding.ID)
		bindings, err := st.ListOIDCIdentityBindings(context.Background())
		if err != nil {
			t.Fatalf("ListOIDCIdentityBindings after query revoke: %v", err)
		}
		if len(bindings) != 1 || bindings[0].ID != binding.ID || bindings[0].Status != "active" || bindings[0].RevokedAt != "" {
			t.Fatalf("query-bearing OIDC binding revoke changed state: %#v", bindings)
		}
		if len(st.AuditEvents()) != auditsBefore {
			t.Fatalf("query-bearing OIDC binding revoke appended audit events: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents())
		}

		reqWithoutIDKey := httptest.NewRequest(http.MethodPost, "/api/v1/security/identity/oidc-bindings/"+binding.ID+"/revoke?subject=query-binding-secret", nil)
		authorize(reqWithoutIDKey, securityAdminToken)
		recWithoutIDKey := httptest.NewRecorder()

		srv.Handler().ServeHTTP(recWithoutIDKey, reqWithoutIDKey)

		assertOIDCBindingQueryRejected(t, recWithoutIDKey, "query-binding-secret", binding.ID)
		bindings, err = st.ListOIDCIdentityBindings(context.Background())
		if err != nil {
			t.Fatalf("ListOIDCIdentityBindings after query revoke without idempotency: %v", err)
		}
		if len(bindings) != 1 || bindings[0].ID != binding.ID || bindings[0].Status != "active" || bindings[0].RevokedAt != "" {
			t.Fatalf("query-bearing OIDC binding revoke without idempotency changed state: %#v", bindings)
		}
		if len(st.AuditEvents()) != auditsBefore {
			t.Fatalf("query-bearing OIDC binding revoke without idempotency appended audit events: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents())
		}
	})
}

func assertBindingCreateStatus(t *testing.T, srv *Server, token string, subject string, userID string, key string, want int) {
	t.Helper()
	request := httptest.NewRequest(http.MethodPost, "/api/v1/security/identity/oidc-bindings", bytes.NewBufferString(`{"subject":"`+subject+`","userId":"`+userID+`"}`))
	request.Header.Set("Idempotency-Key", key)
	authorize(request, token)
	response := httptest.NewRecorder()
	srv.Handler().ServeHTTP(response, request)
	if response.Code != want {
		t.Fatalf("create binding subject=%q user=%q status=%d want=%d body=%s", subject, userID, response.Code, want, response.Body.String())
	}
}

func assertBindingRevokeStatus(t *testing.T, srv *Server, token string, bindingID string, body string, key string, want int) {
	t.Helper()
	request := httptest.NewRequest(http.MethodPost, "/api/v1/security/identity/oidc-bindings/"+bindingID+"/revoke", strings.NewReader(body))
	request.Header.Set("Idempotency-Key", key)
	authorize(request, token)
	response := httptest.NewRecorder()
	srv.Handler().ServeHTTP(response, request)
	if response.Code != want {
		t.Fatalf("revoke binding=%q status=%d want=%d body=%s", bindingID, response.Code, want, response.Body.String())
	}
}

func assertOIDCBindingQueryRejected(t *testing.T, rec *httptest.ResponseRecorder, forbidden ...string) {
	t.Helper()
	if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_QUERY_PARAMETER" {
		t.Fatalf("query-bearing OIDC binding mutation status/code=%d/%s body=%s, want query rejection", rec.Code, responseErrorCode(t, rec), rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "IDEMPOTENCY_KEY_REQUIRED") {
		t.Fatalf("query-bearing OIDC binding mutation returned idempotency error before query rejection: %s", rec.Body.String())
	}
	for _, marker := range forbidden {
		if marker != "" && strings.Contains(rec.Body.String(), marker) {
			t.Fatalf("query-bearing OIDC binding mutation reflected forbidden marker %q: %s", marker, rec.Body.String())
		}
	}
}

func hasAuditAction(events []audit.Event, action string) bool {
	for _, event := range events {
		if event.Action == action {
			return true
		}
	}
	return false
}

func assertOIDCStatus(t *testing.T, srv *Server, want int) {
	t.Helper()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	request.Header.Set("Authorization", "Bearer signed.keycloak.token")
	response := httptest.NewRecorder()
	srv.Handler().ServeHTTP(response, request)
	if response.Code != want {
		t.Fatalf("OIDC status=%d want=%d body=%s", response.Code, want, response.Body.String())
	}
}
