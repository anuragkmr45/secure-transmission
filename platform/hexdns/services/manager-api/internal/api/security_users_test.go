package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/auth"
	"hexdns.local/manager-api/internal/rbac"
	"hexdns.local/manager-api/internal/store"
)

func TestSecurityUsersCRUDAndRoleCatalog(t *testing.T) {
	srv, adminToken, seed := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	_ = addAuthenticatedUser(t, seed, "operator", []string{rbac.RoleDNSOperator})

	rolesRec := securityUsersRequest(t, srv, adminToken, http.MethodGet, "/api/v1/security/roles", "", "")
	if rolesRec.Code != http.StatusOK {
		t.Fatalf("roles status=%d body=%s", rolesRec.Code, rolesRec.Body.String())
	}
	var roleEnvelope struct {
		Data []securityRoleResponse `json:"data"`
	}
	if err := json.Unmarshal(rolesRec.Body.Bytes(), &roleEnvelope); err != nil {
		t.Fatalf("decode roles: %v", err)
	}
	if len(roleEnvelope.Data) != len(rbac.DefaultRoles()) {
		t.Fatalf("role count=%d want=%d", len(roleEnvelope.Data), len(rbac.DefaultRoles()))
	}
	if !securityTestRolePresent(roleEnvelope.Data, rbac.RolePlatformAdmin) || !securityTestRolePresent(roleEnvelope.Data, rbac.RoleAppOwner) {
		t.Fatalf("role catalog missing canonical roles: %#v", roleEnvelope.Data)
	}

	createBody := `{"username":"alice.owner","displayName":"Alice Owner","email":"Alice.Owner@example.com","roles":["App Owner"],"temporaryPassword":"Temporary-Owner-9!"}`
	createRec := securityUsersRequest(t, srv, adminToken, http.MethodPost, "/api/v1/security/users", createBody, "iam-create-alice-owner")
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create status=%d body=%s", createRec.Code, createRec.Body.String())
	}
	created := decodeSecurityUserData(t, createRec)
	if created.Username != "alice.owner" || created.Email != "alice.owner@example.com" || !created.Enabled || created.Version != 1 {
		t.Fatalf("created user = %#v", created)
	}
	if strings.Contains(createRec.Body.String(), "Temporary-Owner-9!") || strings.Contains(createRec.Body.String(), "passwordHash") {
		t.Fatalf("create response exposed credential material: %s", createRec.Body.String())
	}

	listRec := securityUsersRequest(t, srv, adminToken, http.MethodGet, "/api/v1/security/users?role=App%20Owner", "", "")
	if listRec.Code != http.StatusOK {
		t.Fatalf("list status=%d body=%s", listRec.Code, listRec.Body.String())
	}
	var listEnvelope struct {
		Data []securityUserResponse `json:"data"`
	}
	if err := json.Unmarshal(listRec.Body.Bytes(), &listEnvelope); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	if len(listEnvelope.Data) != 1 || listEnvelope.Data[0].ID != created.ID {
		t.Fatalf("filtered list = %#v, want only created user %s", listEnvelope.Data, created.ID)
	}

	patchBody := `{"displayName":"Alice Product","email":"alice.product@example.com","expectedVersion":1}`
	patchRec := securityUsersRequest(t, srv, adminToken, http.MethodPatch, "/api/v1/security/users/"+created.ID, patchBody, "iam-patch-alice")
	if patchRec.Code != http.StatusOK {
		t.Fatalf("patch status=%d body=%s", patchRec.Code, patchRec.Body.String())
	}
	patched := decodeSecurityUserData(t, patchRec)
	if patched.DisplayName != "Alice Product" || patched.Email != "alice.product@example.com" || patched.Version != 2 {
		t.Fatalf("patched user = %#v", patched)
	}

	rolesBody := `{"roles":["Auditor","App Owner"],"expectedVersion":2}`
	rolesUpdateRec := securityUsersRequest(t, srv, adminToken, http.MethodPut, "/api/v1/security/users/"+created.ID+"/roles", rolesBody, "iam-roles-alice")
	if rolesUpdateRec.Code != http.StatusOK {
		t.Fatalf("roles update status=%d body=%s", rolesUpdateRec.Code, rolesUpdateRec.Body.String())
	}
	rolesUpdated := decodeSecurityUserData(t, rolesUpdateRec)
	if !securityTestStringPresent(rolesUpdated.Roles, rbac.RoleAuditor) || !securityTestStringPresent(rolesUpdated.Roles, rbac.RoleAppOwner) || rolesUpdated.Version != 3 {
		t.Fatalf("roles updated user = %#v", rolesUpdated)
	}

	disableRec := securityUsersRequest(t, srv, adminToken, http.MethodPost, "/api/v1/security/users/"+created.ID+"/disable", "", "iam-disable-alice")
	if disableRec.Code != http.StatusOK {
		t.Fatalf("disable status=%d body=%s", disableRec.Code, disableRec.Body.String())
	}
	disabled := decodeSecurityUserData(t, disableRec)
	if disabled.Enabled || disabled.Status != "disabled" || disabled.ProvisioningState != "disabled" || disabled.Version != 4 {
		t.Fatalf("disabled user = %#v", disabled)
	}
}

func TestSecurityUsersRejectUnsafeRoleAndStatusChanges(t *testing.T) {
	srv, adminToken, seed := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	operatorToken := addAuthenticatedUser(t, seed, "operator", []string{rbac.RoleDNSOperator})
	targetID := addSecurityUserForTest(t, seed, "target", []string{rbac.RoleAuditor})

	tests := []struct {
		name           string
		token          string
		method         string
		path           string
		body           string
		idempotencyKey string
		status         int
		code           string
	}{
		{
			name:   "missing idempotency key",
			token:  adminToken,
			method: http.MethodPost,
			path:   "/api/v1/security/users",
			body:   `{"username":"missing-key","roles":["Auditor"]}`,
			status: http.StatusBadRequest,
			code:   "IDEMPOTENCY_KEY_REQUIRED",
		},
		{
			name:           "duplicate role",
			token:          adminToken,
			method:         http.MethodPost,
			path:           "/api/v1/security/users",
			body:           `{"username":"duplicate-role","roles":["Auditor","Auditor"]}`,
			idempotencyKey: "iam-duplicate-role",
			status:         http.StatusBadRequest,
			code:           "USER_ROLE_DUPLICATE",
		},
		{
			name:           "unknown role",
			token:          adminToken,
			method:         http.MethodPut,
			path:           "/api/v1/security/users/" + targetID + "/roles",
			body:           `{"roles":["Auditor","Injected Admin"]}`,
			idempotencyKey: "iam-unknown-role",
			status:         http.StatusBadRequest,
			code:           "USER_ROLE_UNKNOWN",
		},
		{
			name:           "non-admin cannot assign platform admin",
			token:          operatorToken,
			method:         http.MethodPut,
			path:           "/api/v1/security/users/" + targetID + "/roles",
			body:           `{"roles":["Platform Admin"]}`,
			idempotencyKey: "iam-platform-assignment-denied",
			status:         http.StatusForbidden,
			code:           "FORBIDDEN",
		},
		{
			name:           "stale version",
			token:          adminToken,
			method:         http.MethodPatch,
			path:           "/api/v1/security/users/" + targetID,
			body:           `{"displayName":"Target Two","expectedVersion":99}`,
			idempotencyKey: "iam-stale-version",
			status:         http.StatusConflict,
			code:           "USER_VERSION_STALE",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			rec := securityUsersRequest(t, srv, test.token, test.method, test.path, test.body, test.idempotencyKey)
			if rec.Code != test.status || responseErrorCode(t, rec) != test.code {
				t.Fatalf("status=%d code=%s body=%s, want %d %s", rec.Code, responseErrorCode(t, rec), rec.Body.String(), test.status, test.code)
			}
		})
	}
}

func TestSecurityUsersLastAdminAndMachinePrincipalProtection(t *testing.T) {
	srv, adminToken, seed := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})
	admin, err := seed.GetUserByUsername(context.Background(), "admin")
	if err != nil {
		t.Fatalf("GetUserByUsername admin: %v", err)
	}
	targetID := addSecurityUserForTest(t, seed, "auditor", []string{rbac.RoleAuditor})

	selfDisable := securityUsersRequest(t, srv, adminToken, http.MethodPost, "/api/v1/security/users/"+admin.ID+"/disable", "", "iam-self-disable")
	if selfDisable.Code != http.StatusForbidden || responseErrorCode(t, selfDisable) != "SELF_DISABLE_FORBIDDEN" {
		t.Fatalf("self disable status=%d code=%s body=%s", selfDisable.Code, responseErrorCode(t, selfDisable), selfDisable.Body.String())
	}

	removeLastAdmin := securityUsersRequest(t, srv, adminToken, http.MethodPut, "/api/v1/security/users/"+admin.ID+"/roles", `{"roles":[]}`, "iam-remove-last-admin")
	if removeLastAdmin.Code != http.StatusConflict || responseErrorCode(t, removeLastAdmin) != "LAST_PLATFORM_ADMIN" {
		t.Fatalf("remove last admin status=%d code=%s body=%s", removeLastAdmin.Code, responseErrorCode(t, removeLastAdmin), removeLastAdmin.Body.String())
	}

	rawToken, tokenHash, tokenPrefix, err := auth.NewAPIToken()
	if err != nil {
		t.Fatalf("NewAPIToken: %v", err)
	}
	if _, err := seed.CreateAPIToken(context.Background(), store.APITokenCreate{
		TokenHash: tokenHash, TokenPrefix: tokenPrefix, DisplayName: "machine security writer", OwnerUserID: admin.ID, Scopes: []string{string(rbac.PermissionSecurityWrite)},
	}, audit.Event{EventType: "test", Action: "test.api_token", ObjectType: "api_token", Result: "success"}); err != nil {
		t.Fatalf("CreateAPIToken: %v", err)
	}
	machineRec := securityUsersRequest(t, srv, rawToken, http.MethodPost, "/api/v1/security/users/"+targetID+"/disable", "", "iam-machine-disable")
	if machineRec.Code != http.StatusForbidden || responseErrorCode(t, machineRec) != "FORBIDDEN" {
		t.Fatalf("machine disable status=%d code=%s body=%s", machineRec.Code, responseErrorCode(t, machineRec), machineRec.Body.String())
	}
}

func TestSecurityUsersIdempotencyReplayAndConflict(t *testing.T) {
	srv, adminToken, _ := newAuthenticatedSeedServer(t, false, []string{rbac.RolePlatformAdmin})

	body := `{"username":"replay-user","roles":["Auditor"]}`
	first := securityUsersRequest(t, srv, adminToken, http.MethodPost, "/api/v1/security/users", body, "iam-create-replay")
	if first.Code != http.StatusCreated {
		t.Fatalf("first create status=%d body=%s", first.Code, first.Body.String())
	}
	second := securityUsersRequest(t, srv, adminToken, http.MethodPost, "/api/v1/security/users", body, "iam-create-replay")
	if second.Code != http.StatusCreated || second.Header().Get("Idempotency-Replayed") != "true" {
		t.Fatalf("second create status=%d replay=%q body=%s", second.Code, second.Header().Get("Idempotency-Replayed"), second.Body.String())
	}
	if first.Body.String() != second.Body.String() {
		t.Fatalf("replayed body changed: first=%s second=%s", first.Body.String(), second.Body.String())
	}
	conflict := securityUsersRequest(t, srv, adminToken, http.MethodPost, "/api/v1/security/users", `{"username":"other-replay","roles":["Auditor"]}`, "iam-create-replay")
	if conflict.Code != http.StatusConflict || responseErrorCode(t, conflict) != "IDEMPOTENCY_KEY_CONFLICT" {
		t.Fatalf("conflict status=%d code=%s body=%s", conflict.Code, responseErrorCode(t, conflict), conflict.Body.String())
	}
}

func securityUsersRequest(t *testing.T, srv *Server, token string, method string, path string, body string, idempotencyKey string) *httptest.ResponseRecorder {
	t.Helper()
	var reader *bytes.Buffer
	if body == "" {
		reader = bytes.NewBuffer(nil)
	} else {
		reader = bytes.NewBufferString(body)
	}
	req := httptest.NewRequest(method, path, reader)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if idempotencyKey != "" {
		req.Header.Set("Idempotency-Key", idempotencyKey)
	}
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func decodeSecurityUserData(t *testing.T, rec *httptest.ResponseRecorder) securityUserResponse {
	t.Helper()
	var envelope struct {
		Data securityUserResponse `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode security user response: %v body=%s", err, rec.Body.String())
	}
	return envelope.Data
}

func addSecurityUserForTest(t *testing.T, seed *store.SeedStore, username string, roles []string) string {
	t.Helper()
	user, err := seed.CreateUser(context.Background(), store.UserCreate{
		Username:    username,
		DisplayName: strings.Title(username),
		Status:      "active",
		Roles:       roles,
	}, audit.Event{EventType: "test", Action: "test.user", ObjectType: "user", Result: "success"})
	if err != nil {
		t.Fatalf("CreateUser %s: %v", username, err)
	}
	return user.ID
}

func securityTestRolePresent(roles []securityRoleResponse, name string) bool {
	for _, role := range roles {
		if role.Name == name && role.ID == name {
			return true
		}
	}
	return false
}

func securityTestStringPresent(values []string, expected string) bool {
	for _, value := range values {
		if value == expected {
			return true
		}
	}
	return false
}
