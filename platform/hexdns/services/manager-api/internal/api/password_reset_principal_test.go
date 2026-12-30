package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/auth"
	"hexdns.local/manager-api/internal/rbac"
	"hexdns.local/manager-api/internal/store"
)

func TestAPITokenCannotResetLocalUserPassword(t *testing.T) {
	const (
		originalPassword    = "correct horse battery staple"
		replacementPassword = "Machine-Selected-Password-9!"
	)
	seed := store.NewSeedStore()
	_ = addAuthenticatedUser(t, seed, "password-reset-owner", []string{rbac.RolePlatformAdmin})
	_ = addAuthenticatedUser(t, seed, "password-reset-target", []string{rbac.RoleAuditor})
	owner, err := seed.GetUserByUsername(context.Background(), "password-reset-owner")
	if err != nil {
		t.Fatalf("GetUserByUsername owner: %v", err)
	}
	targetBefore, err := seed.GetUserByUsername(context.Background(), "password-reset-target")
	if err != nil {
		t.Fatalf("GetUserByUsername target: %v", err)
	}
	machineRaw, machineHash, machinePrefix, err := auth.NewAPIToken()
	if err != nil {
		t.Fatalf("NewAPIToken: %v", err)
	}
	machine, err := seed.CreateAPIToken(context.Background(), store.APITokenCreate{
		TokenHash: machineHash, TokenPrefix: machinePrefix, DisplayName: "machine password administrator",
		OwnerUserID: owner.ID, Scopes: []string{string(rbac.PermissionSecurityWrite)},
	}, audit.Event{EventType: "test", Action: "test.api_token", ObjectType: "api_token", Result: "success"})
	if err != nil {
		t.Fatalf("CreateAPIToken: %v", err)
	}

	srv := newTestServerWithStore(seed, false)
	auditsBefore := len(seed.AuditEvents())
	request := httptest.NewRequest(
		http.MethodPost,
		"/api/v1/security/users/"+targetBefore.ID+"/reset-password",
		bytes.NewBufferString(`{"newPassword":"`+replacementPassword+`"}`),
	)
	request.Header.Set("Idempotency-Key", "machine-local-password-reset")
	authorize(request, machineRaw)
	response := httptest.NewRecorder()
	srv.Handler().ServeHTTP(response, request)

	if response.Code != http.StatusForbidden {
		t.Errorf("machine reset status = %d response_bytes=%d, want 403", response.Code, response.Body.Len())
	}
	if response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Pragma") != "no-cache" {
		t.Errorf("denial cache headers = Cache-Control %q Pragma %q, want no-store and no-cache",
			response.Header().Get("Cache-Control"), response.Header().Get("Pragma"))
	}
	var denial responseEnvelope
	if err := json.Unmarshal(response.Body.Bytes(), &denial); err != nil {
		t.Errorf("decode denial envelope: %v", err)
	} else if len(denial.Errors) != 1 || denial.Errors[0].Code != "FORBIDDEN" {
		t.Errorf("denial errors = %#v, want generic FORBIDDEN", denial.Errors)
	}
	for _, forbidden := range [][]byte{[]byte(originalPassword), []byte(replacementPassword), []byte(machineRaw), []byte(machineHash)} {
		if bytes.Contains(response.Body.Bytes(), forbidden) {
			t.Error("denial response exposed password or credential material")
		}
	}

	targetAfter, err := seed.GetUserByID(context.Background(), targetBefore.ID)
	if err != nil {
		t.Fatalf("GetUserByID after machine reset: %v", err)
	}
	if targetAfter.PasswordHash != targetBefore.PasswordHash || targetAfter.PasswordAlgorithm != targetBefore.PasswordAlgorithm ||
		targetAfter.PasswordChangedAt != targetBefore.PasswordChangedAt {
		t.Errorf("target password state changed after denied machine reset: hash_match=%t algorithm_match=%t changed_at_match=%t",
			targetAfter.PasswordHash == targetBefore.PasswordHash,
			targetAfter.PasswordAlgorithm == targetBefore.PasswordAlgorithm,
			targetAfter.PasswordChangedAt == targetBefore.PasswordChangedAt)
	}
	if err := auth.VerifyPassword(originalPassword, targetAfter.PasswordHash, targetAfter.PasswordAlgorithm); err != nil {
		t.Errorf("original target password stopped verifying after machine denial: %v", err)
	}
	if err := auth.VerifyPassword(replacementPassword, targetAfter.PasswordHash, targetAfter.PasswordAlgorithm); err == nil {
		t.Error("machine-selected replacement password verifies after denial")
	}
	initialEvents := seed.AuditEvents()[auditsBefore:]
	if len(initialEvents) != 1 || initialEvents[0].Action != "authz.human_principal_required" ||
		initialEvents[0].Result != "denied" || initialEvents[0].ActorType != auth.ActorTypeAPIToken ||
		initialEvents[0].ActorID != machine.ID {
		t.Errorf("denial audit = %#v, want one redacted machine-principal denial", initialEvents)
	}
	auditJSON, err := json.Marshal(initialEvents)
	if err != nil {
		t.Fatalf("marshal denial audit: %v", err)
	}
	for _, forbidden := range [][]byte{[]byte(originalPassword), []byte(replacementPassword), []byte(machineRaw), []byte(machineHash)} {
		if bytes.Contains(auditJSON, forbidden) {
			t.Error("denial audit exposed password or credential material")
		}
	}

	// The principal boundary must run before both request decoding and target
	// lookup. These expected-red inputs would otherwise produce a body or
	// resource error, which could leak whether a target exists and would prove
	// that the machine credential reached the reset handler.
	for _, test := range []struct {
		name string
		path string
		body string
	}{
		{name: "malformed body", path: "/api/v1/security/users/" + targetBefore.ID + "/reset-password", body: "{"},
		{name: "unknown target", path: "/api/v1/security/users/does-not-exist/reset-password", body: "{"},
	} {
		t.Run(test.name, func(t *testing.T) {
			auditsBeforeCase := len(seed.AuditEvents())
			request := httptest.NewRequest(http.MethodPost, test.path, bytes.NewBufferString(test.body))
			authorize(request, machineRaw)
			response := httptest.NewRecorder()
			srv.Handler().ServeHTTP(response, request)

			if response.Code != http.StatusForbidden {
				t.Fatalf("machine %s status = %d body=%s, want generic 403 before handler", test.name, response.Code, response.Body.String())
			}
			var denial responseEnvelope
			if err := json.Unmarshal(response.Body.Bytes(), &denial); err != nil {
				t.Fatalf("decode machine %s denial: %v", test.name, err)
			}
			if len(denial.Errors) != 1 || denial.Errors[0].Code != "FORBIDDEN" {
				t.Fatalf("machine %s denial errors = %#v, want generic FORBIDDEN", test.name, denial.Errors)
			}
			newEvents := seed.AuditEvents()[auditsBeforeCase:]
			if len(newEvents) != 1 || newEvents[0].Action != "authz.human_principal_required" ||
				newEvents[0].ActorType != auth.ActorTypeAPIToken || newEvents[0].ActorID != machine.ID {
				t.Fatalf("machine %s audit = %#v, want one principal-boundary denial", test.name, newEvents)
			}
		})
	}

	originalLogin, originalActor := localPasswordResetLogin(t, srv, targetBefore.Username, originalPassword)
	if originalLogin.Code != http.StatusOK || originalActor.Type != auth.ActorTypeUser || originalActor.ID != targetBefore.ID {
		t.Errorf("original target login status=%d actor_type=%q actor_match=%t, want fresh exact target user session",
			originalLogin.Code, originalActor.Type, originalActor.ID == targetBefore.ID)
	}
	replacementLogin, replacementActor := localPasswordResetLogin(t, srv, targetBefore.Username, replacementPassword)
	if replacementLogin.Code != http.StatusUnauthorized || replacementActor.ID != "" {
		t.Errorf("machine-selected login status=%d actor_present=%t, want 401 and no user session",
			replacementLogin.Code, replacementActor.ID != "")
	}
}

func TestStaleHumanCannotResetLocalUserPassword(t *testing.T) {
	const replacementPassword = "Human-Selected-Password-9!"
	seed := store.NewSeedStore()
	adminToken := addAuthenticatedUser(t, seed, "stale-password-reset-admin", []string{rbac.RolePlatformAdmin})
	_ = addAuthenticatedUser(t, seed, "stale-password-reset-target", []string{rbac.RoleAuditor})
	targetBefore, err := seed.GetUserByUsername(context.Background(), "stale-password-reset-target")
	if err != nil {
		t.Fatalf("GetUserByUsername target: %v", err)
	}
	srv := newTestServerWithStore(sessionAuthenticationTimeStore{
		Store:     seed,
		createdAt: time.Now().UTC().Add(-time.Hour).Format(time.RFC3339Nano),
	}, false)

	request := httptest.NewRequest(
		http.MethodPost,
		"/api/v1/security/users/"+targetBefore.ID+"/reset-password",
		bytes.NewBufferString(`{"newPassword":"`+replacementPassword+`"}`),
	)
	request.Header.Set("Idempotency-Key", "stale-human-local-password-reset")
	authorize(request, adminToken)
	response := httptest.NewRecorder()
	srv.Handler().ServeHTTP(response, request)

	if response.Code != http.StatusPreconditionRequired {
		t.Fatalf("stale human reset status = %d body=%s, want 428", response.Code, response.Body.String())
	}
	var denial responseEnvelope
	if err := json.Unmarshal(response.Body.Bytes(), &denial); err != nil {
		t.Fatalf("decode denial envelope: %v", err)
	}
	if len(denial.Errors) != 1 || denial.Errors[0].Code != "ACTION_REAUTHENTICATION_REQUIRED" {
		t.Fatalf("denial errors = %#v, want ACTION_REAUTHENTICATION_REQUIRED", denial.Errors)
	}
	targetAfter, err := seed.GetUserByID(context.Background(), targetBefore.ID)
	if err != nil {
		t.Fatalf("GetUserByID after stale reset: %v", err)
	}
	if targetAfter.PasswordHash != targetBefore.PasswordHash || targetAfter.PasswordAlgorithm != targetBefore.PasswordAlgorithm ||
		targetAfter.PasswordChangedAt != targetBefore.PasswordChangedAt {
		t.Fatalf("target password state changed after stale human reset denial")
	}
	if err := auth.VerifyPassword(replacementPassword, targetAfter.PasswordHash, targetAfter.PasswordAlgorithm); err == nil {
		t.Fatal("stale-human replacement password verifies after denial")
	}
}

func TestAPITokenCannotUnlockLocalUser(t *testing.T) {
	seed := store.NewSeedStore()
	_ = addAuthenticatedUser(t, seed, "unlock-owner", []string{rbac.RolePlatformAdmin})
	_ = addAuthenticatedUser(t, seed, "unlock-target", []string{rbac.RoleAuditor})
	owner, err := seed.GetUserByUsername(context.Background(), "unlock-owner")
	if err != nil {
		t.Fatalf("GetUserByUsername owner: %v", err)
	}
	targetBefore, err := seed.GetUserByUsername(context.Background(), "unlock-target")
	if err != nil {
		t.Fatalf("GetUserByUsername target: %v", err)
	}
	if err := seed.UpdateUserLogin(context.Background(), targetBefore.ID, false); err != nil {
		t.Fatalf("first failed login: %v", err)
	}
	if err := seed.UpdateUserLogin(context.Background(), targetBefore.ID, false); err != nil {
		t.Fatalf("second failed login: %v", err)
	}
	targetBefore, err = seed.GetUserByID(context.Background(), targetBefore.ID)
	if err != nil {
		t.Fatalf("reload target before unlock: %v", err)
	}
	if targetBefore.FailedAttempts == 0 {
		t.Fatalf("target was not prepared with failed attempts: %#v", targetBefore)
	}
	machineRaw, machineHash, machinePrefix, err := auth.NewAPIToken()
	if err != nil {
		t.Fatalf("NewAPIToken: %v", err)
	}
	machine, err := seed.CreateAPIToken(context.Background(), store.APITokenCreate{
		TokenHash: machineHash, TokenPrefix: machinePrefix, DisplayName: "machine unlock administrator",
		OwnerUserID: owner.ID, Scopes: []string{string(rbac.PermissionSecurityWrite)},
	}, audit.Event{EventType: "test", Action: "test.api_token", ObjectType: "api_token", Result: "success"})
	if err != nil {
		t.Fatalf("CreateAPIToken: %v", err)
	}
	srv := newTestServerWithStore(seed, false)

	for _, test := range []struct {
		name string
		path string
	}{
		{name: "prepared target", path: "/api/v1/security/users/" + targetBefore.ID + "/unlock"},
		{name: "unknown target", path: "/api/v1/security/users/does-not-exist/unlock"},
	} {
		t.Run(test.name, func(t *testing.T) {
			auditsBefore := len(seed.AuditEvents())
			request := httptest.NewRequest(http.MethodPost, test.path, nil)
			authorize(request, machineRaw)
			response := httptest.NewRecorder()
			srv.Handler().ServeHTTP(response, request)

			if response.Code != http.StatusForbidden {
				t.Fatalf("machine unlock status = %d body=%s, want 403", response.Code, response.Body.String())
			}
			if response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Pragma") != "no-cache" {
				t.Fatalf("denial cache headers = Cache-Control %q Pragma %q, want no-store and no-cache",
					response.Header().Get("Cache-Control"), response.Header().Get("Pragma"))
			}
			for _, forbidden := range [][]byte{[]byte(machineRaw), []byte(machineHash)} {
				if bytes.Contains(response.Body.Bytes(), forbidden) {
					t.Fatal("denial response exposed machine credential material")
				}
			}
			var denial responseEnvelope
			if err := json.Unmarshal(response.Body.Bytes(), &denial); err != nil {
				t.Fatalf("decode denial envelope: %v", err)
			}
			if len(denial.Errors) != 1 || denial.Errors[0].Code != "FORBIDDEN" {
				t.Fatalf("denial errors = %#v, want generic FORBIDDEN", denial.Errors)
			}
			newEvents := seed.AuditEvents()[auditsBefore:]
			if len(newEvents) != 1 || newEvents[0].Action != "authz.human_principal_required" ||
				newEvents[0].Result != "denied" || newEvents[0].ActorType != auth.ActorTypeAPIToken ||
				newEvents[0].ActorID != machine.ID {
				t.Fatalf("denial audit = %#v, want one redacted machine-principal denial", newEvents)
			}
			auditJSON, err := json.Marshal(newEvents)
			if err != nil {
				t.Fatalf("marshal denial audit: %v", err)
			}
			for _, forbidden := range [][]byte{[]byte(machineRaw), []byte(machineHash)} {
				if bytes.Contains(auditJSON, forbidden) {
					t.Fatal("denial audit exposed machine credential material")
				}
			}
		})
	}
	targetAfter, err := seed.GetUserByID(context.Background(), targetBefore.ID)
	if err != nil {
		t.Fatalf("reload target after machine unlock: %v", err)
	}
	if targetAfter.FailedAttempts != targetBefore.FailedAttempts || targetAfter.LockedUntil != targetBefore.LockedUntil {
		t.Fatalf("target unlock state changed after machine denial: before=%#v after=%#v", targetBefore, targetAfter)
	}
}

func localPasswordResetLogin(t *testing.T, srv *Server, username string, password string) (*httptest.ResponseRecorder, auth.Actor) {
	t.Helper()
	request := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewBufferString(
		`{"username":"`+username+`","password":"`+password+`"}`,
	))
	response := httptest.NewRecorder()
	srv.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		return response, auth.Actor{}
	}
	var envelope struct {
		Data loginResponse `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode login response: %v", err)
	}
	return response, envelope.Data.Actor
}
