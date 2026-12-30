package store

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/auth"
	"hexdns.local/manager-api/internal/migrate"
	"hexdns.local/manager-api/internal/rbac"
)

func TestPostgresSessionReturnsImmutableAuthenticationTime(t *testing.T) {
	databaseURL := os.Getenv("HEXDNS_POSTGRES_INTEGRATION_URL")
	if databaseURL == "" {
		t.Skip("HEXDNS_POSTGRES_INTEGRATION_URL is not set")
	}
	migrationsDir := os.Getenv("HEXDNS_MIGRATIONS_DIR")
	if migrationsDir == "" {
		migrationsDir = "migrations"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	st, err := OpenPostgres(ctx, databaseURL)
	if err != nil {
		t.Fatalf("OpenPostgres: %v", err)
	}
	defer st.Close()
	if _, err := migrate.Up(ctx, st.DB(), migrationsDir); err != nil {
		t.Fatalf("apply migrations: %v", err)
	}

	username := fmt.Sprintf("action-auth-%d", time.Now().UTC().UnixNano())
	passwordHash, passwordAlgorithm, err := auth.HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	user, err := st.CreateUser(ctx, UserCreate{
		Username: username, DisplayName: "Action Authentication", PasswordHash: passwordHash,
		PasswordAlgorithm: passwordAlgorithm, Status: "active", Roles: []string{rbac.RolePlatformAdmin},
	}, audit.Event{EventType: "test", Action: "test.user", ObjectType: "user", Result: "success"})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	rawToken, tokenHash, tokenPrefix, err := auth.NewSessionToken()
	if err != nil {
		t.Fatalf("NewSessionToken: %v", err)
	}
	before := time.Now().UTC().Add(-time.Second)
	created, err := st.CreateSession(ctx, SessionCreate{
		TokenHash: tokenHash, TokenPrefix: tokenPrefix, UserID: user.ID, ExpiresAt: time.Now().UTC().Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	after := time.Now().UTC().Add(time.Second)
	createdAt := requireSessionAuthenticationTime(t, created.CreatedAt, before, after)

	loaded, err := st.GetSessionByTokenHash(ctx, auth.HashBearerToken(rawToken))
	if err != nil {
		t.Fatalf("GetSessionByTokenHash: %v", err)
	}
	loadedAt := requireSessionAuthenticationTime(t, loaded.CreatedAt, before, after)
	if !loadedAt.Equal(createdAt) {
		t.Fatalf("loaded CreatedAt = %s, want immutable %s", loadedAt, createdAt)
	}
	if loaded.User.ID != user.ID {
		t.Fatalf("loaded user ID = %q, want %q", loaded.User.ID, user.ID)
	}
}

func TestPostgresPasswordChangeRevokesEveryExistingUserSession(t *testing.T) {
	databaseURL := os.Getenv("HEXDNS_POSTGRES_INTEGRATION_URL")
	if databaseURL == "" {
		t.Skip("HEXDNS_POSTGRES_INTEGRATION_URL is not set")
	}
	migrationsDir := os.Getenv("HEXDNS_MIGRATIONS_DIR")
	if migrationsDir == "" {
		migrationsDir = "migrations"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	st, err := OpenPostgres(ctx, databaseURL)
	if err != nil {
		t.Fatalf("OpenPostgres: %v", err)
	}
	defer st.Close()
	if _, err := migrate.Up(ctx, st.DB(), migrationsDir); err != nil {
		t.Fatalf("apply migrations: %v", err)
	}

	username := fmt.Sprintf("password-revoke-%d", time.Now().UTC().UnixNano())
	originalHash, originalAlgorithm, err := auth.HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatalf("HashPassword original: %v", err)
	}
	user, err := st.CreateUser(ctx, UserCreate{
		Username: username, DisplayName: "Password Revocation", PasswordHash: originalHash,
		PasswordAlgorithm: originalAlgorithm, Status: "active", Roles: []string{rbac.RolePlatformAdmin},
	}, audit.Event{EventType: "test", Action: "test.user", ObjectType: "user", Result: "success"})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	for i := 0; i < 2; i++ {
		rawToken, tokenHash, tokenPrefix, tokenErr := auth.NewSessionToken()
		if tokenErr != nil {
			t.Fatalf("NewSessionToken: %v", tokenErr)
		}
		if _, tokenErr = st.CreateSession(ctx, SessionCreate{
			TokenHash: tokenHash, TokenPrefix: tokenPrefix, UserID: user.ID, ExpiresAt: time.Now().UTC().Add(time.Hour),
		}); tokenErr != nil {
			t.Fatalf("CreateSession %d: %v", i, tokenErr)
		}
		if _, tokenErr = st.GetSessionByTokenHash(ctx, auth.HashBearerToken(rawToken)); tokenErr != nil {
			t.Fatalf("session %d was not usable before password change: %v", i, tokenErr)
		}
	}

	replacementHash, replacementAlgorithm, err := auth.HashPassword("Correct-Horse-7!")
	if err != nil {
		t.Fatalf("HashPassword replacement: %v", err)
	}
	if _, err := st.ChangeUserPassword(ctx, user.ID, replacementHash, replacementAlgorithm, audit.Event{
		EventType: "test", Action: "auth.password.change", ObjectType: "user", Result: "success",
	}); err != nil {
		t.Fatalf("ChangeUserPassword: %v", err)
	}
	sessions, err := st.ListSessions(ctx)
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
			t.Errorf("user session was not revoked with password_changed reason: %#v", session)
		}
	}
	if matched != 2 {
		t.Fatalf("matched %d sessions, want 2", matched)
	}
}

func requireSessionAuthenticationTime(t *testing.T, value string, lower time.Time, upper time.Time) time.Time {
	t.Helper()
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		t.Fatalf("session CreatedAt %q is invalid: %v", value, err)
	}
	if parsed.Before(lower) || parsed.After(upper) {
		t.Fatalf("session CreatedAt = %s outside [%s, %s]", parsed, lower, upper)
	}
	return parsed
}
