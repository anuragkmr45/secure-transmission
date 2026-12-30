package store

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"hexdns.local/manager-api/internal/migrate"
)

func TestPostgresIdempotencyReplaySurvivesStoreReopen(t *testing.T) {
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
	if _, err := migrate.Up(ctx, st.DB(), migrationsDir); err != nil {
		t.Fatalf("apply migrations: %v", err)
	}
	key := "postgres-replay-" + time.Now().UTC().Format("20060102150405")
	input := IdempotencyReplayRetain{
		Scope:          "manager-api-http-v1",
		IdempotencyKey: key,
		RequestHash:    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		PrincipalHash:  "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		Method:         "PATCH",
		Path:           "/api/v1/security/password-policy",
		StatusCode:     200,
		ContentType:    "application/json",
		ResponseBody:   []byte(`{"data":{"minLength":20}}`),
		RetentionUntil: time.Now().UTC().Add(time.Hour),
	}
	if _, err := st.RetainIdempotencyReplay(ctx, input); err != nil {
		t.Fatalf("RetainIdempotencyReplay: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close first store: %v", err)
	}

	reopened, err := OpenPostgres(ctx, databaseURL)
	if err != nil {
		t.Fatalf("reopen Postgres: %v", err)
	}
	defer reopened.Close()
	replay, err := reopened.GetIdempotencyReplay(ctx, input.Scope, input.IdempotencyKey)
	if err != nil {
		t.Fatalf("GetIdempotencyReplay after reopen: %v", err)
	}
	if replay.RequestHash != input.RequestHash || replay.PrincipalHash != input.PrincipalHash ||
		string(replay.ResponseBody) != string(input.ResponseBody) || replay.ReplayCount != 1 {
		t.Fatalf("reopened replay = %#v, want durable retained response", replay)
	}
	if purged, err := reopened.PurgeExpiredIdempotencyReplays(ctx, time.Now().UTC().Add(2*time.Hour)); err != nil || purged < 1 {
		t.Fatalf("PurgeExpiredIdempotencyReplays purged=%d err=%v, want at least 1 and nil", purged, err)
	}
	if _, err := reopened.GetIdempotencyReplay(ctx, input.Scope, input.IdempotencyKey); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetIdempotencyReplay after purge error=%v, want ErrNotFound", err)
	}
}
