package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestSeedIdempotencyReplayRetentionReadAndPurge(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	input := IdempotencyReplayRetain{
		Scope:          "manager-api-http-v1",
		IdempotencyKey: "seed-replay-0001",
		RequestHash:    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		PrincipalHash:  "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		Method:         "POST",
		Path:           "/api/v1/security/break-glass/activate",
		StatusCode:     200,
		ContentType:    "application/json",
		ResponseBody:   []byte(`{"data":{"active":true}}`),
		RetentionUntil: time.Now().UTC().Add(time.Hour),
	}
	retained, err := st.RetainIdempotencyReplay(ctx, input)
	if err != nil {
		t.Fatalf("RetainIdempotencyReplay: %v", err)
	}
	if string(retained.ResponseBody) != string(input.ResponseBody) || retained.ReplayCount != 0 {
		t.Fatalf("retained replay = %#v, want original body and zero replays", retained)
	}

	replay, err := st.GetIdempotencyReplay(ctx, input.Scope, input.IdempotencyKey)
	if err != nil {
		t.Fatalf("GetIdempotencyReplay: %v", err)
	}
	if replay.RequestHash != input.RequestHash || replay.PrincipalHash != input.PrincipalHash ||
		string(replay.ResponseBody) != string(input.ResponseBody) || replay.ReplayCount != 1 ||
		replay.LastReplayedAt.IsZero() {
		t.Fatalf("replay = %#v, want retained request identity, body, and replay metadata", replay)
	}
	replay.ResponseBody[0] = '['
	again, err := st.GetIdempotencyReplay(ctx, input.Scope, input.IdempotencyKey)
	if err != nil {
		t.Fatalf("GetIdempotencyReplay second read: %v", err)
	}
	if string(again.ResponseBody) != string(input.ResponseBody) || again.ReplayCount != 2 {
		t.Fatalf("second replay = %#v, want immutable body and incremented replay count", again)
	}

	purged, err := st.PurgeExpiredIdempotencyReplays(ctx, time.Now().UTC().Add(2*time.Hour))
	if err != nil {
		t.Fatalf("PurgeExpiredIdempotencyReplays: %v", err)
	}
	if purged != 1 {
		t.Fatalf("purged=%d, want 1", purged)
	}
	if _, err := st.GetIdempotencyReplay(ctx, input.Scope, input.IdempotencyKey); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetIdempotencyReplay after purge error=%v, want ErrNotFound", err)
	}
}

func TestSeedIdempotencyReplayRetainReplacesExpiredEntry(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	input := IdempotencyReplayRetain{
		Scope:          "manager-api-http-v1",
		IdempotencyKey: "seed-replay-expired",
		RequestHash:    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		PrincipalHash:  "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		Method:         "POST",
		Path:           "/api/v1/security/break-glass/activate",
		StatusCode:     200,
		ContentType:    "application/json",
		ResponseBody:   []byte(`{"data":{"active":true}}`),
		RetentionUntil: time.Now().UTC().Add(-time.Hour),
	}
	if _, err := st.RetainIdempotencyReplay(ctx, input); err != nil {
		t.Fatalf("RetainIdempotencyReplay expired seed: %v", err)
	}
	input.RequestHash = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	input.ResponseBody = []byte(`{"data":{"active":false}}`)
	input.RetentionUntil = time.Now().UTC().Add(time.Hour)
	retained, err := st.RetainIdempotencyReplay(ctx, input)
	if err != nil {
		t.Fatalf("RetainIdempotencyReplay replacement: %v", err)
	}
	if retained.RequestHash != input.RequestHash || string(retained.ResponseBody) != string(input.ResponseBody) {
		t.Fatalf("retained replay = %#v, want expired entry replaced", retained)
	}
}
