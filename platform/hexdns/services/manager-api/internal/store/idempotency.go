package store

import (
	"context"
	"strings"
	"time"
)

func idempotencyReplayMapKey(scope string, idempotencyKey string) string {
	return strings.TrimSpace(scope) + "\x00" + strings.TrimSpace(idempotencyKey)
}

func (s *SeedStore) GetIdempotencyReplay(ctx context.Context, scope string, idempotencyKey string) (IdempotencyReplay, error) {
	if err := ctx.Err(); err != nil {
		return IdempotencyReplay{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	key := idempotencyReplayMapKey(scope, idempotencyKey)
	replay, ok := s.idempotencyReplays[key]
	if !ok {
		return IdempotencyReplay{}, ErrNotFound
	}
	now := time.Now().UTC()
	if !replay.RetentionUntil.IsZero() && !now.Before(replay.RetentionUntil) {
		delete(s.idempotencyReplays, key)
		return IdempotencyReplay{}, ErrNotFound
	}
	replay.LastReplayedAt = now
	replay.ReplayCount++
	s.idempotencyReplays[key] = replay
	return cloneIdempotencyReplay(replay), nil
}

func (s *SeedStore) RetainIdempotencyReplay(ctx context.Context, input IdempotencyReplayRetain) (IdempotencyReplay, error) {
	if err := ctx.Err(); err != nil {
		return IdempotencyReplay{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	key := idempotencyReplayMapKey(input.Scope, input.IdempotencyKey)
	if replay, ok := s.idempotencyReplays[key]; ok {
		now := time.Now().UTC()
		if replay.RetentionUntil.IsZero() || now.Before(replay.RetentionUntil) {
			return cloneIdempotencyReplay(replay), nil
		}
	}
	now := time.Now().UTC()
	replay := IdempotencyReplay{
		Scope:          strings.TrimSpace(input.Scope),
		IdempotencyKey: strings.TrimSpace(input.IdempotencyKey),
		RequestHash:    input.RequestHash,
		PrincipalHash:  input.PrincipalHash,
		Method:         input.Method,
		Path:           input.Path,
		StatusCode:     input.StatusCode,
		ContentType:    input.ContentType,
		ResponseBody:   append([]byte(nil), input.ResponseBody...),
		RetentionUntil: input.RetentionUntil.UTC(),
		CreatedAt:      now,
	}
	s.idempotencyReplays[key] = replay
	return cloneIdempotencyReplay(replay), nil
}

func (s *SeedStore) PurgeExpiredIdempotencyReplays(ctx context.Context, cutoff time.Time) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var purged int64
	cutoff = cutoff.UTC()
	for key, replay := range s.idempotencyReplays {
		if !replay.RetentionUntil.IsZero() && !replay.RetentionUntil.After(cutoff) {
			delete(s.idempotencyReplays, key)
			purged++
		}
	}
	return purged, nil
}

func cloneIdempotencyReplay(replay IdempotencyReplay) IdempotencyReplay {
	replay.ResponseBody = append([]byte(nil), replay.ResponseBody...)
	return replay
}
