package store

import (
	"context"
	"database/sql"
	"strings"
	"time"
)

func (s *PostgresStore) GetIdempotencyReplay(ctx context.Context, scope string, idempotencyKey string) (IdempotencyReplay, error) {
	var replay IdempotencyReplay
	var lastReplayedAt sql.NullTime
	err := s.db.QueryRowContext(ctx, `
		UPDATE idempotency_replays
		SET last_replayed_at = now(),
			replay_count = replay_count + 1
		WHERE scope = $1
		  AND idempotency_key = $2
		  AND retention_until > now()
		RETURNING scope, idempotency_key, request_hash, principal_hash, method, path,
			status_code, content_type, response_body, retention_until, created_at,
			last_replayed_at, replay_count`,
		strings.TrimSpace(scope), strings.TrimSpace(idempotencyKey),
	).Scan(
		&replay.Scope,
		&replay.IdempotencyKey,
		&replay.RequestHash,
		&replay.PrincipalHash,
		&replay.Method,
		&replay.Path,
		&replay.StatusCode,
		&replay.ContentType,
		&replay.ResponseBody,
		&replay.RetentionUntil,
		&replay.CreatedAt,
		&lastReplayedAt,
		&replay.ReplayCount,
	)
	if err != nil {
		return IdempotencyReplay{}, mapReadErr(err)
	}
	if lastReplayedAt.Valid {
		replay.LastReplayedAt = lastReplayedAt.Time
	}
	return replay, nil
}

func (s *PostgresStore) RetainIdempotencyReplay(ctx context.Context, input IdempotencyReplayRetain) (IdempotencyReplay, error) {
	var replay IdempotencyReplay
	var lastReplayedAt sql.NullTime
	err := s.db.QueryRowContext(ctx, `
		INSERT INTO idempotency_replays (
			scope, idempotency_key, request_hash, principal_hash, method, path,
			status_code, content_type, response_body, retention_until
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
		ON CONFLICT (scope, idempotency_key) DO UPDATE
		SET request_hash = EXCLUDED.request_hash,
			principal_hash = EXCLUDED.principal_hash,
			method = EXCLUDED.method,
			path = EXCLUDED.path,
			status_code = EXCLUDED.status_code,
			content_type = EXCLUDED.content_type,
			response_body = EXCLUDED.response_body,
			retention_until = EXCLUDED.retention_until,
			created_at = now(),
			last_replayed_at = NULL,
			replay_count = 0
		WHERE idempotency_replays.retention_until <= now()
		RETURNING scope, idempotency_key, request_hash, principal_hash, method, path,
			status_code, content_type, response_body, retention_until, created_at,
			last_replayed_at, replay_count`,
		strings.TrimSpace(input.Scope),
		strings.TrimSpace(input.IdempotencyKey),
		input.RequestHash,
		input.PrincipalHash,
		input.Method,
		input.Path,
		input.StatusCode,
		input.ContentType,
		input.ResponseBody,
		input.RetentionUntil.UTC(),
	).Scan(
		&replay.Scope,
		&replay.IdempotencyKey,
		&replay.RequestHash,
		&replay.PrincipalHash,
		&replay.Method,
		&replay.Path,
		&replay.StatusCode,
		&replay.ContentType,
		&replay.ResponseBody,
		&replay.RetentionUntil,
		&replay.CreatedAt,
		&lastReplayedAt,
		&replay.ReplayCount,
	)
	if err == nil {
		if lastReplayedAt.Valid {
			replay.LastReplayedAt = lastReplayedAt.Time
		}
		return replay, nil
	}
	if !errorsIsNoRows(err) {
		return IdempotencyReplay{}, err
	}
	return s.getIdempotencyReplayNoTouch(ctx, input.Scope, input.IdempotencyKey)
}

func (s *PostgresStore) PurgeExpiredIdempotencyReplays(ctx context.Context, cutoff time.Time) (int64, error) {
	result, err := s.db.ExecContext(ctx, `
		DELETE FROM idempotency_replays
		WHERE retention_until <= $1`, cutoff.UTC())
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

func errorsIsNoRows(err error) bool {
	return err == sql.ErrNoRows
}

func (s *PostgresStore) getIdempotencyReplayNoTouch(ctx context.Context, scope string, idempotencyKey string) (IdempotencyReplay, error) {
	var replay IdempotencyReplay
	var lastReplayedAt sql.NullTime
	err := s.db.QueryRowContext(ctx, `
		SELECT scope, idempotency_key, request_hash, principal_hash, method, path,
			status_code, content_type, response_body, retention_until, created_at,
			last_replayed_at, replay_count
		FROM idempotency_replays
		WHERE scope = $1
		  AND idempotency_key = $2
		  AND retention_until > now()`,
		strings.TrimSpace(scope), strings.TrimSpace(idempotencyKey),
	).Scan(
		&replay.Scope,
		&replay.IdempotencyKey,
		&replay.RequestHash,
		&replay.PrincipalHash,
		&replay.Method,
		&replay.Path,
		&replay.StatusCode,
		&replay.ContentType,
		&replay.ResponseBody,
		&replay.RetentionUntil,
		&replay.CreatedAt,
		&lastReplayedAt,
		&replay.ReplayCount,
	)
	if err != nil {
		return IdempotencyReplay{}, mapReadErr(err)
	}
	if lastReplayedAt.Valid {
		replay.LastReplayedAt = lastReplayedAt.Time
	}
	return replay, nil
}
