package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/dns"
	"hexdns.local/manager-api/internal/models"
)

const zoneProviderMutationSelect = `
	SELECT id::text, zone_id::text, zone_name, provider, actor_id, actor_type, operation, lane, scope,
		COALESCE(idempotency_key, ''), record_name, record_type, manager_state_hash, manager_zone_metadata_hash, expected_state_hash, observed_state_hash,
		observed_serial, status, error_code, dispatch_started_at, finished_at,
		created_at, updated_at
	FROM zone_provider_mutation_attempts`

func (s *PostgresStore) BeginZoneProviderMutation(ctx context.Context, input ZoneProviderMutationStart, event audit.Event) (ZoneProviderMutationAttempt, error) {
	input, err := validateZoneProviderMutationStart(input)
	if err != nil {
		return ZoneProviderMutationAttempt{}, err
	}
	if err := validateZoneProviderMutationActorIdentity(event.ActorID, event.ActorType); err != nil {
		return ZoneProviderMutationAttempt{}, err
	}
	if err := validateZoneProviderMutationAuditEvidence(event, "zone.provider_mutation.started", "success"); err != nil {
		return ZoneProviderMutationAttempt{}, err
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return ZoneProviderMutationAttempt{}, err
	}
	defer rollback(tx)
	zone, err := zoneForDesiredState(ctx, tx, input.ZoneID, true)
	if err != nil {
		return ZoneProviderMutationAttempt{}, err
	}
	if dns.CanonicalZoneName(zone.Name) != input.ZoneName {
		return ZoneProviderMutationAttempt{}, ErrConflict
	}
	managerState, managed, err := zoneDesiredStateTx(ctx, tx, zone)
	if err != nil {
		return ZoneProviderMutationAttempt{}, err
	}
	if managed {
		return ZoneProviderMutationAttempt{}, ErrZoneChangeSetManaged
	}
	if managerState.DesiredZoneHash != input.ManagerStateHash {
		return ZoneProviderMutationAttempt{}, ErrConflict
	}
	managerZoneMetadataHash, err := dns.CanonicalZoneMetadataHash(dns.Zone{Name: zone.Name, Kind: zone.Type})
	if err != nil {
		return ZoneProviderMutationAttempt{}, err
	}
	if managerZoneMetadataHash != input.ManagerZoneMetadataHash {
		return ZoneProviderMutationAttempt{}, ErrConflict
	}
	if input.IdempotencyKey != "" {
		retained, replayErr := getZoneProviderMutationByIdempotencyTx(ctx, tx, input.ZoneID, input.IdempotencyKey, true)
		if replayErr == nil {
			if !zoneProviderMutationStartMatches(retained, input) {
				return ZoneProviderMutationAttempt{}, ErrConflict
			}
			if retained.ActorID != event.ActorID || retained.ActorType != event.ActorType {
				return ZoneProviderMutationAttempt{}, ErrConflict
			}
			switch retained.Status {
			case ZoneProviderMutationSucceeded:
				retained.Replayed = true
				if err := tx.Commit(); err != nil {
					return ZoneProviderMutationAttempt{}, err
				}
				return retained, nil
			case ZoneProviderMutationDispatching, ZoneProviderMutationAmbiguous:
				return ZoneProviderMutationAttempt{}, ErrZoneProviderMutationUnresolved
			default:
				return ZoneProviderMutationAttempt{}, ErrConflict
			}
		}
		if !errors.Is(replayErr, ErrNotFound) {
			return ZoneProviderMutationAttempt{}, replayErr
		}
	}
	if unresolved, err := zoneProviderMutationUnresolvedTx(ctx, tx, input.ZoneID); err != nil {
		return ZoneProviderMutationAttempt{}, err
	} else if unresolved {
		return ZoneProviderMutationAttempt{}, ErrZoneProviderMutationUnresolved
	}

	row := tx.QueryRowContext(ctx, `
		INSERT INTO zone_provider_mutation_attempts (
			zone_id, zone_name, provider, actor_id, actor_type, operation, lane, scope, idempotency_key, record_name, record_type,
			manager_state_hash, manager_zone_metadata_hash, expected_state_hash, status
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NULLIF($9, ''), NULLIF($10, ''), NULLIF($11, ''), $12, $13, $14, 'dispatching')
		RETURNING id::text, zone_id::text, zone_name, provider, actor_id, actor_type, operation, lane, scope,
			COALESCE(idempotency_key, ''), record_name, record_type, manager_state_hash, manager_zone_metadata_hash, expected_state_hash, observed_state_hash,
			observed_serial, status, error_code, dispatch_started_at, finished_at,
			created_at, updated_at`,
		input.ZoneID, input.ZoneName, input.Provider, event.ActorID, event.ActorType, input.Operation, input.Lane, input.Scope,
		input.IdempotencyKey, input.RecordName, string(input.RecordType), input.ManagerStateHash, input.ManagerZoneMetadataHash, input.ExpectedStateHash)
	attempt, err := scanZoneProviderMutation(row)
	if err != nil {
		return ZoneProviderMutationAttempt{}, mapWriteErr(err)
	}
	event = zoneProviderMutationAuditEvent(event, attempt, "started", "", "")
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return ZoneProviderMutationAttempt{}, err
	}
	if err := tx.Commit(); err != nil {
		return ZoneProviderMutationAttempt{}, err
	}
	return attempt, nil
}

func (s *PostgresStore) FinishZoneProviderMutation(ctx context.Context, id string, input ZoneProviderMutationFinish, event audit.Event) (ZoneProviderMutationAttempt, error) {
	input = normalizeZoneProviderMutationFinish(input)
	if err := validateZoneProviderMutationActorIdentity(event.ActorID, event.ActorType); err != nil {
		return ZoneProviderMutationAttempt{}, err
	}
	if err := validateZoneProviderMutationAuditEvidence(event, "zone.provider_mutation."+string(input.Status), zoneProviderMutationAuditResult(input.Status)); err != nil {
		return ZoneProviderMutationAttempt{}, err
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return ZoneProviderMutationAttempt{}, err
	}
	defer rollback(tx)
	attempt, err := getZoneProviderMutationTx(ctx, tx, id, true)
	if err != nil {
		return ZoneProviderMutationAttempt{}, err
	}
	if attempt.ActorID != event.ActorID || attempt.ActorType != event.ActorType {
		return ZoneProviderMutationAttempt{}, ErrConflict
	}
	if attempt.Status != ZoneProviderMutationDispatching {
		if !zoneProviderMutationFinishMatches(attempt, input) {
			return ZoneProviderMutationAttempt{}, ErrConflict
		}
		if err := tx.Commit(); err != nil {
			return ZoneProviderMutationAttempt{}, err
		}
		return attempt, nil
	}
	if err := validateZoneProviderMutationFinish(attempt, input); err != nil {
		return ZoneProviderMutationAttempt{}, err
	}
	row := tx.QueryRowContext(ctx, `
		UPDATE zone_provider_mutation_attempts
		SET status = $2,
			observed_state_hash = NULLIF($3, ''),
			observed_serial = CASE WHEN NULLIF($3, '') IS NULL AND $4 = 0 THEN NULL ELSE $4 END,
			error_code = NULLIF($5, ''), finished_at = now()
		WHERE id = $1 AND status = 'dispatching'
		RETURNING id::text, zone_id::text, zone_name, provider, actor_id, actor_type, operation, lane, scope,
			COALESCE(idempotency_key, ''), record_name, record_type, manager_state_hash, manager_zone_metadata_hash, expected_state_hash, observed_state_hash,
			observed_serial, status, error_code, dispatch_started_at, finished_at,
			created_at, updated_at`, id, string(input.Status), input.ObservedStateHash, input.ObservedSerial, input.ErrorCode)
	finished, err := scanZoneProviderMutation(row)
	if err != nil {
		return ZoneProviderMutationAttempt{}, mapWriteErr(err)
	}
	event = zoneProviderMutationAuditEvent(event, finished, string(input.Status), input.ErrorCode, "")
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return ZoneProviderMutationAttempt{}, err
	}
	if err := tx.Commit(); err != nil {
		return ZoneProviderMutationAttempt{}, err
	}
	return finished, nil
}

func (s *PostgresStore) GetZoneProviderMutation(ctx context.Context, id string) (ZoneProviderMutationAttempt, error) {
	return getZoneProviderMutationTx(ctx, s.db, id, false)
}

func (s *PostgresStore) ListUnresolvedZoneProviderMutations(ctx context.Context, zoneID string) ([]ZoneProviderMutationAttempt, error) {
	if zoneID == "" || zoneID != strings.TrimSpace(zoneID) {
		return nil, ErrNotFound
	}
	if _, err := zoneForDesiredState(ctx, s.db, zoneID, false); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, zoneProviderMutationSelect+`
		WHERE zone_id = $1 AND status IN ('dispatching', 'ambiguous')
		ORDER BY created_at, id`, zoneID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	attempts := make([]ZoneProviderMutationAttempt, 0, 1)
	for rows.Next() {
		attempt, scanErr := scanZoneProviderMutation(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		attempts = append(attempts, attempt)
	}
	return attempts, rows.Err()
}

func (s *PostgresStore) ReconcileZoneProviderMutation(ctx context.Context, zoneID string, attemptID string, input ZoneProviderMutationReconciliation, event audit.Event) (ZoneProviderMutationAttempt, error) {
	trimmedZoneID := strings.TrimSpace(zoneID)
	trimmedAttemptID := strings.TrimSpace(attemptID)
	input = normalizeZoneProviderMutationReconciliation(input)
	if zoneID == "" || attemptID == "" || zoneID != trimmedZoneID || attemptID != trimmedAttemptID ||
		validateZoneProviderMutationIdempotencyKey(event.IdempotencyKey, true) != nil ||
		validateZoneProviderMutationActorIdentity(event.ActorID, event.ActorType) != nil ||
		validateZoneProviderMutationAuditEvidence(event, "zone.provider_mutation.reconciled", "success") != nil {
		return ZoneProviderMutationAttempt{}, ErrConflict
	}
	if err := ValidateZoneProviderMutationReconciliation(input); err != nil {
		return ZoneProviderMutationAttempt{}, ErrConflict
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return ZoneProviderMutationAttempt{}, err
	}
	defer rollback(tx)
	attempt, err := getZoneProviderMutationTx(ctx, tx, attemptID, true)
	if err != nil {
		return ZoneProviderMutationAttempt{}, err
	}
	if attempt.ZoneID != zoneID {
		return ZoneProviderMutationAttempt{}, ErrNotFound
	}
	var retainedAction, retainedReason, retainedActorID, retainedActorType string
	var retainedHash sql.NullString
	var retainedSerial int64
	replayErr := tx.QueryRowContext(ctx, `
			SELECT action, reason, observed_state_hash, observed_serial, actor_id, actor_type
			FROM zone_provider_mutation_reconciliations
			WHERE attempt_id = $1 AND idempotency_key = $2`, attemptID, event.IdempotencyKey).
		Scan(&retainedAction, &retainedReason, &retainedHash, &retainedSerial, &retainedActorID, &retainedActorType)
	if replayErr == nil {
		if retainedAction != ZoneProviderMutationReconciliationVerifiedSuccess ||
			!retainedHash.Valid ||
			retainedReason != input.Reason || retainedHash.String != input.ObservedStateHash || retainedSerial != input.ObservedSerial ||
			retainedActorID != event.ActorID || retainedActorType != event.ActorType ||
			attempt.Status != ZoneProviderMutationSucceeded || attempt.ObservedStateHash != input.ObservedStateHash || attempt.ObservedSerial != input.ObservedSerial {
			return ZoneProviderMutationAttempt{}, ErrConflict
		}
		if err := tx.Commit(); err != nil {
			return ZoneProviderMutationAttempt{}, err
		}
		return attempt, nil
	}
	if !errors.Is(replayErr, sql.ErrNoRows) {
		return ZoneProviderMutationAttempt{}, replayErr
	}
	if attempt.Status != ZoneProviderMutationAmbiguous || input.ObservedStateHash != attempt.ExpectedStateHash {
		return ZoneProviderMutationAttempt{}, ErrConflict
	}
	if providerMutationRequiresSerialEvidence(attempt.Operation) && input.ObservedSerial <= 0 {
		return ZoneProviderMutationAttempt{}, ErrConflict
	}
	before := attempt
	row := tx.QueryRowContext(ctx, `
		UPDATE zone_provider_mutation_attempts
		SET status = 'succeeded', observed_state_hash = $3, observed_serial = $4,
			error_code = NULL, finished_at = now()
		WHERE id = $1 AND zone_id = $2 AND status = 'ambiguous'
		RETURNING id::text, zone_id::text, zone_name, provider, actor_id, actor_type, operation, lane, scope,
			COALESCE(idempotency_key, ''), record_name, record_type, manager_state_hash, manager_zone_metadata_hash, expected_state_hash, observed_state_hash,
			observed_serial, status, error_code, dispatch_started_at, finished_at,
			created_at, updated_at`, attemptID, zoneID, input.ObservedStateHash, input.ObservedSerial)
	reconciled, err := scanZoneProviderMutation(row)
	if err != nil {
		return ZoneProviderMutationAttempt{}, mapWriteErr(err)
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO zone_provider_mutation_reconciliations (
			attempt_id, zone_id, action, reason, previous_status, resulting_status,
			observed_state_hash, observed_serial, actor_id, actor_type, idempotency_key
		)
		VALUES ($1, $2, 'verified_success', $3, 'ambiguous', 'succeeded', $4, $5, $6, $7, $8)`,
		attemptID, zoneID, input.Reason, input.ObservedStateHash, input.ObservedSerial,
		event.ActorID, event.ActorType, event.IdempotencyKey); err != nil {
		return ZoneProviderMutationAttempt{}, mapWriteErr(err)
	}
	event = zoneProviderMutationReconciliationAuditEvent(event, before, reconciled, input)
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return ZoneProviderMutationAttempt{}, err
	}
	if err := tx.Commit(); err != nil {
		return ZoneProviderMutationAttempt{}, err
	}
	return reconciled, nil
}

func (s *PostgresStore) ClearZoneProviderMutation(ctx context.Context, zoneID string, attemptID string, input ZoneProviderMutationClear, event audit.Event) (ZoneProviderMutationAttempt, error) {
	trimmedZoneID := strings.TrimSpace(zoneID)
	trimmedAttemptID := strings.TrimSpace(attemptID)
	input = normalizeZoneProviderMutationClear(input)
	if zoneID == "" || attemptID == "" || zoneID != trimmedZoneID || attemptID != trimmedAttemptID ||
		validateZoneProviderMutationIdempotencyKey(event.IdempotencyKey, true) != nil ||
		validateZoneProviderMutationActorIdentity(event.ActorID, event.ActorType) != nil ||
		validateZoneProviderMutationAuditEvidence(event, "zone.provider_mutation.cleared", "success") != nil {
		return ZoneProviderMutationAttempt{}, ErrConflict
	}
	if err := ValidateZoneProviderMutationClear(input); err != nil {
		return ZoneProviderMutationAttempt{}, ErrConflict
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return ZoneProviderMutationAttempt{}, err
	}
	defer rollback(tx)
	attempt, err := getZoneProviderMutationTx(ctx, tx, attemptID, true)
	if err != nil {
		return ZoneProviderMutationAttempt{}, err
	}
	if attempt.ZoneID != zoneID {
		return ZoneProviderMutationAttempt{}, ErrNotFound
	}
	var retainedAction, retainedReason, retainedActorID, retainedActorType string
	replayErr := tx.QueryRowContext(ctx, `
			SELECT action, reason, actor_id, actor_type
			FROM zone_provider_mutation_reconciliations
			WHERE attempt_id = $1 AND idempotency_key = $2`, attemptID, event.IdempotencyKey).
		Scan(&retainedAction, &retainedReason, &retainedActorID, &retainedActorType)
	if replayErr == nil {
		if retainedAction != ZoneProviderMutationReconciliationOperatorClear ||
			retainedReason != input.Reason ||
			retainedActorID != event.ActorID || retainedActorType != event.ActorType ||
			attempt.Status != ZoneProviderMutationFailed || attempt.ErrorCode != zoneProviderMutationOperatorClearCode ||
			attempt.ObservedStateHash != "" || attempt.ObservedSerial != 0 {
			return ZoneProviderMutationAttempt{}, ErrConflict
		}
		if err := tx.Commit(); err != nil {
			return ZoneProviderMutationAttempt{}, err
		}
		return attempt, nil
	}
	if !errors.Is(replayErr, sql.ErrNoRows) {
		return ZoneProviderMutationAttempt{}, replayErr
	}
	if attempt.Status != ZoneProviderMutationAmbiguous {
		return ZoneProviderMutationAttempt{}, ErrConflict
	}
	before := attempt
	row := tx.QueryRowContext(ctx, `
		UPDATE zone_provider_mutation_attempts
		SET status = 'failed', observed_state_hash = NULL, observed_serial = NULL,
			error_code = $3, finished_at = now()
		WHERE id = $1 AND zone_id = $2 AND status = 'ambiguous'
		RETURNING id::text, zone_id::text, zone_name, provider, actor_id, actor_type, operation, lane, scope,
			COALESCE(idempotency_key, ''), record_name, record_type, manager_state_hash, manager_zone_metadata_hash, expected_state_hash, observed_state_hash,
			observed_serial, status, error_code, dispatch_started_at, finished_at,
			created_at, updated_at`, attemptID, zoneID, zoneProviderMutationOperatorClearCode)
	cleared, err := scanZoneProviderMutation(row)
	if err != nil {
		return ZoneProviderMutationAttempt{}, mapWriteErr(err)
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO zone_provider_mutation_reconciliations (
			attempt_id, zone_id, action, reason, previous_status, resulting_status,
			observed_state_hash, observed_serial, actor_id, actor_type, idempotency_key
		)
		VALUES ($1, $2, 'operator_clear_failed', $3, 'ambiguous', 'failed', NULL, 0, $4, $5, $6)`,
		attemptID, zoneID, input.Reason, event.ActorID, event.ActorType, event.IdempotencyKey); err != nil {
		return ZoneProviderMutationAttempt{}, mapWriteErr(err)
	}
	event = zoneProviderMutationClearAuditEvent(event, before, cleared, input)
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return ZoneProviderMutationAttempt{}, err
	}
	if err := tx.Commit(); err != nil {
		return ZoneProviderMutationAttempt{}, err
	}
	return cleared, nil
}

func (s *PostgresStore) RecoverZoneProviderMutations(ctx context.Context, staleBefore time.Time, event audit.Event) (int, error) {
	if err := validateZoneProviderMutationActorIdentity(event.ActorID, event.ActorType); err != nil {
		return 0, err
	}
	if err := validateZoneProviderMutationIdempotencyKey(event.IdempotencyKey, true); err != nil {
		return 0, err
	}
	if err := validateZoneProviderMutationAuditEvidence(event, "zone.provider_mutation.recovered", "failure"); err != nil {
		return 0, err
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return 0, err
	}
	defer rollback(tx)
	rows, err := tx.QueryContext(ctx, `
		UPDATE zone_provider_mutation_attempts
		SET status = 'ambiguous', error_code = $2, finished_at = now(), updated_at = now()
		WHERE status = 'dispatching' AND dispatch_started_at <= $1
		RETURNING id::text, zone_id::text, zone_name, provider, actor_id, actor_type, operation, lane, scope,
			COALESCE(idempotency_key, ''), record_name, record_type, manager_state_hash, manager_zone_metadata_hash, expected_state_hash, observed_state_hash,
			observed_serial, status, error_code, dispatch_started_at, finished_at,
			created_at, updated_at`, staleBefore.UTC(), zoneProviderMutationRecoveryCode)
	if err != nil {
		return 0, err
	}
	recovered := make([]ZoneProviderMutationAttempt, 0)
	for rows.Next() {
		attempt, scanErr := scanZoneProviderMutation(rows)
		if scanErr != nil {
			rows.Close()
			return 0, scanErr
		}
		recovered = append(recovered, attempt)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	rows.Close()
	for _, attempt := range recovered {
		recoveryEvent := zoneProviderMutationAuditEvent(event, attempt, "ambiguous", zoneProviderMutationRecoveryCode, "")
		if err := appendAuditTx(ctx, tx, recoveryEvent); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return len(recovered), nil
}

func zoneProviderMutationUnresolvedTx(ctx context.Context, q queryer, zoneID string) (bool, error) {
	var unresolved bool
	err := q.QueryRowContext(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM zone_provider_mutation_attempts
			WHERE zone_id = $1 AND status IN ('dispatching', 'ambiguous')
		)`, zoneID).Scan(&unresolved)
	return unresolved, err
}

func getZoneProviderMutationTx(ctx context.Context, q queryer, id string, forUpdate bool) (ZoneProviderMutationAttempt, error) {
	query := zoneProviderMutationSelect + ` WHERE id = $1`
	if forUpdate {
		query += ` FOR UPDATE`
	}
	attempt, err := scanZoneProviderMutation(q.QueryRowContext(ctx, query, id))
	if err != nil {
		return ZoneProviderMutationAttempt{}, mapReadErr(err)
	}
	return attempt, nil
}

func getZoneProviderMutationByIdempotencyTx(ctx context.Context, q queryer, zoneID string, idempotencyKey string, forUpdate bool) (ZoneProviderMutationAttempt, error) {
	query := zoneProviderMutationSelect + ` WHERE zone_id = $1 AND idempotency_key = $2`
	if forUpdate {
		query += ` FOR UPDATE`
	}
	attempt, err := scanZoneProviderMutation(q.QueryRowContext(ctx, query, zoneID, idempotencyKey))
	if err != nil {
		return ZoneProviderMutationAttempt{}, mapReadErr(err)
	}
	return attempt, nil
}

type zoneProviderMutationScanner interface {
	Scan(dest ...any) error
}

func scanZoneProviderMutation(row zoneProviderMutationScanner) (ZoneProviderMutationAttempt, error) {
	var attempt ZoneProviderMutationAttempt
	var recordName, recordType, observedHash, errorCode sql.NullString
	var observedSerial sql.NullInt64
	var startedAt, createdAt, updatedAt time.Time
	var finishedAt sql.NullTime
	err := row.Scan(
		&attempt.ID, &attempt.ZoneID, &attempt.ZoneName, &attempt.Provider, &attempt.ActorID, &attempt.ActorType, &attempt.Operation, &attempt.Lane, &attempt.Scope,
		&attempt.IdempotencyKey, &recordName, &recordType, &attempt.ManagerStateHash, &attempt.ManagerZoneMetadataHash, &attempt.ExpectedStateHash, &observedHash,
		&observedSerial, &attempt.Status, &errorCode, &startedAt, &finishedAt, &createdAt, &updatedAt,
	)
	if err != nil {
		return ZoneProviderMutationAttempt{}, err
	}
	if recordName.Valid {
		attempt.RecordName = recordName.String
	}
	if recordType.Valid {
		attempt.RecordType = models.RecordType(recordType.String)
	}
	if observedHash.Valid {
		attempt.ObservedStateHash = observedHash.String
	}
	if observedSerial.Valid {
		attempt.ObservedSerial = observedSerial.Int64
	}
	if errorCode.Valid {
		attempt.ErrorCode = errorCode.String
	}
	attempt.StartedAt = startedAt.UTC().Format(time.RFC3339Nano)
	if finishedAt.Valid {
		attempt.FinishedAt = finishedAt.Time.UTC().Format(time.RFC3339Nano)
	}
	attempt.CreatedAt = createdAt.UTC().Format(time.RFC3339Nano)
	attempt.UpdatedAt = updatedAt.UTC().Format(time.RFC3339Nano)
	return attempt, nil
}
