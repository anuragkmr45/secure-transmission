package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"hexdns.local/manager-api/internal/audit"
)

func (s *PostgresStore) ListNodeDesiredStateDeliveryTasks(ctx context.Context, nodeID string, filter NodeDesiredStateDeliveryTaskFilter) ([]NodeDesiredStateDeliveryTask, error) {
	if strings.TrimSpace(nodeID) == "" {
		return nil, ErrNotFound
	}
	normalized, err := normalizeNodeDesiredStateDeliveryTaskFilter(filter)
	if err != nil {
		return nil, ErrConflict
	}
	if _, err := getNodeByID(ctx, s.db, nodeID); err != nil {
		return nil, mapReadErr(err)
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id::text, node_id::text, delivery_id, generation, status, available_at,
		       attempt_count, max_attempts, claim_expires_at, COALESCE(last_error_code, ''),
		       delivered_at, dead_lettered_at, superseded_at, created_at, updated_at
		FROM node_desired_state_delivery_tasks
		WHERE node_id = $1 AND ($2 = '' OR status = $2)
		ORDER BY generation, created_at, id
		LIMIT $3`, nodeID, string(normalized.Status), normalized.Limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]NodeDesiredStateDeliveryTask, 0)
	for rows.Next() {
		item, err := scanNodeDesiredStateDeliveryTask(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (s *PostgresStore) DispositionNodeDesiredStateDelivery(ctx context.Context, nodeID string, taskID string, input NodeDesiredStateDeliveryDisposition, event audit.Event) (NodeDesiredStateDeliveryTask, error) {
	if strings.TrimSpace(nodeID) == "" || strings.TrimSpace(taskID) == "" || strings.TrimSpace(event.IdempotencyKey) == "" {
		return NodeDesiredStateDeliveryTask{}, ErrConflict
	}
	if err := ValidateNodeDesiredStateDeliveryDisposition(input); err != nil {
		return NodeDesiredStateDeliveryTask{}, ErrConflict
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return NodeDesiredStateDeliveryTask{}, err
	}
	defer rollback(tx)
	if _, err := getNodeByID(ctx, tx, nodeID); err != nil {
		return NodeDesiredStateDeliveryTask{}, mapReadErr(err)
	}
	current, err := scanNodeDesiredStateDeliveryTask(tx.QueryRowContext(ctx, `
		SELECT id::text, node_id::text, delivery_id, generation, status, available_at,
		       attempt_count, max_attempts, claim_expires_at, COALESCE(last_error_code, ''),
		       delivered_at, dead_lettered_at, superseded_at, created_at, updated_at
		FROM node_desired_state_delivery_tasks
		WHERE id = $1 AND node_id = $2
		FOR UPDATE`, taskID, nodeID))
	if err != nil {
		return NodeDesiredStateDeliveryTask{}, mapReadErr(err)
	}
	if current.Status != NodeDesiredStateTaskDeadLetter {
		return NodeDesiredStateDeliveryTask{}, ErrConflict
	}

	var updated NodeDesiredStateDeliveryTask
	switch input.Action {
	case NodeDesiredStateDispositionRetry:
		updated, err = scanNodeDesiredStateDeliveryTask(tx.QueryRowContext(ctx, `
			UPDATE node_desired_state_delivery_tasks
			SET status = 'pending', available_at = now(), attempt_count = 0,
			    claim_token_hash = NULL, claim_expires_at = NULL, last_error_code = NULL,
			    delivered_at = NULL, dead_lettered_at = NULL, superseded_at = NULL
			WHERE id = $1 AND node_id = $2 AND status = 'dead_letter'
			RETURNING id::text, node_id::text, delivery_id, generation, status, available_at,
			          attempt_count, max_attempts, claim_expires_at, COALESCE(last_error_code, ''),
			          delivered_at, dead_lettered_at, superseded_at, created_at, updated_at`, taskID, nodeID))
	case NodeDesiredStateDispositionSupersede:
		updated, err = scanNodeDesiredStateDeliveryTask(tx.QueryRowContext(ctx, `
			UPDATE node_desired_state_delivery_tasks
			SET status = 'superseded', claim_token_hash = NULL, claim_expires_at = NULL,
			    last_error_code = NULL, delivered_at = NULL, dead_lettered_at = NULL,
			    superseded_at = now()
			WHERE id = $1 AND node_id = $2 AND status = 'dead_letter'
			RETURNING id::text, node_id::text, delivery_id, generation, status, available_at,
			          attempt_count, max_attempts, claim_expires_at, COALESCE(last_error_code, ''),
			          delivered_at, dead_lettered_at, superseded_at, created_at, updated_at`, taskID, nodeID))
	}
	if err != nil {
		return NodeDesiredStateDeliveryTask{}, mapWriteErr(err)
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO node_desired_state_delivery_dispositions (
			task_id, node_id, action, reason, previous_status, resulting_status,
			actor_id, actor_type, idempotency_key
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		taskID, nodeID, input.Action, input.Reason, current.Status, updated.Status,
		event.ActorID, event.ActorType, event.IdempotencyKey); err != nil {
		return NodeDesiredStateDeliveryTask{}, mapWriteErr(err)
	}
	event.ObjectID = taskID
	event.BeforeValue = map[string]any{
		"taskId": taskID, "nodeId": nodeID, "deliveryId": current.DeliveryID,
		"generation": current.Generation, "status": current.Status,
	}
	event.AfterValue = map[string]any{
		"taskId": taskID, "nodeId": nodeID, "deliveryId": updated.DeliveryID,
		"generation": updated.Generation, "status": updated.Status,
		"action": input.Action, "reason": input.Reason,
	}
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return NodeDesiredStateDeliveryTask{}, err
	}
	if err := tx.Commit(); err != nil {
		return NodeDesiredStateDeliveryTask{}, err
	}
	return updated, nil
}

func scanNodeDesiredStateDeliveryTask(scanner interface{ Scan(dest ...any) error }) (NodeDesiredStateDeliveryTask, error) {
	var task NodeDesiredStateDeliveryTask
	var status string
	err := scanner.Scan(
		&task.ID,
		&task.NodeID,
		&task.DeliveryID,
		&task.Generation,
		&status,
		&sqlTime{target: &task.AvailableAt},
		&task.AttemptCount,
		&task.MaxAttempts,
		&sqlTime{target: &task.ClaimExpiresAt},
		&task.LastErrorCode,
		&sqlTime{target: &task.DeliveredAt},
		&sqlTime{target: &task.DeadLetteredAt},
		&sqlTime{target: &task.SupersededAt},
		&sqlTime{target: &task.CreatedAt},
		&sqlTime{target: &task.UpdatedAt},
	)
	if err != nil {
		return NodeDesiredStateDeliveryTask{}, err
	}
	task.Status = NodeDesiredStateDeliveryTaskStatus(status)
	return task, nil
}

func (s *PostgresStore) ClaimNodeDesiredStateDelivery(ctx context.Context, nodeID string, now time.Time, leaseDuration time.Duration, event audit.Event) (NodeDesiredStateClaim, error) {
	if nodeID == "" || leaseDuration <= 0 {
		return NodeDesiredStateClaim{}, ErrConflict
	}
	now = now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return NodeDesiredStateClaim{}, err
	}
	defer rollback(tx)

	rows, err := tx.QueryContext(ctx, `
		SELECT id::text, attempt_count, max_attempts
		FROM node_desired_state_delivery_tasks
		WHERE node_id = $1 AND status = 'claimed' AND claim_expires_at <= $2
		ORDER BY generation, created_at, id
		FOR UPDATE`, nodeID, now)
	if err != nil {
		return NodeDesiredStateClaim{}, err
	}
	type expiredClaim struct {
		id                        string
		attemptCount, maxAttempts int
	}
	var expired []expiredClaim
	for rows.Next() {
		var item expiredClaim
		if err := rows.Scan(&item.id, &item.attemptCount, &item.maxAttempts); err != nil {
			rows.Close()
			return NodeDesiredStateClaim{}, err
		}
		expired = append(expired, item)
	}
	if err := rows.Close(); err != nil {
		return NodeDesiredStateClaim{}, err
	}
	if err := rows.Err(); err != nil {
		return NodeDesiredStateClaim{}, err
	}
	for _, item := range expired {
		if item.attemptCount >= item.maxAttempts {
			if _, err := tx.ExecContext(ctx, `
				UPDATE node_desired_state_delivery_tasks
				SET status = 'dead_letter', claim_token_hash = NULL, claim_expires_at = NULL,
					last_error_code = 'DESIRED_STATE_CLAIM_EXPIRED_MAX_ATTEMPTS', dead_lettered_at = $2
				WHERE id = $1`, item.id, now); err != nil {
				return NodeDesiredStateClaim{}, mapWriteErr(err)
			}
			continue
		}
		availableAt := now.Add(nodeDesiredStateRetryBackoff(item.id, item.attemptCount))
		if _, err := tx.ExecContext(ctx, `
			UPDATE node_desired_state_delivery_tasks
			SET status = 'retry_wait', available_at = $2, claim_token_hash = NULL, claim_expires_at = NULL,
				last_error_code = 'DESIRED_STATE_CLAIM_EXPIRED'
			WHERE id = $1`, item.id, availableAt); err != nil {
			return NodeDesiredStateClaim{}, mapWriteErr(err)
		}
	}
	if err := supersedeOlderNodeDesiredStateDeliveryTasksCoveredByLatestZoneSnapshotTx(ctx, tx, nodeID, now); err != nil {
		return NodeDesiredStateClaim{}, mapWriteErr(err)
	}

	rawToken, tokenHash, err := newNodeDesiredStateClaimToken()
	if err != nil {
		return NodeDesiredStateClaim{}, err
	}
	claim := NodeDesiredStateClaim{}
	var deliveryID string
	err = tx.QueryRowContext(ctx, `
		WITH candidate AS (
			SELECT task.id
			FROM node_desired_state_delivery_tasks task
			WHERE task.node_id = $1
			  AND task.status IN ('pending', 'retry_wait')
			  AND task.available_at <= $2
			  AND task.attempt_count < task.max_attempts
			  AND NOT EXISTS (
				SELECT 1
				FROM node_desired_state_delivery_tasks earlier
				WHERE earlier.node_id = task.node_id
				  AND earlier.generation < task.generation
				  AND earlier.status IN ('pending', 'claimed', 'retry_wait')
			  )
			ORDER BY task.generation, task.created_at, task.id
			FOR UPDATE SKIP LOCKED
			LIMIT 1
		)
		UPDATE node_desired_state_delivery_tasks task
		SET status = 'claimed', claim_token_hash = $3,
			claim_expires_at = $2 + $4::interval,
			attempt_count = task.attempt_count + 1,
			last_error_code = NULL
		FROM candidate
		WHERE task.id = candidate.id
		RETURNING task.id::text, task.delivery_id, task.claim_expires_at,
			task.attempt_count, task.max_attempts`,
		nodeID, now, tokenHash, postgresInterval(leaseDuration)).Scan(
		&claim.TaskID, &deliveryID, &sqlTime{target: &claim.ClaimExpiresAt}, &claim.Attempt, &claim.MaxAttempts,
	)
	if errors.Is(err, sql.ErrNoRows) {
		if err := tx.Commit(); err != nil {
			return NodeDesiredStateClaim{}, err
		}
		return NodeDesiredStateClaim{}, ErrNotFound
	}
	if err != nil {
		return NodeDesiredStateClaim{}, mapWriteErr(err)
	}
	delivery, err := getNodeDesiredStateDelivery(ctx, tx, nodeID, deliveryID)
	if err != nil {
		return NodeDesiredStateClaim{}, err
	}
	queuedACMEIntents, err := markACMEDNS01ChallengeIntentsQueuedForDeliveryTx(ctx, tx, deliveryID, delivery.Generation, now, event)
	if err != nil {
		return NodeDesiredStateClaim{}, err
	}
	claim.ClaimToken = rawToken
	claim.ServerTime = now.Format(time.RFC3339Nano)
	claim.DesiredState = delivery.DesiredState
	event.ObjectID = nodeID
	event.AfterValue = map[string]any{
		"taskId": claim.TaskID, "deliveryId": deliveryID, "generation": delivery.Generation,
		"attempt": claim.Attempt, "maxAttempts": claim.MaxAttempts, "claimExpiresAt": claim.ClaimExpiresAt,
		"expiredClaimsRecovered": len(expired),
		"acmeDNS01IntentsQueued": queuedACMEIntents,
	}
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return NodeDesiredStateClaim{}, err
	}
	if err := tx.Commit(); err != nil {
		return NodeDesiredStateClaim{}, err
	}
	return claim, nil
}

func (s *PostgresStore) RenewNodeDesiredStateDeliveryClaim(ctx context.Context, nodeID string, taskID string, claimToken string, now time.Time, leaseDuration time.Duration, event audit.Event) (NodeDesiredStateClaimRenewal, error) {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" || !validNodeDesiredStateClaimIdentity(taskID) || !validNodeDesiredStateClaimIdentity(claimToken) || leaseDuration <= 0 {
		return NodeDesiredStateClaimRenewal{}, ErrDeliveryClaim
	}
	now = now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return NodeDesiredStateClaimRenewal{}, err
	}
	defer rollback(tx)
	var renewal NodeDesiredStateClaimRenewal
	var deliveryID string
	var generation int64
	var attempt int
	var previousExpiry time.Time
	err = tx.QueryRowContext(ctx, `
		SELECT delivery_id, generation, attempt_count, claim_expires_at
		FROM node_desired_state_delivery_tasks
		WHERE id = $1 AND node_id = $2 AND status = 'claimed'
		  AND claim_token_hash = $3 AND claim_expires_at > $4
		FOR UPDATE`, taskID, nodeID, hashNodeDesiredStateClaimToken(claimToken), now).Scan(
		&deliveryID, &generation, &attempt, &previousExpiry,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return NodeDesiredStateClaimRenewal{}, ErrDeliveryClaim
	}
	if err != nil {
		return NodeDesiredStateClaimRenewal{}, mapReadErr(err)
	}
	newExpiry := now.Add(leaseDuration)
	if !newExpiry.After(previousExpiry) {
		return NodeDesiredStateClaimRenewal{}, ErrDeliveryClaim
	}
	err = tx.QueryRowContext(ctx, `
		UPDATE node_desired_state_delivery_tasks
		SET claim_expires_at = $3::timestamptz
		WHERE id = $1 AND node_id = $2 AND status = 'claimed'
		RETURNING id::text, claim_expires_at`,
		taskID, nodeID, newExpiry).Scan(
		&renewal.TaskID, &sqlTime{target: &renewal.ClaimExpiresAt},
	)
	if err != nil {
		return NodeDesiredStateClaimRenewal{}, mapWriteErr(err)
	}
	renewal.ServerTime = now.Format(time.RFC3339Nano)
	event.ObjectID = nodeID
	event.AfterValue = map[string]any{
		"taskId": renewal.TaskID, "deliveryId": deliveryID, "generation": generation,
		"attempt": attempt, "previousClaimExpiresAt": previousExpiry.UTC().Format(time.RFC3339Nano),
		"claimExpiresAt": renewal.ClaimExpiresAt,
	}
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return NodeDesiredStateClaimRenewal{}, err
	}
	if err := tx.Commit(); err != nil {
		return NodeDesiredStateClaimRenewal{}, err
	}
	return renewal, nil
}
