package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/models"
)

func (s *PostgresStore) CreateResolverCacheInvalidation(ctx context.Context, input ResolverCacheInvalidationCreate, event audit.Event) (ResolverCacheInvalidationEvent, error) {
	if err := ValidateResolverCacheInvalidationCreate(input); err != nil {
		return ResolverCacheInvalidationEvent{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return ResolverCacheInvalidationEvent{}, err
	}
	defer rollback(tx)
	var zoneExists int
	if err := tx.QueryRowContext(ctx, `SELECT 1 FROM zones WHERE id = $1`, input.ZoneID).Scan(&zoneExists); err != nil {
		return ResolverCacheInvalidationEvent{}, mapReadErr(err)
	}
	if input.ProviderMutationAttemptID != "" {
		existing, existingErr := getResolverCacheInvalidationByProviderAttempt(ctx, tx, input.ProviderMutationAttemptID)
		if existingErr == nil {
			if err := tx.Commit(); err != nil {
				return ResolverCacheInvalidationEvent{}, err
			}
			return existing, nil
		}
		if !errors.Is(existingErr, ErrNotFound) {
			return ResolverCacheInvalidationEvent{}, existingErr
		}
	}
	if input.SourceDeliveryID != "" {
		existing, existingErr := getResolverCacheInvalidationByDelivery(ctx, tx, input.SourceDeliveryID, input.ZoneID)
		if existingErr == nil {
			if err := tx.Commit(); err != nil {
				return ResolverCacheInvalidationEvent{}, err
			}
			return existing, nil
		}
		if !errors.Is(existingErr, ErrNotFound) {
			return ResolverCacheInvalidationEvent{}, existingErr
		}
	}

	var clientCacheNotAfter any
	if input.ClientCacheNotAfter != nil {
		clientCacheNotAfter = input.ClientCacheNotAfter.UTC()
	}
	created, err := scanResolverCacheInvalidationEvent(tx.QueryRowContext(ctx, `
		INSERT INTO resolver_cache_invalidation_events (
			zone_id, zone_name, scope, action, owner_name, record_type,
			expected_state_hash, expected_soa_serial, client_cache_not_after,
			provider_mutation_attempt_id, source_delivery_id
		)
		VALUES ($1, $2, $3, $4, NULLIF($5, ''), NULLIF($6, ''), $7, $8, $9, NULLIF($10, '')::uuid, NULLIF($11, ''))
		RETURNING `+resolverCacheInvalidationEventColumns(),
		input.ZoneID,
		canonicalDNSName(input.ZoneName),
		input.Scope,
		input.Action,
		canonicalRecordOwner(input.OwnerName, input.ZoneName),
		strings.ToUpper(strings.TrimSpace(input.RecordType)),
		input.ExpectedStateHash,
		input.ExpectedSOASerial,
		clientCacheNotAfter,
		input.ProviderMutationAttemptID,
		input.SourceDeliveryID,
	))
	if err != nil {
		return ResolverCacheInvalidationEvent{}, mapWriteErr(err)
	}

	rows, err := tx.QueryContext(ctx, nodeSelectSQL()+`
		WHERE $1 = ANY(n.roles) AND n.status <> $2
		ORDER BY n.hostname, n.id`, models.NodeRoleResolver, models.NodeStatusDisabled)
	if err != nil {
		return ResolverCacheInvalidationEvent{}, err
	}
	nodes := make([]models.Node, 0)
	for rows.Next() {
		node, scanErr := scanNode(rows)
		if scanErr != nil {
			rows.Close()
			return ResolverCacheInvalidationEvent{}, scanErr
		}
		nodes = append(nodes, node)
	}
	if err := rows.Close(); err != nil {
		return ResolverCacheInvalidationEvent{}, err
	}
	if err := rows.Err(); err != nil {
		return ResolverCacheInvalidationEvent{}, err
	}
	for _, node := range nodes {
		status := ResolverCacheInvalidationTaskUnsupported
		if nodeSupportsResolverCacheInvalidation(node) {
			status = ResolverCacheInvalidationTaskPending
			if input.WaitForAuthoritative {
				status = ResolverCacheInvalidationWaitingAuthoritative
			}
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO resolver_cache_invalidation_tasks (event_id, node_id, status, max_attempts)
			VALUES ($1, $2, $3, $4)`, created.ID, node.ID, status, DefaultResolverCacheInvalidationMaxAttempts); err != nil {
			return ResolverCacheInvalidationEvent{}, mapWriteErr(err)
		}
	}
	created, err = loadResolverCacheInvalidationEvent(ctx, tx, created.ID, true)
	if err != nil {
		return ResolverCacheInvalidationEvent{}, err
	}
	created, err = updateResolverCacheInvalidationAggregate(ctx, tx, created)
	if err != nil {
		return ResolverCacheInvalidationEvent{}, err
	}
	event.ObjectID = created.ID
	event.AfterValue = resolverCacheInvalidationAuditValue(created)
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return ResolverCacheInvalidationEvent{}, err
	}
	if err := tx.Commit(); err != nil {
		return ResolverCacheInvalidationEvent{}, err
	}
	return created, nil
}

func (s *PostgresStore) ListZoneResolverCacheInvalidations(ctx context.Context, zoneID string, limit int) ([]ResolverCacheInvalidationEvent, error) {
	if strings.TrimSpace(zoneID) == "" {
		return nil, ErrNotFound
	}
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	var zoneExists int
	if err := s.db.QueryRowContext(ctx, `SELECT 1 FROM zones WHERE id = $1`, zoneID).Scan(&zoneExists); err != nil {
		return nil, mapReadErr(err)
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT `+resolverCacheInvalidationEventColumns()+`
		FROM resolver_cache_invalidation_events
		WHERE zone_id = $1
		ORDER BY created_at DESC, id DESC
		LIMIT $2`, zoneID, limit)
	if err != nil {
		return nil, err
	}
	items := make([]ResolverCacheInvalidationEvent, 0)
	for rows.Next() {
		item, scanErr := scanResolverCacheInvalidationEvent(rows)
		if scanErr != nil {
			rows.Close()
			return nil, scanErr
		}
		items = append(items, item)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range items {
		tasks, taskErr := listResolverCacheInvalidationTasks(ctx, s.db, items[i].ID)
		if taskErr != nil {
			return nil, taskErr
		}
		items[i].Tasks = tasks
		items[i].TargetCount = 0
		items[i].SucceededCount = 0
		items[i].FailedCount = 0
		items[i].UnsupportedCount = 0
		populateResolverCacheCounts(&items[i])
	}
	return items, nil
}

func (s *PostgresStore) ClaimResolverCacheInvalidation(ctx context.Context, nodeID string, now time.Time, leaseDuration time.Duration, event audit.Event) (ResolverCacheInvalidationClaim, error) {
	if strings.TrimSpace(nodeID) == "" || leaseDuration <= 0 {
		return ResolverCacheInvalidationClaim{}, ErrDeliveryClaim
	}
	now = now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return ResolverCacheInvalidationClaim{}, err
	}
	defer rollback(tx)
	if _, err := getNodeByID(ctx, tx, nodeID); err != nil {
		return ResolverCacheInvalidationClaim{}, mapReadErr(err)
	}
	if err := releaseReadyResolverCacheInvalidations(ctx, tx, nodeID, now); err != nil {
		return ResolverCacheInvalidationClaim{}, err
	}
	changedEvents, err := recoverExpiredResolverCacheClaims(ctx, tx, nodeID, now)
	if err != nil {
		return ResolverCacheInvalidationClaim{}, err
	}
	for _, eventID := range changedEvents {
		if err := refreshResolverCacheAggregateByID(ctx, tx, eventID); err != nil {
			return ResolverCacheInvalidationClaim{}, err
		}
	}

	rawToken, tokenHash, err := newResolverCacheClaimToken()
	if err != nil {
		return ResolverCacheInvalidationClaim{}, err
	}
	var claim ResolverCacheInvalidationClaim
	var eventID string
	err = tx.QueryRowContext(ctx, `
		WITH candidate AS (
			SELECT task.id
			FROM resolver_cache_invalidation_tasks task
			WHERE task.node_id = $1
			  AND task.status IN ('pending', 'retry_wait')
			  AND task.available_at <= $2
			  AND task.attempt_count < task.max_attempts
			  AND NOT EXISTS (
				SELECT 1
				FROM resolver_cache_invalidation_tasks earlier
				WHERE earlier.node_id = task.node_id
				  AND (earlier.created_at, earlier.id) < (task.created_at, task.id)
				  AND earlier.status IN ('waiting_authoritative', 'pending', 'claimed', 'retry_wait')
			  )
			ORDER BY task.created_at, task.id
			FOR UPDATE SKIP LOCKED
			LIMIT 1
		)
		UPDATE resolver_cache_invalidation_tasks task
		SET status = 'claimed', claim_token_hash = $3, claim_expires_at = $2 + $4::interval,
		    attempt_count = task.attempt_count + 1, last_error_code = NULL, started_at = COALESCE(started_at, $2)
		FROM candidate
		WHERE task.id = candidate.id
		RETURNING task.id::text, task.event_id::text, task.claim_expires_at,
		          task.attempt_count, task.max_attempts`,
		nodeID, now, tokenHash, postgresInterval(leaseDuration)).Scan(
		&claim.TaskID, &eventID, &sqlTime{target: &claim.ClaimExpiresAt}, &claim.Attempt, &claim.MaxAttempts,
	)
	if errors.Is(err, sql.ErrNoRows) {
		if err := tx.Commit(); err != nil {
			return ResolverCacheInvalidationClaim{}, err
		}
		return ResolverCacheInvalidationClaim{}, ErrNotFound
	}
	if err != nil {
		return ResolverCacheInvalidationClaim{}, mapWriteErr(err)
	}
	claim.Event, err = loadResolverCacheInvalidationEvent(ctx, tx, eventID, false)
	if err != nil {
		return ResolverCacheInvalidationClaim{}, err
	}
	claim.ClaimToken = rawToken
	claim.ServerTime = now.Format(time.RFC3339Nano)
	event.ObjectID = claim.TaskID
	event.AfterValue = map[string]any{
		"taskId": claim.TaskID, "eventId": eventID, "nodeId": nodeID,
		"attempt": claim.Attempt, "maxAttempts": claim.MaxAttempts, "claimExpiresAt": claim.ClaimExpiresAt,
	}
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return ResolverCacheInvalidationClaim{}, err
	}
	if err := tx.Commit(); err != nil {
		return ResolverCacheInvalidationClaim{}, err
	}
	return claim, nil
}

func (s *PostgresStore) RenewResolverCacheInvalidationClaim(ctx context.Context, nodeID string, taskID string, claimToken string, now time.Time, leaseDuration time.Duration, event audit.Event) (ResolverCacheInvalidationClaimRenewal, error) {
	if strings.TrimSpace(nodeID) == "" || strings.TrimSpace(taskID) == "" || !validResolverCacheClaimIdentity(claimToken) || leaseDuration <= 0 {
		return ResolverCacheInvalidationClaimRenewal{}, ErrDeliveryClaim
	}
	now = now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return ResolverCacheInvalidationClaimRenewal{}, err
	}
	defer rollback(tx)
	var previousExpiry time.Time
	err = tx.QueryRowContext(ctx, `
		SELECT claim_expires_at
		FROM resolver_cache_invalidation_tasks
		WHERE id = $1 AND node_id = $2 AND status = 'claimed'
		  AND claim_token_hash = $3 AND claim_expires_at > $4
		FOR UPDATE`, taskID, nodeID, hashResolverCacheClaimToken(claimToken), now).Scan(&previousExpiry)
	if errors.Is(err, sql.ErrNoRows) {
		return ResolverCacheInvalidationClaimRenewal{}, ErrDeliveryClaim
	}
	if err != nil {
		return ResolverCacheInvalidationClaimRenewal{}, mapReadErr(err)
	}
	newExpiry := now.Add(leaseDuration)
	if !newExpiry.After(previousExpiry) {
		return ResolverCacheInvalidationClaimRenewal{}, ErrDeliveryClaim
	}
	var renewal ResolverCacheInvalidationClaimRenewal
	err = tx.QueryRowContext(ctx, `
		UPDATE resolver_cache_invalidation_tasks
		SET claim_expires_at = $3
		WHERE id = $1 AND node_id = $2 AND status = 'claimed'
		RETURNING id::text, claim_expires_at`, taskID, nodeID, newExpiry).Scan(
		&renewal.TaskID, &sqlTime{target: &renewal.ClaimExpiresAt},
	)
	if err != nil {
		return ResolverCacheInvalidationClaimRenewal{}, mapWriteErr(err)
	}
	renewal.ServerTime = now.Format(time.RFC3339Nano)
	event.ObjectID = taskID
	event.AfterValue = map[string]any{"taskId": taskID, "nodeId": nodeID, "claimExpiresAt": renewal.ClaimExpiresAt}
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return ResolverCacheInvalidationClaimRenewal{}, err
	}
	if err := tx.Commit(); err != nil {
		return ResolverCacheInvalidationClaimRenewal{}, err
	}
	return renewal, nil
}

func (s *PostgresStore) RecordResolverCacheInvalidationResult(ctx context.Context, nodeID string, taskID string, input ResolverCacheInvalidationResult, now time.Time, event audit.Event) (ResolverCacheInvalidationTask, error) {
	if err := ValidateResolverCacheInvalidationResult(input); err != nil {
		return ResolverCacheInvalidationTask{}, err
	}
	now = now.UTC()
	startedAt, err := parseOptionalTimestamp(input.StartedAt)
	if err != nil {
		return ResolverCacheInvalidationTask{}, ErrConflict
	}
	finishedAt, err := parseOptionalTimestamp(input.FinishedAt)
	if err != nil || startedAt != nil && finishedAt != nil && finishedAt.Before(*startedAt) {
		return ResolverCacheInvalidationTask{}, ErrConflict
	}
	if startedAt == nil {
		startedAt = &now
	}
	if finishedAt == nil {
		finishedAt = &now
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return ResolverCacheInvalidationTask{}, err
	}
	defer rollback(tx)
	current, claimHash, resultHash, claimExpiry, err := getResolverCacheTaskForUpdate(ctx, tx, nodeID, taskID)
	if err != nil {
		return ResolverCacheInvalidationTask{}, err
	}
	incomingResultHash := hashResolverCacheResult(input)
	if resultHash == incomingResultHash && resolverCacheTaskTerminalOrRetry(current.Status) {
		if err := tx.Commit(); err != nil {
			return ResolverCacheInvalidationTask{}, err
		}
		return current, nil
	}
	if current.Status != ResolverCacheInvalidationTaskClaimed || !claimExpiry.After(now) || !resolverCacheClaimTokenMatches(claimHash, input.ClaimToken) {
		return ResolverCacheInvalidationTask{}, ErrDeliveryClaim
	}
	invalidation, err := loadResolverCacheInvalidationEvent(ctx, tx, current.EventID, false)
	if err != nil {
		return ResolverCacheInvalidationTask{}, err
	}
	succeeded := resolverCacheResultConverged(input, invalidation)
	status := ResolverCacheInvalidationTaskSucceeded
	errorCode := ""
	availableAt := now
	var deadLetteredAt any
	if !succeeded {
		errorCode = resolverCacheResultErrorCode(input, invalidation)
		if current.AttemptCount >= current.MaxAttempts {
			status = ResolverCacheInvalidationTaskDeadLetter
			deadLetteredAt = now
		} else {
			status = ResolverCacheInvalidationTaskRetryWait
			availableAt = now.Add(resolverCacheRetryBackoff(current.ID, current.AttemptCount))
		}
	}
	updated, err := scanResolverCacheInvalidationTask(tx.QueryRowContext(ctx, `
		UPDATE resolver_cache_invalidation_tasks task
		SET status = $3, available_at = $4, claim_token_hash = NULL, claim_expires_at = NULL,
		    result_hash = $5, last_error_code = NULLIF($6, ''),
		    observed_state_hash = NULLIF($7, ''), observed_soa_serial = NULLIF($8, 0),
		    rcode = NULLIF($9, ''), started_at = $10, finished_at = $11, dead_lettered_at = $12
		WHERE task.id = $1 AND task.node_id = $2
		RETURNING `+resolverCacheInvalidationTaskColumns(false),
		taskID, nodeID, status, availableAt, incomingResultHash, errorCode,
		input.ObservedStateHash, input.ObservedSOASerial, strings.ToUpper(strings.TrimSpace(input.RCode)),
		*startedAt, *finishedAt, deadLetteredAt,
	))
	if err != nil {
		return ResolverCacheInvalidationTask{}, mapWriteErr(err)
	}
	if err := refreshResolverCacheAggregateByID(ctx, tx, current.EventID); err != nil {
		return ResolverCacheInvalidationTask{}, err
	}
	event.ObjectID = taskID
	event.AfterValue = resolverCacheTaskAuditValue(updated)
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return ResolverCacheInvalidationTask{}, err
	}
	if err := tx.Commit(); err != nil {
		return ResolverCacheInvalidationTask{}, err
	}
	return updated, nil
}

type resolverCacheQueryer interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

func getResolverCacheInvalidationByProviderAttempt(ctx context.Context, q resolverCacheQueryer, providerAttemptID string) (ResolverCacheInvalidationEvent, error) {
	var id string
	err := q.QueryRowContext(ctx, `
		SELECT id::text
		FROM resolver_cache_invalidation_events
		WHERE provider_mutation_attempt_id = $1`, providerAttemptID).Scan(&id)
	if err != nil {
		return ResolverCacheInvalidationEvent{}, mapReadErr(err)
	}
	return loadResolverCacheInvalidationEvent(ctx, q, id, true)
}

func getResolverCacheInvalidationByDelivery(ctx context.Context, q resolverCacheQueryer, deliveryID string, zoneID string) (ResolverCacheInvalidationEvent, error) {
	var id string
	err := q.QueryRowContext(ctx, `
		SELECT id::text
		FROM resolver_cache_invalidation_events
		WHERE source_delivery_id = $1 AND zone_id = $2`, deliveryID, zoneID).Scan(&id)
	if err != nil {
		return ResolverCacheInvalidationEvent{}, mapReadErr(err)
	}
	return loadResolverCacheInvalidationEvent(ctx, q, id, true)
}

func loadResolverCacheInvalidationEvent(ctx context.Context, q resolverCacheQueryer, id string, withTasks bool) (ResolverCacheInvalidationEvent, error) {
	item, err := scanResolverCacheInvalidationEvent(q.QueryRowContext(ctx, `
		SELECT `+resolverCacheInvalidationEventColumns()+`
		FROM resolver_cache_invalidation_events
		WHERE id = $1`, id))
	if err != nil {
		return ResolverCacheInvalidationEvent{}, mapReadErr(err)
	}
	if withTasks {
		items, taskErr := listResolverCacheInvalidationTasks(ctx, q, id)
		if taskErr != nil {
			return ResolverCacheInvalidationEvent{}, taskErr
		}
		item.Tasks = items
		populateResolverCacheCounts(&item)
	}
	return item, nil
}

func listResolverCacheInvalidationTasks(ctx context.Context, q resolverCacheQueryer, eventID string) ([]ResolverCacheInvalidationTask, error) {
	rows, err := q.QueryContext(ctx, `
		SELECT `+resolverCacheInvalidationTaskColumns(true)+`
		FROM resolver_cache_invalidation_tasks task
		JOIN nodes n ON n.id = task.node_id
		WHERE task.event_id = $1
		ORDER BY task.created_at, task.id`, eventID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]ResolverCacheInvalidationTask, 0)
	for rows.Next() {
		item, scanErr := scanResolverCacheInvalidationTask(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func scanResolverCacheInvalidationEvent(scanner interface{ Scan(dest ...any) error }) (ResolverCacheInvalidationEvent, error) {
	var item ResolverCacheInvalidationEvent
	err := scanner.Scan(
		&item.ID, &item.ZoneID, &item.ZoneName, &item.Scope, &item.Action,
		&item.OwnerName, &item.RecordType, &item.ExpectedStateHash, &item.ExpectedSOASerial,
		&nullableStringTime{target: &item.ClientCacheNotAfter}, &item.AggregateState,
		&item.ProviderMutationAttemptID, &item.SourceDeliveryID, &sqlTime{target: &item.CreatedAt}, &sqlTime{target: &item.UpdatedAt},
	)
	return item, err
}

func resolverCacheInvalidationEventColumns() string {
	return `id::text, zone_id::text, zone_name, scope, action, COALESCE(owner_name, ''),
	        COALESCE(record_type, ''), expected_state_hash, expected_soa_serial,
	        client_cache_not_after, aggregate_state, COALESCE(provider_mutation_attempt_id::text, ''), COALESCE(source_delivery_id, ''),
	        created_at, updated_at`
}

func scanResolverCacheInvalidationTask(scanner interface{ Scan(dest ...any) error }) (ResolverCacheInvalidationTask, error) {
	var item ResolverCacheInvalidationTask
	err := scanner.Scan(
		&item.ID, &item.EventID, &item.NodeID, &item.NodeHostname, &item.Status,
		&sqlTime{target: &item.AvailableAt}, &item.AttemptCount, &item.MaxAttempts,
		&nullableStringTime{target: &item.ClaimExpiresAt}, &item.LastErrorCode,
		&item.ObservedStateHash, &item.ObservedSOASerial, &item.RCode,
		&nullableStringTime{target: &item.StartedAt}, &nullableStringTime{target: &item.FinishedAt},
		&nullableStringTime{target: &item.DeadLetteredAt}, &sqlTime{target: &item.CreatedAt}, &sqlTime{target: &item.UpdatedAt},
	)
	return item, err
}

func resolverCacheInvalidationTaskColumns(withNode bool) string {
	nodeName := `''`
	if withNode {
		nodeName = `n.hostname`
	}
	return `task.id::text, task.event_id::text, task.node_id::text, ` + nodeName + `,
	        task.status, task.available_at, task.attempt_count, task.max_attempts,
	        task.claim_expires_at, COALESCE(task.last_error_code, ''),
	        COALESCE(task.observed_state_hash, ''), COALESCE(task.observed_soa_serial, 0), COALESCE(task.rcode, ''),
	        task.started_at, task.finished_at, task.dead_lettered_at, task.created_at, task.updated_at`
}

func updateResolverCacheInvalidationAggregate(ctx context.Context, tx *sql.Tx, item ResolverCacheInvalidationEvent) (ResolverCacheInvalidationEvent, error) {
	populateResolverCacheCounts(&item)
	_, err := tx.ExecContext(ctx, `
		UPDATE resolver_cache_invalidation_events
		SET aggregate_state = $2
		WHERE id = $1`, item.ID, item.AggregateState)
	return item, err
}

func refreshResolverCacheAggregateByID(ctx context.Context, tx *sql.Tx, eventID string) error {
	item, err := loadResolverCacheInvalidationEvent(ctx, tx, eventID, true)
	if err != nil {
		return err
	}
	_, err = updateResolverCacheInvalidationAggregate(ctx, tx, item)
	return err
}

func releaseReadyResolverCacheInvalidations(ctx context.Context, tx *sql.Tx, nodeID string, now time.Time) error {
	rows, err := tx.QueryContext(ctx, `
		SELECT DISTINCT event_id::text
		FROM resolver_cache_invalidation_tasks
		WHERE node_id = $1 AND status = 'waiting_authoritative'
		ORDER BY event_id::text`, nodeID)
	if err != nil {
		return err
	}
	eventIDs := make([]string, 0)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		eventIDs = append(eventIDs, id)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, eventID := range eventIDs {
		item, err := loadResolverCacheInvalidationEvent(ctx, tx, eventID, false)
		if err != nil {
			return err
		}
		ready, err := resolverCacheAuthoritativeReadyPostgres(ctx, tx, item)
		if err != nil {
			return err
		}
		if !ready {
			continue
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE resolver_cache_invalidation_tasks
			SET status = 'pending', available_at = $3
			WHERE event_id = $1 AND node_id = $2 AND status = 'waiting_authoritative'`, eventID, nodeID, now); err != nil {
			return err
		}
	}
	return nil
}

func resolverCacheAuthoritativeReadyPostgres(ctx context.Context, tx *sql.Tx, item ResolverCacheInvalidationEvent) (bool, error) {
	var targetJSON string
	var policyStatus string
	err := tx.QueryRowContext(ctx, `
		SELECT COALESCE(array_to_json(target_node_ids)::text, '[]'), status
		FROM zone_replication_policies
		WHERE zone_id = $1`, item.ZoneID).Scan(&targetJSON, &policyStatus)
	if errors.Is(err, sql.ErrNoRows) || policyStatus == "disabled" {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	var targets []string
	if err := (&stringSliceJSON{target: &targets}).Scan(targetJSON); err != nil {
		return false, err
	}
	for _, targetID := range targets {
		var status string
		var serialMatch bool
		var targetSerial int64
		err := tx.QueryRowContext(ctx, `
			SELECT status, serial_match, COALESCE(NULLIF(target_soa_serial, 0), NULLIF(soa_serial, 0), 0)
			FROM zone_replication_status
			WHERE zone_id = $1 AND target_node_id = $2
			ORDER BY last_checked_at DESC NULLS LAST, updated_at DESC, id DESC
			LIMIT 1`, item.ZoneID, targetID).Scan(&status, &serialMatch, &targetSerial)
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if !serialMatch || targetSerial < item.ExpectedSOASerial || (status != "in-sync" && status != "healthy") {
			return false, nil
		}
	}
	return true, nil
}

func recoverExpiredResolverCacheClaims(ctx context.Context, tx *sql.Tx, nodeID string, now time.Time) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT id::text, event_id::text, attempt_count, max_attempts
		FROM resolver_cache_invalidation_tasks
		WHERE node_id = $1 AND status = 'claimed' AND claim_expires_at <= $2
		ORDER BY created_at, id
		FOR UPDATE`, nodeID, now)
	if err != nil {
		return nil, err
	}
	type expiredClaim struct {
		id, eventID  string
		attempt, max int
	}
	items := make([]expiredClaim, 0)
	for rows.Next() {
		var item expiredClaim
		if err := rows.Scan(&item.id, &item.eventID, &item.attempt, &item.max); err != nil {
			rows.Close()
			return nil, err
		}
		items = append(items, item)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	changed := make(map[string]struct{})
	for _, item := range items {
		changed[item.eventID] = struct{}{}
		if item.attempt >= item.max {
			if _, err := tx.ExecContext(ctx, `
				UPDATE resolver_cache_invalidation_tasks
				SET status = 'dead_letter', claim_token_hash = NULL, claim_expires_at = NULL,
				    last_error_code = 'RESOLVER_CACHE_CLAIM_EXPIRED_MAX_ATTEMPTS', dead_lettered_at = $2
				WHERE id = $1`, item.id, now); err != nil {
				return nil, err
			}
			continue
		}
		availableAt := now.Add(resolverCacheRetryBackoff(item.id, item.attempt))
		if _, err := tx.ExecContext(ctx, `
			UPDATE resolver_cache_invalidation_tasks
			SET status = 'retry_wait', available_at = $2, claim_token_hash = NULL, claim_expires_at = NULL,
			    last_error_code = 'RESOLVER_CACHE_CLAIM_EXPIRED'
			WHERE id = $1`, item.id, availableAt); err != nil {
			return nil, err
		}
	}
	ids := make([]string, 0, len(changed))
	for id := range changed {
		ids = append(ids, id)
	}
	return ids, nil
}

func getResolverCacheTaskForUpdate(ctx context.Context, tx *sql.Tx, nodeID string, taskID string) (ResolverCacheInvalidationTask, string, string, time.Time, error) {
	var task ResolverCacheInvalidationTask
	var claimHash, resultHash string
	var claimExpiry *time.Time
	err := tx.QueryRowContext(ctx, `
		SELECT `+resolverCacheInvalidationTaskColumns(false)+`,
		       COALESCE(task.claim_token_hash, ''), COALESCE(task.result_hash, ''), task.claim_expires_at
		FROM resolver_cache_invalidation_tasks task
		WHERE task.id = $1 AND task.node_id = $2
		FOR UPDATE`, taskID, nodeID).Scan(
		&task.ID, &task.EventID, &task.NodeID, &task.NodeHostname, &task.Status,
		&sqlTime{target: &task.AvailableAt}, &task.AttemptCount, &task.MaxAttempts,
		&nullableStringTime{target: &task.ClaimExpiresAt}, &task.LastErrorCode,
		&task.ObservedStateHash, &task.ObservedSOASerial, &task.RCode,
		&nullableStringTime{target: &task.StartedAt}, &nullableStringTime{target: &task.FinishedAt},
		&nullableStringTime{target: &task.DeadLetteredAt}, &sqlTime{target: &task.CreatedAt}, &sqlTime{target: &task.UpdatedAt},
		&claimHash, &resultHash, &nullableTime{target: &claimExpiry},
	)
	if err != nil {
		return ResolverCacheInvalidationTask{}, "", "", time.Time{}, mapReadErr(err)
	}
	var expiry time.Time
	if claimExpiry != nil {
		expiry = claimExpiry.UTC()
	}
	return task, claimHash, resultHash, expiry, nil
}
