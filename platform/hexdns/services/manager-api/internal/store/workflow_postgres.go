package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"time"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/models"
)

func (s *PostgresStore) CreateChangeRequest(ctx context.Context, input ChangeRequestCreate, event audit.Event) (models.ChangeRequest, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	defer rollback(tx)

	title := strings.TrimSpace(input.Title)
	if title == "" {
		return models.ChangeRequest{}, ErrConflict
	}
	items := cloneChangeItems(input.Items)

	var id string
	err = tx.QueryRowContext(ctx, `
		INSERT INTO change_requests (
			request_number, requester_id, requester_actor_id, requester_principal_id, requester_display_name,
			status, risk_level, summary, title, description, reason, ticket_ref,
			zone_id, zone_name, planned_diff
		)
		VALUES (
			'cr-' || nextval('change_request_number_seq')::text,
			NULL, NULLIF($1, ''), NULLIF($2, ''), NULLIF($3, ''),
			'draft', 'low', $4, $4, NULLIF($5, ''), NULLIF($6, ''), NULLIF($7, ''),
			NULLIF($8, '')::uuid, NULLIF($9, ''), '{}'::jsonb
		)
		RETURNING id::text`,
		input.RequesterActorID,
		input.RequesterPrincipalID,
		input.RequesterDisplayName,
		title,
		strings.TrimSpace(input.Description),
		strings.TrimSpace(input.Reason),
		strings.TrimSpace(input.TicketRef),
		input.ZoneID,
		input.ZoneName,
	).Scan(&id)
	if err != nil {
		return models.ChangeRequest{}, mapWriteErr(err)
	}
	if err := replaceChangeRequestItemsTx(ctx, tx, id, items); err != nil {
		return models.ChangeRequest{}, err
	}
	cr, err := getChangeRequestTx(ctx, tx, id)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	event.ObjectID = cr.ID
	event.AfterValue = cr
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return models.ChangeRequest{}, err
	}
	if err := appendWorkflowEventTx(ctx, tx, cr.ID, event, "created"); err != nil {
		return models.ChangeRequest{}, err
	}
	if err := tx.Commit(); err != nil {
		return models.ChangeRequest{}, err
	}
	return cr, nil
}

func (s *PostgresStore) ListChangeRequests(ctx context.Context, filter ChangeRequestFilter) ([]models.ChangeRequest, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id::text
		FROM change_requests
		WHERE ($1 = '' OR status = $1)
			AND ($2 = '' OR risk_level = $2)
			AND ($3 = '' OR requester_actor_id = $3)
			AND ($4 = '' OR zone_id::text = $4)
			AND ($5 = '' OR created_at >= NULLIF($5, '')::timestamptz)
			AND ($6 = '' OR created_at <= NULLIF($6, '')::timestamptz)
		ORDER BY created_at DESC`,
		string(filter.Status),
		string(filter.Risk),
		filter.Requester,
		filter.ZoneID,
		filter.From,
		filter.To,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]models.ChangeRequest, 0, len(ids))
	for _, id := range ids {
		cr, err := getChangeRequestTx(ctx, s.db, id)
		if err != nil {
			return nil, err
		}
		out = append(out, cr)
	}
	return out, nil
}

func (s *PostgresStore) GetChangeRequest(ctx context.Context, id string) (models.ChangeRequest, error) {
	return getChangeRequestTx(ctx, s.db, id)
}

func (s *PostgresStore) UpdateChangeRequest(ctx context.Context, id string, input ChangeRequestUpdate, event audit.Event) (models.ChangeRequest, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	defer rollback(tx)

	before, err := getChangeRequestTx(ctx, tx, id)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	if before.Status != models.ChangeRequestStatusDraft {
		return models.ChangeRequest{}, ErrConflict
	}

	title := before.Title
	description := before.Description
	reason := before.Reason
	ticketRef := before.TicketRef
	zoneID := before.ZoneID
	zoneName := before.ZoneName
	if input.Title != nil {
		title = strings.TrimSpace(*input.Title)
	}
	if input.Description != nil {
		description = strings.TrimSpace(*input.Description)
	}
	if input.Reason != nil {
		reason = strings.TrimSpace(*input.Reason)
	}
	if input.TicketRef != nil {
		ticketRef = strings.TrimSpace(*input.TicketRef)
	}
	if input.ZoneID != nil {
		zoneID = strings.TrimSpace(*input.ZoneID)
	}
	if input.ZoneName != nil {
		zoneName = strings.TrimSpace(*input.ZoneName)
	}
	if title == "" {
		return models.ChangeRequest{}, ErrConflict
	}
	_, err = tx.ExecContext(ctx, `
		UPDATE change_requests
		SET summary = $2, title = $2, description = NULLIF($3, ''), reason = NULLIF($4, ''),
			ticket_ref = NULLIF($5, ''), zone_id = NULLIF($6, '')::uuid, zone_name = NULLIF($7, '')
		WHERE id = $1`, id, title, description, reason, ticketRef, zoneID, zoneName)
	if err != nil {
		return models.ChangeRequest{}, mapWriteErr(err)
	}
	if input.Items != nil {
		if err := replaceChangeRequestItemsTx(ctx, tx, id, *input.Items); err != nil {
			return models.ChangeRequest{}, err
		}
	}
	after, err := getChangeRequestTx(ctx, tx, id)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	event.ObjectID = after.ID
	event.BeforeValue = before
	event.AfterValue = after
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return models.ChangeRequest{}, err
	}
	if err := appendWorkflowEventTx(ctx, tx, after.ID, event, "updated"); err != nil {
		return models.ChangeRequest{}, err
	}
	if err := tx.Commit(); err != nil {
		return models.ChangeRequest{}, err
	}
	return after, nil
}

func (s *PostgresStore) SubmitChangeRequest(ctx context.Context, id string, input ChangeRequestSubmit, event audit.Event) (models.ChangeRequest, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	defer rollback(tx)

	before, err := getChangeRequestTx(ctx, tx, id)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	if before.Status != models.ChangeRequestStatusDraft && before.Status != models.ChangeRequestStatusSubmitted {
		return models.ChangeRequest{}, ErrConflict
	}
	diffJSON, err := json.Marshal(input.Diff)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	riskJSON, err := json.Marshal(input.RiskAssessment)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	rollbackJSON, err := json.Marshal(input.RollbackPlan)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	validationJSON, err := json.Marshal(input.ValidationResult)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	approvalSummaryJSON, err := json.Marshal(input.ApprovalSummary)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	_, err = tx.ExecContext(ctx, `
		UPDATE change_requests
		SET status = $2, risk_level = $3, planned_diff = $4::jsonb,
			risk_assessment = $5::jsonb, rollback_plan = $6::jsonb, validation_result = $7::jsonb,
			approval_summary = $8::jsonb, stale_diff_detected = false,
			submitted_at = COALESCE(submitted_at, now()),
			approved_at = CASE WHEN $2 = 'approved' THEN COALESCE(approved_at, now()) ELSE approved_at END
		WHERE id = $1`,
		id,
		input.Status,
		input.Risk,
		string(diffJSON),
		string(riskJSON),
		string(rollbackJSON),
		string(validationJSON),
		string(approvalSummaryJSON),
	)
	if err != nil {
		return models.ChangeRequest{}, mapWriteErr(err)
	}
	if len(input.Items) > 0 {
		if err := replaceChangeRequestItemsTx(ctx, tx, id, input.Items); err != nil {
			return models.ChangeRequest{}, err
		}
	}
	if err := upsertRollbackPlanTx(ctx, tx, id, input.RollbackPlan); err != nil {
		return models.ChangeRequest{}, err
	}
	after, err := getChangeRequestTx(ctx, tx, id)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	event.ObjectID = after.ID
	event.BeforeValue = before
	event.AfterValue = after
	event.Diff = input.Diff
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return models.ChangeRequest{}, err
	}
	if err := appendWorkflowEventTx(ctx, tx, after.ID, event, "submitted"); err != nil {
		return models.ChangeRequest{}, err
	}
	if err := tx.Commit(); err != nil {
		return models.ChangeRequest{}, err
	}
	return after, nil
}

func (s *PostgresStore) AddApproval(ctx context.Context, id string, input ApprovalCreate, event audit.Event) (models.ChangeRequest, error) {
	return s.recordApproval(ctx, id, input, event, models.ChangeRequestStatusApproved)
}

func (s *PostgresStore) RejectChangeRequest(ctx context.Context, id string, input ApprovalCreate, event audit.Event) (models.ChangeRequest, error) {
	return s.recordApproval(ctx, id, input, event, models.ChangeRequestStatusRejected)
}

func (s *PostgresStore) CancelChangeRequest(ctx context.Context, id string, event audit.Event) (models.ChangeRequest, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	defer rollback(tx)
	before, err := getChangeRequestTx(ctx, tx, id)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	switch before.Status {
	case models.ChangeRequestStatusSucceeded, models.ChangeRequestStatusExecuting, models.ChangeRequestStatusRejected:
		return models.ChangeRequest{}, ErrConflict
	}
	_, err = tx.ExecContext(ctx, `UPDATE change_requests SET status = 'cancelled' WHERE id = $1`, id)
	if err != nil {
		return models.ChangeRequest{}, mapWriteErr(err)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE workflow_schedule_jobs
		SET status = 'cancelled', claimed_by = NULL, claim_token = NULL, claim_expires_at = NULL,
			completed_at = now()
		WHERE change_request_id = $1 AND status IN ('queued', 'claimed', 'retry')`, id); err != nil {
		return models.ChangeRequest{}, mapWriteErr(err)
	}
	after, err := getChangeRequestTx(ctx, tx, id)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	event.ObjectID = after.ID
	event.BeforeValue = before
	event.AfterValue = after
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return models.ChangeRequest{}, err
	}
	if err := appendWorkflowEventTx(ctx, tx, after.ID, event, "cancelled"); err != nil {
		return models.ChangeRequest{}, err
	}
	if err := tx.Commit(); err != nil {
		return models.ChangeRequest{}, err
	}
	return after, nil
}

func (s *PostgresStore) ScheduleChangeRequest(ctx context.Context, id string, scheduledFor time.Time, event audit.Event) (models.ChangeRequest, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	defer rollback(tx)
	before, err := getChangeRequestTx(ctx, tx, id)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	if before.Status != models.ChangeRequestStatusApproved {
		return models.ChangeRequest{}, ErrConflict
	}
	result, err := tx.ExecContext(ctx, `
		UPDATE change_requests
		SET status = 'scheduled', scheduled_for = $2
		WHERE id = $1 AND status = 'approved'`, id, scheduledFor.UTC())
	if err != nil {
		return models.ChangeRequest{}, mapWriteErr(err)
	}
	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return models.ChangeRequest{}, err
	}
	if rowsAffected != 1 {
		return models.ChangeRequest{}, ErrConflict
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO workflow_schedule_jobs (
			change_request_id, zone_id, scheduled_for, status, execution_key,
			available_at, attempt_count, max_attempts
		)
		VALUES ($1::uuid, NULLIF($2::text, '')::uuid, $3::timestamptz, 'queued',
			'workflow-scheduler-' || $1::uuid::text, $3::timestamptz, 0, $4::integer)
		ON CONFLICT (change_request_id) DO UPDATE SET
			zone_id = EXCLUDED.zone_id,
			scheduled_for = EXCLUDED.scheduled_for,
			status = 'queued',
			available_at = EXCLUDED.available_at,
			attempt_count = 0,
			max_attempts = EXCLUDED.max_attempts,
			claimed_by = NULL,
			claim_token = NULL,
			claim_expires_at = NULL,
			last_error_code = NULL,
			last_error_message = NULL,
			last_attempt_at = NULL,
			completed_at = NULL`,
		id, before.ZoneID, scheduledFor.UTC(), DefaultWorkflowSchedulerMaxAttempts); err != nil {
		return models.ChangeRequest{}, mapWriteErr(err)
	}
	after, err := getChangeRequestTx(ctx, tx, id)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	event.ObjectID = after.ID
	event.BeforeValue = before
	event.AfterValue = after
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return models.ChangeRequest{}, err
	}
	if err := appendWorkflowEventTx(ctx, tx, after.ID, event, "schedule created"); err != nil {
		return models.ChangeRequest{}, err
	}
	if err := tx.Commit(); err != nil {
		return models.ChangeRequest{}, err
	}
	return after, nil
}

func (s *PostgresStore) UnscheduleChangeRequest(ctx context.Context, id string, event audit.Event) (models.ChangeRequest, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	defer rollback(tx)
	before, err := getChangeRequestTx(ctx, tx, id)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	if before.Status != models.ChangeRequestStatusScheduled {
		return models.ChangeRequest{}, ErrConflict
	}
	result, err := tx.ExecContext(ctx, `
		UPDATE change_requests
		SET status = 'approved', scheduled_for = NULL
		WHERE id = $1 AND status = 'scheduled'`, id)
	if err != nil {
		return models.ChangeRequest{}, mapWriteErr(err)
	}
	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return models.ChangeRequest{}, err
	}
	if rowsAffected != 1 {
		return models.ChangeRequest{}, ErrConflict
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE workflow_schedule_jobs
		SET status = 'cancelled', claimed_by = NULL, claim_token = NULL, claim_expires_at = NULL,
			completed_at = now()
		WHERE change_request_id = $1 AND status IN ('queued', 'claimed', 'retry')`, id); err != nil {
		return models.ChangeRequest{}, mapWriteErr(err)
	}
	after, err := getChangeRequestTx(ctx, tx, id)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	event.ObjectID = after.ID
	event.BeforeValue = before
	event.AfterValue = after
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return models.ChangeRequest{}, err
	}
	if err := appendWorkflowEventTx(ctx, tx, after.ID, event, "schedule removed"); err != nil {
		return models.ChangeRequest{}, err
	}
	if err := tx.Commit(); err != nil {
		return models.ChangeRequest{}, err
	}
	return after, nil
}

func (s *PostgresStore) ListScheduledChangeRequests(ctx context.Context, dueOnly bool) ([]models.ChangeRequest, error) {
	query := `
		SELECT id::text
		FROM change_requests
		WHERE status = 'scheduled'`
	args := []any{}
	if dueOnly {
		query += ` AND scheduled_for <= now()`
	}
	query += ` ORDER BY scheduled_for ASC, created_at ASC`
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]models.ChangeRequest, 0, len(ids))
	for _, id := range ids {
		cr, err := getChangeRequestTx(ctx, s.db, id)
		if err != nil {
			return nil, err
		}
		out = append(out, cr)
	}
	return out, nil
}

func (s *PostgresStore) MarkChangeRequestStale(ctx context.Context, id string, event audit.Event) (models.ChangeRequest, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	defer rollback(tx)
	before, err := getChangeRequestTx(ctx, tx, id)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	_, err = tx.ExecContext(ctx, `UPDATE change_requests SET stale_diff_detected = true WHERE id = $1`, id)
	if err != nil {
		return models.ChangeRequest{}, mapWriteErr(err)
	}
	after, err := getChangeRequestTx(ctx, tx, id)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	event.ObjectID = after.ID
	event.BeforeValue = before
	event.AfterValue = after
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return models.ChangeRequest{}, err
	}
	if err := appendWorkflowEventTx(ctx, tx, after.ID, event, "stale diff blocked"); err != nil {
		return models.ChangeRequest{}, err
	}
	if err := tx.Commit(); err != nil {
		return models.ChangeRequest{}, err
	}
	return after, nil
}

func (s *PostgresStore) RecordExecutionStart(ctx context.Context, id string, condition ExecutionStartCondition, result models.ExecutionResult, desiredState []DesiredStateMutation, event audit.Event) (models.ChangeRequest, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	defer rollback(tx)
	before, err := getChangeRequestTx(ctx, tx, id)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	if !executionStartEligible(before, condition, time.Now().UTC()) {
		return models.ChangeRequest{}, ErrConflict
	}
	resultJSON, err := json.Marshal(result)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	var updateResult sql.Result
	switch condition.ExpectedStatus {
	case models.ChangeRequestStatusApproved:
		updateResult, err = tx.ExecContext(ctx, `
			UPDATE change_requests
			SET status = 'executing', execution_result = $2::jsonb
			WHERE id = $1 AND status = 'approved'`, id, string(resultJSON))
	case models.ChangeRequestStatusScheduled:
		updateResult, err = tx.ExecContext(ctx, `
			UPDATE change_requests
			SET status = 'executing', execution_result = $2::jsonb
			WHERE id = $1
			  AND status = 'scheduled'
			  AND scheduled_for = $3
			  AND scheduled_for <= now()`, id, string(resultJSON), condition.ExpectedScheduledFor.UTC())
	default:
		return models.ChangeRequest{}, ErrConflict
	}
	if err != nil {
		return models.ChangeRequest{}, mapWriteErr(err)
	}
	rowsAffected, err := updateResult.RowsAffected()
	if err != nil {
		return models.ChangeRequest{}, err
	}
	if rowsAffected != 1 {
		return models.ChangeRequest{}, ErrConflict
	}
	var workflowExecutionID string
	err = tx.QueryRowContext(ctx, `
		INSERT INTO workflow_executions (change_request_id, provider, status, idempotency_key, result, execution_type)
		VALUES ($1, $2, 'started', NULLIF($3, ''), $4::jsonb, NULLIF($5, ''))
		RETURNING id::text`,
		id, result.Provider, event.IdempotencyKey, string(resultJSON), result.Type).Scan(&workflowExecutionID)
	if err != nil {
		return models.ChangeRequest{}, mapWriteErr(err)
	}
	resolvedDesiredState := cloneDesiredStateMutations(desiredState)
	for index := range resolvedDesiredState {
		if err := applyDesiredStateTx(ctx, tx, &resolvedDesiredState[index]); err != nil {
			return models.ChangeRequest{}, err
		}
	}
	desiredStateJSON, err := json.Marshal(resolvedDesiredState)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	outboxKey := strings.TrimSpace(event.IdempotencyKey)
	if outboxKey == "" {
		outboxKey = "workflow-execution-" + workflowExecutionID
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO workflow_execution_outbox (
			workflow_execution_id, change_request_id, provider, status, idempotency_key, desired_state
		)
		VALUES ($1, $2, $3, 'pending', $4, $5::jsonb)`,
		workflowExecutionID, id, result.Provider, outboxKey, string(desiredStateJSON))
	if err != nil {
		return models.ChangeRequest{}, mapWriteErr(err)
	}
	after, err := getChangeRequestTx(ctx, tx, id)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	event.ObjectID = after.ID
	event.BeforeValue = before
	event.AfterValue = after
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return models.ChangeRequest{}, err
	}
	if err := appendWorkflowEventTx(ctx, tx, after.ID, event, "execution started"); err != nil {
		return models.ChangeRequest{}, err
	}
	if err := tx.Commit(); err != nil {
		return models.ChangeRequest{}, err
	}
	return after, nil
}

func (s *PostgresStore) GetWorkflowExecutionByIdempotencyKey(ctx context.Context, idempotencyKey string) (WorkflowExecutionIdempotency, error) {
	key := strings.TrimSpace(idempotencyKey)
	if key == "" {
		return WorkflowExecutionIdempotency{}, ErrNotFound
	}
	var replay WorkflowExecutionIdempotency
	err := s.db.QueryRowContext(ctx, `
		SELECT change_request_id::text, status
		FROM workflow_execution_outbox
		WHERE idempotency_key = $1`, key).Scan(&replay.ChangeRequestID, &replay.Status)
	if err != nil {
		return WorkflowExecutionIdempotency{}, mapReadErr(err)
	}
	return replay, nil
}

func (s *PostgresStore) MarkWorkflowExecutionDispatching(ctx context.Context, id string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer rollback(tx)
	var outboxID, workflowExecutionID, provider string
	err = tx.QueryRowContext(ctx, `
		UPDATE workflow_execution_outbox
		SET status = 'dispatching', dispatch_started_at = now()
		WHERE change_request_id = $1 AND status = 'pending'
		  AND EXISTS (
			SELECT 1
			FROM change_requests cr
			WHERE cr.id = workflow_execution_outbox.change_request_id
			  AND cr.status = 'executing'
		  )
		  AND EXISTS (
			SELECT 1
			FROM workflow_executions we
			WHERE we.id = workflow_execution_outbox.workflow_execution_id
			  AND we.status = 'started'
			  AND we.execution_type = 'execute'
		  )
		RETURNING id::text, workflow_execution_id::text, provider`, id).Scan(&outboxID, &workflowExecutionID, &provider)
	if err != nil {
		if err == sql.ErrNoRows {
			return ErrConflict
		}
		return mapReadErr(err)
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO workflow_execution_attempts (
			workflow_outbox_id, workflow_execution_id, change_request_id, provider, attempt, status
		)
		VALUES (
			$1, $2, $3, $4,
			(SELECT COALESCE(MAX(attempt), 0) + 1 FROM workflow_execution_attempts WHERE workflow_outbox_id = $1),
			'dispatching'
		)`, outboxID, workflowExecutionID, id, provider)
	if err != nil {
		return mapWriteErr(err)
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return nil
}

func (s *PostgresStore) GetWorkflowExecutionOutbox(ctx context.Context, id string) (WorkflowExecutionOutbox, error) {
	var outbox WorkflowExecutionOutbox
	var desiredStateJSON string
	err := s.db.QueryRowContext(ctx, `
		SELECT
			id::text, workflow_execution_id::text, change_request_id::text, provider, status,
			idempotency_key, desired_state::text, COALESCE(last_error_code, ''),
			COALESCE(last_error_message, ''), dispatch_started_at, completed_at, created_at, updated_at
		FROM workflow_execution_outbox
		WHERE change_request_id = $1`, id).Scan(
		&outbox.ID,
		&outbox.WorkflowExecutionID,
		&outbox.ChangeRequestID,
		&outbox.Provider,
		&outbox.Status,
		&outbox.IdempotencyKey,
		&desiredStateJSON,
		&outbox.LastErrorCode,
		&outbox.LastErrorMessage,
		&sqlTime{target: &outbox.DispatchStartedAt},
		&sqlTime{target: &outbox.CompletedAt},
		&sqlTime{target: &outbox.CreatedAt},
		&sqlTime{target: &outbox.UpdatedAt},
	)
	if err != nil {
		return WorkflowExecutionOutbox{}, mapReadErr(err)
	}
	if err := json.Unmarshal([]byte(desiredStateJSON), &outbox.DesiredState); err != nil {
		return WorkflowExecutionOutbox{}, err
	}
	return outbox, nil
}

func (s *PostgresStore) ListWorkflowExecutionAttempts(ctx context.Context, id string) ([]WorkflowExecutionAttempt, error) {
	var exists bool
	if err := s.db.QueryRowContext(ctx, `
		SELECT EXISTS (SELECT 1 FROM workflow_execution_outbox WHERE change_request_id = $1)`, id).Scan(&exists); err != nil {
		return nil, mapReadErr(err)
	}
	if !exists {
		return nil, ErrNotFound
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT
			a.id::text, a.workflow_outbox_id::text, a.workflow_execution_id::text,
			a.change_request_id::text, a.provider, a.attempt, a.status, a.result::text,
			COALESCE(a.error_code, ''), COALESCE(a.error_message, ''), a.started_at, a.finished_at
		FROM workflow_execution_attempts a
		JOIN workflow_execution_outbox o ON o.id = a.workflow_outbox_id
		WHERE a.change_request_id = $1
		ORDER BY a.attempt ASC`, id)
	if err != nil {
		return nil, mapReadErr(err)
	}
	defer rows.Close()
	attempts := []WorkflowExecutionAttempt{}
	for rows.Next() {
		var attempt WorkflowExecutionAttempt
		var resultJSON string
		if err := rows.Scan(
			&attempt.ID,
			&attempt.WorkflowOutboxID,
			&attempt.WorkflowExecutionID,
			&attempt.ChangeRequestID,
			&attempt.Provider,
			&attempt.Attempt,
			&attempt.Status,
			&resultJSON,
			&attempt.ErrorCode,
			&attempt.ErrorMessage,
			&sqlTime{target: &attempt.StartedAt},
			&sqlTime{target: &attempt.FinishedAt},
		); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(resultJSON), &attempt.Result); err != nil {
			return nil, err
		}
		attempts = append(attempts, attempt)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return attempts, nil
}

func finishWorkflowExecutionAttemptTx(ctx context.Context, tx *sql.Tx, id string, status WorkflowExecutionAttemptStatus, resultJSON string, errorCode string, errorMessage string) (int64, error) {
	result, err := tx.ExecContext(ctx, `
		UPDATE workflow_execution_attempts
		SET status = $2, result = $3::jsonb, error_code = NULLIF($4, ''),
			error_message = NULLIF($5, ''), finished_at = now()
		WHERE change_request_id = $1 AND status = 'dispatching'`,
		id, string(status), resultJSON, errorCode, errorMessage)
	if err != nil {
		return 0, mapWriteErr(err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return 0, err
	}
	if affected > 1 {
		return 0, ErrConflict
	}
	return affected, nil
}

func (s *PostgresStore) RecordExecutionSuccess(ctx context.Context, id string, result models.ExecutionResult, event audit.Event) (models.ChangeRequest, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	defer rollback(tx)
	before, err := getChangeRequestTx(ctx, tx, id)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	if before.Status != models.ChangeRequestStatusExecuting {
		return models.ChangeRequest{}, ErrConflict
	}
	if err := updateItemExecutionResultsTx(ctx, tx, id, result.ItemResults, false); err != nil {
		return models.ChangeRequest{}, err
	}
	resultJSON, err := json.Marshal(result)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	workflowResult, err := tx.ExecContext(ctx, `
		UPDATE workflow_executions
		SET status = 'succeeded', result = $2::jsonb, finished_at = now()
		WHERE change_request_id = $1 AND status = 'started' AND execution_type = 'execute'`,
		id, string(resultJSON))
	if err != nil {
		return models.ChangeRequest{}, mapWriteErr(err)
	}
	workflowAffected, err := workflowResult.RowsAffected()
	if err != nil {
		return models.ChangeRequest{}, err
	}
	if workflowAffected != 1 {
		return models.ChangeRequest{}, ErrConflict
	}
	outboxResult, err := tx.ExecContext(ctx, `
		UPDATE workflow_execution_outbox
		SET status = 'succeeded', completed_at = now(), last_error_code = NULL, last_error_message = NULL
		WHERE change_request_id = $1 AND status = 'dispatching'`, id)
	if err != nil {
		return models.ChangeRequest{}, mapWriteErr(err)
	}
	outboxAffected, err := outboxResult.RowsAffected()
	if err != nil {
		return models.ChangeRequest{}, err
	}
	if outboxAffected != 1 {
		return models.ChangeRequest{}, ErrConflict
	}
	attemptAffected, err := finishWorkflowExecutionAttemptTx(ctx, tx, id, WorkflowExecutionAttemptSucceeded, string(resultJSON), "", "")
	if err != nil {
		return models.ChangeRequest{}, err
	}
	if attemptAffected != 1 {
		return models.ChangeRequest{}, ErrConflict
	}
	changeResult, err := tx.ExecContext(ctx, `
		UPDATE change_requests
		SET status = 'succeeded', execution_result = $2::jsonb, executed_at = now()
		WHERE id = $1 AND status = 'executing'`, id, string(resultJSON))
	if err != nil {
		return models.ChangeRequest{}, mapWriteErr(err)
	}
	changeAffected, err := changeResult.RowsAffected()
	if err != nil {
		return models.ChangeRequest{}, err
	}
	if changeAffected != 1 {
		return models.ChangeRequest{}, ErrConflict
	}
	after, err := getChangeRequestTx(ctx, tx, id)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	event.ObjectID = after.ID
	event.BeforeValue = before
	event.AfterValue = after
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return models.ChangeRequest{}, err
	}
	if err := appendWorkflowEventTx(ctx, tx, after.ID, event, "execution succeeded"); err != nil {
		return models.ChangeRequest{}, err
	}
	if err := tx.Commit(); err != nil {
		return models.ChangeRequest{}, err
	}
	return after, nil
}

func (s *PostgresStore) RecordExecutionFailure(ctx context.Context, id string, result models.ExecutionResult, event audit.Event) (models.ChangeRequest, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	defer rollback(tx)
	before, err := getChangeRequestTx(ctx, tx, id)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	if before.Status != models.ChangeRequestStatusExecuting {
		return models.ChangeRequest{}, ErrConflict
	}
	resultJSON, err := json.Marshal(result)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	if err := updateItemExecutionResultsTx(ctx, tx, id, result.ItemResults, false); err != nil {
		return models.ChangeRequest{}, err
	}
	workflowResult, err := tx.ExecContext(ctx, `
		UPDATE workflow_executions
		SET status = 'failed', result = $2::jsonb, finished_at = now()
		WHERE change_request_id = $1 AND status = 'started' AND execution_type = 'execute'`,
		id, string(resultJSON))
	if err != nil {
		return models.ChangeRequest{}, mapWriteErr(err)
	}
	workflowAffected, err := workflowResult.RowsAffected()
	if err != nil {
		return models.ChangeRequest{}, err
	}
	if workflowAffected != 1 {
		return models.ChangeRequest{}, ErrConflict
	}
	var wasDispatched bool
	err = tx.QueryRowContext(ctx, `
		UPDATE workflow_execution_outbox
		SET status = 'failed', completed_at = now(),
			last_error_code = NULLIF($2, ''), last_error_message = NULLIF($3, '')
		WHERE change_request_id = $1 AND status IN ('pending', 'dispatching')
		RETURNING dispatch_started_at IS NOT NULL`, id, event.ErrorCode, result.Message).Scan(&wasDispatched)
	if err != nil {
		if err == sql.ErrNoRows {
			return models.ChangeRequest{}, ErrConflict
		}
		return models.ChangeRequest{}, mapWriteErr(err)
	}
	attemptAffected, err := finishWorkflowExecutionAttemptTx(ctx, tx, id, WorkflowExecutionAttemptFailed, string(resultJSON), event.ErrorCode, result.Message)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	if (wasDispatched && attemptAffected != 1) || (!wasDispatched && attemptAffected != 0) {
		return models.ChangeRequest{}, ErrConflict
	}
	changeResult, err := tx.ExecContext(ctx, `
		UPDATE change_requests
		SET status = 'failed', execution_result = $2::jsonb, executed_at = now()
		WHERE id = $1 AND status = 'executing'`, id, string(resultJSON))
	if err != nil {
		return models.ChangeRequest{}, mapWriteErr(err)
	}
	changeAffected, err := changeResult.RowsAffected()
	if err != nil {
		return models.ChangeRequest{}, err
	}
	if changeAffected != 1 {
		return models.ChangeRequest{}, ErrConflict
	}
	after, err := getChangeRequestTx(ctx, tx, id)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	event.ObjectID = after.ID
	event.BeforeValue = before
	event.AfterValue = after
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return models.ChangeRequest{}, err
	}
	if err := appendWorkflowEventTx(ctx, tx, after.ID, event, "execution failed"); err != nil {
		return models.ChangeRequest{}, err
	}
	if err := tx.Commit(); err != nil {
		return models.ChangeRequest{}, err
	}
	return after, nil
}

func (s *PostgresStore) RecordExecutionAmbiguous(ctx context.Context, id string, result models.ExecutionResult, event audit.Event) (models.ChangeRequest, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	defer rollback(tx)
	before, err := getChangeRequestTx(ctx, tx, id)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	if before.Status != models.ChangeRequestStatusExecuting {
		return models.ChangeRequest{}, ErrConflict
	}
	resultJSON, err := json.Marshal(result)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	workflowResult, err := tx.ExecContext(ctx, `
		UPDATE workflow_executions
		SET status = 'failed', result = $2::jsonb, finished_at = now()
		WHERE change_request_id = $1 AND status = 'started' AND execution_type = 'execute'`,
		id, string(resultJSON))
	if err != nil {
		return models.ChangeRequest{}, mapWriteErr(err)
	}
	workflowAffected, err := workflowResult.RowsAffected()
	if err != nil {
		return models.ChangeRequest{}, err
	}
	if workflowAffected != 1 {
		return models.ChangeRequest{}, ErrConflict
	}
	outboxResult, err := tx.ExecContext(ctx, `
		UPDATE workflow_execution_outbox
		SET status = 'ambiguous', completed_at = now(),
			last_error_code = NULLIF($2, ''), last_error_message = NULLIF($3, '')
		WHERE change_request_id = $1 AND status = 'dispatching'`, id, event.ErrorCode, result.Message)
	if err != nil {
		return models.ChangeRequest{}, mapWriteErr(err)
	}
	outboxAffected, err := outboxResult.RowsAffected()
	if err != nil {
		return models.ChangeRequest{}, err
	}
	if outboxAffected != 1 {
		return models.ChangeRequest{}, ErrConflict
	}
	attemptAffected, err := finishWorkflowExecutionAttemptTx(ctx, tx, id, WorkflowExecutionAttemptAmbiguous, string(resultJSON), event.ErrorCode, result.Message)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	if attemptAffected != 1 {
		return models.ChangeRequest{}, ErrConflict
	}
	changeResult, err := tx.ExecContext(ctx, `
		UPDATE change_requests
		SET status = 'failed', execution_result = $2::jsonb, executed_at = now()
		WHERE id = $1 AND status = 'executing'`, id, string(resultJSON))
	if err != nil {
		return models.ChangeRequest{}, mapWriteErr(err)
	}
	changeAffected, err := changeResult.RowsAffected()
	if err != nil {
		return models.ChangeRequest{}, err
	}
	if changeAffected != 1 {
		return models.ChangeRequest{}, ErrConflict
	}
	after, err := getChangeRequestTx(ctx, tx, id)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	event.ObjectID = after.ID
	event.BeforeValue = before
	event.AfterValue = after
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return models.ChangeRequest{}, err
	}
	if err := appendWorkflowEventTx(ctx, tx, after.ID, event, "execution outcome requires reconciliation"); err != nil {
		return models.ChangeRequest{}, err
	}
	if err := tx.Commit(); err != nil {
		return models.ChangeRequest{}, err
	}
	return after, nil
}

func (s *PostgresStore) RecoverWorkflowExecutionOutbox(ctx context.Context, staleBefore time.Time, event audit.Event) (WorkflowExecutionRecovery, error) {
	staleBefore = staleBefore.UTC()
	now := time.Now().UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return WorkflowExecutionRecovery{}, err
	}
	defer rollback(tx)

	type candidate struct {
		outboxID, workflowExecutionID, changeRequestID, provider string
		status                                                   WorkflowExecutionOutboxStatus
		startedAt                                                string
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT o.id::text, o.workflow_execution_id::text, o.change_request_id::text,
			o.provider, o.status, we.started_at
		FROM workflow_execution_outbox o
		JOIN workflow_executions we ON we.id = o.workflow_execution_id
		JOIN change_requests cr ON cr.id = o.change_request_id
		WHERE cr.status = 'executing'
		  AND we.status = 'started'
		  AND (
			(o.status = 'pending' AND o.created_at <= $1)
			OR (o.status = 'dispatching' AND o.dispatch_started_at <= $1)
		  )
		ORDER BY o.created_at ASC, o.id ASC
		FOR UPDATE OF o, we, cr`, staleBefore)
	if err != nil {
		return WorkflowExecutionRecovery{}, err
	}
	var candidates []candidate
	for rows.Next() {
		var item candidate
		if err := rows.Scan(
			&item.outboxID,
			&item.workflowExecutionID,
			&item.changeRequestID,
			&item.provider,
			&item.status,
			&sqlTime{target: &item.startedAt},
		); err != nil {
			rows.Close()
			return WorkflowExecutionRecovery{}, err
		}
		candidates = append(candidates, item)
	}
	if err := rows.Close(); err != nil {
		return WorkflowExecutionRecovery{}, err
	}
	if err := rows.Err(); err != nil {
		return WorkflowExecutionRecovery{}, err
	}

	var recovered WorkflowExecutionRecovery
	for _, item := range candidates {
		resultStatus := "failed"
		outboxStatus := WorkflowExecutionOutboxFailed
		errorCode := "PROVIDER_DISPATCH_NOT_STARTED"
		message := "provider dispatch did not start before the recovery deadline"
		if item.status == WorkflowExecutionOutboxDispatching {
			resultStatus = "unknown"
			outboxStatus = WorkflowExecutionOutboxAmbiguous
			errorCode = "PROVIDER_OUTCOME_REQUIRES_RECONCILIATION"
			message = "provider dispatch ended without a durable result; reconciliation is required"
			recovered.Ambiguous++
		} else {
			recovered.PendingFailed++
		}
		result := models.ExecutionResult{
			ChangeRequestID: item.changeRequestID,
			Type:            "execute",
			Status:          resultStatus,
			Provider:        item.provider,
			StartedAt:       item.startedAt,
			FinishedAt:      now.Format(time.RFC3339Nano),
			Message:         message,
		}
		resultJSON, err := json.Marshal(result)
		if err != nil {
			return WorkflowExecutionRecovery{}, err
		}
		attemptStatus := WorkflowExecutionAttemptFailed
		if item.status == WorkflowExecutionOutboxDispatching {
			attemptStatus = WorkflowExecutionAttemptAmbiguous
		}
		attemptAffected, err := finishWorkflowExecutionAttemptTx(ctx, tx, item.changeRequestID, attemptStatus, string(resultJSON), errorCode, message)
		if err != nil {
			return WorkflowExecutionRecovery{}, err
		}
		if (item.status == WorkflowExecutionOutboxDispatching && attemptAffected != 1) ||
			(item.status == WorkflowExecutionOutboxPending && attemptAffected != 0) {
			return WorkflowExecutionRecovery{}, ErrConflict
		}
		workflowResult, err := tx.ExecContext(ctx, `
			UPDATE workflow_executions
			SET status = 'failed', result = $2::jsonb, finished_at = $3
			WHERE id = $1 AND status = 'started'`, item.workflowExecutionID, string(resultJSON), now)
		if err != nil {
			return WorkflowExecutionRecovery{}, mapWriteErr(err)
		}
		workflowAffected, err := workflowResult.RowsAffected()
		if err != nil {
			return WorkflowExecutionRecovery{}, err
		}
		if workflowAffected != 1 {
			return WorkflowExecutionRecovery{}, ErrConflict
		}
		outboxResult, err := tx.ExecContext(ctx, `
			UPDATE workflow_execution_outbox
			SET status = $2, completed_at = $3, last_error_code = $4, last_error_message = $5
			WHERE id = $1 AND status = $6`, item.outboxID, string(outboxStatus), now, errorCode, message, string(item.status))
		if err != nil {
			return WorkflowExecutionRecovery{}, mapWriteErr(err)
		}
		outboxAffected, err := outboxResult.RowsAffected()
		if err != nil {
			return WorkflowExecutionRecovery{}, err
		}
		if outboxAffected != 1 {
			return WorkflowExecutionRecovery{}, ErrConflict
		}
		changeResult, err := tx.ExecContext(ctx, `
			UPDATE change_requests
			SET status = 'failed', execution_result = $2::jsonb, executed_at = $3
			WHERE id = $1 AND status = 'executing'`, item.changeRequestID, string(resultJSON), now)
		if err != nil {
			return WorkflowExecutionRecovery{}, mapWriteErr(err)
		}
		changeAffected, err := changeResult.RowsAffected()
		if err != nil {
			return WorkflowExecutionRecovery{}, err
		}
		if changeAffected != 1 {
			return WorkflowExecutionRecovery{}, ErrConflict
		}
		recoveryEvent := event
		recoveryEvent.ObjectID = item.changeRequestID
		recoveryEvent.IdempotencyKey = event.IdempotencyKey + "-" + item.outboxID
		recoveryEvent.Result = "failure"
		recoveryEvent.ErrorCode = errorCode
		recoveryEvent.ErrorMessage = message
		recoveryEvent.AfterValue = map[string]any{
			"outboxId": item.outboxID, "outboxStatus": outboxStatus,
			"executionStatus": resultStatus, "recoveredAt": now.Format(time.RFC3339Nano),
		}
		if err := appendAuditTx(ctx, tx, recoveryEvent); err != nil {
			return WorkflowExecutionRecovery{}, err
		}
		if err := appendWorkflowEventTx(ctx, tx, item.changeRequestID, recoveryEvent, "execution recovery "+string(outboxStatus)); err != nil {
			return WorkflowExecutionRecovery{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return WorkflowExecutionRecovery{}, err
	}
	return recovered, nil
}

func (s *PostgresStore) RecordRollbackStart(ctx context.Context, id string, result models.ExecutionResult, event audit.Event) (models.ChangeRequest, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	defer rollback(tx)
	before, err := getChangeRequestTx(ctx, tx, id)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	if before.Status != models.ChangeRequestStatusSucceeded && before.Status != models.ChangeRequestStatusFailed {
		return models.ChangeRequest{}, ErrConflict
	}
	if before.RolledBackAt != "" {
		return models.ChangeRequest{}, ErrConflict
	}
	resultJSON, err := json.Marshal(result)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO workflow_executions (change_request_id, provider, status, idempotency_key, result, execution_type)
		VALUES ($1, $2, 'started', NULLIF($3, ''), $4::jsonb, 'rollback')`,
		id, result.Provider, event.IdempotencyKey, string(resultJSON))
	if err != nil {
		return models.ChangeRequest{}, mapWriteErr(err)
	}
	changeResult, err := tx.ExecContext(ctx, `
		UPDATE change_requests
		SET rollback_result = $2::jsonb
		WHERE id = $1 AND status IN ('succeeded', 'failed') AND rolled_back_at IS NULL`,
		id, string(resultJSON))
	if err != nil {
		return models.ChangeRequest{}, mapWriteErr(err)
	}
	changeAffected, err := changeResult.RowsAffected()
	if err != nil {
		return models.ChangeRequest{}, err
	}
	if changeAffected != 1 {
		return models.ChangeRequest{}, ErrConflict
	}
	after, err := getChangeRequestTx(ctx, tx, id)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	event.ObjectID = after.ID
	event.BeforeValue = before
	event.AfterValue = after
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return models.ChangeRequest{}, err
	}
	if err := appendWorkflowEventTx(ctx, tx, after.ID, event, "rollback started"); err != nil {
		return models.ChangeRequest{}, err
	}
	if err := tx.Commit(); err != nil {
		return models.ChangeRequest{}, err
	}
	return after, nil
}

func (s *PostgresStore) RecordRollbackSuccess(ctx context.Context, id string, result models.ExecutionResult, desiredState []DesiredStateMutation, event audit.Event) (models.ChangeRequest, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	defer rollback(tx)
	before, err := getChangeRequestTx(ctx, tx, id)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	if before.RolledBackAt != "" {
		return models.ChangeRequest{}, ErrConflict
	}
	if before.Status != models.ChangeRequestStatusSucceeded && before.Status != models.ChangeRequestStatusFailed {
		return models.ChangeRequest{}, ErrConflict
	}
	if before.RollbackResult == nil || before.RollbackResult.Status != "started" {
		return models.ChangeRequest{}, ErrConflict
	}
	for index := range desiredState {
		if err := applyDesiredStateTx(ctx, tx, &desiredState[index]); err != nil {
			return models.ChangeRequest{}, err
		}
	}
	if err := updateItemExecutionResultsTx(ctx, tx, id, result.ItemResults, true); err != nil {
		return models.ChangeRequest{}, err
	}
	resultJSON, err := json.Marshal(result)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	workflowResult, err := tx.ExecContext(ctx, `
		UPDATE workflow_executions
		SET status = 'succeeded', result = $2::jsonb, finished_at = now()
		WHERE change_request_id = $1 AND status = 'started' AND execution_type = 'rollback'`,
		id, string(resultJSON))
	if err != nil {
		return models.ChangeRequest{}, mapWriteErr(err)
	}
	workflowAffected, err := workflowResult.RowsAffected()
	if err != nil {
		return models.ChangeRequest{}, err
	}
	if workflowAffected != 1 {
		return models.ChangeRequest{}, ErrConflict
	}
	changeResult, err := tx.ExecContext(ctx, `
		UPDATE change_requests
		SET status = 'rolled_back', rollback_result = $2::jsonb, rolled_back_at = now()
		WHERE id = $1
		  AND status IN ('succeeded', 'failed')
		  AND rolled_back_at IS NULL
		  AND rollback_result->>'status' = 'started'`,
		id, string(resultJSON))
	if err != nil {
		return models.ChangeRequest{}, mapWriteErr(err)
	}
	changeAffected, err := changeResult.RowsAffected()
	if err != nil {
		return models.ChangeRequest{}, err
	}
	if changeAffected != 1 {
		return models.ChangeRequest{}, ErrConflict
	}
	after, err := getChangeRequestTx(ctx, tx, id)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	event.ObjectID = after.ID
	event.BeforeValue = before
	event.AfterValue = after
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return models.ChangeRequest{}, err
	}
	if err := appendWorkflowEventTx(ctx, tx, after.ID, event, "rollback succeeded"); err != nil {
		return models.ChangeRequest{}, err
	}
	if err := tx.Commit(); err != nil {
		return models.ChangeRequest{}, err
	}
	return after, nil
}

func (s *PostgresStore) RecordRollbackFailure(ctx context.Context, id string, result models.ExecutionResult, desiredState []DesiredStateMutation, event audit.Event) (models.ChangeRequest, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	defer rollback(tx)
	before, err := getChangeRequestTx(ctx, tx, id)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	if before.Status != models.ChangeRequestStatusSucceeded && before.Status != models.ChangeRequestStatusFailed {
		return models.ChangeRequest{}, ErrConflict
	}
	if before.RolledBackAt != "" {
		return models.ChangeRequest{}, ErrConflict
	}
	if before.RollbackResult == nil || before.RollbackResult.Status != "started" {
		return models.ChangeRequest{}, ErrConflict
	}
	resultJSON, err := json.Marshal(result)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	for index := range desiredState {
		if err := applyDesiredStateTx(ctx, tx, &desiredState[index]); err != nil {
			return models.ChangeRequest{}, err
		}
	}
	if err := updateItemExecutionResultsTx(ctx, tx, id, result.ItemResults, true); err != nil {
		return models.ChangeRequest{}, err
	}
	workflowResult, err := tx.ExecContext(ctx, `
		UPDATE workflow_executions
		SET status = 'failed', result = $2::jsonb, finished_at = now()
		WHERE change_request_id = $1 AND status = 'started' AND execution_type = 'rollback'`,
		id, string(resultJSON))
	if err != nil {
		return models.ChangeRequest{}, mapWriteErr(err)
	}
	workflowAffected, err := workflowResult.RowsAffected()
	if err != nil {
		return models.ChangeRequest{}, err
	}
	if workflowAffected != 1 {
		return models.ChangeRequest{}, ErrConflict
	}
	changeResult, err := tx.ExecContext(ctx, `
		UPDATE change_requests
		SET rollback_result = $2::jsonb
		WHERE id = $1
		  AND status IN ('succeeded', 'failed')
		  AND rolled_back_at IS NULL
		  AND rollback_result->>'status' = 'started'`,
		id, string(resultJSON))
	if err != nil {
		return models.ChangeRequest{}, mapWriteErr(err)
	}
	changeAffected, err := changeResult.RowsAffected()
	if err != nil {
		return models.ChangeRequest{}, err
	}
	if changeAffected != 1 {
		return models.ChangeRequest{}, ErrConflict
	}
	after, err := getChangeRequestTx(ctx, tx, id)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	event.ObjectID = after.ID
	event.BeforeValue = before
	event.AfterValue = after
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return models.ChangeRequest{}, err
	}
	if err := appendWorkflowEventTx(ctx, tx, after.ID, event, "rollback failed"); err != nil {
		return models.ChangeRequest{}, err
	}
	if err := tx.Commit(); err != nil {
		return models.ChangeRequest{}, err
	}
	return after, nil
}

func (s *PostgresStore) GetRollbackPlan(ctx context.Context, id string) (models.RollbackPlan, error) {
	var raw string
	err := s.db.QueryRowContext(ctx, `
		SELECT plan::text
		FROM rollback_plans
		WHERE change_request_id = $1`, id).Scan(&raw)
	if err != nil {
		return models.RollbackPlan{}, mapReadErr(err)
	}
	var plan models.RollbackPlan
	if err := json.Unmarshal([]byte(raw), &plan); err != nil {
		return models.RollbackPlan{}, err
	}
	return plan, nil
}

func (s *PostgresStore) recordApproval(ctx context.Context, id string, input ApprovalCreate, event audit.Event, target models.ChangeRequestStatus) (models.ChangeRequest, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	defer rollback(tx)
	before, err := getChangeRequestTx(ctx, tx, id)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	switch target {
	case models.ChangeRequestStatusApproved:
		if before.Status != models.ChangeRequestStatusPendingApproval {
			return models.ChangeRequest{}, ErrConflict
		}
	case models.ChangeRequestStatusRejected:
		if before.Status != models.ChangeRequestStatusPendingApproval && before.Status != models.ChangeRequestStatusApproved {
			return models.ChangeRequest{}, ErrConflict
		}
	default:
		return models.ChangeRequest{}, ErrConflict
	}
	decision := "approved"
	if target == models.ChangeRequestStatusRejected {
		decision = "rejected"
	}
	if err := reserveWorkflowDecisionKeyTx(ctx, tx, id, input, event, decision); err != nil {
		return models.ChangeRequest{}, err
	}
	if input.RequiredApprovals <= 0 {
		input.RequiredApprovals = 1
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO change_approvals (
			change_request_id, actor_user_id, actor_id, actor_type, actor_principal_id,
			actor_display_name, action, decision, note, idempotency_key
		)
		VALUES ($1, NULL, NULLIF($2, ''), NULLIF($3, ''), NULLIF($4, ''), NULLIF($5, ''), $6, $6, NULLIF($7, ''), NULLIF($8, ''))`,
		id, input.ActorID, input.ActorType, input.PrincipalID, input.DisplayName, decision, input.Note, event.IdempotencyKey)
	if err != nil {
		return models.ChangeRequest{}, mapWriteErr(err)
	}
	approvals, err := listApprovalDecisionsTx(ctx, tx, id)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	status := target
	approvedAtExpr := "approved_at"
	if target == models.ChangeRequestStatusApproved {
		status = models.ChangeRequestStatusPendingApproval
		if countDistinctApproved(approvals) >= input.RequiredApprovals {
			status = models.ChangeRequestStatusApproved
			approvedAtExpr = "COALESCE(approved_at, now())"
		}
	}
	summary := models.ApprovalSummary{
		RequiredApprovals: input.RequiredApprovals,
		ReceivedApprovals: countDistinctApproved(approvals),
		QuorumSatisfied:   countDistinctApproved(approvals) >= input.RequiredApprovals,
		DistinctApprovers: distinctApprovedPrincipals(approvals),
		Decisions:         approvals,
	}
	if summary.RequiredApprovals <= 0 {
		summary.RequiredApprovals = 1
	}
	summary.QuorumSatisfied = summary.ReceivedApprovals >= summary.RequiredApprovals
	summaryJSON, err := json.Marshal(summary)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	_, err = tx.ExecContext(ctx, `
		UPDATE change_requests
		SET status = $2, approver_actor_id = NULLIF($3, ''), approver_display_name = NULLIF($4, ''),
			approval_summary = $5::jsonb,
			approved_at = CASE WHEN $2 = 'approved' THEN `+approvedAtExpr+` ELSE approved_at END,
			rejected_at = CASE WHEN $2 = 'rejected' THEN now() ELSE rejected_at END
		WHERE id = $1`,
		id, status, input.ActorID, input.DisplayName, string(summaryJSON))
	if err != nil {
		return models.ChangeRequest{}, mapWriteErr(err)
	}
	after, err := getChangeRequestTx(ctx, tx, id)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	event.ObjectID = after.ID
	event.BeforeValue = before
	event.AfterValue = after
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return models.ChangeRequest{}, err
	}
	if err := appendWorkflowEventTx(ctx, tx, after.ID, event, decision); err != nil {
		return models.ChangeRequest{}, err
	}
	if err := tx.Commit(); err != nil {
		return models.ChangeRequest{}, err
	}
	return after, nil
}

func reserveWorkflowDecisionKeyTx(ctx context.Context, tx *sql.Tx, id string, input ApprovalCreate, event audit.Event, decision string) error {
	key := strings.TrimSpace(event.IdempotencyKey)
	if key == "" {
		return nil
	}
	principalID := strings.TrimSpace(input.PrincipalID)
	if principalID == "" {
		principalID = strings.TrimSpace(input.ActorID)
	}
	result, err := tx.ExecContext(ctx, `
		INSERT INTO workflow_decision_keys (
			actor_principal_id, idempotency_key, change_request_id, decision
		)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (actor_principal_id, idempotency_key) DO NOTHING`,
		principalID, key, id, decision)
	if err != nil {
		return mapWriteErr(err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if rows != 1 {
		return ErrConflict
	}
	return nil
}

func getChangeRequestTx(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, id string) (models.ChangeRequest, error) {
	var cr models.ChangeRequest
	var diffRaw, riskRaw, rollbackRaw, validationRaw, executionRaw, rollbackResultRaw, approvalSummaryRaw sql.NullString
	var submittedAt, approvedAt, rejectedAt, executedAt, scheduledFor, rolledBackAt sql.NullTime
	err := q.QueryRowContext(ctx, `
		SELECT
			id::text, request_number, title, COALESCE(description, ''), status, risk_level,
			COALESCE(requester_actor_id, ''), COALESCE(requester_principal_id, ''), COALESCE(requester_display_name, ''),
			COALESCE(approver_actor_id, ''), COALESCE(approver_display_name, ''),
			COALESCE(reason, ''), COALESCE(ticket_ref, ''), COALESCE(zone_id::text, ''),
			COALESCE(zone_name, ''), planned_diff::text, risk_assessment::text,
			rollback_plan::text, validation_result::text, execution_result::text,
			approval_summary::text, rollback_result::text, scheduled_for, stale_diff_detected, rolled_back_at,
			created_at, updated_at, submitted_at, approved_at, rejected_at, executed_at
		FROM change_requests
		WHERE id = $1`, id).Scan(
		&cr.ID,
		&cr.RequestNumber,
		&cr.Title,
		&cr.Description,
		&cr.Status,
		&cr.Risk,
		&cr.RequesterActorID,
		&cr.RequesterPrincipalID,
		&cr.RequesterDisplayName,
		&cr.ApproverActorID,
		&cr.ApproverDisplayName,
		&cr.Reason,
		&cr.TicketRef,
		&cr.ZoneID,
		&cr.ZoneName,
		&diffRaw,
		&riskRaw,
		&rollbackRaw,
		&validationRaw,
		&executionRaw,
		&approvalSummaryRaw,
		&rollbackResultRaw,
		&scheduledFor,
		&cr.StaleDiffDetected,
		&rolledBackAt,
		&sqlTime{target: &cr.CreatedAt},
		&sqlTime{target: &cr.UpdatedAt},
		&submittedAt,
		&approvedAt,
		&rejectedAt,
		&executedAt,
	)
	if err != nil {
		return models.ChangeRequest{}, mapReadErr(err)
	}
	if submittedAt.Valid {
		cr.SubmittedAt = submittedAt.Time.UTC().Format(time.RFC3339Nano)
	}
	if approvedAt.Valid {
		cr.ApprovedAt = approvedAt.Time.UTC().Format(time.RFC3339Nano)
	}
	if rejectedAt.Valid {
		cr.RejectedAt = rejectedAt.Time.UTC().Format(time.RFC3339Nano)
	}
	if executedAt.Valid {
		cr.ExecutedAt = executedAt.Time.UTC().Format(time.RFC3339Nano)
	}
	if scheduledFor.Valid {
		cr.ScheduledFor = scheduledFor.Time.UTC().Format(time.RFC3339Nano)
	}
	if rolledBackAt.Valid {
		cr.RolledBackAt = rolledBackAt.Time.UTC().Format(time.RFC3339Nano)
	}
	if diffRaw.Valid && diffRaw.String != "{}" {
		var diff models.DNSDiff
		if err := json.Unmarshal([]byte(diffRaw.String), &diff); err != nil {
			return models.ChangeRequest{}, err
		}
		cr.Diff = &diff
	}
	if riskRaw.Valid {
		var risk models.RiskAssessment
		if err := json.Unmarshal([]byte(riskRaw.String), &risk); err != nil {
			return models.ChangeRequest{}, err
		}
		cr.RiskAssessment = &risk
	}
	if rollbackRaw.Valid {
		var rollbackPlan models.RollbackPlan
		if err := json.Unmarshal([]byte(rollbackRaw.String), &rollbackPlan); err != nil {
			return models.ChangeRequest{}, err
		}
		cr.RollbackPlan = &rollbackPlan
	}
	if validationRaw.Valid {
		var validationResult models.ValidationResult
		if err := json.Unmarshal([]byte(validationRaw.String), &validationResult); err != nil {
			return models.ChangeRequest{}, err
		}
		cr.ValidationResult = &validationResult
	}
	if executionRaw.Valid {
		var executionResult models.ExecutionResult
		if err := json.Unmarshal([]byte(executionRaw.String), &executionResult); err != nil {
			return models.ChangeRequest{}, err
		}
		cr.ExecutionResult = &executionResult
	}
	if rollbackResultRaw.Valid {
		var rollbackResult models.ExecutionResult
		if err := json.Unmarshal([]byte(rollbackResultRaw.String), &rollbackResult); err != nil {
			return models.ChangeRequest{}, err
		}
		cr.RollbackResult = &rollbackResult
	}
	if approvalSummaryRaw.Valid {
		var approvalSummary models.ApprovalSummary
		if err := json.Unmarshal([]byte(approvalSummaryRaw.String), &approvalSummary); err != nil {
			return models.ChangeRequest{}, err
		}
		cr.ApprovalSummary = &approvalSummary
	}

	items, err := listChangeRequestItemsTx(ctx, q, cr.ID)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	cr.Items = items
	approvals, err := listApprovalDecisionsTx(ctx, q, cr.ID)
	if err != nil {
		return models.ChangeRequest{}, err
	}
	cr.Approvals = approvals
	if cr.ApprovalSummary == nil && len(approvals) > 0 {
		summary := models.ApprovalSummary{
			RequiredApprovals: 1,
			Decisions:         approvals,
		}
		cr.ApprovalSummary = &summary
	}
	cr.RollbackEligible = cr.RolledBackAt == "" && hasAppliedChangeItem(cr.Items)
	return cr, nil
}

func listChangeRequestItemsTx(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, id string) ([]models.ChangeRequestItem, error) {
	rows, err := q.QueryContext(ctx, `
		SELECT id::text, change_request_id::text, operation, COALESCE(zone_id::text, ''),
			COALESCE(zone_name, ''), COALESCE(record_value_id::text, ''), payload::text,
			diff::text, validation_result::text, risk_assessment::text, execution_result::text,
			rollback_result::text, applied, created_at
		FROM change_request_items
		WHERE change_request_id = $1
		ORDER BY created_at, id`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []models.ChangeRequestItem
	for rows.Next() {
		var item models.ChangeRequestItem
		var payloadRaw string
		var applied bool
		var diffRaw, validationRaw, riskRaw, executionRaw, rollbackRaw sql.NullString
		err := rows.Scan(
			&item.ID,
			&item.ChangeRequestID,
			&item.Operation,
			&item.ZoneID,
			&item.ZoneName,
			&item.RecordID,
			&payloadRaw,
			&diffRaw,
			&validationRaw,
			&riskRaw,
			&executionRaw,
			&rollbackRaw,
			&applied,
			&sqlTime{target: &item.CreatedAt},
		)
		if err != nil {
			return nil, err
		}
		if payloadRaw != "" && payloadRaw != "{}" {
			var payloadItem models.ChangeRequestItem
			if err := json.Unmarshal([]byte(payloadRaw), &payloadItem); err != nil {
				return nil, err
			}
			payloadItem.ID = item.ID
			payloadItem.ChangeRequestID = item.ChangeRequestID
			payloadItem.Operation = item.Operation
			payloadItem.ZoneID = item.ZoneID
			payloadItem.ZoneName = item.ZoneName
			payloadItem.RecordID = item.RecordID
			payloadItem.CreatedAt = item.CreatedAt
			payloadItem.Applied = applied
			item = payloadItem
		}
		item.Applied = applied
		if diffRaw.Valid {
			var diff models.DNSDiff
			if err := json.Unmarshal([]byte(diffRaw.String), &diff); err != nil {
				return nil, err
			}
			item.Diff = &diff
		}
		if validationRaw.Valid {
			var validationResult models.ValidationResult
			if err := json.Unmarshal([]byte(validationRaw.String), &validationResult); err != nil {
				return nil, err
			}
			item.Validation = &validationResult
		}
		if riskRaw.Valid {
			var risk models.RiskAssessment
			if err := json.Unmarshal([]byte(riskRaw.String), &risk); err != nil {
				return nil, err
			}
			item.RiskAssessment = &risk
		}
		if executionRaw.Valid {
			var result models.ExecutionItemResult
			if err := json.Unmarshal([]byte(executionRaw.String), &result); err != nil {
				return nil, err
			}
			item.ExecutionResult = &result
		}
		if rollbackRaw.Valid {
			var result models.ExecutionItemResult
			if err := json.Unmarshal([]byte(rollbackRaw.String), &result); err != nil {
				return nil, err
			}
			item.RollbackResult = &result
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func listApprovalDecisionsTx(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, id string) ([]models.ApprovalDecision, error) {
	rows, err := q.QueryContext(ctx, `
		SELECT id::text, change_request_id::text, COALESCE(decision, action),
			COALESCE(actor_id, ''), COALESCE(actor_principal_id, ''),
			COALESCE(actor_display_name, ''), COALESCE(note, ''), created_at
		FROM change_approvals
		WHERE change_request_id = $1
			AND revoked_at IS NULL
		ORDER BY created_at, id`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var approvals []models.ApprovalDecision
	for rows.Next() {
		var approval models.ApprovalDecision
		err := rows.Scan(
			&approval.ID,
			&approval.ChangeRequestID,
			&approval.Decision,
			&approval.ApproverActorID,
			&approval.ApproverPrincipalID,
			&approval.ApproverDisplayName,
			&approval.Note,
			&sqlTime{target: &approval.CreatedAt},
		)
		if err != nil {
			return nil, err
		}
		approvals = append(approvals, approval)
	}
	return approvals, rows.Err()
}

func countDistinctApproved(approvals []models.ApprovalDecision) int {
	return len(distinctApprovedPrincipals(approvals))
}

func distinctApprovedPrincipals(approvals []models.ApprovalDecision) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, approval := range approvals {
		if approval.Decision != "approved" {
			continue
		}
		principal := strings.TrimSpace(approval.ApproverPrincipalID)
		if principal == "" {
			principal = strings.TrimSpace(approval.ApproverActorID)
		}
		if principal == "" {
			continue
		}
		if _, ok := seen[principal]; ok {
			continue
		}
		seen[principal] = struct{}{}
		out = append(out, principal)
	}
	return out
}

func updateItemExecutionResultsTx(ctx context.Context, tx *sql.Tx, changeRequestID string, results []models.ExecutionItemResult, rollback bool) error {
	for _, result := range results {
		if result.ItemID == "" {
			continue
		}
		payload, err := json.Marshal(result)
		if err != nil {
			return err
		}
		if rollback {
			_, err = tx.ExecContext(ctx, `
				UPDATE change_request_items
				SET rollback_result = $3::jsonb
				WHERE change_request_id = $1 AND id = $2`, changeRequestID, result.ItemID, string(payload))
		} else {
			_, err = tx.ExecContext(ctx, `
				UPDATE change_request_items
				SET execution_result = $3::jsonb, applied = $4
				WHERE change_request_id = $1 AND id = $2`, changeRequestID, result.ItemID, string(payload), result.Applied)
		}
		if err != nil {
			return mapWriteErr(err)
		}
	}
	return nil
}

func hasAppliedChangeItem(items []models.ChangeRequestItem) bool {
	for _, item := range items {
		if item.Applied {
			return true
		}
		if item.ExecutionResult != nil && item.ExecutionResult.Applied {
			return true
		}
	}
	return false
}

func replaceChangeRequestItemsTx(ctx context.Context, tx *sql.Tx, changeRequestID string, items []models.ChangeRequestItem) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM change_request_items WHERE change_request_id = $1`, changeRequestID); err != nil {
		return err
	}
	for _, item := range items {
		payload, err := json.Marshal(item)
		if err != nil {
			return err
		}
		var diff any
		if item.Diff != nil {
			diffBytes, err := json.Marshal(item.Diff)
			if err != nil {
				return err
			}
			diff = string(diffBytes)
		}
		var validationResult any
		if item.Validation != nil {
			validationBytes, err := json.Marshal(item.Validation)
			if err != nil {
				return err
			}
			validationResult = string(validationBytes)
		}
		var riskAssessment any
		if item.RiskAssessment != nil {
			riskBytes, err := json.Marshal(item.RiskAssessment)
			if err != nil {
				return err
			}
			riskAssessment = string(riskBytes)
		}
		var executionResult any
		if item.ExecutionResult != nil {
			resultBytes, err := json.Marshal(item.ExecutionResult)
			if err != nil {
				return err
			}
			executionResult = string(resultBytes)
		}
		var rollbackResult any
		if item.RollbackResult != nil {
			resultBytes, err := json.Marshal(item.RollbackResult)
			if err != nil {
				return err
			}
			rollbackResult = string(resultBytes)
		}
		_, err = tx.ExecContext(ctx, `
			INSERT INTO change_request_items (
				change_request_id, operation, zone_id, zone_name, record_value_id, payload, diff,
				validation_result, risk_assessment, execution_result, rollback_result, applied
			)
			VALUES ($1, $2, NULLIF($3, '')::uuid, NULLIF($4, ''), NULLIF($5, '')::uuid, $6::jsonb, $7::jsonb, $8::jsonb, $9::jsonb, $10::jsonb, $11::jsonb, $12)`,
			changeRequestID,
			item.Operation,
			item.ZoneID,
			item.ZoneName,
			item.RecordID,
			string(payload),
			diff,
			validationResult,
			riskAssessment,
			executionResult,
			rollbackResult,
			item.Applied,
		)
		if err != nil {
			return mapWriteErr(err)
		}
	}
	return nil
}

func upsertRollbackPlanTx(ctx context.Context, tx *sql.Tx, changeRequestID string, plan models.RollbackPlan) error {
	plan.ChangeRequestID = changeRequestID
	payload, err := json.Marshal(plan)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO rollback_plans (change_request_id, required, supported, reason, plan)
		VALUES ($1, $2, $3, NULLIF($4, ''), $5::jsonb)
		ON CONFLICT (change_request_id)
		DO UPDATE SET required = EXCLUDED.required, supported = EXCLUDED.supported, reason = EXCLUDED.reason, plan = EXCLUDED.plan`,
		changeRequestID, plan.Required, plan.Supported, plan.Reason, string(payload))
	return mapWriteErr(err)
}

func appendWorkflowEventTx(ctx context.Context, tx execer, changeRequestID string, event audit.Event, message string) error {
	_, err := tx.ExecContext(ctx, `
		INSERT INTO change_request_events (
			change_request_id, actor_id, actor_type, actor_display_name, action, message,
			result, idempotency_key, metadata
		)
		VALUES ($1, NULLIF($2, ''), NULLIF($3, ''), NULLIF($4, ''), $5, NULLIF($6, ''), $7, NULLIF($8, ''), '{}'::jsonb)`,
		changeRequestID,
		event.ActorID,
		event.ActorType,
		event.ActorDisplayName,
		event.Action,
		message,
		nonEmptyResult(event.Result),
		event.IdempotencyKey,
	)
	return err
}

func applyDesiredStateTx(ctx context.Context, tx *sql.Tx, input *DesiredStateMutation) error {
	if input.Operation != models.ChangeOperationCreateZone {
		zoneID := input.ZoneID
		if zoneID == "" && input.RecordID != "" {
			record, err := recordForPatch(ctx, tx, input.RecordID)
			if err != nil {
				return err
			}
			zoneID = record.ZoneID
		}
		if zoneID != "" {
			if err := ensureZoneLegacyMutationAllowedTx(ctx, tx, zoneID); err != nil {
				return err
			}
		}
	}
	switch input.Operation {
	case models.ChangeOperationCreateZone:
		if input.Zone == nil {
			return ErrConflict
		}
		err := tx.QueryRowContext(ctx, `
			INSERT INTO zones (name, kind, status, default_ttl, owner_team)
			VALUES ($1, $2, $3, $4, NULLIF($5, ''))
			RETURNING id::text`,
			input.Zone.Name,
			input.Zone.Type,
			dbZoneStatus(input.Zone.Status),
			input.Zone.DefaultTTL,
			input.Zone.Owner,
		).Scan(&input.ZoneID)
		return mapWriteErr(err)
	case models.ChangeOperationUpdateZone:
		if input.ZonePatch == nil || input.ZoneID == "" {
			return ErrConflict
		}
		zone, err := zoneForPatch(ctx, tx, input.ZoneID)
		if err != nil {
			return err
		}
		name := zone.Name + "."
		kind := zone.Type
		status := zone.Status
		ttl := zone.DefaultTTL
		owner := zone.Owner
		if input.ZonePatch.Name != nil {
			name = *input.ZonePatch.Name
		}
		if input.ZonePatch.Type != nil {
			kind = *input.ZonePatch.Type
		}
		if input.ZonePatch.Status != nil {
			status = *input.ZonePatch.Status
		}
		if input.ZonePatch.DefaultTTL != nil {
			ttl = *input.ZonePatch.DefaultTTL
		}
		if input.ZonePatch.Owner != nil {
			owner = *input.ZonePatch.Owner
		}
		_, err = tx.ExecContext(ctx, `
			UPDATE zones SET name = $2, kind = $3, status = $4, default_ttl = $5, owner_team = NULLIF($6, '')
			WHERE id = $1`, input.ZoneID, name, kind, dbZoneStatus(status), ttl, owner)
		return mapWriteErr(err)
	case models.ChangeOperationDeleteZone:
		_, err := tx.ExecContext(ctx, `UPDATE zones SET status = 'pending_delete' WHERE id = $1`, input.ZoneID)
		return mapWriteErr(err)
	case models.ChangeOperationUpsertRecord:
		if input.Record == nil {
			return ErrConflict
		}
		if input.RecordID != "" {
			current, err := recordForPatch(ctx, tx, input.RecordID)
			if err != nil {
				return err
			}
			update := RecordUpdate{}
			if input.Record.Name != "" && input.Record.Name != current.Name {
				update.Name = &input.Record.Name
			}
			if input.Record.Type != "" && input.Record.Type != current.Type {
				update.Type = &input.Record.Type
			}
			if input.Record.TTL != 0 && input.Record.TTL != current.TTL {
				update.TTL = &input.Record.TTL
			}
			if input.Record.Value != "" && input.Record.Value != current.Value {
				update.Value = &input.Record.Value
			}
			if input.Record.Status != "" && input.Record.Status != current.Status {
				update.Status = &input.Record.Status
			}
			if input.Record.Owner != "" && input.Record.Owner != current.Owner {
				update.Owner = &input.Record.Owner
			}
			return updateRecordDesiredStateTx(ctx, tx, input.RecordID, current, update)
		}
		recordSetID, err := upsertRecordSet(ctx, tx, input.ZoneID, *input.Record)
		if err != nil {
			return mapWriteErr(err)
		}
		metadataBytes, err := json.Marshal(map[string]string{"owner": input.Record.Owner})
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `
			INSERT INTO record_values (record_set_id, content, metadata)
			VALUES ($1, $2, $3::jsonb)`, recordSetID, input.Record.Value, string(metadataBytes))
		return mapWriteErr(err)
	case models.ChangeOperationDeleteRecord:
		result, err := tx.ExecContext(ctx, `UPDATE record_values SET disabled = true WHERE id = $1 AND disabled = false`, input.RecordID)
		if err != nil {
			return mapWriteErr(err)
		}
		affected, _ := result.RowsAffected()
		if affected == 0 {
			return ErrNotFound
		}
		return nil
	default:
		return ErrConflict
	}
}

func zoneForPatch(ctx context.Context, q txQueryer, id string) (models.Zone, error) {
	var zone models.Zone
	err := q.QueryRowContext(ctx, `
		SELECT id::text, name, kind, status, default_ttl, COALESCE(soa_serial, 0), COALESCE(owner_team, ''), updated_at, 0
		FROM zones WHERE id = $1`, id).Scan(
		&zone.ID,
		&zone.Name,
		&zone.Type,
		&zone.Status,
		&zone.DefaultTTL,
		&zone.Serial,
		&zone.Owner,
		&sqlTime{target: &zone.LastChanged},
		&zone.Records,
	)
	if err != nil {
		return models.Zone{}, mapReadErr(err)
	}
	return normalizeZoneForAPI(zone), nil
}

func recordForPatch(ctx context.Context, q txQueryer, id string) (models.DNSRecord, error) {
	var record models.DNSRecord
	err := q.QueryRowContext(ctx, `
		SELECT
			rv.id::text, rs.zone_id::text, rs.name, rs.record_type, rs.ttl, rv.content,
			CASE WHEN rv.disabled THEN 'disabled' ELSE rs.status END,
			GREATEST(rs.updated_at, rv.updated_at),
			COALESCE(rv.metadata->>'owner', z.owner_team, '')
		FROM record_values rv
		JOIN record_sets rs ON rs.id = rv.record_set_id
		JOIN zones z ON z.id = rs.zone_id
		WHERE rv.id = $1`, id).Scan(
		&record.ID,
		&record.ZoneID,
		&record.Name,
		&record.Type,
		&record.TTL,
		&record.Value,
		&record.Status,
		&sqlTime{target: &record.LastChanged},
		&record.Owner,
	)
	if err != nil {
		return models.DNSRecord{}, mapReadErr(err)
	}
	return record, nil
}

func updateRecordDesiredStateTx(ctx context.Context, tx txQueryer, id string, before models.DNSRecord, input RecordUpdate) error {
	name := before.Name
	if input.Name != nil {
		name = *input.Name
	}
	recordType := before.Type
	if input.Type != nil {
		recordType = *input.Type
	}
	ttl := before.TTL
	if input.TTL != nil {
		ttl = *input.TTL
	}
	value := before.Value
	if input.Value != nil {
		value = *input.Value
	}
	status := before.Status
	if input.Status != nil {
		status = *input.Status
	}
	owner := before.Owner
	if input.Owner != nil {
		owner = *input.Owner
	}
	_, err := tx.ExecContext(ctx, `
		UPDATE record_sets
		SET name = $2, record_type = $3, ttl = $4, status = $5
		WHERE id = (SELECT record_set_id FROM record_values WHERE id = $1)`,
		id, name, recordType, ttl, status)
	if err != nil {
		return mapWriteErr(err)
	}
	metadataBytes, err := json.Marshal(map[string]string{"owner": owner})
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `
		UPDATE record_values
		SET content = $2, disabled = $3, metadata = $4::jsonb
		WHERE id = $1`, id, value, status == models.RecordStatusDisabled, string(metadataBytes))
	return mapWriteErr(err)
}

func nonEmptyResult(result string) string {
	if result == "" {
		return "success"
	}
	return result
}
