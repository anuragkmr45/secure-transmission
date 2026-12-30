package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"hexdns.local/manager-api/internal/audit"
)

func (s *PostgresStore) ClaimDueWorkflowScheduleJobs(ctx context.Context, owner string, now time.Time, leaseDuration time.Duration, limit int, event audit.Event) ([]WorkflowScheduleClaim, error) {
	if !validWorkflowScheduleClaimBounds(owner, leaseDuration, limit) || !validWorkflowScheduleOperationTime(now) || !validWorkflowScheduleClaimAudit(event, owner) {
		return nil, ErrConflict
	}
	now = now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer rollback(tx)

	rows, err := tx.QueryContext(ctx, `
		WITH candidate AS (
			SELECT j.id
			FROM workflow_schedule_jobs j
			JOIN change_requests cr ON cr.id = j.change_request_id
			WHERE j.status IN ('queued', 'retry')
			  AND cr.status = 'scheduled'
			  AND cr.scheduled_for = j.scheduled_for
			  AND j.scheduled_for <= $1
			  AND j.available_at <= $1
			  AND j.attempt_count < j.max_attempts
			  AND NOT EXISTS (
				SELECT 1
				FROM workflow_schedule_jobs earlier
				WHERE j.zone_id IS NOT NULL
				  AND earlier.zone_id = j.zone_id
				  AND earlier.id <> j.id
				  AND earlier.status IN ('queued', 'claimed', 'retry')
				  AND (
					earlier.scheduled_for < j.scheduled_for
					OR (earlier.scheduled_for = j.scheduled_for AND earlier.created_at < j.created_at)
					OR (earlier.scheduled_for = j.scheduled_for AND earlier.created_at = j.created_at AND earlier.id < j.id)
				  )
			  )
			ORDER BY j.scheduled_for ASC, j.created_at ASC, j.id ASC
			FOR UPDATE OF j SKIP LOCKED
			LIMIT $4
		)
		UPDATE workflow_schedule_jobs j
		SET status = 'claimed',
			claimed_by = $2,
			claim_token = gen_random_uuid(),
			claim_expires_at = $1 + $3::interval,
			attempt_count = j.attempt_count + 1,
			last_attempt_at = $1
		FROM candidate
		WHERE j.id = candidate.id
		RETURNING j.id::text, j.change_request_id::text, COALESCE(j.zone_id::text, ''),
			j.scheduled_for, j.execution_key, j.claim_token::text, j.attempt_count, j.max_attempts`,
		now, owner, postgresInterval(leaseDuration), limit)
	if err != nil {
		return nil, mapWriteErr(err)
	}
	defer rows.Close()

	claims := make([]WorkflowScheduleClaim, 0, limit)
	for rows.Next() {
		var claim WorkflowScheduleClaim
		if err := rows.Scan(
			&claim.JobID,
			&claim.ChangeRequestID,
			&claim.ZoneID,
			&claim.ScheduledFor,
			&claim.ExecutionKey,
			&claim.ClaimToken,
			&claim.Attempt,
			&claim.MaxAttempts,
		); err != nil {
			return nil, err
		}
		claim.ScheduledFor = claim.ScheduledFor.UTC()
		claims = append(claims, claim)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	for _, claim := range claims {
		if err := appendAuditTx(ctx, tx, workflowScheduleClaimAuditEvent(event, claim, owner)); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return claims, nil
}

func (s *PostgresStore) FinishWorkflowScheduleJob(ctx context.Context, claim WorkflowScheduleClaim, finish WorkflowScheduleFinish, event audit.Event) error {
	if !validWorkflowScheduleClaim(claim) || !validWorkflowScheduleFinish(finish) {
		return ErrConflict
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer rollback(tx)

	var jobID, changeRequestID, zoneID, executionKey string
	var scheduledFor, currentAvailableAt time.Time
	var attemptCount, maxAttempts int
	err = tx.QueryRowContext(ctx, `
		SELECT id::text, change_request_id::text, COALESCE(zone_id::text, ''), scheduled_for, execution_key, attempt_count, max_attempts, available_at
		FROM workflow_schedule_jobs
		WHERE id = $1 AND change_request_id = $2 AND status = 'claimed' AND claim_token = $3::uuid
		FOR UPDATE`, claim.JobID, claim.ChangeRequestID, claim.ClaimToken).Scan(&jobID, &changeRequestID, &zoneID, &scheduledFor, &executionKey, &attemptCount, &maxAttempts, &currentAvailableAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	if !workflowScheduleClaimMatches(claim, jobID, changeRequestID, zoneID, scheduledFor, executionKey, attemptCount, maxAttempts) {
		return ErrConflict
	}

	status := finish.Status
	if status == WorkflowScheduleJobRetry && attemptCount >= maxAttempts {
		status = WorkflowScheduleJobDead
	}
	if !validWorkflowScheduleFinishAudit(status, finish, event, changeRequestID, executionKey) {
		return ErrConflict
	}
	availableAt := workflowScheduleFinishAvailableAt(status, currentAvailableAt, finish)
	result, err := tx.ExecContext(ctx, `
		UPDATE workflow_schedule_jobs
		SET status = $4,
			available_at = CASE WHEN $4 = 'retry' THEN $5 ELSE available_at END,
			claimed_by = NULL,
			claim_token = NULL,
			claim_expires_at = NULL,
			last_error_code = NULLIF($6, ''),
			last_error_message = NULLIF($7, ''),
			completed_at = CASE WHEN $4 IN ('completed', 'dead') THEN now() ELSE NULL END
		WHERE id = $1 AND change_request_id = $2 AND status = 'claimed' AND claim_token = $3::uuid`,
		claim.JobID, claim.ChangeRequestID, claim.ClaimToken, string(status), availableAt,
		strings.TrimSpace(finish.ErrorCode), strings.TrimSpace(finish.ErrorMessage))
	if err != nil {
		return mapWriteErr(err)
	}
	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if rowsAffected != 1 {
		return ErrConflict
	}

	event.ObjectID = claim.ChangeRequestID
	event.AfterValue = map[string]any{
		"jobId": claim.JobID, "status": status, "attempt": attemptCount,
		"maxAttempts": maxAttempts, "availableAt": availableAt.Format(time.RFC3339Nano),
	}
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return err
	}
	if err := appendWorkflowEventTx(ctx, tx, claim.ChangeRequestID, event, "scheduler job "+string(status)); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *PostgresStore) RecoverWorkflowScheduleJobs(ctx context.Context, now time.Time, event audit.Event) (int, error) {
	if !validWorkflowScheduleRecoveryTime(now) || !validWorkflowScheduleRecoveryAudit(event) {
		return 0, ErrConflict
	}
	now = now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer rollback(tx)

	rows, err := tx.QueryContext(ctx, `
		SELECT j.id::text, j.change_request_id::text, cr.status,
			CASE WHEN cr.status = 'succeeded' THEN 'completed'
				 WHEN cr.status = 'approved' THEN 'cancelled'
				 WHEN j.status = 'claimed'
				   AND cr.status = 'scheduled'
				   AND cr.scheduled_for IS NOT DISTINCT FROM j.scheduled_for
				   AND j.attempt_count < j.max_attempts THEN 'retry'
				 ELSE 'dead' END AS recovered_status,
			CASE WHEN j.status = 'claimed'
				   AND cr.status = 'scheduled'
				   AND cr.scheduled_for IS NOT DISTINCT FROM j.scheduled_for
				 THEN 'claim_expired'
				 ELSE 'state_diverged' END AS recovery_reason
		FROM workflow_schedule_jobs j
		JOIN change_requests cr ON cr.id = j.change_request_id
		WHERE (
			j.status IN ('queued', 'retry')
			AND (cr.status <> 'scheduled' OR cr.scheduled_for IS DISTINCT FROM j.scheduled_for)
		) OR (
			j.status = 'claimed' AND j.claim_expires_at <= $1
		)
		ORDER BY j.created_at ASC, j.id ASC
		FOR UPDATE OF j`, now)
	if err != nil {
		return 0, err
	}
	type recovery struct {
		jobID, changeRequestID, requestStatus, recoveredStatus, recoveryReason string
	}
	var recoveries []recovery
	for rows.Next() {
		var item recovery
		if err := rows.Scan(&item.jobID, &item.changeRequestID, &item.requestStatus, &item.recoveredStatus, &item.recoveryReason); err != nil {
			rows.Close()
			return 0, err
		}
		recoveries = append(recoveries, item)
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}

	for _, item := range recoveries {
		errorCode := ""
		errorMessage := ""
		if item.recoveryReason == "claim_expired" {
			errorCode = "SCHEDULER_CLAIM_EXPIRED"
			errorMessage = "scheduler claim expired before completion"
		}
		if item.recoveredStatus == string(WorkflowScheduleJobDead) && item.recoveryReason == "state_diverged" {
			errorCode = "SCHEDULER_RECOVERY_REQUIRES_RECONCILIATION"
			errorMessage = "scheduled execution left the queued state before its durable job completed"
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE workflow_schedule_jobs
			SET status = $2, claimed_by = NULL, claim_token = NULL, claim_expires_at = NULL,
				available_at = CASE WHEN $2 = 'retry' THEN $5 ELSE available_at END,
				last_error_code = NULLIF($3, ''), last_error_message = NULLIF($4, ''),
				completed_at = CASE WHEN $2 IN ('completed', 'dead', 'cancelled') THEN $5 ELSE NULL END
			WHERE id = $1`, item.jobID, item.recoveredStatus, errorCode, errorMessage, now); err != nil {
			return 0, mapWriteErr(err)
		}
		recoveryEvent := event
		recoveryEvent.ObjectID = item.changeRequestID
		recoveryEvent.Result = "success"
		if errorCode != "" {
			recoveryEvent.Result = "failure"
			recoveryEvent.ErrorCode = errorCode
			recoveryEvent.ErrorMessage = errorMessage
		}
		recoveryEvent.AfterValue = map[string]any{
			"jobId": item.jobID, "status": item.recoveredStatus,
			"changeRequestStatus": item.requestStatus, "reason": item.recoveryReason,
			"recoveredAt": now.Format(time.RFC3339Nano),
		}
		if err := appendAuditTx(ctx, tx, recoveryEvent); err != nil {
			return 0, err
		}
		if err := appendWorkflowEventTx(ctx, tx, item.changeRequestID, recoveryEvent, "scheduler recovery "+item.recoveredStatus); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return len(recoveries), nil
}

func postgresInterval(value time.Duration) string {
	return fmt.Sprintf("%d microseconds", value.Microseconds())
}
