package store

import (
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"hexdns.local/manager-api/internal/audit"
)

const minWorkflowScheduleClaimLease = 5 * time.Second
const maxWorkflowScheduleClaimLease = 15 * time.Minute
const maxWorkflowScheduleClaimLimit = 100
const maxWorkflowScheduleClaimIdentityBytes = 256
const maxWorkflowScheduleClaimAttempts = 20
const maxWorkflowScheduleFinishErrorCodeBytes = 128
const maxWorkflowScheduleFinishErrorMessageBytes = 256
const maxWorkflowScheduleRetryDelay = 5 * time.Minute

func validWorkflowScheduleOwner(value string) bool {
	return value != "" &&
		len(value) <= 128 &&
		value == strings.TrimSpace(value) &&
		utf8.ValidString(value) &&
		!strings.ContainsRune(value, utf8.RuneError) &&
		!strings.ContainsFunc(value, unicode.IsControl)
}

func validWorkflowScheduleClaimBounds(owner string, leaseDuration time.Duration, limit int) bool {
	return validWorkflowScheduleOwner(owner) &&
		leaseDuration >= minWorkflowScheduleClaimLease &&
		leaseDuration <= maxWorkflowScheduleClaimLease &&
		limit >= 1 &&
		limit <= maxWorkflowScheduleClaimLimit
}

func validWorkflowScheduleOperationTime(now time.Time) bool {
	if now.IsZero() {
		return false
	}
	current := time.Now().UTC()
	return !now.Before(current.Add(-maxWorkflowScheduleClaimLease)) &&
		!now.After(current.Add(maxWorkflowScheduleClaimLease))
}

func validWorkflowScheduleRecoveryTime(now time.Time) bool {
	return validWorkflowScheduleOperationTime(now)
}

func validWorkflowScheduleClaimText(value string, required bool) bool {
	if value == "" {
		return !required
	}
	return len(value) <= maxWorkflowScheduleClaimIdentityBytes &&
		value == strings.TrimSpace(value) &&
		utf8.ValidString(value) &&
		!strings.ContainsRune(value, utf8.RuneError) &&
		!strings.ContainsFunc(value, unicode.IsControl)
}

func validWorkflowScheduleClaim(claim WorkflowScheduleClaim) bool {
	return validWorkflowScheduleClaimText(claim.JobID, true) &&
		validWorkflowScheduleClaimText(claim.ChangeRequestID, true) &&
		validWorkflowScheduleClaimText(claim.ZoneID, false) &&
		validWorkflowScheduleClaimText(claim.ExecutionKey, true) &&
		validWorkflowScheduleClaimText(claim.ClaimToken, true) &&
		!claim.ScheduledFor.IsZero() &&
		claim.Attempt >= 1 &&
		claim.MaxAttempts >= 1 &&
		claim.Attempt <= claim.MaxAttempts &&
		claim.MaxAttempts <= maxWorkflowScheduleClaimAttempts
}

func workflowScheduleClaimMatches(claim WorkflowScheduleClaim, jobID, changeRequestID, zoneID string, scheduledFor time.Time, executionKey string, attempt, maxAttempts int) bool {
	return claim.JobID == jobID &&
		claim.ChangeRequestID == changeRequestID &&
		claim.ZoneID == zoneID &&
		claim.ScheduledFor.Equal(scheduledFor.UTC()) &&
		claim.ExecutionKey == executionKey &&
		claim.Attempt == attempt &&
		claim.MaxAttempts == maxAttempts
}

func validWorkflowScheduleFinishEvidence(value string, maxBytes int) bool {
	if value == "" {
		return true
	}
	return len(value) <= maxBytes &&
		value == strings.TrimSpace(value) &&
		utf8.ValidString(value) &&
		!strings.ContainsRune(value, utf8.RuneError) &&
		!strings.ContainsFunc(value, unicode.IsControl)
}

func validWorkflowScheduleFinishErrorCode(value string) bool {
	if value == "" {
		return true
	}
	if !validWorkflowScheduleFinishEvidence(value, maxWorkflowScheduleFinishErrorCodeBytes) {
		return false
	}
	for _, char := range value {
		if (char >= 'A' && char <= 'Z') || (char >= '0' && char <= '9') || char == '_' {
			continue
		}
		return false
	}
	return true
}

func workflowScheduleFinishHasFailureEvidence(finish WorkflowScheduleFinish) bool {
	return finish.ErrorCode != "" && finish.ErrorMessage != ""
}

func validWorkflowScheduleFinish(finish WorkflowScheduleFinish) bool {
	if !validWorkflowScheduleFinishErrorCode(finish.ErrorCode) ||
		!validWorkflowScheduleFinishEvidence(finish.ErrorMessage, maxWorkflowScheduleFinishErrorMessageBytes) {
		return false
	}
	if finish.ErrorMessage != "" && finish.ErrorCode == "" {
		return false
	}
	switch finish.Status {
	case WorkflowScheduleJobCompleted:
		return finish.AvailableAt.IsZero() && finish.ErrorCode == "" && finish.ErrorMessage == ""
	case WorkflowScheduleJobDead:
		return finish.AvailableAt.IsZero() && workflowScheduleFinishHasFailureEvidence(finish)
	case WorkflowScheduleJobRetry:
		if finish.AvailableAt.IsZero() || !workflowScheduleFinishHasFailureEvidence(finish) {
			return false
		}
		current := time.Now().UTC()
		return finish.AvailableAt.After(current) &&
			!finish.AvailableAt.After(current.Add(maxWorkflowScheduleRetryDelay))
	default:
		return false
	}
}

func validWorkflowScheduleFinishAudit(status WorkflowScheduleJobStatus, finish WorkflowScheduleFinish, event audit.Event, changeRequestID string, executionKey string) bool {
	if event.ID != "" ||
		event.EventType != "change_workflow.scheduler" ||
		event.ActorUserID != "" ||
		event.ActorID != "system" ||
		event.ActorType != "system" ||
		event.ActorDisplayName != "System" ||
		event.SourceIP != "internal" ||
		event.UserAgent != "HexDNS-Workflow-Scheduler/1" ||
		event.Action != "change_request.scheduler_job_"+string(status) ||
		event.ObjectType != "change_request" ||
		event.ObjectID != changeRequestID ||
		event.CorrelationID != executionKey ||
		event.IdempotencyKey != executionKey ||
		(!event.CreatedAt.IsZero() && !validWorkflowScheduleOperationTime(event.CreatedAt)) ||
		event.BeforeValue != nil ||
		event.AfterValue != nil ||
		event.Diff != nil ||
		event.PreviousHash != "" ||
		event.EventHash != "" ||
		event.HashAlgorithm != "" {
		return false
	}
	switch status {
	case WorkflowScheduleJobCompleted:
		return event.Result == "success" && event.ErrorCode == "" && event.ErrorMessage == ""
	case WorkflowScheduleJobRetry, WorkflowScheduleJobDead:
		return event.Result == "failure" &&
			event.ErrorCode == finish.ErrorCode &&
			event.ErrorMessage == finish.ErrorMessage
	default:
		return false
	}
}

func validWorkflowScheduleClaimAudit(event audit.Event, owner string) bool {
	return event.ID == "" &&
		event.EventType == "change_workflow.scheduler" &&
		event.ActorUserID == "" &&
		event.ActorID == "system" &&
		event.ActorType == "system" &&
		event.ActorDisplayName == "System" &&
		event.SourceIP == "internal" &&
		event.UserAgent == "HexDNS-Workflow-Scheduler/1" &&
		event.Action == "change_request.scheduler_job_claimed" &&
		event.ObjectType == "change_request" &&
		event.ObjectID == "" &&
		event.CorrelationID == owner &&
		event.IdempotencyKey == owner &&
		event.Result == "success" &&
		event.ErrorCode == "" &&
		event.ErrorMessage == "" &&
		(event.CreatedAt.IsZero() || validWorkflowScheduleOperationTime(event.CreatedAt)) &&
		event.BeforeValue == nil &&
		event.AfterValue == nil &&
		event.Diff == nil &&
		event.PreviousHash == "" &&
		event.EventHash == "" &&
		event.HashAlgorithm == ""
}

func workflowScheduleClaimAuditEvent(event audit.Event, claim WorkflowScheduleClaim, owner string) audit.Event {
	event.ObjectID = claim.ChangeRequestID
	event.CorrelationID = claim.ExecutionKey
	event.IdempotencyKey = claim.ExecutionKey
	event.AfterValue = map[string]any{
		"jobId": claim.JobID, "workerId": owner, "attempt": claim.Attempt,
		"maxAttempts": claim.MaxAttempts, "scheduledFor": claim.ScheduledFor.Format(time.RFC3339Nano),
	}
	return event
}

func validWorkflowScheduleRecoveryAudit(event audit.Event) bool {
	return event.ID == "" &&
		event.EventType == "change_workflow.scheduler" &&
		event.ActorUserID == "" &&
		event.ActorID == "system" &&
		event.ActorType == "system" &&
		event.ActorDisplayName == "System" &&
		event.SourceIP == "internal" &&
		event.UserAgent == "HexDNS-Workflow-Scheduler/1" &&
		event.Action == "change_request.scheduler_job_recovered" &&
		event.ObjectType == "change_request" &&
		event.ObjectID == "" &&
		validWorkflowScheduleOwner(event.CorrelationID) &&
		event.IdempotencyKey == event.CorrelationID &&
		event.Result == "success" &&
		event.ErrorCode == "" &&
		event.ErrorMessage == "" &&
		(event.CreatedAt.IsZero() || validWorkflowScheduleOperationTime(event.CreatedAt)) &&
		event.BeforeValue == nil &&
		event.AfterValue == nil &&
		event.Diff == nil &&
		event.PreviousHash == "" &&
		event.EventHash == "" &&
		event.HashAlgorithm == ""
}

func workflowScheduleFinishAvailableAt(status WorkflowScheduleJobStatus, currentAvailableAt time.Time, finish WorkflowScheduleFinish) time.Time {
	if status == WorkflowScheduleJobRetry {
		return finish.AvailableAt.UTC()
	}
	return currentAvailableAt.UTC()
}
