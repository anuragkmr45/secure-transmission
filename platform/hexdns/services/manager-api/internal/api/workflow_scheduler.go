package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/auth"
	"hexdns.local/manager-api/internal/models"
	"hexdns.local/manager-api/internal/store"
)

type WorkflowSchedulerConfig struct {
	WorkerID     string
	PollInterval time.Duration
	ClaimTTL     time.Duration
	BatchSize    int
	RetryBase    time.Duration
}

type WorkflowSchedulerRunResult struct {
	Recovered int
	Claimed   int
	Succeeded int
	Retried   int
	Dead      int
}

func (s *Server) RunWorkflowScheduler(ctx context.Context, cfg WorkflowSchedulerConfig) error {
	cfg, err := normalizeWorkflowSchedulerConfig(cfg)
	if err != nil {
		return err
	}
	if !s.enableWorkflowScheduler || !s.enableWorkflowDNSExecution {
		return errors.New("durable workflow scheduler requires scheduler and DNS execution features")
	}

	if _, err := s.RunWorkflowSchedulerOnce(ctx, cfg); err != nil {
		return err
	}
	ticker := time.NewTicker(cfg.PollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			result, err := s.RunWorkflowSchedulerOnce(ctx, cfg)
			if err != nil {
				if errors.Is(err, context.Canceled) {
					return err
				}
				s.logger.Error("workflow scheduler iteration failed", "worker_id", cfg.WorkerID, "error", safeAuditMessage(err.Error()))
				continue
			}
			if result.Recovered+result.Claimed > 0 {
				s.logger.Info("workflow scheduler iteration completed",
					"worker_id", cfg.WorkerID,
					"recovered", result.Recovered,
					"claimed", result.Claimed,
					"succeeded", result.Succeeded,
					"retried", result.Retried,
					"dead", result.Dead,
				)
			}
		}
	}
}

func (s *Server) RunWorkflowSchedulerOnce(ctx context.Context, cfg WorkflowSchedulerConfig) (WorkflowSchedulerRunResult, error) {
	var result WorkflowSchedulerRunResult
	cfg, err := normalizeWorkflowSchedulerConfig(cfg)
	if err != nil {
		return result, err
	}
	if !s.enableWorkflowScheduler || !s.enableWorkflowDNSExecution {
		return result, errors.New("durable workflow scheduler requires scheduler and DNS execution features")
	}
	now := time.Now().UTC()
	systemActor := auth.SystemActor()

	recoveryEvent := schedulerAuditEvent(systemActor, cfg.WorkerID, "change_request.scheduler_job_recovered", "", "success", "", "")
	result.Recovered, err = s.store.RecoverWorkflowScheduleJobs(ctx, now, recoveryEvent)
	if err != nil {
		return result, fmt.Errorf("recover workflow scheduler jobs: %w", err)
	}
	claimEvent := schedulerAuditEvent(systemActor, cfg.WorkerID, "change_request.scheduler_job_claimed", "", "success", "", "")
	claims, err := s.store.ClaimDueWorkflowScheduleJobs(ctx, cfg.WorkerID, now, cfg.ClaimTTL, cfg.BatchSize, claimEvent)
	if err != nil {
		return result, fmt.Errorf("claim due workflow scheduler jobs: %w", err)
	}
	result.Claimed = len(claims)
	for _, claim := range claims {
		finish, succeeded, err := s.executeWorkflowScheduleClaim(ctx, cfg, systemActor, claim)
		if err != nil {
			return result, err
		}
		finishEvent := schedulerAuditEvent(systemActor, claim.ExecutionKey, "change_request.scheduler_job_"+string(finish.Status), claim.ChangeRequestID, "success", finish.ErrorCode, finish.ErrorMessage)
		if !succeeded {
			finishEvent.Result = "failure"
		}
		if err := s.store.FinishWorkflowScheduleJob(ctx, claim, finish, finishEvent); err != nil {
			return result, fmt.Errorf("finish workflow scheduler job: %w", err)
		}
		switch finish.Status {
		case store.WorkflowScheduleJobCompleted:
			result.Succeeded++
		case store.WorkflowScheduleJobRetry:
			result.Retried++
		default:
			result.Dead++
		}
	}
	return result, nil
}

func (s *Server) executeWorkflowScheduleClaim(ctx context.Context, cfg WorkflowSchedulerConfig, actor auth.Actor, claim store.WorkflowScheduleClaim) (store.WorkflowScheduleFinish, bool, error) {
	requestURL := &url.URL{Scheme: "http", Host: "manager.internal", Path: "/api/v1/change-requests/" + url.PathEscape(claim.ChangeRequestID) + "/execute"}
	req := &http.Request{
		Method:     http.MethodPost,
		URL:        requestURL,
		Header:     http.Header{"User-Agent": []string{"HexDNS-Workflow-Scheduler/1"}},
		RemoteAddr: "workflow-scheduler",
	}
	req = req.WithContext(auth.WithActor(ctx, actor))
	rec := &schedulerResponseRecorder{}
	succeeded := s.executeChangeRequestInternal(rec, req, actor, claim.ChangeRequestID, claim.ExecutionKey, true)
	if succeeded {
		return store.WorkflowScheduleFinish{Status: store.WorkflowScheduleJobCompleted}, true, nil
	}

	errorCode, errorMessage := schedulerResponseError(rec)
	if errorCode == "" {
		errorCode = "SCHEDULED_EXECUTION_FAILED"
	}
	if errorMessage == "" {
		errorMessage = "scheduled execution failed"
	}
	current, err := s.store.GetChangeRequest(ctx, claim.ChangeRequestID)
	if err != nil {
		return store.WorkflowScheduleFinish{}, false, fmt.Errorf("read scheduled request after execution failure: %w", err)
	}
	if current.Status == models.ChangeRequestStatusScheduled && schedulerStatusRetryable(rec.statusCode) && claim.Attempt < claim.MaxAttempts {
		return store.WorkflowScheduleFinish{
			Status:       store.WorkflowScheduleJobRetry,
			AvailableAt:  time.Now().UTC().Add(workflowSchedulerBackoff(cfg.RetryBase, claim)),
			ErrorCode:    errorCode,
			ErrorMessage: errorMessage,
		}, false, nil
	}
	return store.WorkflowScheduleFinish{
		Status:       store.WorkflowScheduleJobDead,
		ErrorCode:    errorCode,
		ErrorMessage: errorMessage,
	}, false, nil
}

func normalizeWorkflowSchedulerConfig(cfg WorkflowSchedulerConfig) (WorkflowSchedulerConfig, error) {
	if !validWorkflowSchedulerWorkerID(cfg.WorkerID) {
		return cfg, errors.New("workflow scheduler worker ID must be exact non-control text up to 128 bytes")
	}
	if cfg.PollInterval < 100*time.Millisecond || cfg.PollInterval > time.Minute {
		return cfg, errors.New("workflow scheduler poll interval must be between 100ms and 1m")
	}
	if cfg.ClaimTTL < 5*time.Second || cfg.ClaimTTL > 15*time.Minute {
		return cfg, errors.New("workflow scheduler claim TTL must be between 5s and 15m")
	}
	if cfg.BatchSize < 1 || cfg.BatchSize > 50 {
		return cfg, errors.New("workflow scheduler batch size must be between 1 and 50")
	}
	if cfg.RetryBase < time.Second || cfg.RetryBase > 5*time.Minute {
		return cfg, errors.New("workflow scheduler retry base must be between 1s and 5m")
	}
	return cfg, nil
}

func validWorkflowSchedulerWorkerID(value string) bool {
	return value != "" &&
		len(value) <= 128 &&
		value == strings.TrimSpace(value) &&
		utf8.ValidString(value) &&
		!strings.ContainsRune(value, utf8.RuneError) &&
		!strings.ContainsFunc(value, unicode.IsControl)
}

func workflowSchedulerBackoff(base time.Duration, claim store.WorkflowScheduleClaim) time.Duration {
	exponent := claim.Attempt - 1
	if exponent < 0 {
		exponent = 0
	}
	if exponent > 8 {
		exponent = 8
	}
	backoff := base * time.Duration(1<<exponent)
	if backoff > 5*time.Minute {
		backoff = 5 * time.Minute
	}
	sum := sha256.Sum256([]byte(claim.JobID + ":" + fmt.Sprint(claim.Attempt)))
	jitterBasisPoints := int64(binary.BigEndian.Uint16(sum[:2])%5001) + 7500
	backoff = time.Duration((int64(backoff) * jitterBasisPoints) / 10000)
	if backoff > 5*time.Minute {
		return 5 * time.Minute
	}
	return backoff
}

func schedulerStatusRetryable(status int) bool {
	return status == http.StatusRequestTimeout || status == http.StatusTooManyRequests || status >= http.StatusInternalServerError
}

func schedulerAuditEvent(actor auth.Actor, idempotencyKey string, action string, objectID string, result string, errorCode string, errorMessage string) audit.Event {
	return audit.Event{
		CorrelationID:    idempotencyKey,
		EventType:        "change_workflow.scheduler",
		ActorID:          actor.ID,
		ActorType:        actor.Type,
		ActorDisplayName: actor.DisplayName,
		SourceIP:         "internal",
		UserAgent:        "HexDNS-Workflow-Scheduler/1",
		Action:           action,
		ObjectType:       "change_request",
		ObjectID:         objectID,
		IdempotencyKey:   idempotencyKey,
		Result:           result,
		ErrorCode:        errorCode,
		ErrorMessage:     safeAuditMessage(errorMessage),
	}
}

type schedulerResponseRecorder struct {
	header     http.Header
	statusCode int
	body       bytes.Buffer
}

func (r *schedulerResponseRecorder) Header() http.Header {
	if r.header == nil {
		r.header = http.Header{}
	}
	return r.header
}

func (r *schedulerResponseRecorder) WriteHeader(statusCode int) {
	if r.statusCode == 0 {
		r.statusCode = statusCode
	}
}

func (r *schedulerResponseRecorder) Write(data []byte) (int, error) {
	written := len(data)
	if r.statusCode == 0 {
		r.statusCode = http.StatusOK
	}
	if r.body.Len() < 64*1024 {
		remaining := 64*1024 - r.body.Len()
		if len(data) > remaining {
			data = data[:remaining]
		}
		_, _ = r.body.Write(data)
	}
	return written, nil
}

func schedulerResponseError(rec *schedulerResponseRecorder) (string, string) {
	var envelope responseEnvelope
	if err := json.Unmarshal(rec.body.Bytes(), &envelope); err != nil || len(envelope.Errors) == 0 {
		return "", ""
	}
	return normalizeSchedulerFinishErrorEvidence(envelope.Errors[0].Code, envelope.Errors[0].Message)
}

func normalizeSchedulerFinishErrorEvidence(code string, message string) (string, string) {
	code = normalizeSchedulerFinishErrorCode(code)
	if code == "" {
		code = "SCHEDULED_EXECUTION_FAILED"
	}
	message = normalizeSchedulerFinishErrorMessage(message)
	if message == "" {
		message = "scheduled execution failed"
	}
	return code, message
}

func normalizeSchedulerFinishErrorCode(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || !utf8.ValidString(value) {
		return ""
	}
	var b strings.Builder
	for _, char := range value {
		switch {
		case char >= 'a' && char <= 'z':
			b.WriteRune(char - ('a' - 'A'))
		case (char >= 'A' && char <= 'Z') || (char >= '0' && char <= '9') || char == '_':
			b.WriteRune(char)
		case char == '-' || unicode.IsSpace(char):
			b.WriteByte('_')
		default:
			return ""
		}
		if b.Len() > 128 {
			return ""
		}
	}
	return b.String()
}

func normalizeSchedulerFinishErrorMessage(value string) string {
	value = strings.TrimSpace(safeAuditMessage(value))
	if value == "" {
		return ""
	}
	var b strings.Builder
	previousSpace := false
	for _, char := range value {
		if char == utf8.RuneError {
			continue
		}
		if unicode.IsSpace(char) || unicode.IsControl(char) {
			if previousSpace {
				continue
			}
			if b.Len()+1 > 256 {
				break
			}
			b.WriteByte(' ')
			previousSpace = true
			continue
		}
		size := utf8.RuneLen(char)
		if size < 0 || b.Len()+size > 256 {
			break
		}
		b.WriteRune(char)
		previousSpace = false
	}
	return strings.TrimSpace(b.String())
}
