package api

import (
	"context"
	"errors"
	"fmt"
	"time"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/auth"
	"hexdns.local/manager-api/internal/store"
)

const (
	minimumWorkflowDispatchRecoveryAge = 10 * time.Second
	maximumWorkflowDispatchRecoveryAge = time.Hour
)

func (s *Server) RecoverStaleWorkflowExecutions(ctx context.Context, staleAfter time.Duration) (store.WorkflowExecutionRecovery, error) {
	if staleAfter < minimumWorkflowDispatchRecoveryAge || staleAfter > maximumWorkflowDispatchRecoveryAge {
		return store.WorkflowExecutionRecovery{}, errors.New("workflow dispatch recovery age must be between 10s and 1h")
	}
	now := time.Now().UTC()
	actor := auth.SystemActor()
	event := audit.Event{
		CorrelationID:    fmt.Sprintf("workflow-dispatch-recovery-%d", now.UnixNano()),
		EventType:        "change_workflow.recovery",
		ActorID:          actor.ID,
		ActorType:        actor.Type,
		ActorDisplayName: actor.DisplayName,
		SourceIP:         "internal",
		UserAgent:        "HexDNS-Manager-Startup/1",
		Action:           "change_request.execution_recovered",
		ObjectType:       "change_request",
		IdempotencyKey:   fmt.Sprintf("workflow-dispatch-recovery-%d", now.UnixNano()),
		Result:           "failure",
	}
	return s.store.RecoverWorkflowExecutionOutbox(ctx, now.Add(-staleAfter), event)
}

func (s *Server) RecoverStaleZoneProviderMutations(ctx context.Context, staleAfter time.Duration) (int, error) {
	if staleAfter < minimumWorkflowDispatchRecoveryAge || staleAfter > maximumWorkflowDispatchRecoveryAge {
		return 0, errors.New("provider mutation recovery age must be between 10s and 1h")
	}
	now := time.Now().UTC()
	actor := auth.SystemActor()
	event := audit.Event{
		CorrelationID:    fmt.Sprintf("provider-mutation-recovery-%d", now.UnixNano()),
		EventType:        "dns_provider_mutation.recovery",
		ActorID:          actor.ID,
		ActorType:        actor.Type,
		ActorDisplayName: actor.DisplayName,
		SourceIP:         "internal",
		UserAgent:        "HexDNS-Manager-Startup/1",
		Action:           "zone.provider_mutation.recovered",
		ObjectType:       "zone",
		IdempotencyKey:   fmt.Sprintf("provider-mutation-recovery-%d", now.UnixNano()),
		Result:           "failure",
	}
	return s.store.RecoverZoneProviderMutations(ctx, now.Add(-staleAfter), event)
}
