package store

import (
	"context"
	"strings"
	"time"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/models"
)

func (s *SeedStore) CreateResolverCacheInvalidation(ctx context.Context, input ResolverCacheInvalidationCreate, event audit.Event) (ResolverCacheInvalidationEvent, error) {
	if err := ctx.Err(); err != nil {
		return ResolverCacheInvalidationEvent{}, err
	}
	if err := ValidateResolverCacheInvalidationCreate(input); err != nil {
		return ResolverCacheInvalidationEvent{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.zoneByIDLocked(input.ZoneID); !ok {
		return ResolverCacheInvalidationEvent{}, ErrNotFound
	}
	if input.ProviderMutationAttemptID != "" {
		for _, existing := range s.resolverCacheInvalidations {
			if existing.ProviderMutationAttemptID == input.ProviderMutationAttemptID {
				return cloneResolverCacheInvalidationEvent(existing), nil
			}
		}
	}
	if input.SourceDeliveryID != "" {
		for _, existing := range s.resolverCacheInvalidations {
			if existing.SourceDeliveryID == input.SourceDeliveryID && existing.ZoneID == input.ZoneID {
				return cloneResolverCacheInvalidationEvent(existing), nil
			}
		}
	}

	now := time.Now().UTC()
	created := ResolverCacheInvalidationEvent{
		ID:                        nextID("rci-event", len(s.resolverCacheInvalidations)+1),
		ZoneID:                    input.ZoneID,
		ZoneName:                  canonicalDNSName(input.ZoneName),
		Scope:                     input.Scope,
		Action:                    input.Action,
		OwnerName:                 canonicalRecordOwner(input.OwnerName, input.ZoneName),
		RecordType:                strings.ToUpper(strings.TrimSpace(input.RecordType)),
		ExpectedStateHash:         input.ExpectedStateHash,
		ExpectedSOASerial:         input.ExpectedSOASerial,
		ProviderMutationAttemptID: input.ProviderMutationAttemptID,
		SourceDeliveryID:          input.SourceDeliveryID,
		CreatedAt:                 now.Format(time.RFC3339Nano),
		UpdatedAt:                 now.Format(time.RFC3339Nano),
	}
	if input.ClientCacheNotAfter != nil {
		created.ClientCacheNotAfter = input.ClientCacheNotAfter.UTC().Format(time.RFC3339Nano)
	}

	for _, node := range s.nodes {
		if node.Status == models.NodeStatusDisabled || !hasNodeRole(node.Roles, models.NodeRoleResolver) {
			continue
		}
		status := ResolverCacheInvalidationTaskUnsupported
		if nodeSupportsResolverCacheInvalidation(node) {
			status = ResolverCacheInvalidationTaskPending
			if input.WaitForAuthoritative {
				status = ResolverCacheInvalidationWaitingAuthoritative
			}
		}
		task := ResolverCacheInvalidationTask{
			ID:           nextID("rci-task", len(s.resolverCacheTasks)+1),
			EventID:      created.ID,
			NodeID:       node.ID,
			NodeHostname: node.Hostname,
			Status:       status,
			AvailableAt:  now.Format(time.RFC3339Nano),
			MaxAttempts:  DefaultResolverCacheInvalidationMaxAttempts,
			CreatedAt:    now.Format(time.RFC3339Nano),
			UpdatedAt:    now.Format(time.RFC3339Nano),
		}
		s.resolverCacheTasks = append(s.resolverCacheTasks, seedResolverCacheInvalidationTask{
			ResolverCacheInvalidationTask: task,
			AvailableTime:                 now,
		})
		created.Tasks = append(created.Tasks, task)
	}
	populateResolverCacheCounts(&created)
	s.resolverCacheInvalidations = append(s.resolverCacheInvalidations, created)
	event.ObjectID = created.ID
	event.AfterValue = resolverCacheInvalidationAuditValue(created)
	s.appendAuditLocked(event)
	return cloneResolverCacheInvalidationEvent(created), nil
}

func (s *SeedStore) ListZoneResolverCacheInvalidations(ctx context.Context, zoneID string, limit int) ([]ResolverCacheInvalidationEvent, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(zoneID) == "" {
		return nil, ErrNotFound
	}
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if _, ok := s.zoneByIDLocked(zoneID); !ok {
		return nil, ErrNotFound
	}
	out := make([]ResolverCacheInvalidationEvent, 0)
	for i := len(s.resolverCacheInvalidations) - 1; i >= 0 && len(out) < limit; i-- {
		item := s.resolverCacheInvalidations[i]
		if item.ZoneID != zoneID {
			continue
		}
		item.Tasks = s.resolverCacheTasksForEventLocked(item.ID)
		populateResolverCacheCounts(&item)
		out = append(out, cloneResolverCacheInvalidationEvent(item))
	}
	return out, nil
}

func (s *SeedStore) ClaimResolverCacheInvalidation(ctx context.Context, nodeID string, now time.Time, leaseDuration time.Duration, event audit.Event) (ResolverCacheInvalidationClaim, error) {
	if err := ctx.Err(); err != nil {
		return ResolverCacheInvalidationClaim{}, err
	}
	if strings.TrimSpace(nodeID) == "" || leaseDuration <= 0 {
		return ResolverCacheInvalidationClaim{}, ErrDeliveryClaim
	}
	now = now.UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.nodeByIDLocked(nodeID); !ok {
		return ResolverCacheInvalidationClaim{}, ErrNotFound
	}

	for i := range s.resolverCacheTasks {
		task := &s.resolverCacheTasks[i]
		if task.NodeID != nodeID {
			continue
		}
		if task.Status == ResolverCacheInvalidationWaitingAuthoritative {
			if invalidation, ok := s.resolverCacheEventByIDLocked(task.EventID); ok && s.resolverCacheAuthoritativeReadyLocked(invalidation) {
				task.Status = ResolverCacheInvalidationTaskPending
				task.AvailableTime = now
				task.AvailableAt = now.Format(time.RFC3339Nano)
				task.UpdatedAt = now.Format(time.RFC3339Nano)
			}
		}
		if task.Status != ResolverCacheInvalidationTaskClaimed || task.ClaimExpiry.After(now) {
			continue
		}
		task.ClaimTokenHash = ""
		task.ClaimExpiry = time.Time{}
		task.ClaimExpiresAt = ""
		if task.AttemptCount >= task.MaxAttempts {
			task.Status = ResolverCacheInvalidationTaskDeadLetter
			task.LastErrorCode = "RESOLVER_CACHE_CLAIM_EXPIRED_MAX_ATTEMPTS"
			task.DeadLetteredAt = now.Format(time.RFC3339Nano)
		} else {
			task.Status = ResolverCacheInvalidationTaskRetryWait
			task.LastErrorCode = "RESOLVER_CACHE_CLAIM_EXPIRED"
			task.AvailableTime = now.Add(resolverCacheRetryBackoff(task.ID, task.AttemptCount))
			task.AvailableAt = task.AvailableTime.Format(time.RFC3339Nano)
		}
		task.UpdatedAt = now.Format(time.RFC3339Nano)
		s.refreshResolverCacheEventLocked(task.EventID, now)
	}

	candidate := -1
	for i := range s.resolverCacheTasks {
		task := s.resolverCacheTasks[i]
		if task.NodeID != nodeID || task.AvailableTime.After(now) || task.AttemptCount >= task.MaxAttempts ||
			(task.Status != ResolverCacheInvalidationTaskPending && task.Status != ResolverCacheInvalidationTaskRetryWait) {
			continue
		}
		blocked := false
		for j := range s.resolverCacheTasks {
			earlier := s.resolverCacheTasks[j]
			if earlier.NodeID == nodeID && earlier.CreatedAt < task.CreatedAt && !resolverCacheTaskTerminal(earlier.Status) {
				blocked = true
				break
			}
		}
		if blocked {
			continue
		}
		if candidate < 0 || task.CreatedAt < s.resolverCacheTasks[candidate].CreatedAt ||
			(task.CreatedAt == s.resolverCacheTasks[candidate].CreatedAt && task.ID < s.resolverCacheTasks[candidate].ID) {
			candidate = i
		}
	}
	if candidate < 0 {
		return ResolverCacheInvalidationClaim{}, ErrNotFound
	}
	rawToken, tokenHash, err := newResolverCacheClaimToken()
	if err != nil {
		return ResolverCacheInvalidationClaim{}, err
	}
	task := &s.resolverCacheTasks[candidate]
	task.Status = ResolverCacheInvalidationTaskClaimed
	task.AttemptCount++
	task.ClaimTokenHash = tokenHash
	task.ClaimExpiry = now.Add(leaseDuration)
	task.ClaimExpiresAt = task.ClaimExpiry.Format(time.RFC3339Nano)
	task.LastErrorCode = ""
	task.UpdatedAt = now.Format(time.RFC3339Nano)
	invalidation, ok := s.resolverCacheEventByIDLocked(task.EventID)
	if !ok {
		return ResolverCacheInvalidationClaim{}, ErrNotFound
	}
	s.refreshResolverCacheEventLocked(task.EventID, now)
	event.ObjectID = task.ID
	event.AfterValue = map[string]any{
		"taskId": task.ID, "eventId": task.EventID, "nodeId": nodeID,
		"attempt": task.AttemptCount, "maxAttempts": task.MaxAttempts, "claimExpiresAt": task.ClaimExpiresAt,
	}
	s.appendAuditLocked(event)
	invalidation.Tasks = nil
	return ResolverCacheInvalidationClaim{
		TaskID:         task.ID,
		ClaimToken:     rawToken,
		ServerTime:     now.Format(time.RFC3339Nano),
		ClaimExpiresAt: task.ClaimExpiresAt,
		Attempt:        task.AttemptCount,
		MaxAttempts:    task.MaxAttempts,
		Event:          invalidation,
	}, nil
}

func (s *SeedStore) RenewResolverCacheInvalidationClaim(ctx context.Context, nodeID string, taskID string, claimToken string, now time.Time, leaseDuration time.Duration, event audit.Event) (ResolverCacheInvalidationClaimRenewal, error) {
	if err := ctx.Err(); err != nil {
		return ResolverCacheInvalidationClaimRenewal{}, err
	}
	if strings.TrimSpace(nodeID) == "" || strings.TrimSpace(taskID) == "" || !validResolverCacheClaimIdentity(claimToken) || leaseDuration <= 0 {
		return ResolverCacheInvalidationClaimRenewal{}, ErrDeliveryClaim
	}
	now = now.UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.resolverCacheTasks {
		task := &s.resolverCacheTasks[i]
		if task.ID != taskID || task.NodeID != nodeID {
			continue
		}
		if task.Status != ResolverCacheInvalidationTaskClaimed || !task.ClaimExpiry.After(now) || !resolverCacheClaimTokenMatches(task.ClaimTokenHash, claimToken) {
			return ResolverCacheInvalidationClaimRenewal{}, ErrDeliveryClaim
		}
		newExpiry := now.Add(leaseDuration)
		if !newExpiry.After(task.ClaimExpiry) {
			return ResolverCacheInvalidationClaimRenewal{}, ErrDeliveryClaim
		}
		task.ClaimExpiry = newExpiry
		task.ClaimExpiresAt = newExpiry.Format(time.RFC3339Nano)
		task.UpdatedAt = now.Format(time.RFC3339Nano)
		event.ObjectID = task.ID
		event.AfterValue = map[string]any{"taskId": task.ID, "eventId": task.EventID, "nodeId": nodeID, "claimExpiresAt": task.ClaimExpiresAt}
		s.appendAuditLocked(event)
		return ResolverCacheInvalidationClaimRenewal{TaskID: task.ID, ServerTime: now.Format(time.RFC3339Nano), ClaimExpiresAt: task.ClaimExpiresAt}, nil
	}
	return ResolverCacheInvalidationClaimRenewal{}, ErrDeliveryClaim
}

func (s *SeedStore) RecordResolverCacheInvalidationResult(ctx context.Context, nodeID string, taskID string, input ResolverCacheInvalidationResult, now time.Time, event audit.Event) (ResolverCacheInvalidationTask, error) {
	if err := ctx.Err(); err != nil {
		return ResolverCacheInvalidationTask{}, err
	}
	if err := ValidateResolverCacheInvalidationResult(input); err != nil {
		return ResolverCacheInvalidationTask{}, err
	}
	now = now.UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.resolverCacheTasks {
		task := &s.resolverCacheTasks[i]
		if task.ID != taskID || task.NodeID != nodeID {
			continue
		}
		resultHash := hashResolverCacheResult(input)
		if task.ResultHash == resultHash && resolverCacheTaskTerminalOrRetry(task.Status) {
			return task.ResolverCacheInvalidationTask, nil
		}
		if task.Status != ResolverCacheInvalidationTaskClaimed || !task.ClaimExpiry.After(now) || !resolverCacheClaimTokenMatches(task.ClaimTokenHash, input.ClaimToken) {
			return ResolverCacheInvalidationTask{}, ErrDeliveryClaim
		}
		invalidation, ok := s.resolverCacheEventByIDLocked(task.EventID)
		if !ok {
			return ResolverCacheInvalidationTask{}, ErrNotFound
		}
		startedAt, err := parseOptionalTimestamp(input.StartedAt)
		if err != nil {
			return ResolverCacheInvalidationTask{}, ErrConflict
		}
		finishedAt, err := parseOptionalTimestamp(input.FinishedAt)
		if err != nil {
			return ResolverCacheInvalidationTask{}, ErrConflict
		}
		if startedAt != nil && finishedAt != nil && finishedAt.Before(*startedAt) {
			return ResolverCacheInvalidationTask{}, ErrConflict
		}
		if startedAt == nil {
			startedAt = &now
		}
		if finishedAt == nil {
			finishedAt = &now
		}
		task.ResultHash = resultHash
		task.ClaimTokenHash = ""
		task.ClaimExpiry = time.Time{}
		task.ClaimExpiresAt = ""
		task.ObservedStateHash = input.ObservedStateHash
		task.ObservedSOASerial = input.ObservedSOASerial
		task.RCode = strings.ToUpper(strings.TrimSpace(input.RCode))
		task.StartedAt = startedAt.Format(time.RFC3339Nano)
		task.FinishedAt = finishedAt.Format(time.RFC3339Nano)
		succeeded := resolverCacheResultConverged(input, invalidation)
		if succeeded {
			task.Status = ResolverCacheInvalidationTaskSucceeded
			task.LastErrorCode = ""
		} else if task.AttemptCount >= task.MaxAttempts {
			task.Status = ResolverCacheInvalidationTaskDeadLetter
			task.LastErrorCode = resolverCacheResultErrorCode(input, invalidation)
			task.DeadLetteredAt = now.Format(time.RFC3339Nano)
		} else {
			task.Status = ResolverCacheInvalidationTaskRetryWait
			task.LastErrorCode = resolverCacheResultErrorCode(input, invalidation)
			task.AvailableTime = now.Add(resolverCacheRetryBackoff(task.ID, task.AttemptCount))
			task.AvailableAt = task.AvailableTime.Format(time.RFC3339Nano)
		}
		task.UpdatedAt = now.Format(time.RFC3339Nano)
		s.refreshResolverCacheEventLocked(task.EventID, now)
		event.ObjectID = task.ID
		event.AfterValue = resolverCacheTaskAuditValue(task.ResolverCacheInvalidationTask)
		s.appendAuditLocked(event)
		return task.ResolverCacheInvalidationTask, nil
	}
	return ResolverCacheInvalidationTask{}, ErrNotFound
}

func (s *SeedStore) resolverCacheEventByIDLocked(id string) (ResolverCacheInvalidationEvent, bool) {
	for _, item := range s.resolverCacheInvalidations {
		if item.ID == id {
			return cloneResolverCacheInvalidationEvent(item), true
		}
	}
	return ResolverCacheInvalidationEvent{}, false
}

func (s *SeedStore) resolverCacheTasksForEventLocked(eventID string) []ResolverCacheInvalidationTask {
	out := make([]ResolverCacheInvalidationTask, 0)
	for _, task := range s.resolverCacheTasks {
		if task.EventID == eventID {
			out = append(out, task.ResolverCacheInvalidationTask)
		}
	}
	sortResolverCacheTasks(out)
	return out
}

func (s *SeedStore) refreshResolverCacheEventLocked(eventID string, now time.Time) {
	for i := range s.resolverCacheInvalidations {
		if s.resolverCacheInvalidations[i].ID != eventID {
			continue
		}
		s.resolverCacheInvalidations[i].Tasks = s.resolverCacheTasksForEventLocked(eventID)
		s.resolverCacheInvalidations[i].TargetCount = 0
		s.resolverCacheInvalidations[i].SucceededCount = 0
		s.resolverCacheInvalidations[i].FailedCount = 0
		s.resolverCacheInvalidations[i].UnsupportedCount = 0
		populateResolverCacheCounts(&s.resolverCacheInvalidations[i])
		s.resolverCacheInvalidations[i].UpdatedAt = now.Format(time.RFC3339Nano)
		return
	}
}

func (s *SeedStore) resolverCacheAuthoritativeReadyLocked(event ResolverCacheInvalidationEvent) bool {
	var policy *models.ZoneReplicationPolicy
	for i := range s.replicationPolicies {
		if s.replicationPolicies[i].ZoneID == event.ZoneID && s.replicationPolicies[i].Status != "disabled" {
			copy := s.replicationPolicies[i]
			policy = &copy
			break
		}
	}
	if policy == nil || len(policy.TargetNodeIDs) == 0 {
		return true
	}
	for _, targetID := range policy.TargetNodeIDs {
		var latest *models.ZoneReplicationStatus
		for i := range s.replicationStatuses {
			status := s.replicationStatuses[i]
			if status.ZoneID != event.ZoneID || status.TargetNodeID != targetID {
				continue
			}
			if latest == nil || status.UpdatedAt > latest.UpdatedAt {
				copy := status
				latest = &copy
			}
		}
		if latest == nil || !latest.SerialMatch || latest.TargetSOASerial < event.ExpectedSOASerial || (latest.Status != "in-sync" && latest.Status != "healthy") {
			return false
		}
	}
	return true
}

func cloneResolverCacheInvalidationEvent(input ResolverCacheInvalidationEvent) ResolverCacheInvalidationEvent {
	input.Tasks = append([]ResolverCacheInvalidationTask(nil), input.Tasks...)
	return input
}

func resolverCacheTaskTerminal(status ResolverCacheInvalidationTaskStatus) bool {
	return status == ResolverCacheInvalidationTaskSucceeded || status == ResolverCacheInvalidationTaskDeadLetter || status == ResolverCacheInvalidationTaskUnsupported
}

func resolverCacheTaskTerminalOrRetry(status ResolverCacheInvalidationTaskStatus) bool {
	return resolverCacheTaskTerminal(status) || status == ResolverCacheInvalidationTaskRetryWait
}

func resolverCacheResultErrorCode(input ResolverCacheInvalidationResult, event ResolverCacheInvalidationEvent) string {
	if input.Status == "succeeded" && input.ObservedStateHash != event.ExpectedStateHash {
		return "RESOLVER_CACHE_PROBE_MISMATCH"
	}
	if input.Status == "succeeded" && event.ExpectedSOASerial > 0 && input.ObservedSOASerial < event.ExpectedSOASerial {
		return "RESOLVER_CACHE_SOA_SERIAL_STALE"
	}
	return strings.TrimSpace(input.ErrorCode)
}

func resolverCacheResultConverged(input ResolverCacheInvalidationResult, event ResolverCacheInvalidationEvent) bool {
	return input.Status == "succeeded" && input.ObservedStateHash == event.ExpectedStateHash &&
		(event.ExpectedSOASerial == 0 || input.ObservedSOASerial >= event.ExpectedSOASerial)
}

func resolverCacheInvalidationAuditValue(event ResolverCacheInvalidationEvent) map[string]any {
	return map[string]any{
		"eventId": event.ID, "zoneId": event.ZoneID, "zoneName": event.ZoneName,
		"scope": event.Scope, "action": event.Action, "expectedStateHash": event.ExpectedStateHash,
		"expectedSoaSerial": event.ExpectedSOASerial, "aggregateState": event.AggregateState,
		"targetCount": event.TargetCount, "clientCacheNotAfter": event.ClientCacheNotAfter,
	}
}

func resolverCacheTaskAuditValue(task ResolverCacheInvalidationTask) map[string]any {
	return map[string]any{
		"taskId": task.ID, "eventId": task.EventID, "nodeId": task.NodeID,
		"status": task.Status, "attemptCount": task.AttemptCount, "maxAttempts": task.MaxAttempts,
		"lastErrorCode": task.LastErrorCode, "observedStateHash": task.ObservedStateHash,
		"observedSoaSerial": task.ObservedSOASerial, "rcode": task.RCode,
	}
}
