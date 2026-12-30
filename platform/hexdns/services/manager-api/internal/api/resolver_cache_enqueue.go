package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/auth"
	"hexdns.local/manager-api/internal/dns"
	"hexdns.local/manager-api/internal/models"
	"hexdns.local/manager-api/internal/store"
)

func (s *Server) attachRecordResolverCacheInvalidation(ctx context.Context, result dns.ApplyResult, attempt store.ZoneProviderMutationAttempt, mutation providerRecordMutation, opts dns.ApplyOptions) dns.ApplyResult {
	if !s.enableResolverCacheInvalidation {
		return result
	}
	ttl := mutation.clientCacheTTL
	if ttl <= 0 {
		ttl = 300
	}
	deadline := time.Now().UTC().Add(time.Duration(ttl) * time.Second)
	if resolverCacheRequiresZoneFlush(mutation.recordType) {
		return s.attachZoneResolverCacheInvalidation(ctx, result, attempt, mutation.zoneID, mutation.zone.Name, ttl, opts)
	}
	expectedHash, hashErr := dns.CanonicalResolverCacheRecordSetStateHash(mutation.zone.Name, mutation.recordName, mutation.recordType, mutation.expected)
	if hashErr != nil {
		s.logger.Error("verified DNS publication lacks resolver RRset proof",
			"zone_id", mutation.zoneID, "operation", attempt.Operation, "error", safeAuditMessage(hashErr.Error()))
		result.ResolverCache = &models.ResolverCacheConvergence{
			AggregateState:      string(store.ResolverCacheInvalidationPublishedDegraded),
			ClientCacheNotAfter: deadline.Format(time.RFC3339Nano),
		}
		return result
	}
	wait := s.resolverInvalidationMustWaitForAuthoritative(ctx, mutation.zoneID, result.Readback)
	created, err := s.store.CreateResolverCacheInvalidation(ctx, store.ResolverCacheInvalidationCreate{
		ZoneID:                    mutation.zoneID,
		ZoneName:                  mutation.zone.Name,
		Scope:                     store.ResolverCacheInvalidationScopeRRSet,
		Action:                    store.ResolverCacheInvalidationFlushType,
		OwnerName:                 mutation.recordName,
		RecordType:                string(mutation.recordType),
		ExpectedStateHash:         expectedHash,
		ExpectedSOASerial:         resolverCacheObservedSerial(result.Readback),
		ClientCacheNotAfter:       &deadline,
		ProviderMutationAttemptID: attempt.ID,
		WaitForAuthoritative:      wait,
	}, resolverCacheInvalidationEvent(ctx, opts, "resolver_cache.invalidation.created", mutation.zoneID))
	if err != nil {
		s.logger.Error("verified DNS publication could not enqueue resolver cache invalidation",
			"zone_id", mutation.zoneID, "operation", attempt.Operation, "error", safeAuditMessage(err.Error()))
		result.ResolverCache = &models.ResolverCacheConvergence{
			AggregateState:      string(store.ResolverCacheInvalidationPublishedDegraded),
			ClientCacheNotAfter: deadline.Format(time.RFC3339Nano),
		}
		return result
	}
	result.ResolverCache = resolverCacheConvergence(created)
	return result
}

func (s *Server) attachZoneResolverCacheInvalidation(ctx context.Context, result dns.ApplyResult, attempt store.ZoneProviderMutationAttempt, zoneID string, zoneName string, fallbackTTL int, opts dns.ApplyOptions) dns.ApplyResult {
	if !s.enableResolverCacheInvalidation {
		return result
	}
	var deadline *time.Time
	var deadlineText string
	if attempt.Scope == store.ZoneProviderMutationScopeRRSet {
		if fallbackTTL <= 0 {
			fallbackTTL = 300
		}
		value := time.Now().UTC().Add(time.Duration(fallbackTTL) * time.Second)
		deadline = &value
		deadlineText = value.Format(time.RFC3339Nano)
	}
	proofHash, proofErr := s.resolverCacheZoneProofHash(ctx, attempt, zoneName)
	if proofErr != nil {
		s.logger.Error("verified DNS publication lacks resolver zone proof",
			"zone_id", zoneID, "operation", attempt.Operation, "error", safeAuditMessage(proofErr.Error()))
		result.ResolverCache = &models.ResolverCacheConvergence{
			AggregateState:      string(store.ResolverCacheInvalidationPublishedDegraded),
			ClientCacheNotAfter: deadlineText,
		}
		return result
	}
	wait := s.resolverInvalidationMustWaitForAuthoritative(ctx, zoneID, result.Readback)
	created, err := s.store.CreateResolverCacheInvalidation(ctx, store.ResolverCacheInvalidationCreate{
		ZoneID:                    zoneID,
		ZoneName:                  zoneName,
		Scope:                     store.ResolverCacheInvalidationScopeZone,
		Action:                    store.ResolverCacheInvalidationFlushZone,
		ExpectedStateHash:         proofHash,
		ExpectedSOASerial:         resolverCacheObservedSerial(result.Readback),
		ClientCacheNotAfter:       deadline,
		ProviderMutationAttemptID: attempt.ID,
		WaitForAuthoritative:      wait,
	}, resolverCacheInvalidationEvent(ctx, opts, "resolver_cache.invalidation.created", zoneID))
	if err != nil {
		s.logger.Error("verified DNS publication could not enqueue resolver zone cache invalidation",
			"zone_id", zoneID, "operation", attempt.Operation, "error", safeAuditMessage(err.Error()))
		result.ResolverCache = &models.ResolverCacheConvergence{
			AggregateState:      string(store.ResolverCacheInvalidationPublishedDegraded),
			ClientCacheNotAfter: deadlineText,
		}
		return result
	}
	result.ResolverCache = resolverCacheConvergence(created)
	return result
}

func resolverCacheRequiresZoneFlush(recordType models.RecordType) bool {
	switch strings.ToUpper(strings.TrimSpace(string(recordType))) {
	case "SOA", "NS", "DS", "DNSKEY":
		return true
	default:
		return false
	}
}

func (s *Server) resolverCacheZoneProofHash(ctx context.Context, attempt store.ZoneProviderMutationAttempt, zoneName string) (string, error) {
	if dns.Operation(attempt.Operation) == dns.OperationDeleteZone {
		return dns.CanonicalResolverCacheZoneAbsenceHash(zoneName)
	}
	observed, err := s.dnsProvider.ReadZone(ctx, zoneName)
	if err != nil {
		return "", fmt.Errorf("read verified zone for resolver proof: %w", err)
	}
	for index := range observed.Records {
		recordSet := observed.Records[index]
		if recordSet.Type != models.RecordTypeSOA || dns.RecordSetKey(recordSet.Name, recordSet.Type) != dns.RecordSetKey("@", models.RecordTypeSOA) {
			continue
		}
		return dns.CanonicalResolverCacheRecordSetStateHash(zoneName, "@", models.RecordTypeSOA, &recordSet)
	}
	return "", fmt.Errorf("verified zone has no canonical SOA RRset")
}

func (s *Server) readProviderPreviousCacheTTL(ctx context.Context, mutation providerRecordMutation) int {
	fallback := mutation.clientCacheTTL
	if fallback <= 0 {
		fallback = mutation.zone.DefaultTTL
	}
	if fallback <= 0 {
		fallback = 300
	}
	zone, err := s.dnsProvider.ReadZone(ctx, mutation.zone.Name)
	if err != nil {
		return fallback
	}
	for _, recordSet := range zone.Records {
		if dns.RecordSetKey(recordSet.Name, recordSet.Type) == dns.RecordSetKey(mutation.recordName, mutation.recordType) && recordSet.TTL > 0 {
			return recordSet.TTL
		}
	}
	for _, recordSet := range zone.Records {
		if recordSet.Type != models.RecordTypeSOA || len(recordSet.Values) == 0 {
			continue
		}
		parts := strings.Fields(recordSet.Values[0])
		if len(parts) >= 7 {
			minimum, parseErr := strconv.Atoi(parts[len(parts)-1])
			if parseErr == nil && minimum > 0 {
				if recordSet.TTL > 0 && recordSet.TTL < minimum {
					return recordSet.TTL
				}
				return minimum
			}
		}
		if recordSet.TTL > 0 {
			return recordSet.TTL
		}
	}
	return fallback
}

func (s *Server) resolverInvalidationMustWaitForAuthoritative(ctx context.Context, zoneID string, readback *models.ProviderReadbackEvidence) bool {
	policy, err := s.store.GetZoneReplicationPolicy(ctx, zoneID)
	if errors.Is(err, store.ErrNotFound) {
		return false
	}
	if err != nil {
		s.logger.Warn("resolver invalidation will wait because replication policy could not be read", "zone_id", zoneID, "error", safeAuditMessage(err.Error()))
		return true
	}
	if len(policy.TargetNodeIDs) == 0 || policy.Status == "disabled" {
		return false
	}
	expectedSerial := resolverCacheObservedSerial(readback)
	if expectedSerial == 0 {
		return false
	}
	statuses, err := s.store.GetZoneReplicationStatus(ctx, zoneID)
	if err != nil {
		s.logger.Warn("resolver invalidation will wait because replication status could not be read", "zone_id", zoneID, "error", safeAuditMessage(err.Error()))
		return true
	}
	for _, targetID := range policy.TargetNodeIDs {
		matched := false
		for _, status := range statuses {
			if status.TargetNodeID != targetID || !status.SerialMatch || status.TargetSOASerial < expectedSerial {
				continue
			}
			if status.Status == "in-sync" || status.Status == "healthy" {
				matched = true
				break
			}
		}
		if !matched {
			return true
		}
	}
	return false
}

func resolverCacheObservedSerial(readback *models.ProviderReadbackEvidence) int64 {
	if readback == nil || readback.ObservedSerial < 0 {
		return 0
	}
	return readback.ObservedSerial
}

func resolverCacheConvergence(event store.ResolverCacheInvalidationEvent) *models.ResolverCacheConvergence {
	return &models.ResolverCacheConvergence{
		EventID:             event.ID,
		AggregateState:      string(event.AggregateState),
		TargetCount:         event.TargetCount,
		SucceededCount:      event.SucceededCount,
		FailedCount:         event.FailedCount,
		ClientCacheNotAfter: event.ClientCacheNotAfter,
	}
}

func resolverCacheInvalidationEvent(ctx context.Context, opts dns.ApplyOptions, action string, zoneID string) audit.Event {
	actor, ok := auth.ActorFromContext(ctx)
	if !ok {
		actor = auth.SystemActor()
	}
	return audit.Event{
		CorrelationID:    opts.CorrelationID,
		EventType:        "resolver_cache_invalidation",
		ActorUserID:      actorUserID(actor),
		ActorID:          actor.ID,
		ActorType:        actor.Type,
		ActorDisplayName: actor.DisplayName,
		Action:           action,
		ObjectType:       "zone",
		ObjectID:         zoneID,
		IdempotencyKey:   opts.IdempotencyKey,
		Result:           "success",
	}
}

func (s *Server) enqueueAgentApplyResolverCacheInvalidations(ctx context.Context, input store.NodeConfigApplyResult, nodeID string, correlationID string) {
	if !s.enableResolverCacheInvalidation || input.Status != "succeeded" || input.DeliveryID == "" {
		return
	}
	zoneWriter, ok := input.Result["zoneWriter"].(map[string]any)
	if !ok || zoneWriter["status"] != "succeeded" {
		return
	}
	results, ok := zoneWriter["results"].([]any)
	if !ok {
		return
	}
	for _, raw := range results {
		writerResult, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		zoneID, zoneIDOK := writerResult["zoneId"].(string)
		zoneName, zoneNameOK := writerResult["zoneName"].(string)
		serial, serialOK := resolverCacheAgentSOASerial(writerResult["observedSoaSerial"])
		if !zoneIDOK || !zoneNameOK || !serialOK {
			continue
		}
		zone, err := s.store.GetZone(ctx, zoneID)
		if err != nil || dns.CanonicalZoneName(zone.Name) != dns.CanonicalZoneName(zoneName) {
			s.logger.Error("Agent authoritative apply could not resolve managed zone for cache invalidation", "zone_id", zoneID, "node_id", nodeID)
			continue
		}
		proofHash, err := s.resolverCacheZoneProofHash(ctx, store.ZoneProviderMutationAttempt{Operation: string(dns.OperationUpdateZone)}, zoneName)
		if err != nil {
			s.logger.Error("Agent authoritative apply lacks resolver zone proof", "zone_id", zoneID, "node_id", nodeID, "error", safeAuditMessage(err.Error()))
			continue
		}
		wait := s.resolverInvalidationMustWaitForAuthoritative(ctx, zoneID, &models.ProviderReadbackEvidence{ObservedSerial: serial})
		_, err = s.store.CreateResolverCacheInvalidation(ctx, store.ResolverCacheInvalidationCreate{
			ZoneID:               zoneID,
			ZoneName:             zoneName,
			Scope:                store.ResolverCacheInvalidationScopeZone,
			Action:               store.ResolverCacheInvalidationFlushZone,
			ExpectedStateHash:    proofHash,
			ExpectedSOASerial:    serial,
			SourceDeliveryID:     input.DeliveryID,
			WaitForAuthoritative: wait,
		}, resolverCacheInvalidationEvent(ctx, dns.ApplyOptions{CorrelationID: correlationID}, "resolver_cache.invalidation.agent_apply_created", zoneID))
		if err != nil {
			s.logger.Error("Agent authoritative apply could not enqueue resolver cache invalidation", "zone_id", zoneID, "node_id", nodeID, "error", safeAuditMessage(err.Error()))
		}
	}
}

func resolverCacheAgentSOASerial(value any) (int64, bool) {
	var text string
	switch serial := value.(type) {
	case json.Number:
		text = serial.String()
	case int:
		return int64(serial), serial > 0
	case int64:
		return serial, serial > 0
	case float64:
		if serial <= 0 || serial != float64(int64(serial)) {
			return 0, false
		}
		return int64(serial), true
	default:
		return 0, false
	}
	parsed, err := strconv.ParseInt(text, 10, 64)
	return parsed, err == nil && parsed > 0
}
