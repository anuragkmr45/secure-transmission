package store

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/dns"
	"hexdns.local/manager-api/internal/models"
)

func desiredStateFromRecords(zone models.Zone, records []models.DNSRecord, generation int64, managed bool) (models.ZoneDesiredState, error) {
	type aggregate struct {
		recordSet dns.RecordSet
		values    []string
	}
	groups := make(map[string]*aggregate)
	for _, record := range records {
		if record.ZoneID != zone.ID || record.Status == models.RecordStatusDisabled {
			continue
		}
		key := dns.RecordSetKey(record.Name, record.Type)
		group, ok := groups[key]
		if !ok {
			group = &aggregate{recordSet: dns.RecordSet{Name: record.Name, Type: record.Type, TTL: record.TTL}}
			groups[key] = group
		} else if group.recordSet.TTL != record.TTL {
			return models.ZoneDesiredState{}, fmt.Errorf("record set %s has inconsistent TTLs", key)
		}
		group.values = append(group.values, record.Value)
	}

	recordSets := make([]dns.RecordSet, 0, len(groups))
	for _, group := range groups {
		group.recordSet.Values = group.values
		canonical, err := dns.CanonicalizeRecordSet(group.recordSet)
		if err != nil {
			return models.ZoneDesiredState{}, err
		}
		if len(canonical.Values) == 0 {
			return models.ZoneDesiredState{}, fmt.Errorf("record set %s has no active values", dns.RecordSetKey(canonical.Name, canonical.Type))
		}
		recordSets = append(recordSets, canonical)
	}
	return desiredStateFromRecordSets(zone.ID, zone.Name, recordSets, generation, managed)
}

func desiredStateFromRecordSets(zoneID string, zoneName string, recordSets []dns.RecordSet, generation int64, managed bool) (models.ZoneDesiredState, error) {
	canonicalSets := make([]dns.RecordSet, 0, len(recordSets))
	for _, recordSet := range recordSets {
		canonical, err := dns.CanonicalizeRecordSet(recordSet)
		if err != nil {
			return models.ZoneDesiredState{}, err
		}
		if len(canonical.Values) == 0 {
			return models.ZoneDesiredState{}, fmt.Errorf("zone snapshot contains empty record set %s", dns.RecordSetKey(canonical.Name, canonical.Type))
		}
		canonicalSets = append(canonicalSets, canonical)
	}
	if err := validateZoneRecordSets(canonicalSets); err != nil {
		return models.ZoneDesiredState{}, err
	}
	sort.Slice(canonicalSets, func(i, j int) bool {
		return dns.RecordSetKey(canonicalSets[i].Name, canonicalSets[i].Type) < dns.RecordSetKey(canonicalSets[j].Name, canonicalSets[j].Type)
	})
	zoneHash, err := dns.CanonicalZoneHash(dns.Zone{Name: zoneName, Records: canonicalSets})
	if err != nil {
		return models.ZoneDesiredState{}, err
	}
	desiredSets := make([]models.ZoneDesiredRecordSet, 0, len(canonicalSets))
	for _, recordSet := range canonicalSets {
		hash, err := dns.CanonicalRecordSetHash(recordSet)
		if err != nil {
			return models.ZoneDesiredState{}, err
		}
		desiredSets = append(desiredSets, models.ZoneDesiredRecordSet{
			Name:          recordSet.Name,
			Type:          recordSet.Type,
			TTL:           recordSet.TTL,
			Values:        append([]string(nil), recordSet.Values...),
			RecordSetHash: hash,
		})
	}
	return models.ZoneDesiredState{
		ZoneID:               zoneID,
		ZoneName:             dns.CanonicalZoneName(zoneName),
		SchemaVersion:        models.ZoneChangeSetSchemaVersion,
		CanonicalizerVersion: dns.CanonicalizerVersion,
		ZoneGeneration:       generation,
		DesiredZoneHash:      zoneHash,
		RecordSets:           desiredSets,
		Managed:              managed,
	}, nil
}

func applyZoneChangeSetOperations(current models.ZoneDesiredState, operations []models.ZoneChangeSetOperation) (models.ZoneDesiredState, map[string]any, map[string]any, bool, error) {
	if len(operations) == 0 || len(operations) > models.ZoneChangeSetMaxOperations {
		return models.ZoneDesiredState{}, nil, nil, false, fmt.Errorf("zone change set must contain between 1 and %d operations", models.ZoneChangeSetMaxOperations)
	}
	byKey := make(map[string]dns.RecordSet, len(current.RecordSets))
	hashes := make(map[string]string, len(current.RecordSets))
	for _, recordSet := range current.RecordSets {
		key := dns.RecordSetKey(recordSet.Name, recordSet.Type)
		byKey[key] = dns.RecordSet{Name: recordSet.Name, Type: recordSet.Type, TTL: recordSet.TTL, Values: append([]string(nil), recordSet.Values...)}
		hashes[key] = recordSet.RecordSetHash
	}
	beforeHashes := make(map[string]any, len(operations))
	afterHashes := make(map[string]any, len(operations))
	seen := make(map[string]struct{}, len(operations))
	for _, operation := range operations {
		key := dns.RecordSetKey(operation.Name, operation.Type)
		if _, duplicate := seen[key]; duplicate {
			return models.ZoneDesiredState{}, nil, nil, false, fmt.Errorf("zone change set contains duplicate operation for %s", key)
		}
		seen[key] = struct{}{}
		if before, ok := hashes[key]; ok {
			beforeHashes[key] = before
		} else {
			beforeHashes[key] = nil
		}
		switch operation.Action {
		case models.ZoneChangeSetReplace:
			if len(operation.Values) == 0 || len(operation.Values) > models.ZoneChangeSetMaxValues {
				return models.ZoneDesiredState{}, nil, nil, false, fmt.Errorf("replacement record set %s must contain between 1 and %d values", key, models.ZoneChangeSetMaxValues)
			}
			canonical, err := dns.CanonicalizeRecordSet(dns.RecordSet{
				Name: operation.Name, Type: operation.Type, TTL: operation.TTL, Values: operation.Values,
			})
			if err != nil {
				return models.ZoneDesiredState{}, nil, nil, false, err
			}
			if len(canonical.Values) == 0 {
				return models.ZoneDesiredState{}, nil, nil, false, fmt.Errorf("replacement record set %s has no values", key)
			}
			byKey[key] = canonical
			hash, err := dns.CanonicalRecordSetHash(canonical)
			if err != nil {
				return models.ZoneDesiredState{}, nil, nil, false, err
			}
			hashes[key] = hash
			afterHashes[key] = hash
		case models.ZoneChangeSetDelete:
			delete(byKey, key)
			delete(hashes, key)
			afterHashes[key] = nil
		default:
			return models.ZoneDesiredState{}, nil, nil, false, fmt.Errorf("unsupported zone change-set action %q", operation.Action)
		}
	}

	recordSets := make([]dns.RecordSet, 0, len(byKey))
	for _, recordSet := range byKey {
		recordSets = append(recordSets, recordSet)
	}
	next, err := desiredStateFromRecordSets(current.ZoneID, current.ZoneName, recordSets, current.ZoneGeneration+1, true)
	if err != nil {
		return models.ZoneDesiredState{}, nil, nil, false, err
	}
	if next.DesiredZoneHash == current.DesiredZoneHash {
		return cloneZoneDesiredState(current), beforeHashes, afterHashes, true, nil
	}
	return next, beforeHashes, afterHashes, false, nil
}

func validateZoneRecordSets(recordSets []dns.RecordSet) error {
	ownerTypes := make(map[string]map[models.RecordType]struct{})
	for _, recordSet := range recordSets {
		name := dns.RelativeRecordName(recordSet.Name)
		if _, ok := ownerTypes[name]; !ok {
			ownerTypes[name] = map[models.RecordType]struct{}{}
		}
		ownerTypes[name][recordSet.Type] = struct{}{}
		switch recordSet.Type {
		case models.RecordTypeCNAME:
			if name == "@" {
				return fmt.Errorf("zone apex cannot contain a CNAME record set")
			}
			if len(recordSet.Values) != 1 {
				return fmt.Errorf("CNAME record set %s must contain exactly one value", name)
			}
		case models.RecordTypeSOA:
			if name != "@" {
				return fmt.Errorf("SOA record set must be at the zone apex")
			}
			if len(recordSet.Values) != 1 {
				return fmt.Errorf("SOA record set must contain exactly one value")
			}
		}
	}
	for name, types := range ownerTypes {
		if _, hasCNAME := types[models.RecordTypeCNAME]; hasCNAME && len(types) != 1 {
			return fmt.Errorf("CNAME record set %s conflicts with another record type", name)
		}
		if name != "@" {
			if _, hasNS := types[models.RecordTypeNS]; hasNS && len(types) != 1 {
				return fmt.Errorf("delegation owner %s cannot contain non-NS data", name)
			}
		}
	}
	return nil
}

func cloneZoneDesiredState(state models.ZoneDesiredState) models.ZoneDesiredState {
	out := state
	out.RecordSets = make([]models.ZoneDesiredRecordSet, len(state.RecordSets))
	for index, recordSet := range state.RecordSets {
		out.RecordSets[index] = recordSet
		out.RecordSets[index].Values = append([]string(nil), recordSet.Values...)
	}
	return out
}

func cloneZoneChangeSetResult(result models.ZoneChangeSetResult) models.ZoneChangeSetResult {
	result.ZoneDesiredState = cloneZoneDesiredState(result.ZoneDesiredState)
	result.IntegrationMetadata = cloneIntegrationMetadata(result.IntegrationMetadata)
	return result
}

func cloneIntegrationMetadata(metadata map[string]any) map[string]any {
	if len(metadata) == 0 {
		return nil
	}
	out := make(map[string]any, len(metadata))
	for key, value := range metadata {
		switch typed := value.(type) {
		case []string:
			out[key] = append([]string(nil), typed...)
		case []any:
			out[key] = append([]any(nil), typed...)
		case map[string]any:
			out[key] = cloneIntegrationMetadata(typed)
		default:
			out[key] = typed
		}
	}
	return out
}

func (s *SeedStore) GetZoneDesiredState(ctx context.Context, zoneID string) (models.ZoneDesiredState, error) {
	if err := ctx.Err(); err != nil {
		return models.ZoneDesiredState{}, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.zoneDesiredStateLocked(zoneID)
}

func (s *SeedStore) IsZoneChangeSetManaged(ctx context.Context, zoneID string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if _, ok := s.zoneLocked(zoneID); !ok {
		return false, ErrNotFound
	}
	_, managed := s.zoneDesiredStates[zoneID]
	return managed, nil
}

func (s *SeedStore) ApplyZoneChangeSet(ctx context.Context, zoneID string, input ZoneChangeSetApply, event audit.Event) (models.ZoneChangeSetResult, error) {
	if err := ctx.Err(); err != nil {
		return models.ZoneChangeSetResult{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.zoneChangeSets == nil {
		s.zoneChangeSets = map[string]seedZoneChangeSet{}
	}
	if s.zoneDesiredStates == nil {
		s.zoneDesiredStates = map[string]models.ZoneDesiredState{}
	}
	replayKey := zoneID + "\x00" + input.IdempotencyKey
	if prior, ok := s.zoneChangeSets[replayKey]; ok {
		if prior.RequestHash != input.RequestHash {
			return models.ZoneChangeSetResult{}, ErrZoneChangeSetIdempotency
		}
		result := cloneZoneChangeSetResult(prior.Result)
		result.Replayed = true
		return result, nil
	}
	if s.hasUnresolvedZoneProviderMutationLocked(zoneID) {
		return models.ZoneChangeSetResult{}, ErrZoneProviderMutationUnresolved
	}

	current, err := s.zoneDesiredStateLocked(zoneID)
	if err != nil {
		return models.ZoneChangeSetResult{}, err
	}
	if current.ZoneGeneration != input.ExpectedZoneGeneration || current.DesiredZoneHash != input.ExpectedDesiredZoneHash {
		return models.ZoneChangeSetResult{}, &ZoneDesiredStateConflictError{Current: cloneZoneDesiredState(current)}
	}
	if key, required := removalRecordKey(input); required {
		var latest models.ZoneChangeSetResult
		for _, prior := range s.zoneChangeSets {
			candidate := prior.Result
			if _, touched := prior.ChangedKeys[key]; touched && candidate.ZoneID == zoneID && !candidate.NoOp && candidate.ZoneGeneration > latest.ZoneGeneration {
				latest = candidate
			}
		}
		if !matchesRemovalOwner(input, latest.IntegrationKind, latest.IntegrationMetadata) {
			return models.ZoneChangeSetResult{}, ErrRemovalOwnerConflict
		}
	}
	next, beforeHashes, afterHashes, noOp, err := applyZoneChangeSetOperations(current, input.Operations)
	if err != nil {
		return models.ZoneChangeSetResult{}, &ZoneChangeSetValidationError{Cause: err}
	}
	if !noOp {
		zone, _ := s.zoneLocked(zoneID)
		s.applyZoneRecordSetsLocked(zone, input.Operations)
		s.zoneDesiredStates[zoneID] = cloneZoneDesiredState(next)
	}
	integrationSourceGeneration := s.allocateSeedIntegrationGenerationLocked(input.IntegrationKind)

	result := models.ZoneChangeSetResult{
		ZoneDesiredState:            cloneZoneDesiredState(next),
		ChangeSetID:                 nextID("zcs", len(s.zoneChangeSets)+1),
		NoOp:                        noOp,
		CreatedAt:                   nowString(),
		IntegrationKind:             strings.TrimSpace(input.IntegrationKind),
		IntegrationMetadata:         cloneIntegrationMetadata(input.IntegrationMetadata),
		IntegrationSourceGeneration: integrationSourceGeneration,
	}
	s.zoneChangeSets[replayKey] = seedZoneChangeSet{ChangedKeys: afterHashes, RequestHash: input.RequestHash, Result: cloneZoneChangeSetResult(result)}
	event.ObjectID = zoneID
	event.BeforeValue = zoneStateAuditSummary(current, "", false, len(input.Operations))
	event.AfterValue = zoneStateAuditSummary(next, result.ChangeSetID, noOp, len(input.Operations))
	if event.Result == "" {
		event.Result = "success"
	}
	if event.Action == "" {
		event.Action = "zone.change_set.apply"
	}
	s.appendAuditLocked(event)
	_ = beforeHashes
	return result, nil
}

func (s *SeedStore) GetIntegrationSourceGeneration(ctx context.Context, source string) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	source = strings.TrimSpace(source)
	if source == "" {
		return 0, nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.integrationSourceGenerations[source], nil
}

func (s *SeedStore) ListIntegrationApplicationRecordChangeSets(ctx context.Context, source string) ([]models.ZoneChangeSetResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	source = strings.TrimSpace(source)
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := []models.ZoneChangeSetResult{}
	for _, prior := range s.zoneChangeSets {
		result := prior.Result
		if !isSecureTransmissionIntegrationKind(result.IntegrationKind) || result.IntegrationSourceGeneration <= 0 {
			continue
		}
		if source != "" && source != "hexdns" {
			continue
		}
		out = append(out, cloneZoneChangeSetResult(result))
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].IntegrationSourceGeneration != out[j].IntegrationSourceGeneration {
			return out[i].IntegrationSourceGeneration < out[j].IntegrationSourceGeneration
		}
		return out[i].ChangeSetID < out[j].ChangeSetID
	})
	return out, nil
}

func (s *SeedStore) GetSecureTransmissionProjection(ctx context.Context, source string) (models.SecureTransmissionProjection, error) {
	if err := ctx.Err(); err != nil {
		return models.SecureTransmissionProjection{}, err
	}
	source = strings.TrimSpace(source)
	if source == "" {
		source = "hexdns"
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	projection := models.SecureTransmissionProjection{SourceGeneration: s.integrationSourceGenerations[source]}
	if source != "hexdns" {
		return projection, nil
	}
	latest := map[string]models.ZoneChangeSetResult{}
	for _, prior := range s.zoneChangeSets {
		result := prior.Result
		if !isSecureTransmissionIntegrationKind(result.IntegrationKind) || result.IntegrationSourceGeneration <= 0 {
			continue
		}
		key := secureTransmissionStoreBindingKey(result)
		if key == "" {
			continue
		}
		if current, ok := latest[key]; !ok || current.IntegrationSourceGeneration < result.IntegrationSourceGeneration {
			latest[key] = cloneZoneChangeSetResult(result)
		}
	}
	for _, result := range latest {
		zone, ok := s.zoneLocked(result.ZoneID)
		if !ok {
			return models.SecureTransmissionProjection{}, ErrNotFound
		}
		record := models.SecureTransmissionProjectionRecord{ChangeSet: result, Zone: zone}
		fqdn := hexStringFromMetadata(result.IntegrationMetadata, "fqdn")
		recordType := hexStringFromMetadata(result.IntegrationMetadata, "recordType")
		for index := len(s.zoneObservedStates) - 1; index >= 0; index-- {
			observed := s.zoneObservedStates[index]
			if observed.ZoneID == result.ZoneID && observed.FQDN == fqdn && observed.RecordType == recordType &&
				observed.IntegrationSourceGeneration > result.IntegrationSourceGeneration {
				copy := cloneSecureTransmissionObservedState(observed)
				record.ObservedState = &copy
				break
			}
		}
		projection.Records = append(projection.Records, record)
	}
	sort.SliceStable(projection.Records, func(i, j int) bool {
		return projection.Records[i].ChangeSet.IntegrationSourceGeneration < projection.Records[j].ChangeSet.IntegrationSourceGeneration
	})
	return projection, nil
}

func (s *SeedStore) allocateSeedIntegrationGenerationLocked(integrationKind string) int64 {
	if !isSecureTransmissionIntegrationKind(integrationKind) {
		return 0
	}
	if s.integrationSourceGenerations == nil {
		s.integrationSourceGenerations = map[string]int64{}
	}
	s.integrationSourceGenerations["hexdns"]++
	return s.integrationSourceGenerations["hexdns"]
}

func isSecureTransmissionIntegrationKind(kind string) bool {
	switch strings.TrimSpace(kind) {
	case "hexshield_application_record", "hexshield_application_record_removal":
		return true
	default:
		return false
	}
}

func secureTransmissionStoreBindingKey(result models.ZoneChangeSetResult) string {
	applicationID := strings.ToLower(hexStringFromMetadata(result.IntegrationMetadata, "applicationId"))
	fqdn := dns.CanonicalZoneName(hexStringFromMetadata(result.IntegrationMetadata, "fqdn"))
	recordType := strings.ToUpper(hexStringFromMetadata(result.IntegrationMetadata, "recordType"))
	if applicationID == "" || fqdn == "" || recordType == "" {
		return ""
	}
	return applicationID + "\x00" + fqdn + "\x00" + recordType
}

func cloneSecureTransmissionObservedState(input models.ZoneObservedState) models.ZoneObservedState {
	out := input
	out.Artifact.ExpectedRRSet = append([]string(nil), input.Artifact.ExpectedRRSet...)
	out.Artifact.ObservedTTL = cloneSecureTransmissionStringIntMap(input.Artifact.ObservedTTL)
	out.Artifact.Observations = append([]models.ZoneObservedStateObservation(nil), input.Artifact.Observations...)
	for index := range out.Artifact.Observations {
		out.Artifact.Observations[index].CompleteObservedRRSet = append([]string(nil), input.Artifact.Observations[index].CompleteObservedRRSet...)
	}
	out.Artifact.FailedObservations = append([]models.ZoneObservedStateFailure(nil), input.Artifact.FailedObservations...)
	return out
}

func cloneSecureTransmissionStringIntMap(input map[string]int) map[string]int {
	if input == nil {
		return nil
	}
	out := make(map[string]int, len(input))
	for key, value := range input {
		out[key] = value
	}
	return out
}

func (s *SeedStore) GetZoneChangeSet(ctx context.Context, changeSetID string) (models.ZoneChangeSetResult, error) {
	if err := ctx.Err(); err != nil {
		return models.ZoneChangeSetResult{}, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, prior := range s.zoneChangeSets {
		if prior.Result.ChangeSetID == changeSetID {
			return cloneZoneChangeSetResult(prior.Result), nil
		}
	}
	return models.ZoneChangeSetResult{}, ErrNotFound
}

func (s *SeedStore) GetZoneChangeSetReplay(ctx context.Context, zoneID string, idempotencyKey string, requestHash string) (models.ZoneChangeSetResult, bool, error) {
	if err := ctx.Err(); err != nil {
		return models.ZoneChangeSetResult{}, false, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	prior, ok := s.zoneChangeSets[zoneID+"\x00"+idempotencyKey]
	if !ok {
		return models.ZoneChangeSetResult{}, false, nil
	}
	if prior.RequestHash != requestHash {
		return models.ZoneChangeSetResult{}, false, ErrZoneChangeSetIdempotency
	}
	result := cloneZoneChangeSetResult(prior.Result)
	result.Replayed = true
	return result, true, nil
}

func (s *SeedStore) zoneDesiredStateLocked(zoneID string) (models.ZoneDesiredState, error) {
	if state, ok := s.zoneDesiredStates[zoneID]; ok {
		return cloneZoneDesiredState(state), nil
	}
	zone, ok := s.zoneLocked(zoneID)
	if !ok {
		return models.ZoneDesiredState{}, ErrNotFound
	}
	records := make([]models.DNSRecord, 0)
	for _, record := range s.records {
		if record.ZoneID == zoneID && record.Status == models.RecordStatusActive {
			records = append(records, record)
		}
	}
	return desiredStateFromRecords(zone, records, 0, false)
}

func (s *SeedStore) zoneLocked(zoneID string) (models.Zone, bool) {
	for _, zone := range s.zones {
		if zone.ID == zoneID {
			return zone, true
		}
	}
	return models.Zone{}, false
}

func (s *SeedStore) applyZoneRecordSetsLocked(zone models.Zone, operations []models.ZoneChangeSetOperation) {
	for _, operation := range operations {
		key := dns.RecordSetKey(operation.Name, operation.Type)
		owner := zone.Owner
		for index := range s.records {
			record := &s.records[index]
			if record.ZoneID != zone.ID || dns.RecordSetKey(record.Name, record.Type) != key || record.Status == models.RecordStatusDisabled {
				continue
			}
			if strings.TrimSpace(record.Owner) != "" {
				owner = record.Owner
			}
			record.Status = models.RecordStatusDisabled
			record.LastChanged = nowString()
		}
		if operation.Action != models.ZoneChangeSetReplace {
			continue
		}
		canonical, _ := dns.CanonicalizeRecordSet(dns.RecordSet{Name: operation.Name, Type: operation.Type, TTL: operation.TTL, Values: operation.Values})
		for _, value := range canonical.Values {
			s.records = append(s.records, models.DNSRecord{
				ID:          nextID("rv", len(s.records)+1),
				ZoneID:      zone.ID,
				Name:        canonical.Name,
				Type:        canonical.Type,
				TTL:         canonical.TTL,
				Value:       value,
				Status:      models.RecordStatusActive,
				LastChanged: nowString(),
				Owner:       owner,
			})
		}
	}
}

func zoneStateAuditSummary(state models.ZoneDesiredState, changeSetID string, noOp bool, operationCount int) map[string]any {
	return map[string]any{
		"zoneId":               state.ZoneID,
		"zoneGeneration":       state.ZoneGeneration,
		"desiredZoneHash":      state.DesiredZoneHash,
		"schemaVersion":        state.SchemaVersion,
		"canonicalizerVersion": state.CanonicalizerVersion,
		"recordSetCount":       len(state.RecordSets),
		"changeSetId":          changeSetID,
		"operationCount":       operationCount,
		"noOp":                 noOp,
	}
}
