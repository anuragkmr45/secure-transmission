package store

import (
	"context"
	"encoding/hex"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/dns"
	"hexdns.local/manager-api/internal/models"
	"hexdns.local/manager-api/internal/validation"
)

type ZoneProviderMutationStatus string

const (
	ZoneProviderMutationDispatching ZoneProviderMutationStatus = "dispatching"
	ZoneProviderMutationSucceeded   ZoneProviderMutationStatus = "succeeded"
	ZoneProviderMutationFailed      ZoneProviderMutationStatus = "failed"
	ZoneProviderMutationAmbiguous   ZoneProviderMutationStatus = "ambiguous"
)

const (
	ZoneProviderMutationScopeZone  = "zone"
	ZoneProviderMutationScopeRRSet = "rrset"
)

// ZoneProviderMutationLane identifies the governed actor lane that owns a
// provider mutation.  The lane is durable ledger metadata: audit event types
// alone are not sufficient once an attempt is reconciled after a restart.
const (
	ZoneProviderMutationLaneHuman     = "human"
	ZoneProviderMutationLaneDNSSEC    = "dnssec"
	ZoneProviderMutationLaneACMEDNS01 = "acme_dns01"
	ZoneProviderMutationLaneLegacy    = "legacy"
)

const zoneProviderMutationRecoveryCode = "PROVIDER_OUTCOME_REQUIRES_RECONCILIATION"
const zoneProviderMutationOperatorClearCode = "OPERATOR_CLEARED_PROVIDER_MUTATION"

const (
	ZoneProviderMutationReconciliationVerifiedSuccess = "verified_success"
	ZoneProviderMutationReconciliationOperatorClear   = "operator_clear_failed"
)

const (
	minZoneProviderMutationReconciliationReasonRunes = 10
	maxZoneProviderMutationReconciliationReasonRunes = 512
	minZoneProviderMutationIdempotencyKeyRunes       = 8
	maxZoneProviderMutationIdempotencyKeyRunes       = 512
	maxZoneProviderMutationActorIdentityRunes        = 256
	maxZoneProviderMutationProviderBytes             = 128
)

type ZoneProviderMutationStart struct {
	ZoneID                  string
	ZoneName                string
	Provider                string
	Operation               string
	Lane                    string
	Scope                   string
	RecordName              string
	RecordType              models.RecordType
	ManagerStateHash        string
	ManagerZoneMetadataHash string
	ExpectedStateHash       string
	IdempotencyKey          string
}

type ZoneProviderMutationFinish struct {
	Status            ZoneProviderMutationStatus
	ObservedStateHash string
	ObservedSerial    int64
	ErrorCode         string
}

type ZoneProviderMutationAttempt struct {
	ID                      string
	ZoneID                  string
	ZoneName                string
	Provider                string
	ActorID                 string
	ActorType               string
	Operation               string
	Lane                    string
	Scope                   string
	RecordName              string
	RecordType              models.RecordType
	ManagerStateHash        string
	ManagerZoneMetadataHash string
	ExpectedStateHash       string
	IdempotencyKey          string
	ObservedStateHash       string
	ObservedSerial          int64
	Status                  ZoneProviderMutationStatus
	ErrorCode               string
	StartedAt               string
	FinishedAt              string
	CreatedAt               string
	UpdatedAt               string
	Replayed                bool
}

type ZoneProviderMutationReconciliation struct {
	Reason            string
	ObservedStateHash string
	ObservedSerial    int64
}

type ZoneProviderMutationClear struct {
	Reason string
}

type seedZoneProviderMutationReconciliation struct {
	AttemptID         string
	ZoneID            string
	Action            string
	Reason            string
	ObservedStateHash string
	ObservedSerial    int64
	ActorID           string
	ActorType         string
	IdempotencyKey    string
	CreatedAt         string
}

func (s *SeedStore) BeginZoneProviderMutation(ctx context.Context, input ZoneProviderMutationStart, event audit.Event) (ZoneProviderMutationAttempt, error) {
	if err := ctx.Err(); err != nil {
		return ZoneProviderMutationAttempt{}, err
	}
	input, err := validateZoneProviderMutationStart(input)
	if err != nil {
		return ZoneProviderMutationAttempt{}, err
	}
	if err := validateZoneProviderMutationActorIdentity(event.ActorID, event.ActorType); err != nil {
		return ZoneProviderMutationAttempt{}, err
	}
	if err := validateZoneProviderMutationAuditEvidence(event, "zone.provider_mutation.started", "success"); err != nil {
		return ZoneProviderMutationAttempt{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	zone, ok := s.zoneLocked(input.ZoneID)
	if !ok {
		return ZoneProviderMutationAttempt{}, ErrNotFound
	}
	if dns.CanonicalZoneName(zone.Name) != input.ZoneName {
		return ZoneProviderMutationAttempt{}, ErrConflict
	}
	if _, managed := s.zoneDesiredStates[input.ZoneID]; managed {
		return ZoneProviderMutationAttempt{}, ErrZoneChangeSetManaged
	}
	managerState, err := s.zoneDesiredStateLocked(input.ZoneID)
	if err != nil {
		return ZoneProviderMutationAttempt{}, err
	}
	if managerState.DesiredZoneHash != input.ManagerStateHash {
		return ZoneProviderMutationAttempt{}, ErrConflict
	}
	managerZoneMetadataHash, err := dns.CanonicalZoneMetadataHash(dns.Zone{Name: zone.Name, Kind: zone.Type})
	if err != nil {
		return ZoneProviderMutationAttempt{}, err
	}
	if managerZoneMetadataHash != input.ManagerZoneMetadataHash {
		return ZoneProviderMutationAttempt{}, ErrConflict
	}
	if input.IdempotencyKey != "" {
		for _, retained := range s.zoneProviderMutations {
			if retained.ZoneID != input.ZoneID || retained.IdempotencyKey != input.IdempotencyKey {
				continue
			}
			if !zoneProviderMutationStartMatches(retained, input) {
				return ZoneProviderMutationAttempt{}, ErrConflict
			}
			if retained.ActorID != event.ActorID || retained.ActorType != event.ActorType {
				return ZoneProviderMutationAttempt{}, ErrConflict
			}
			switch retained.Status {
			case ZoneProviderMutationSucceeded:
				retained.Replayed = true
				return retained, nil
			case ZoneProviderMutationDispatching, ZoneProviderMutationAmbiguous:
				return ZoneProviderMutationAttempt{}, ErrZoneProviderMutationUnresolved
			default:
				return ZoneProviderMutationAttempt{}, ErrConflict
			}
		}
	}
	if s.hasUnresolvedZoneProviderMutationLocked(input.ZoneID) {
		return ZoneProviderMutationAttempt{}, ErrZoneProviderMutationUnresolved
	}
	if s.zoneProviderMutations == nil {
		s.zoneProviderMutations = map[string]ZoneProviderMutationAttempt{}
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	attempt := ZoneProviderMutationAttempt{
		ID: nextID("zpm", len(s.zoneProviderMutations)+1), ZoneID: input.ZoneID, ZoneName: input.ZoneName,
		Provider: input.Provider, ActorID: event.ActorID, ActorType: event.ActorType,
		Operation: input.Operation, Lane: input.Lane, Scope: input.Scope,
		RecordName: input.RecordName, RecordType: input.RecordType, ManagerStateHash: input.ManagerStateHash,
		ManagerZoneMetadataHash: input.ManagerZoneMetadataHash, ExpectedStateHash: input.ExpectedStateHash,
		IdempotencyKey: input.IdempotencyKey,
		Status:         ZoneProviderMutationDispatching, StartedAt: now, CreatedAt: now, UpdatedAt: now,
	}
	s.zoneProviderMutations[attempt.ID] = attempt
	event = zoneProviderMutationAuditEvent(event, attempt, "started", "", "")
	s.appendAuditLocked(event)
	return attempt, nil
}

func (s *SeedStore) FinishZoneProviderMutation(ctx context.Context, id string, input ZoneProviderMutationFinish, event audit.Event) (ZoneProviderMutationAttempt, error) {
	if err := ctx.Err(); err != nil {
		return ZoneProviderMutationAttempt{}, err
	}
	if err := validateZoneProviderMutationActorIdentity(event.ActorID, event.ActorType); err != nil {
		return ZoneProviderMutationAttempt{}, err
	}
	if err := validateZoneProviderMutationAuditEvidence(event, "zone.provider_mutation."+string(input.Status), zoneProviderMutationAuditResult(input.Status)); err != nil {
		return ZoneProviderMutationAttempt{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	attempt, ok := s.zoneProviderMutations[id]
	if !ok {
		return ZoneProviderMutationAttempt{}, ErrNotFound
	}
	if attempt.ActorID != event.ActorID || attempt.ActorType != event.ActorType {
		return ZoneProviderMutationAttempt{}, ErrConflict
	}
	input = normalizeZoneProviderMutationFinish(input)
	if attempt.Status != ZoneProviderMutationDispatching {
		if zoneProviderMutationFinishMatches(attempt, input) {
			return attempt, nil
		}
		return ZoneProviderMutationAttempt{}, ErrConflict
	}
	if err := validateZoneProviderMutationFinish(attempt, input); err != nil {
		return ZoneProviderMutationAttempt{}, err
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	attempt.Status = input.Status
	attempt.ObservedStateHash = input.ObservedStateHash
	attempt.ObservedSerial = input.ObservedSerial
	attempt.ErrorCode = input.ErrorCode
	attempt.FinishedAt = now
	attempt.UpdatedAt = now
	s.zoneProviderMutations[id] = attempt
	event = zoneProviderMutationAuditEvent(event, attempt, string(input.Status), input.ErrorCode, "")
	s.appendAuditLocked(event)
	return attempt, nil
}

func (s *SeedStore) GetZoneProviderMutation(ctx context.Context, id string) (ZoneProviderMutationAttempt, error) {
	if err := ctx.Err(); err != nil {
		return ZoneProviderMutationAttempt{}, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	attempt, ok := s.zoneProviderMutations[id]
	if !ok {
		return ZoneProviderMutationAttempt{}, ErrNotFound
	}
	return attempt, nil
}

func (s *SeedStore) ListUnresolvedZoneProviderMutations(ctx context.Context, zoneID string) ([]ZoneProviderMutationAttempt, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if zoneID == "" || zoneID != strings.TrimSpace(zoneID) {
		return nil, ErrNotFound
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if _, ok := s.zoneLocked(zoneID); !ok {
		return nil, ErrNotFound
	}
	attempts := make([]ZoneProviderMutationAttempt, 0, 1)
	for _, attempt := range s.zoneProviderMutations {
		if attempt.ZoneID == zoneID && zoneProviderMutationUnresolved(attempt.Status) {
			attempts = append(attempts, attempt)
		}
	}
	sort.Slice(attempts, func(i, j int) bool {
		if attempts[i].CreatedAt != attempts[j].CreatedAt {
			return attempts[i].CreatedAt < attempts[j].CreatedAt
		}
		return attempts[i].ID < attempts[j].ID
	})
	return attempts, nil
}

func (s *SeedStore) ReconcileZoneProviderMutation(ctx context.Context, zoneID string, attemptID string, input ZoneProviderMutationReconciliation, event audit.Event) (ZoneProviderMutationAttempt, error) {
	if err := ctx.Err(); err != nil {
		return ZoneProviderMutationAttempt{}, err
	}
	if zoneID == "" || attemptID == "" || zoneID != strings.TrimSpace(zoneID) || attemptID != strings.TrimSpace(attemptID) ||
		validateZoneProviderMutationIdempotencyKey(event.IdempotencyKey, true) != nil ||
		validateZoneProviderMutationActorIdentity(event.ActorID, event.ActorType) != nil ||
		validateZoneProviderMutationAuditEvidence(event, "zone.provider_mutation.reconciled", "success") != nil {
		return ZoneProviderMutationAttempt{}, ErrConflict
	}
	input = normalizeZoneProviderMutationReconciliation(input)
	if err := ValidateZoneProviderMutationReconciliation(input); err != nil {
		return ZoneProviderMutationAttempt{}, ErrConflict
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.zoneLocked(zoneID); !ok {
		return ZoneProviderMutationAttempt{}, ErrNotFound
	}
	attempt, ok := s.zoneProviderMutations[attemptID]
	if !ok || attempt.ZoneID != zoneID {
		return ZoneProviderMutationAttempt{}, ErrNotFound
	}
	for _, retained := range s.zoneProviderReconciliations {
		if retained.AttemptID != attemptID || retained.IdempotencyKey != event.IdempotencyKey {
			continue
		}
		action := retained.Action
		if action == "" {
			action = ZoneProviderMutationReconciliationVerifiedSuccess
		}
		if action == ZoneProviderMutationReconciliationVerifiedSuccess &&
			retained.Reason == input.Reason && retained.ObservedStateHash == input.ObservedStateHash && retained.ObservedSerial == input.ObservedSerial &&
			retained.ActorID == event.ActorID && retained.ActorType == event.ActorType &&
			attempt.Status == ZoneProviderMutationSucceeded && attempt.ObservedStateHash == input.ObservedStateHash && attempt.ObservedSerial == input.ObservedSerial {
			return attempt, nil
		}
		return ZoneProviderMutationAttempt{}, ErrConflict
	}
	if attempt.Status != ZoneProviderMutationAmbiguous || input.ObservedStateHash != attempt.ExpectedStateHash {
		return ZoneProviderMutationAttempt{}, ErrConflict
	}
	if providerMutationRequiresSerialEvidence(attempt.Operation) && input.ObservedSerial <= 0 {
		return ZoneProviderMutationAttempt{}, ErrConflict
	}
	before := attempt
	now := time.Now().UTC().Format(time.RFC3339Nano)
	attempt.Status = ZoneProviderMutationSucceeded
	attempt.ObservedStateHash = input.ObservedStateHash
	attempt.ObservedSerial = input.ObservedSerial
	attempt.ErrorCode = ""
	attempt.FinishedAt = now
	attempt.UpdatedAt = now
	s.zoneProviderMutations[attemptID] = attempt
	s.zoneProviderReconciliations = append(s.zoneProviderReconciliations, seedZoneProviderMutationReconciliation{
		AttemptID: attemptID, ZoneID: zoneID, Action: ZoneProviderMutationReconciliationVerifiedSuccess, Reason: input.Reason,
		ObservedStateHash: input.ObservedStateHash, ObservedSerial: input.ObservedSerial,
		ActorID: event.ActorID, ActorType: event.ActorType, IdempotencyKey: event.IdempotencyKey, CreatedAt: now,
	})
	event = zoneProviderMutationReconciliationAuditEvent(event, before, attempt, input)
	s.appendAuditLocked(event)
	return attempt, nil
}

func (s *SeedStore) ClearZoneProviderMutation(ctx context.Context, zoneID string, attemptID string, input ZoneProviderMutationClear, event audit.Event) (ZoneProviderMutationAttempt, error) {
	if err := ctx.Err(); err != nil {
		return ZoneProviderMutationAttempt{}, err
	}
	if zoneID == "" || attemptID == "" || zoneID != strings.TrimSpace(zoneID) || attemptID != strings.TrimSpace(attemptID) ||
		validateZoneProviderMutationIdempotencyKey(event.IdempotencyKey, true) != nil ||
		validateZoneProviderMutationActorIdentity(event.ActorID, event.ActorType) != nil ||
		validateZoneProviderMutationAuditEvidence(event, "zone.provider_mutation.cleared", "success") != nil {
		return ZoneProviderMutationAttempt{}, ErrConflict
	}
	input = normalizeZoneProviderMutationClear(input)
	if err := ValidateZoneProviderMutationClear(input); err != nil {
		return ZoneProviderMutationAttempt{}, ErrConflict
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.zoneLocked(zoneID); !ok {
		return ZoneProviderMutationAttempt{}, ErrNotFound
	}
	attempt, ok := s.zoneProviderMutations[attemptID]
	if !ok || attempt.ZoneID != zoneID {
		return ZoneProviderMutationAttempt{}, ErrNotFound
	}
	for _, retained := range s.zoneProviderReconciliations {
		if retained.AttemptID != attemptID || retained.IdempotencyKey != event.IdempotencyKey {
			continue
		}
		if retained.Action == ZoneProviderMutationReconciliationOperatorClear &&
			retained.Reason == input.Reason &&
			retained.ActorID == event.ActorID && retained.ActorType == event.ActorType &&
			attempt.Status == ZoneProviderMutationFailed && attempt.ErrorCode == zoneProviderMutationOperatorClearCode &&
			attempt.ObservedStateHash == "" && attempt.ObservedSerial == 0 {
			return attempt, nil
		}
		return ZoneProviderMutationAttempt{}, ErrConflict
	}
	if attempt.Status != ZoneProviderMutationAmbiguous {
		return ZoneProviderMutationAttempt{}, ErrConflict
	}
	before := attempt
	now := time.Now().UTC().Format(time.RFC3339Nano)
	attempt.Status = ZoneProviderMutationFailed
	attempt.ObservedStateHash = ""
	attempt.ObservedSerial = 0
	attempt.ErrorCode = zoneProviderMutationOperatorClearCode
	attempt.FinishedAt = now
	attempt.UpdatedAt = now
	s.zoneProviderMutations[attemptID] = attempt
	s.zoneProviderReconciliations = append(s.zoneProviderReconciliations, seedZoneProviderMutationReconciliation{
		AttemptID: attemptID, ZoneID: zoneID, Action: ZoneProviderMutationReconciliationOperatorClear, Reason: input.Reason,
		ActorID: event.ActorID, ActorType: event.ActorType, IdempotencyKey: event.IdempotencyKey, CreatedAt: now,
	})
	event = zoneProviderMutationClearAuditEvent(event, before, attempt, input)
	s.appendAuditLocked(event)
	return attempt, nil
}

func (s *SeedStore) RecoverZoneProviderMutations(ctx context.Context, staleBefore time.Time, event audit.Event) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if err := validateZoneProviderMutationActorIdentity(event.ActorID, event.ActorType); err != nil {
		return 0, err
	}
	if err := validateZoneProviderMutationIdempotencyKey(event.IdempotencyKey, true); err != nil {
		return 0, err
	}
	if err := validateZoneProviderMutationAuditEvidence(event, "zone.provider_mutation.recovered", "failure"); err != nil {
		return 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	recovered := 0
	for id, attempt := range s.zoneProviderMutations {
		if attempt.Status != ZoneProviderMutationDispatching {
			continue
		}
		startedAt, err := time.Parse(time.RFC3339Nano, attempt.StartedAt)
		if err != nil || startedAt.After(staleBefore) {
			continue
		}
		now := time.Now().UTC().Format(time.RFC3339Nano)
		attempt.Status = ZoneProviderMutationAmbiguous
		attempt.ErrorCode = zoneProviderMutationRecoveryCode
		attempt.FinishedAt = now
		attempt.UpdatedAt = now
		s.zoneProviderMutations[id] = attempt
		recoveryEvent := zoneProviderMutationAuditEvent(event, attempt, "ambiguous", zoneProviderMutationRecoveryCode, "")
		s.appendAuditLocked(recoveryEvent)
		recovered++
	}
	return recovered, nil
}

func (s *SeedStore) hasUnresolvedZoneProviderMutationLocked(zoneID string) bool {
	for _, attempt := range s.zoneProviderMutations {
		if attempt.ZoneID == zoneID && zoneProviderMutationUnresolved(attempt.Status) {
			return true
		}
	}
	return false
}

func validateZoneProviderMutationStart(input ZoneProviderMutationStart) (ZoneProviderMutationStart, error) {
	if !validZoneProviderMutationZoneID(input.ZoneID) {
		return ZoneProviderMutationStart{}, fmt.Errorf("invalid zone provider mutation zone identity")
	}
	zoneName, err := validation.NormalizeZoneName(input.ZoneName)
	if err != nil {
		return ZoneProviderMutationStart{}, fmt.Errorf("invalid zone provider mutation zone name")
	}
	input.ZoneName = zoneName.Name
	provider, err := normalizeZoneProviderMutationProvider(input.Provider)
	if err != nil {
		return ZoneProviderMutationStart{}, err
	}
	input.Provider = provider
	if input.Operation != strings.TrimSpace(input.Operation) {
		return ZoneProviderMutationStart{}, fmt.Errorf("invalid zone provider mutation operation")
	}
	if input.Lane != "" {
		lane := strings.ToLower(strings.TrimSpace(input.Lane))
		if input.Lane != lane {
			return ZoneProviderMutationStart{}, fmt.Errorf("unsupported zone provider mutation lane")
		}
	}
	if input.Lane == "" {
		input.Lane = ZoneProviderMutationLaneHuman
	}
	if input.Scope != strings.TrimSpace(input.Scope) {
		return ZoneProviderMutationStart{}, fmt.Errorf("unsupported zone provider mutation scope")
	}
	if input.RecordName != strings.TrimSpace(input.RecordName) {
		return ZoneProviderMutationStart{}, fmt.Errorf("invalid RRset provider mutation record name")
	}
	if input.RecordName != "" {
		recordName, err := validation.NormalizeRecordName(input.RecordName, input.ZoneName)
		if err != nil {
			return ZoneProviderMutationStart{}, fmt.Errorf("invalid RRset provider mutation record name")
		}
		input.RecordName = recordName
	}
	recordType := string(input.RecordType)
	canonicalRecordType := strings.ToUpper(strings.TrimSpace(recordType))
	if recordType != canonicalRecordType {
		return ZoneProviderMutationStart{}, fmt.Errorf("unsupported RRset provider mutation record type")
	}
	if input.IdempotencyKey != "" {
		if err := validateZoneProviderMutationIdempotencyKey(input.IdempotencyKey, false); err != nil {
			return ZoneProviderMutationStart{}, err
		}
	}
	if input.ZoneID == "" || input.ZoneName == "" || input.Provider == "" || input.Operation == "" ||
		!validSHA256Hex(input.ManagerStateHash) || !validSHA256Hex(input.ManagerZoneMetadataHash) ||
		!validSHA256Hex(input.ExpectedStateHash) {
		return ZoneProviderMutationStart{}, fmt.Errorf("invalid zone provider mutation start")
	}
	switch input.Lane {
	case ZoneProviderMutationLaneHuman, ZoneProviderMutationLaneDNSSEC, ZoneProviderMutationLaneACMEDNS01:
	case ZoneProviderMutationLaneLegacy:
		return ZoneProviderMutationStart{}, fmt.Errorf("legacy zone provider mutation lane is read-only")
	default:
		return ZoneProviderMutationStart{}, fmt.Errorf("unsupported zone provider mutation lane")
	}
	switch input.Scope {
	case ZoneProviderMutationScopeZone:
		if input.RecordName != "" || input.RecordType != "" {
			return ZoneProviderMutationStart{}, fmt.Errorf("zone mutation cannot include RRset identity")
		}
		switch dns.Operation(input.Operation) {
		case dns.OperationCreateZone, dns.OperationUpdateZone, dns.OperationDeleteZone, dns.OperationEnableDNSSEC, dns.OperationDisableDNSSEC:
		default:
			return ZoneProviderMutationStart{}, fmt.Errorf("unsupported zone-scoped provider mutation operation")
		}
	case ZoneProviderMutationScopeRRSet:
		if input.RecordName == "" || input.RecordType == "" {
			return ZoneProviderMutationStart{}, fmt.Errorf("RRset mutation requires record identity")
		}
		if !validZoneProviderMutationRecordType(input.RecordType) {
			return ZoneProviderMutationStart{}, fmt.Errorf("unsupported RRset provider mutation record type")
		}
		switch dns.Operation(input.Operation) {
		case dns.OperationUpsertRecordSet, dns.OperationDeleteRecordSet:
		default:
			return ZoneProviderMutationStart{}, fmt.Errorf("unsupported RRset-scoped provider mutation operation")
		}
	default:
		return ZoneProviderMutationStart{}, fmt.Errorf("unsupported zone provider mutation scope")
	}
	if input.Lane == ZoneProviderMutationLaneACMEDNS01 && !validACMEDNS01ProviderMutationStart(input) {
		return ZoneProviderMutationStart{}, fmt.Errorf("ACME DNS-01 provider mutation lane requires a TXT _acme-challenge RRset mutation")
	}
	return input, nil
}

func validACMEDNS01ProviderMutationStart(input ZoneProviderMutationStart) bool {
	return input.Scope == ZoneProviderMutationScopeRRSet &&
		input.RecordType == models.RecordTypeTXT &&
		validACMEDNS01Name(input.RecordName) &&
		(dns.Operation(input.Operation) == dns.OperationUpsertRecordSet || dns.Operation(input.Operation) == dns.OperationDeleteRecordSet)
}

func validateZoneProviderMutationIdempotencyKey(key string, required bool) error {
	if key == "" {
		if required {
			return fmt.Errorf("invalid zone provider mutation idempotency key")
		}
		return nil
	}
	if key != strings.TrimSpace(key) || !utf8.ValidString(key) || strings.ContainsRune(key, utf8.RuneError) {
		return fmt.Errorf("invalid zone provider mutation idempotency key")
	}
	length := utf8.RuneCountInString(key)
	if length < minZoneProviderMutationIdempotencyKeyRunes || length > maxZoneProviderMutationIdempotencyKeyRunes {
		return fmt.Errorf("invalid zone provider mutation idempotency key")
	}
	for _, value := range key {
		if unicode.IsControl(value) {
			return fmt.Errorf("invalid zone provider mutation idempotency key")
		}
	}
	return nil
}

func validZoneProviderMutationZoneID(value string) bool {
	if value == "" || value != strings.TrimSpace(value) || !utf8.ValidString(value) || strings.ContainsRune(value, utf8.RuneError) {
		return false
	}
	for _, char := range value {
		if unicode.IsControl(char) {
			return false
		}
	}
	return true
}

func validateZoneProviderMutationActorIdentity(actorID string, actorType string) error {
	if !validZoneProviderMutationActorIdentity(actorID) || !validZoneProviderMutationActorIdentity(actorType) {
		return fmt.Errorf("invalid zone provider mutation actor identity")
	}
	return nil
}

func validateZoneProviderMutationAuditEvidence(event audit.Event, expectedAction string, expectedResult string) error {
	if event.Action != "" && event.Action != expectedAction {
		return fmt.Errorf("invalid zone provider mutation audit action")
	}
	if event.Result != "" && event.Result != expectedResult {
		return fmt.Errorf("invalid zone provider mutation audit result")
	}
	return nil
}

func zoneProviderMutationAuditResult(status ZoneProviderMutationStatus) string {
	if status == ZoneProviderMutationSucceeded || status == ZoneProviderMutationDispatching {
		return "success"
	}
	return "failure"
}

func validZoneProviderMutationActorIdentity(value string) bool {
	if value == "" || value != strings.TrimSpace(value) || !utf8.ValidString(value) || strings.ContainsRune(value, utf8.RuneError) {
		return false
	}
	if utf8.RuneCountInString(value) > maxZoneProviderMutationActorIdentityRunes {
		return false
	}
	for _, char := range value {
		if unicode.IsControl(char) {
			return false
		}
	}
	return true
}

func normalizeZoneProviderMutationProvider(provider string) (string, error) {
	canonical := strings.ToLower(strings.TrimSpace(provider))
	if provider != canonical {
		return "", fmt.Errorf("invalid zone provider mutation provider")
	}
	provider = canonical
	if provider == "" || len(provider) > maxZoneProviderMutationProviderBytes {
		return "", fmt.Errorf("invalid zone provider mutation provider")
	}
	for index, char := range provider {
		switch {
		case char >= 'a' && char <= 'z':
		case char >= '0' && char <= '9':
		case index > 0 && (char == '.' || char == '_' || char == '-'):
		default:
			return "", fmt.Errorf("invalid zone provider mutation provider")
		}
	}
	return provider, nil
}

func validZoneProviderMutationRecordType(recordType models.RecordType) bool {
	switch recordType {
	case models.RecordTypeA,
		models.RecordTypeAAAA,
		models.RecordTypeCNAME,
		models.RecordTypeTXT,
		models.RecordTypeMX,
		models.RecordTypeSRV,
		models.RecordTypePTR,
		models.RecordTypeCAA,
		models.RecordTypeNS,
		models.RecordTypeSOA:
		return true
	default:
		return false
	}
}

func zoneProviderMutationStartMatches(attempt ZoneProviderMutationAttempt, input ZoneProviderMutationStart) bool {
	return attempt.ZoneID == input.ZoneID && attempt.ZoneName == input.ZoneName &&
		attempt.Provider == input.Provider && attempt.Operation == input.Operation && attempt.Lane == input.Lane && attempt.Scope == input.Scope &&
		attempt.RecordName == input.RecordName && attempt.RecordType == input.RecordType &&
		attempt.ManagerStateHash == input.ManagerStateHash && attempt.ManagerZoneMetadataHash == input.ManagerZoneMetadataHash &&
		attempt.ExpectedStateHash == input.ExpectedStateHash && attempt.IdempotencyKey == input.IdempotencyKey
}

func normalizeZoneProviderMutationFinish(input ZoneProviderMutationFinish) ZoneProviderMutationFinish {
	return input
}

func normalizeZoneProviderMutationReconciliation(input ZoneProviderMutationReconciliation) ZoneProviderMutationReconciliation {
	return input
}

func normalizeZoneProviderMutationClear(input ZoneProviderMutationClear) ZoneProviderMutationClear {
	return input
}

func ValidateZoneProviderMutationReconciliation(input ZoneProviderMutationReconciliation) error {
	if err := ValidateZoneProviderMutationReconciliationReason(input.Reason); err != nil {
		return err
	}
	if !validSHA256Hex(input.ObservedStateHash) {
		return fmt.Errorf("observed provider state hash must be SHA-256")
	}
	if !validZoneProviderMutationObservedSerial(input.ObservedSerial) {
		return fmt.Errorf("observed provider serial must be within the DNS SOA serial range")
	}
	return nil
}

func ValidateZoneProviderMutationClear(input ZoneProviderMutationClear) error {
	return ValidateZoneProviderMutationReconciliationReason(input.Reason)
}

func ValidateZoneProviderMutationReconciliationReason(reason string) error {
	if !utf8.ValidString(reason) || strings.ContainsRune(reason, utf8.RuneError) || reason != strings.TrimSpace(reason) {
		return fmt.Errorf("reason must not contain leading or trailing whitespace")
	}
	length := utf8.RuneCountInString(reason)
	if length < minZoneProviderMutationReconciliationReasonRunes || length > maxZoneProviderMutationReconciliationReasonRunes {
		return fmt.Errorf("reason must contain between %d and %d characters", minZoneProviderMutationReconciliationReasonRunes, maxZoneProviderMutationReconciliationReasonRunes)
	}
	for _, value := range reason {
		if unicode.IsControl(value) {
			return fmt.Errorf("reason must not contain control characters")
		}
	}
	return nil
}

func validateZoneProviderMutationFinish(attempt ZoneProviderMutationAttempt, input ZoneProviderMutationFinish) error {
	if input.ObservedStateHash != "" && !validSHA256Hex(input.ObservedStateHash) {
		return fmt.Errorf("invalid observed provider state hash")
	}
	if !validZoneProviderMutationObservedSerial(input.ObservedSerial) || (input.ErrorCode != "" && !validZoneProviderMutationErrorCode(input.ErrorCode)) {
		return fmt.Errorf("invalid provider mutation terminal metadata")
	}
	switch input.Status {
	case ZoneProviderMutationSucceeded:
		if input.ObservedStateHash == "" || input.ObservedStateHash != attempt.ExpectedStateHash || input.ErrorCode != "" {
			return fmt.Errorf("verified provider mutation requires the exact expected hash and no error code")
		}
		if providerMutationRequiresSerialEvidence(attempt.Operation) && input.ObservedSerial <= 0 {
			return fmt.Errorf("verified provider mutation requires observed serial evidence")
		}
	case ZoneProviderMutationFailed:
		if input.ObservedStateHash != "" || input.ObservedSerial != 0 {
			return fmt.Errorf("failed provider mutation must not retain observed serving-state evidence")
		}
		if input.ErrorCode == "" {
			return fmt.Errorf("non-success provider mutation requires an error code")
		}
	case ZoneProviderMutationAmbiguous:
		if input.ErrorCode == "" {
			return fmt.Errorf("non-success provider mutation requires an error code")
		}
		if input.ObservedStateHash == "" && input.ObservedSerial != 0 {
			return fmt.Errorf("ambiguous provider mutation must not retain partial observed serving-state evidence")
		}
		if input.ObservedStateHash != "" && providerMutationRequiresSerialEvidence(attempt.Operation) && input.ObservedSerial <= 0 {
			return fmt.Errorf("ambiguous provider mutation requires complete observed serial evidence")
		}
	default:
		return fmt.Errorf("provider mutation finish must be terminal")
	}
	return nil
}

func providerMutationRequiresSerialEvidence(operation string) bool {
	return operation != string(dns.OperationDeleteZone)
}

func validZoneProviderMutationObservedSerial(value int64) bool {
	return value >= 0 && value <= math.MaxUint32
}

func zoneProviderMutationFinishMatches(attempt ZoneProviderMutationAttempt, input ZoneProviderMutationFinish) bool {
	return attempt.Status == input.Status && attempt.ObservedStateHash == input.ObservedStateHash &&
		attempt.ObservedSerial == input.ObservedSerial && attempt.ErrorCode == input.ErrorCode
}

func zoneProviderMutationUnresolved(status ZoneProviderMutationStatus) bool {
	return status == ZoneProviderMutationDispatching || status == ZoneProviderMutationAmbiguous
}

func validSHA256Hex(value string) bool {
	if value != strings.ToLower(value) {
		return false
	}
	if len(value) != 64 {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == 32
}

func validZoneProviderMutationErrorCode(value string) bool {
	if len(value) == 0 || len(value) > 128 {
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

func zoneProviderMutationAuditEvent(event audit.Event, attempt ZoneProviderMutationAttempt, status string, errorCode string, errorMessage string) audit.Event {
	event.ObjectType = "zone"
	event.ObjectID = attempt.ZoneID
	if event.Action == "" {
		event.Action = "zone.provider_mutation." + status
	}
	if event.Result == "" {
		event.Result = "success"
	}
	if errorCode != "" {
		event.Result = "failure"
		event.ErrorCode = errorCode
		event.ErrorMessage = errorMessage
	}
	event.AfterValue = map[string]any{
		"attemptId": attempt.ID, "provider": attempt.Provider, "actorId": attempt.ActorID,
		"actorType": attempt.ActorType, "operation": attempt.Operation,
		"lane": attempt.Lane, "scope": attempt.Scope, "managerStateHash": attempt.ManagerStateHash,
		"managerZoneMetadataHash": attempt.ManagerZoneMetadataHash, "expectedStateHash": attempt.ExpectedStateHash,
		"observedStateHash": attempt.ObservedStateHash, "observedSerial": attempt.ObservedSerial,
		"status": attempt.Status,
	}
	return event
}

func zoneProviderMutationReconciliationAuditEvent(event audit.Event, before ZoneProviderMutationAttempt, after ZoneProviderMutationAttempt, input ZoneProviderMutationReconciliation) audit.Event {
	event.ObjectType = "zone"
	event.ObjectID = after.ZoneID
	if event.Action == "" {
		event.Action = "zone.provider_mutation.reconciled"
	}
	if event.Result == "" {
		event.Result = "success"
	}
	if after.ErrorCode != "" {
		event.ErrorCode = after.ErrorCode
	}
	event.BeforeValue = map[string]any{
		"attemptId": before.ID, "provider": before.Provider, "operation": before.Operation,
		"lane": before.Lane, "scope": before.Scope, "status": before.Status, "errorCode": before.ErrorCode,
	}
	event.AfterValue = map[string]any{
		"attemptId": after.ID, "provider": after.Provider, "operation": after.Operation,
		"lane": after.Lane, "scope": after.Scope, "status": after.Status, "reason": input.Reason,
		"expectedStateHash": after.ExpectedStateHash, "observedStateHash": after.ObservedStateHash,
		"observedSerial": after.ObservedSerial,
	}
	return event
}

func zoneProviderMutationClearAuditEvent(event audit.Event, before ZoneProviderMutationAttempt, after ZoneProviderMutationAttempt, input ZoneProviderMutationClear) audit.Event {
	event.ObjectType = "zone"
	event.ObjectID = after.ZoneID
	if event.Action == "" {
		event.Action = "zone.provider_mutation.cleared"
	}
	if event.Result == "" {
		event.Result = "success"
	}
	event.BeforeValue = map[string]any{
		"attemptId": before.ID, "provider": before.Provider, "operation": before.Operation,
		"lane": before.Lane, "scope": before.Scope, "status": before.Status, "errorCode": before.ErrorCode,
	}
	event.AfterValue = map[string]any{
		"attemptId": after.ID, "provider": after.Provider, "operation": after.Operation,
		"lane": after.Lane, "scope": after.Scope, "status": after.Status, "errorCode": after.ErrorCode,
		"reconciliationAction": ZoneProviderMutationReconciliationOperatorClear,
		"reasonLength":         utf8.RuneCountInString(input.Reason),
	}
	return event
}
