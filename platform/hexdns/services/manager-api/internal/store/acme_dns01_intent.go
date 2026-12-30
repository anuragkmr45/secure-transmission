package store

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/dns"
	"hexdns.local/manager-api/internal/models"
	"hexdns.local/manager-api/internal/secrets"
)

type ACMEDNS01ChallengeIntentStatus string

const (
	ACMEDNS01ChallengeIntentRequested          ACMEDNS01ChallengeIntentStatus = "requested"
	ACMEDNS01ChallengeIntentDesired            ACMEDNS01ChallengeIntentStatus = "desired"
	ACMEDNS01ChallengeIntentQueued             ACMEDNS01ChallengeIntentStatus = "queued"
	ACMEDNS01ChallengeIntentDelivered          ACMEDNS01ChallengeIntentStatus = "delivered"
	ACMEDNS01ChallengeIntentAgentAcknowledged  ACMEDNS01ChallengeIntentStatus = "agent_acknowledged"
	ACMEDNS01ChallengeIntentObservationPending ACMEDNS01ChallengeIntentStatus = "observation_pending"
	ACMEDNS01ChallengeIntentObserved           ACMEDNS01ChallengeIntentStatus = "observed"
	ACMEDNS01ChallengeIntentCleanupRequested   ACMEDNS01ChallengeIntentStatus = "cleanup_requested"
	ACMEDNS01ChallengeIntentCleanupDesired     ACMEDNS01ChallengeIntentStatus = "cleanup_desired"
	ACMEDNS01ChallengeIntentCleanupDelivered   ACMEDNS01ChallengeIntentStatus = "cleanup_delivered"
	ACMEDNS01ChallengeIntentCleaned            ACMEDNS01ChallengeIntentStatus = "cleaned"
	ACMEDNS01ChallengeIntentFailed             ACMEDNS01ChallengeIntentStatus = "failed"
	ACMEDNS01ChallengeIntentExpired            ACMEDNS01ChallengeIntentStatus = "expired"
	ACMEDNS01ChallengeIntentAmbiguous          ACMEDNS01ChallengeIntentStatus = "ambiguous"
)

type ACMEDNS01ChallengeIntentCreate struct {
	ZoneID               string
	ChallengeFQDN        string
	ValueFingerprint     string
	ProtectedValue       string
	ProtectedValueKeyID  string
	Owner                string
	RequesterIdentity    string
	CertificateRequestID string
	TTL                  int
	ExpiresAt            time.Time
	IdempotencyKey       string
	CorrelationID        string
}

type ACMEDNS01ChallengeIntentDesiredInput struct {
	DesiredGeneration int64
	DeliveryID        string
}

type ACMEDNS01ChallengeIntentProtectedValue struct {
	ID                  string
	ZoneID              string
	ChallengeFQDN       string
	ValueFingerprint    string
	ProtectedValue      string
	ProtectedValueKeyID string
	TTL                 int
	ExpiresAt           string
}

type ACMEDNS01ChallengeIntentDesiredValue struct {
	ID               string
	ChallengeFQDN    string
	ValueFingerprint string
	Value            string
	TTL              int
}

type ACMEDNS01ChallengeIntentDesiredStateCompile struct {
	DesiredGeneration int64
	DeliveryID        string
	Values            []ACMEDNS01ChallengeIntentDesiredValue
}

type ACMEDNS01ChallengeIntent struct {
	ID                   string
	ZoneID               string
	ChallengeFQDN        string
	ValueFingerprint     string
	protectedValue       string
	protectedValueKeyID  string
	Owner                string
	RequesterIdentity    string
	CertificateRequestID string
	Status               ACMEDNS01ChallengeIntentStatus
	TTL                  int
	PresentRequestedAt   string
	DesiredGeneration    int64
	DeliveryID           string
	AgentAcknowledgedAt  string
	ObservationPendingAt string
	ObservedAt           string
	CleanupRequestedAt   string
	CleanupGeneration    int64
	CleanupDeliveredAt   string
	CleanedAt            string
	FailureCode          string
	FailureReason        string
	ExpiresAt            string
	IdempotencyKey       string
	CorrelationID        string
	CreatedAt            string
	UpdatedAt            string
	Replayed             bool
}

func (s *SeedStore) CreateACMEDNS01ChallengeIntent(ctx context.Context, input ACMEDNS01ChallengeIntentCreate, event audit.Event) (ACMEDNS01ChallengeIntent, error) {
	if err := ctx.Err(); err != nil {
		return ACMEDNS01ChallengeIntent{}, err
	}
	if err := validateACMEDNS01ChallengeIntentAuditEvent(event, "acme_dns01.intent.created"); err != nil {
		return ACMEDNS01ChallengeIntent{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	zone, ok := s.zoneLocked(input.ZoneID)
	if !ok {
		return ACMEDNS01ChallengeIntent{}, ErrNotFound
	}
	now := time.Now().UTC()
	normalized, err := normalizeACMEDNS01ChallengeIntentCreate(input, zone.Name, now)
	if err != nil {
		return ACMEDNS01ChallengeIntent{}, ErrConflict
	}
	for _, retained := range s.acmeDNS01ChallengeIntents {
		if retained.ZoneID != normalized.ZoneID || retained.IdempotencyKey != normalized.IdempotencyKey {
			continue
		}
		if !acmeDNS01ChallengeIntentHasRetainedPublicationIdentityProof(retained, zone.Name) {
			return ACMEDNS01ChallengeIntent{}, ErrACMEDNS01IntentReplayNotPending
		}
		if !acmeDNS01ChallengeIntentPresentReplayPending(retained, now) {
			return ACMEDNS01ChallengeIntent{}, ErrACMEDNS01IntentReplayNotPending
		}
		if !acmeDNS01ChallengeIntentCreateMatches(retained, normalized) {
			return ACMEDNS01ChallengeIntent{}, ErrConflict
		}
		retained.Replayed = true
		return retained, nil
	}
	for _, retained := range s.acmeDNS01ChallengeIntents {
		if acmeDNS01ChallengeIntentHasActiveValueConflict(retained, normalized, zone.Name) {
			return ACMEDNS01ChallengeIntent{}, ErrConflict
		}
	}
	formattedNow := now.Format(time.RFC3339Nano)
	intent := ACMEDNS01ChallengeIntent{
		ID:                   nextID("adci", len(s.acmeDNS01ChallengeIntents)+1),
		ZoneID:               normalized.ZoneID,
		ChallengeFQDN:        normalized.ChallengeFQDN,
		ValueFingerprint:     normalized.ValueFingerprint,
		protectedValue:       normalized.ProtectedValue,
		protectedValueKeyID:  normalized.ProtectedValueKeyID,
		Owner:                normalized.Owner,
		RequesterIdentity:    normalized.RequesterIdentity,
		CertificateRequestID: normalized.CertificateRequestID,
		Status:               ACMEDNS01ChallengeIntentRequested,
		TTL:                  normalized.TTL,
		PresentRequestedAt:   formattedNow,
		ExpiresAt:            normalized.ExpiresAt.UTC().Format(time.RFC3339Nano),
		IdempotencyKey:       normalized.IdempotencyKey,
		CorrelationID:        normalized.CorrelationID,
		CreatedAt:            formattedNow,
		UpdatedAt:            formattedNow,
	}
	s.acmeDNS01ChallengeIntents = append(s.acmeDNS01ChallengeIntents, intent)
	event.ObjectType = "acme_dns01_challenge_intent"
	event.ObjectID = intent.ID
	event.AfterValue = acmeDNS01ChallengeIntentAuditValue(intent)
	s.appendAuditLocked(event)
	return intent, nil
}

func (s *SeedStore) GetACMEDNS01ChallengeIntent(ctx context.Context, id string) (ACMEDNS01ChallengeIntent, error) {
	if err := ctx.Err(); err != nil {
		return ACMEDNS01ChallengeIntent{}, err
	}
	id, err := normalizeACMEDNS01ChallengeIntentIDScope(id)
	if err != nil {
		return ACMEDNS01ChallengeIntent{}, ErrNotFound
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, intent := range s.acmeDNS01ChallengeIntents {
		if intent.ID == id {
			return intent, nil
		}
	}
	return ACMEDNS01ChallengeIntent{}, ErrNotFound
}

func (s *SeedStore) ListRequestedACMEDNS01ChallengeIntentProtectedValues(ctx context.Context, zoneID string, now time.Time) ([]ACMEDNS01ChallengeIntentProtectedValue, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if zoneID == "" || zoneID != strings.TrimSpace(zoneID) {
		return nil, ErrConflict
	}
	var err error
	now, err = normalizeACMEDNS01ChallengeIntentListNow(now)
	if err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	zone, ok := s.zoneLocked(zoneID)
	if !ok {
		return nil, ErrNotFound
	}
	values := make([]ACMEDNS01ChallengeIntentProtectedValue, 0)
	for _, intent := range s.acmeDNS01ChallengeIntents {
		if intent.ZoneID != zoneID || !acmeDNS01ChallengeIntentHasRequestedPublicationProof(intent, zone.Name) ||
			acmeDNS01ChallengeIntentExpired(intent, now) {
			continue
		}
		values = append(values, acmeDNS01ChallengeIntentProtectedValue(intent))
	}
	sortACMEDNS01ChallengeIntentProtectedValues(values)
	return values, nil
}

func (s *SeedStore) ListCleanupRequestedACMEDNS01ChallengeIntentProtectedValues(ctx context.Context, zoneID string, now time.Time) ([]ACMEDNS01ChallengeIntentProtectedValue, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if zoneID == "" || zoneID != strings.TrimSpace(zoneID) {
		return nil, ErrConflict
	}
	if _, err := normalizeACMEDNS01ChallengeIntentListNow(now); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	zone, ok := s.zoneLocked(zoneID)
	if !ok {
		return nil, ErrNotFound
	}
	values := make([]ACMEDNS01ChallengeIntentProtectedValue, 0)
	for _, intent := range s.acmeDNS01ChallengeIntents {
		if intent.ZoneID != zoneID || intent.Status != ACMEDNS01ChallengeIntentCleanupRequested ||
			!acmeDNS01ChallengeIntentHasCleanupPublicationProof(intent, zone.Name) {
			continue
		}
		values = append(values, acmeDNS01ChallengeIntentProtectedValue(intent))
	}
	sortACMEDNS01ChallengeIntentProtectedValues(values)
	return values, nil
}

func normalizeACMEDNS01ChallengeIntentListNow(now time.Time) (time.Time, error) {
	current := time.Now().UTC()
	if now.IsZero() || now.After(current) {
		return time.Time{}, ErrConflict
	}
	return now.UTC(), nil
}

func (s *SeedStore) CompileACMEDNS01ChallengeIntentDesiredState(ctx context.Context, zoneID string, input ACMEDNS01ChallengeIntentDesiredStateCompile, event audit.Event) (models.ZoneDesiredState, []ACMEDNS01ChallengeIntent, error) {
	if err := ctx.Err(); err != nil {
		return models.ZoneDesiredState{}, nil, err
	}
	if err := validateACMEDNS01ChallengeIntentAuditEvent(event, "acme_dns01.intent.desired"); err != nil {
		return models.ZoneDesiredState{}, nil, err
	}
	desiredInput, values, err := normalizeACMEDNS01ChallengeIntentDesiredStateCompile(input)
	if err != nil {
		return models.ZoneDesiredState{}, nil, ErrConflict
	}
	if zoneID == "" || zoneID != strings.TrimSpace(zoneID) {
		return models.ZoneDesiredState{}, nil, ErrNotFound
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	zone, ok := s.zoneLocked(zoneID)
	if !ok {
		return models.ZoneDesiredState{}, nil, ErrNotFound
	}
	current, err := s.zoneDesiredStateLocked(zoneID)
	if err != nil {
		return models.ZoneDesiredState{}, nil, err
	}
	if !current.Managed || current.ZoneGeneration <= 0 || current.ZoneName != dns.CanonicalZoneName(zone.Name) {
		return models.ZoneDesiredState{}, nil, ErrConflict
	}
	next, updated, err := compileACMEDNS01ChallengeIntentDesiredState(current, values, s.acmeDNS01ChallengeIntents, time.Now().UTC(), desiredInput)
	if err != nil {
		return models.ZoneDesiredState{}, nil, err
	}
	s.zoneDesiredStates[zoneID] = next
	for _, intent := range updated {
		for index := range s.acmeDNS01ChallengeIntents {
			if s.acmeDNS01ChallengeIntents[index].ID == intent.ID {
				before := s.acmeDNS01ChallengeIntents[index]
				s.acmeDNS01ChallengeIntents[index] = intent
				intentEvent := event
				intentEvent.ObjectType = "acme_dns01_challenge_intent"
				intentEvent.ObjectID = intent.ID
				intentEvent.BeforeValue = acmeDNS01ChallengeIntentAuditValue(before)
				intentEvent.AfterValue = acmeDNS01ChallengeIntentAuditValue(intent)
				s.appendAuditLocked(intentEvent)
				break
			}
		}
	}
	return next, updated, nil
}

func (s *SeedStore) CompileACMEDNS01ChallengeIntentCleanupDesiredState(ctx context.Context, zoneID string, input ACMEDNS01ChallengeIntentDesiredStateCompile, event audit.Event) (models.ZoneDesiredState, []ACMEDNS01ChallengeIntent, error) {
	if err := ctx.Err(); err != nil {
		return models.ZoneDesiredState{}, nil, err
	}
	if err := validateACMEDNS01ChallengeIntentAuditEvent(event, "acme_dns01.intent.cleanup_desired"); err != nil {
		return models.ZoneDesiredState{}, nil, err
	}
	desiredInput, values, err := normalizeACMEDNS01ChallengeIntentDesiredStateCompile(input)
	if err != nil {
		return models.ZoneDesiredState{}, nil, ErrConflict
	}
	if zoneID == "" || zoneID != strings.TrimSpace(zoneID) {
		return models.ZoneDesiredState{}, nil, ErrNotFound
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	zone, ok := s.zoneLocked(zoneID)
	if !ok {
		return models.ZoneDesiredState{}, nil, ErrNotFound
	}
	current, err := s.zoneDesiredStateLocked(zoneID)
	if err != nil {
		return models.ZoneDesiredState{}, nil, err
	}
	if !current.Managed || current.ZoneGeneration <= 0 || current.ZoneName != dns.CanonicalZoneName(zone.Name) {
		return models.ZoneDesiredState{}, nil, ErrConflict
	}
	next, updated, err := compileACMEDNS01ChallengeIntentCleanupDesiredState(current, values, s.acmeDNS01ChallengeIntents, time.Now().UTC(), desiredInput)
	if err != nil {
		return models.ZoneDesiredState{}, nil, err
	}
	s.zoneDesiredStates[zoneID] = next
	for _, intent := range updated {
		for index := range s.acmeDNS01ChallengeIntents {
			if s.acmeDNS01ChallengeIntents[index].ID == intent.ID {
				before := s.acmeDNS01ChallengeIntents[index]
				s.acmeDNS01ChallengeIntents[index] = intent
				intentEvent := event
				intentEvent.ObjectType = "acme_dns01_challenge_intent"
				intentEvent.ObjectID = intent.ID
				intentEvent.BeforeValue = acmeDNS01ChallengeIntentAuditValue(before)
				intentEvent.AfterValue = acmeDNS01ChallengeIntentAuditValue(intent)
				s.appendAuditLocked(intentEvent)
				break
			}
		}
	}
	return next, updated, nil
}

func (s *SeedStore) MarkACMEDNS01ChallengeIntentDesired(ctx context.Context, id string, input ACMEDNS01ChallengeIntentDesiredInput, event audit.Event) (ACMEDNS01ChallengeIntent, error) {
	if err := ctx.Err(); err != nil {
		return ACMEDNS01ChallengeIntent{}, err
	}
	if err := validateACMEDNS01ChallengeIntentAuditEvent(event, "acme_dns01.intent.desired"); err != nil {
		return ACMEDNS01ChallengeIntent{}, err
	}
	input, err := normalizeACMEDNS01ChallengeIntentDesiredInput(input)
	if err != nil {
		return ACMEDNS01ChallengeIntent{}, ErrConflict
	}
	id, err = normalizeACMEDNS01ChallengeIntentIDScope(id)
	if err != nil {
		return ACMEDNS01ChallengeIntent{}, ErrNotFound
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for index, intent := range s.acmeDNS01ChallengeIntents {
		if intent.ID != id {
			continue
		}
		if !s.acmeDNS01ChallengeIntentHasRetainedPublicationIdentityProofLocked(intent) {
			return ACMEDNS01ChallengeIntent{}, ErrConflict
		}
		now := time.Now().UTC()
		if intent.Status == ACMEDNS01ChallengeIntentDesired {
			if acmeDNS01ChallengeIntentHasDesiredReplayProof(intent, input) && !acmeDNS01ChallengeIntentExpired(intent, now) {
				intent.Replayed = true
				return intent, nil
			}
			return ACMEDNS01ChallengeIntent{}, ErrConflict
		}
		if !acmeDNS01ChallengeIntentHasCleanRequestedProof(intent) || acmeDNS01ChallengeIntentExpired(intent, now) {
			return ACMEDNS01ChallengeIntent{}, ErrConflict
		}
		now = time.Now().UTC()
		if !acmeDNS01ChallengeIntentCanAdvanceAt(intent, now) {
			return ACMEDNS01ChallengeIntent{}, ErrConflict
		}
		before := intent
		intent.Status = ACMEDNS01ChallengeIntentDesired
		intent.DesiredGeneration = input.DesiredGeneration
		intent.DeliveryID = input.DeliveryID
		intent.UpdatedAt = now.Format(time.RFC3339Nano)
		s.acmeDNS01ChallengeIntents[index] = intent
		event.ObjectType = "acme_dns01_challenge_intent"
		event.ObjectID = intent.ID
		event.BeforeValue = acmeDNS01ChallengeIntentAuditValue(before)
		event.AfterValue = acmeDNS01ChallengeIntentAuditValue(intent)
		s.appendAuditLocked(event)
		return intent, nil
	}
	return ACMEDNS01ChallengeIntent{}, ErrNotFound
}

func (s *SeedStore) MarkACMEDNS01ChallengeIntentQueued(ctx context.Context, id string, event audit.Event) (ACMEDNS01ChallengeIntent, error) {
	if err := ctx.Err(); err != nil {
		return ACMEDNS01ChallengeIntent{}, err
	}
	if err := validateACMEDNS01ChallengeIntentAuditEvent(event, "acme_dns01.intent.queued"); err != nil {
		return ACMEDNS01ChallengeIntent{}, err
	}
	id, err := normalizeACMEDNS01ChallengeIntentIDScope(id)
	if err != nil {
		return ACMEDNS01ChallengeIntent{}, ErrNotFound
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for index, intent := range s.acmeDNS01ChallengeIntents {
		if intent.ID != id {
			continue
		}
		if !s.acmeDNS01ChallengeIntentHasRetainedPublicationIdentityProofLocked(intent) {
			return ACMEDNS01ChallengeIntent{}, ErrConflict
		}
		now := time.Now().UTC()
		if intent.Status == ACMEDNS01ChallengeIntentQueued {
			if acmeDNS01ChallengeIntentHasCleanQueuedProof(intent) && !acmeDNS01ChallengeIntentExpired(intent, now) {
				intent.Replayed = true
				return intent, nil
			}
			return ACMEDNS01ChallengeIntent{}, ErrConflict
		}
		if !acmeDNS01ChallengeIntentHasCleanDesiredProof(intent) || acmeDNS01ChallengeIntentExpired(intent, now) {
			return ACMEDNS01ChallengeIntent{}, ErrConflict
		}
		now = time.Now().UTC()
		if !acmeDNS01ChallengeIntentCanAdvanceAt(intent, now) {
			return ACMEDNS01ChallengeIntent{}, ErrConflict
		}
		before := intent
		intent.Status = ACMEDNS01ChallengeIntentQueued
		intent.UpdatedAt = now.Format(time.RFC3339Nano)
		s.acmeDNS01ChallengeIntents[index] = intent
		event.ObjectType = "acme_dns01_challenge_intent"
		event.ObjectID = intent.ID
		event.BeforeValue = acmeDNS01ChallengeIntentAuditValue(before)
		event.AfterValue = acmeDNS01ChallengeIntentAuditValue(intent)
		s.appendAuditLocked(event)
		return intent, nil
	}
	return ACMEDNS01ChallengeIntent{}, ErrNotFound
}

func (s *SeedStore) markACMEDNS01ChallengeIntentsQueuedForDeliveryLocked(deliveryID string, generation int64, now time.Time, event audit.Event) (int, error) {
	queuedEvent := acmeDNS01ChallengeIntentQueuedEventFromDeliveryClaim(event)
	if err := validateACMEDNS01ChallengeIntentAuditEvent(queuedEvent, "acme_dns01.intent.queued"); err != nil {
		return 0, err
	}
	if generation <= 0 || !validACMEDNS01ChallengeIntentDeliveryID(deliveryID) {
		return 0, ErrConflict
	}
	queued := 0
	for index := range s.acmeDNS01ChallengeIntents {
		intent := s.acmeDNS01ChallengeIntents[index]
		if intent.Status != ACMEDNS01ChallengeIntentDesired || intent.DeliveryID != deliveryID || intent.DesiredGeneration != generation {
			continue
		}
		if !s.acmeDNS01ChallengeIntentHasRetainedPublicationIdentityProofLocked(intent) {
			continue
		}
		if !acmeDNS01ChallengeIntentHasCleanDesiredProof(intent) || acmeDNS01ChallengeIntentExpired(intent, now) {
			return 0, ErrConflict
		}
		if !acmeDNS01ChallengeIntentCanAdvanceAt(intent, now) {
			continue
		}
		before := intent
		intent.Status = ACMEDNS01ChallengeIntentQueued
		intent.UpdatedAt = now.UTC().Format(time.RFC3339Nano)
		s.acmeDNS01ChallengeIntents[index] = intent
		intentEvent := queuedEvent
		intentEvent.ObjectType = "acme_dns01_challenge_intent"
		intentEvent.ObjectID = intent.ID
		intentEvent.BeforeValue = acmeDNS01ChallengeIntentAuditValue(before)
		intentEvent.AfterValue = acmeDNS01ChallengeIntentAuditValue(intent)
		s.appendAuditLocked(intentEvent)
		queued++
	}
	return queued, nil
}

func (s *SeedStore) markACMEDNS01ChallengeIntentsAgentAcknowledgedForDeliveryLocked(deliveryID string, generation int64, now time.Time, event audit.Event) (int, error) {
	ackEvent := acmeDNS01ChallengeIntentAgentAcknowledgedEventFromNodeApply(event)
	if err := validateACMEDNS01ChallengeIntentAuditEvent(ackEvent, "acme_dns01.intent.agent_acknowledged"); err != nil {
		return 0, err
	}
	if generation <= 0 || !validACMEDNS01ChallengeIntentDeliveryID(deliveryID) {
		return 0, ErrConflict
	}
	acknowledged := 0
	for index := range s.acmeDNS01ChallengeIntents {
		intent := s.acmeDNS01ChallengeIntents[index]
		if intent.Status != ACMEDNS01ChallengeIntentQueued || intent.DeliveryID != deliveryID || intent.DesiredGeneration != generation {
			continue
		}
		if !s.acmeDNS01ChallengeIntentHasRetainedPublicationIdentityProofLocked(intent) {
			continue
		}
		if !acmeDNS01ChallengeIntentHasCleanQueuedProof(intent) || acmeDNS01ChallengeIntentExpired(intent, now) {
			continue
		}
		if !acmeDNS01ChallengeIntentCanAdvanceAt(intent, now) {
			continue
		}
		before := intent
		intent.Status = ACMEDNS01ChallengeIntentAgentAcknowledged
		intent.AgentAcknowledgedAt = now.UTC().Format(time.RFC3339Nano)
		intent.UpdatedAt = now.UTC().Format(time.RFC3339Nano)
		s.acmeDNS01ChallengeIntents[index] = intent
		intentEvent := ackEvent
		intentEvent.ObjectType = "acme_dns01_challenge_intent"
		intentEvent.ObjectID = intent.ID
		intentEvent.BeforeValue = acmeDNS01ChallengeIntentAuditValue(before)
		intentEvent.AfterValue = acmeDNS01ChallengeIntentAuditValue(intent)
		s.appendAuditLocked(intentEvent)
		acknowledged++
	}
	return acknowledged, nil
}

func (s *SeedStore) markACMEDNS01ChallengeIntentsObservationPendingForDeliveryLocked(deliveryID string, generation int64, now time.Time, event audit.Event) (int, error) {
	pendingEvent := acmeDNS01ChallengeIntentObservationPendingEventFromNodeApply(event)
	if err := validateACMEDNS01ChallengeIntentAuditEvent(pendingEvent, "acme_dns01.intent.observation_pending"); err != nil {
		return 0, err
	}
	if generation <= 0 || !validACMEDNS01ChallengeIntentDeliveryID(deliveryID) {
		return 0, ErrConflict
	}
	pending := 0
	for index := range s.acmeDNS01ChallengeIntents {
		intent := s.acmeDNS01ChallengeIntents[index]
		if intent.Status != ACMEDNS01ChallengeIntentAgentAcknowledged || intent.DeliveryID != deliveryID || intent.DesiredGeneration != generation {
			continue
		}
		if !s.acmeDNS01ChallengeIntentHasRetainedPublicationIdentityProofLocked(intent) {
			continue
		}
		if !acmeDNS01ChallengeIntentHasCleanAgentAcknowledgedProof(intent) || acmeDNS01ChallengeIntentExpired(intent, now) {
			continue
		}
		if !acmeDNS01ChallengeIntentCanAdvanceAt(intent, now) {
			continue
		}
		before := intent
		intent.Status = ACMEDNS01ChallengeIntentObservationPending
		intent.ObservationPendingAt = now.UTC().Format(time.RFC3339Nano)
		intent.UpdatedAt = now.UTC().Format(time.RFC3339Nano)
		s.acmeDNS01ChallengeIntents[index] = intent
		intentEvent := pendingEvent
		intentEvent.ObjectType = "acme_dns01_challenge_intent"
		intentEvent.ObjectID = intent.ID
		intentEvent.BeforeValue = acmeDNS01ChallengeIntentAuditValue(before)
		intentEvent.AfterValue = acmeDNS01ChallengeIntentAuditValue(intent)
		s.appendAuditLocked(intentEvent)
		pending++
	}
	return pending, nil
}

func (s *SeedStore) markACMEDNS01ChallengeIntentsCleanupDeliveredForDeliveryLocked(deliveryID string, generation int64, now time.Time, event audit.Event) (int, error) {
	deliveredEvent := acmeDNS01ChallengeIntentCleanupDeliveredEventFromNodeApply(event)
	if err := validateACMEDNS01ChallengeIntentAuditEvent(deliveredEvent, "acme_dns01.intent.cleanup_delivered"); err != nil {
		return 0, err
	}
	if generation <= 0 || !validACMEDNS01ChallengeIntentDeliveryID(deliveryID) {
		return 0, ErrConflict
	}
	delivered := 0
	for index := range s.acmeDNS01ChallengeIntents {
		intent := s.acmeDNS01ChallengeIntents[index]
		if intent.Status != ACMEDNS01ChallengeIntentCleanupDesired || intent.DeliveryID != deliveryID || intent.CleanupGeneration != generation {
			continue
		}
		if !s.acmeDNS01ChallengeIntentHasRetainedPublicationIdentityProofLocked(intent) {
			continue
		}
		if !acmeDNS01ChallengeIntentHasCleanCleanupDesiredProof(intent) {
			continue
		}
		if !acmeDNS01ChallengeIntentCanAdvanceAt(intent, now) {
			continue
		}
		before := intent
		intent.Status = ACMEDNS01ChallengeIntentCleanupDelivered
		intent.CleanupDeliveredAt = now.UTC().Format(time.RFC3339Nano)
		intent.UpdatedAt = now.UTC().Format(time.RFC3339Nano)
		s.acmeDNS01ChallengeIntents[index] = intent
		intentEvent := deliveredEvent
		intentEvent.ObjectType = "acme_dns01_challenge_intent"
		intentEvent.ObjectID = intent.ID
		intentEvent.BeforeValue = acmeDNS01ChallengeIntentAuditValue(before)
		intentEvent.AfterValue = acmeDNS01ChallengeIntentAuditValue(intent)
		s.appendAuditLocked(intentEvent)
		delivered++
	}
	return delivered, nil
}

func (s *SeedStore) acmeDNS01ChallengeIntentHasRetainedPublicationIdentityProofLocked(intent ACMEDNS01ChallengeIntent) bool {
	zone, ok := s.zoneLocked(intent.ZoneID)
	return ok && acmeDNS01ChallengeIntentHasRetainedPublicationIdentityProof(intent, zone.Name)
}

func acmeDNS01ChallengeIntentProofTimestampCoveredByUpdatedAt(intent ACMEDNS01ChallengeIntent, value string) bool {
	return validACMEDNS01ProofTimestamp(intent.UpdatedAt) &&
		validACMEDNS01ProofTimestamp(value) &&
		acmeDNS01ChallengeIntentProofTimestampNotBefore(value, intent.UpdatedAt)
}

func acmeDNS01ChallengeIntentHasLifecycleTimestampProof(intent ACMEDNS01ChallengeIntent) bool {
	return validACMEDNS01ProofTimestamp(intent.CreatedAt) &&
		validACMEDNS01ProofTimestamp(intent.PresentRequestedAt) &&
		validACMEDNS01ProofTimestamp(intent.UpdatedAt) &&
		acmeDNS01ChallengeIntentProofTimestampNotBefore(intent.CreatedAt, intent.PresentRequestedAt) &&
		acmeDNS01ChallengeIntentProofTimestampNotBefore(intent.PresentRequestedAt, intent.UpdatedAt)
}

func acmeDNS01ChallengeIntentHasAgentAcknowledgementProof(intent ACMEDNS01ChallengeIntent) bool {
	return intent.DesiredGeneration > 0 &&
		acmeDNS01ChallengeIntentHasLifecycleTimestampProof(intent) &&
		validACMEDNS01ChallengeIntentDeliveryID(intent.DeliveryID) &&
		validACMEDNS01ProofTimestamp(intent.AgentAcknowledgedAt) &&
		acmeDNS01ChallengeIntentProofTimestampAfter(intent.PresentRequestedAt, intent.AgentAcknowledgedAt)
}

func acmeDNS01ChallengeIntentHasAgentPublicationProof(intent ACMEDNS01ChallengeIntent) bool {
	return acmeDNS01ChallengeIntentHasAgentAcknowledgementProof(intent) &&
		validACMEDNS01ProofTimestamp(intent.ObservationPendingAt) &&
		acmeDNS01ChallengeIntentProofTimestampAfter(intent.AgentAcknowledgedAt, intent.ObservationPendingAt)
}

func acmeDNS01ChallengeIntentHasPresentObservationProof(intent ACMEDNS01ChallengeIntent) bool {
	return acmeDNS01ChallengeIntentHasAgentPublicationProof(intent) &&
		validACMEDNS01ProofTimestamp(intent.ObservedAt) &&
		acmeDNS01ChallengeIntentProofTimestampAfter(intent.ObservationPendingAt, intent.ObservedAt) &&
		acmeDNS01ChallengeIntentProofTimestampCoveredByUpdatedAt(intent, intent.ObservedAt)
}

func acmeDNS01ChallengeIntentHasCleanObservedProof(intent ACMEDNS01ChallengeIntent) bool {
	return intent.Status == ACMEDNS01ChallengeIntentObserved &&
		acmeDNS01ChallengeIntentHasPresentObservationProof(intent) &&
		intent.CleanupRequestedAt == "" &&
		intent.CleanupGeneration == 0 &&
		intent.CleanupDeliveredAt == "" &&
		intent.CleanedAt == "" &&
		intent.FailureCode == "" &&
		intent.FailureReason == ""
}

func acmeDNS01ChallengeIntentHasCleanAgentAcknowledgedProof(intent ACMEDNS01ChallengeIntent) bool {
	return intent.Status == ACMEDNS01ChallengeIntentAgentAcknowledged &&
		acmeDNS01ChallengeIntentHasExpiryDeadlineProof(intent) &&
		acmeDNS01ChallengeIntentHasAgentAcknowledgementProof(intent) &&
		intent.ObservationPendingAt == "" &&
		intent.ObservedAt == "" &&
		intent.CleanupRequestedAt == "" &&
		intent.CleanupGeneration == 0 &&
		intent.CleanupDeliveredAt == "" &&
		intent.CleanedAt == "" &&
		intent.FailureCode == "" &&
		intent.FailureReason == ""
}

func acmeDNS01ChallengeIntentHasCleanObservationPendingProof(intent ACMEDNS01ChallengeIntent) bool {
	return intent.Status == ACMEDNS01ChallengeIntentObservationPending &&
		acmeDNS01ChallengeIntentHasExpiryDeadlineProof(intent) &&
		acmeDNS01ChallengeIntentHasAgentPublicationProof(intent) &&
		intent.ObservedAt == "" &&
		intent.CleanupRequestedAt == "" &&
		intent.CleanupGeneration == 0 &&
		intent.CleanupDeliveredAt == "" &&
		intent.CleanedAt == "" &&
		intent.FailureCode == "" &&
		intent.FailureReason == ""
}

func acmeDNS01ChallengeIntentHasCleanupDeliveryProof(intent ACMEDNS01ChallengeIntent) bool {
	return acmeDNS01ChallengeIntentHasPresentObservationProof(intent) &&
		validACMEDNS01ProofTimestamp(intent.CleanupRequestedAt) &&
		acmeDNS01ChallengeIntentProofTimestampAfter(intent.ObservedAt, intent.CleanupRequestedAt) &&
		acmeDNS01ChallengeIntentProofTimestampCoveredByUpdatedAt(intent, intent.CleanupRequestedAt) &&
		acmeDNS01ChallengeIntentHasCleanupGenerationProof(intent) &&
		validACMEDNS01ProofTimestamp(intent.CleanupDeliveredAt) &&
		acmeDNS01ChallengeIntentHasCleanupDeliveredAfterRequestProof(intent)
}

func acmeDNS01ChallengeIntentHasCleanupDeliveredAfterRequestProof(intent ACMEDNS01ChallengeIntent) bool {
	if !validACMEDNS01ProofTimestamp(intent.CleanupRequestedAt) || !validACMEDNS01ProofTimestamp(intent.CleanupDeliveredAt) {
		return false
	}
	cleanupRequestedAt, err := time.Parse(time.RFC3339Nano, intent.CleanupRequestedAt)
	if err != nil {
		return false
	}
	cleanupDeliveredAt, err := time.Parse(time.RFC3339Nano, intent.CleanupDeliveredAt)
	if err != nil {
		return false
	}
	return cleanupDeliveredAt.After(cleanupRequestedAt)
}

func acmeDNS01ChallengeIntentHasCleanupGenerationProof(intent ACMEDNS01ChallengeIntent) bool {
	return intent.DesiredGeneration > 0 &&
		intent.CleanupGeneration > intent.DesiredGeneration &&
		acmeDNS01ChallengeIntentHasCleanupGenerationUpdatedAtProof(intent)
}

func acmeDNS01ChallengeIntentHasCleanupGenerationUpdatedAtProof(intent ACMEDNS01ChallengeIntent) bool {
	if !validACMEDNS01ProofTimestamp(intent.CleanupRequestedAt) || !validACMEDNS01ProofTimestamp(intent.UpdatedAt) {
		return false
	}
	cleanupRequestedAt, err := time.Parse(time.RFC3339Nano, intent.CleanupRequestedAt)
	if err != nil {
		return false
	}
	updatedAt, err := time.Parse(time.RFC3339Nano, intent.UpdatedAt)
	if err != nil {
		return false
	}
	return updatedAt.After(cleanupRequestedAt)
}

func acmeDNS01ChallengeIntentHasCleanCleanupDeliveredProof(intent ACMEDNS01ChallengeIntent) bool {
	return intent.Status == ACMEDNS01ChallengeIntentCleanupDelivered &&
		acmeDNS01ChallengeIntentHasCleanupDeliveryProof(intent) &&
		intent.CleanedAt == "" &&
		intent.FailureCode == "" &&
		intent.FailureReason == ""
}

func acmeDNS01ChallengeIntentHasCleanedReplayProof(intent ACMEDNS01ChallengeIntent) bool {
	return intent.Status == ACMEDNS01ChallengeIntentCleaned &&
		acmeDNS01ChallengeIntentHasCleanupDeliveryProof(intent) &&
		validACMEDNS01ProofTimestamp(intent.CleanedAt) &&
		acmeDNS01ChallengeIntentHasCleanedAfterDeliveryProof(intent) &&
		acmeDNS01ChallengeIntentProofTimestampCoveredByUpdatedAt(intent, intent.CleanedAt) &&
		intent.FailureCode == "" &&
		intent.FailureReason == ""
}

func acmeDNS01ChallengeIntentHasCleanedAfterDeliveryProof(intent ACMEDNS01ChallengeIntent) bool {
	if !validACMEDNS01ProofTimestamp(intent.CleanupDeliveredAt) || !validACMEDNS01ProofTimestamp(intent.CleanedAt) {
		return false
	}
	cleanupDeliveredAt, err := time.Parse(time.RFC3339Nano, intent.CleanupDeliveredAt)
	if err != nil {
		return false
	}
	cleanedAt, err := time.Parse(time.RFC3339Nano, intent.CleanedAt)
	if err != nil {
		return false
	}
	return cleanedAt.After(cleanupDeliveredAt)
}

func acmeDNS01ChallengeIntentHasCleanupRequestReplayProof(intent ACMEDNS01ChallengeIntent) bool {
	if !acmeDNS01ChallengeIntentHasPresentObservationProof(intent) ||
		!validACMEDNS01ProofTimestamp(intent.CleanupRequestedAt) ||
		!acmeDNS01ChallengeIntentProofTimestampAfter(intent.ObservedAt, intent.CleanupRequestedAt) ||
		!acmeDNS01ChallengeIntentProofTimestampCoveredByUpdatedAt(intent, intent.CleanupRequestedAt) ||
		intent.CleanupDeliveredAt != "" ||
		intent.CleanedAt != "" ||
		intent.FailureCode != "" ||
		intent.FailureReason != "" {
		return false
	}
	switch intent.Status {
	case ACMEDNS01ChallengeIntentCleanupRequested:
		return intent.CleanupGeneration == 0
	case ACMEDNS01ChallengeIntentCleanupDesired:
		return acmeDNS01ChallengeIntentHasCleanupGenerationProof(intent) &&
			validACMEDNS01ChallengeIntentDeliveryID(intent.DeliveryID)
	default:
		return false
	}
}

func acmeDNS01ChallengeIntentHasCleanCleanupRequestedProof(intent ACMEDNS01ChallengeIntent) bool {
	return intent.Status == ACMEDNS01ChallengeIntentCleanupRequested &&
		acmeDNS01ChallengeIntentHasPresentObservationProof(intent) &&
		validACMEDNS01ProofTimestamp(intent.CleanupRequestedAt) &&
		acmeDNS01ChallengeIntentProofTimestampAfter(intent.ObservedAt, intent.CleanupRequestedAt) &&
		acmeDNS01ChallengeIntentProofTimestampCoveredByUpdatedAt(intent, intent.CleanupRequestedAt) &&
		intent.CleanupGeneration == 0 &&
		intent.CleanupDeliveredAt == "" &&
		intent.CleanedAt == "" &&
		intent.FailureCode == "" &&
		intent.FailureReason == ""
}

func acmeDNS01ChallengeIntentHasCleanCleanupDesiredProof(intent ACMEDNS01ChallengeIntent) bool {
	return intent.Status == ACMEDNS01ChallengeIntentCleanupDesired &&
		acmeDNS01ChallengeIntentHasPresentObservationProof(intent) &&
		validACMEDNS01ProofTimestamp(intent.CleanupRequestedAt) &&
		acmeDNS01ChallengeIntentProofTimestampAfter(intent.ObservedAt, intent.CleanupRequestedAt) &&
		acmeDNS01ChallengeIntentProofTimestampCoveredByUpdatedAt(intent, intent.CleanupRequestedAt) &&
		acmeDNS01ChallengeIntentHasCleanupGenerationProof(intent) &&
		validACMEDNS01ChallengeIntentDeliveryID(intent.DeliveryID) &&
		intent.CleanupDeliveredAt == "" &&
		intent.CleanedAt == "" &&
		intent.FailureCode == "" &&
		intent.FailureReason == ""
}

func (s *SeedStore) MarkACMEDNS01ChallengeIntentsObserved(ctx context.Context, zoneID string, challengeFQDN string, valueFingerprint string, event audit.Event) ([]ACMEDNS01ChallengeIntent, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := validateACMEDNS01ChallengeIntentAuditEvent(event, "acme_dns01.intent.observed"); err != nil {
		return nil, err
	}
	zoneID, valueFingerprint, err := normalizeACMEDNS01ChallengeIntentTransitionScope(zoneID, valueFingerprint)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	zone, ok := s.zoneLocked(zoneID)
	if !ok {
		return nil, ErrNotFound
	}
	normalizedChallenge, err := normalizeACMEDNS01ChallengeFQDN(challengeFQDN, zone.Name)
	if err != nil {
		return nil, ErrConflict
	}
	observed := []ACMEDNS01ChallengeIntent{}
	for index := range s.acmeDNS01ChallengeIntents {
		intent := s.acmeDNS01ChallengeIntents[index]
		if intent.ZoneID != zoneID ||
			intent.ChallengeFQDN != normalizedChallenge ||
			intent.ValueFingerprint != valueFingerprint {
			continue
		}
		if intent.Status == ACMEDNS01ChallengeIntentObserved {
			if acmeDNS01ChallengeIntentHasRetainedPublicationIdentityProof(intent, zone.Name) &&
				acmeDNS01ChallengeIntentHasCleanObservedProof(intent) {
				intent.Replayed = true
				observed = append(observed, intent)
			}
			continue
		}
		if intent.Status != ACMEDNS01ChallengeIntentObservationPending {
			continue
		}
		if !acmeDNS01ChallengeIntentHasRetainedPublicationIdentityProof(intent, zone.Name) ||
			!acmeDNS01ChallengeIntentHasCleanObservationPendingProof(intent) ||
			acmeDNS01ChallengeIntentExpired(intent, now) ||
			!acmeDNS01ChallengeIntentCanAdvanceAt(intent, now) {
			continue
		}
		before := intent
		intent.Status = ACMEDNS01ChallengeIntentObserved
		intent.ObservedAt = now.Format(time.RFC3339Nano)
		intent.UpdatedAt = now.Format(time.RFC3339Nano)
		s.acmeDNS01ChallengeIntents[index] = intent
		intentEvent := event
		intentEvent.ObjectType = "acme_dns01_challenge_intent"
		intentEvent.ObjectID = intent.ID
		intentEvent.BeforeValue = acmeDNS01ChallengeIntentAuditValue(before)
		intentEvent.AfterValue = acmeDNS01ChallengeIntentAuditValue(intent)
		s.appendAuditLocked(intentEvent)
		observed = append(observed, intent)
	}
	sort.SliceStable(observed, func(i, j int) bool {
		if observed[i].ChallengeFQDN != observed[j].ChallengeFQDN {
			return observed[i].ChallengeFQDN < observed[j].ChallengeFQDN
		}
		if observed[i].ValueFingerprint != observed[j].ValueFingerprint {
			return observed[i].ValueFingerprint < observed[j].ValueFingerprint
		}
		return observed[i].ID < observed[j].ID
	})
	return observed, nil
}

func (s *SeedStore) MarkACMEDNS01ChallengeIntentsExpired(ctx context.Context, zoneID string, challengeFQDN string, valueFingerprint string, event audit.Event) ([]ACMEDNS01ChallengeIntent, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := validateACMEDNS01ChallengeIntentAuditEvent(event, "acme_dns01.intent.expired"); err != nil {
		return nil, err
	}
	zoneID, valueFingerprint, err := normalizeACMEDNS01ChallengeIntentTransitionScope(zoneID, valueFingerprint)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	zone, ok := s.zoneLocked(zoneID)
	if !ok {
		return nil, ErrNotFound
	}
	normalizedChallenge, err := normalizeACMEDNS01ChallengeFQDN(challengeFQDN, zone.Name)
	if err != nil {
		return nil, ErrConflict
	}
	expired := []ACMEDNS01ChallengeIntent{}
	for index := range s.acmeDNS01ChallengeIntents {
		intent := s.acmeDNS01ChallengeIntents[index]
		if intent.ZoneID != zoneID ||
			intent.ChallengeFQDN != normalizedChallenge ||
			intent.ValueFingerprint != valueFingerprint {
			continue
		}
		if !acmeDNS01ChallengeIntentHasRetainedPublicationIdentityProof(intent, zone.Name) {
			continue
		}
		if intent.Status == ACMEDNS01ChallengeIntentExpired {
			if acmeDNS01ChallengeIntentHasExpiredReplayProof(intent, now) {
				intent.Replayed = true
				expired = append(expired, intent)
			}
			continue
		}
		if !acmeDNS01ChallengeIntentCanExpire(intent, now) ||
			!acmeDNS01ChallengeIntentCanAdvanceAt(intent, now) {
			continue
		}
		before := intent
		intent.Status = ACMEDNS01ChallengeIntentExpired
		intent.FailureCode = "ACME_DNS01_INTENT_EXPIRED"
		intent.FailureReason = "ACME DNS-01 challenge intent expired before authoritative observation"
		intent.UpdatedAt = now.Format(time.RFC3339Nano)
		s.acmeDNS01ChallengeIntents[index] = intent
		intentEvent := event
		intentEvent.ObjectType = "acme_dns01_challenge_intent"
		intentEvent.ObjectID = intent.ID
		intentEvent.BeforeValue = acmeDNS01ChallengeIntentAuditValue(before)
		intentEvent.AfterValue = acmeDNS01ChallengeIntentAuditValue(intent)
		s.appendAuditLocked(intentEvent)
		expired = append(expired, intent)
	}
	sort.SliceStable(expired, func(i, j int) bool {
		if expired[i].ChallengeFQDN != expired[j].ChallengeFQDN {
			return expired[i].ChallengeFQDN < expired[j].ChallengeFQDN
		}
		if expired[i].ValueFingerprint != expired[j].ValueFingerprint {
			return expired[i].ValueFingerprint < expired[j].ValueFingerprint
		}
		return expired[i].ID < expired[j].ID
	})
	return expired, nil
}

func (s *SeedStore) MarkACMEDNS01ChallengeIntentsCleanupRequested(ctx context.Context, zoneID string, challengeFQDN string, valueFingerprint string, event audit.Event) ([]ACMEDNS01ChallengeIntent, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := validateACMEDNS01ChallengeIntentAuditEvent(event, "acme_dns01.intent.cleanup_requested"); err != nil {
		return nil, err
	}
	zoneID, valueFingerprint, err := normalizeACMEDNS01ChallengeIntentTransitionScope(zoneID, valueFingerprint)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	zone, ok := s.zoneLocked(zoneID)
	if !ok {
		return nil, ErrNotFound
	}
	normalizedChallenge, err := normalizeACMEDNS01ChallengeFQDN(challengeFQDN, zone.Name)
	if err != nil {
		return nil, ErrConflict
	}
	requested := []ACMEDNS01ChallengeIntent{}
	for index := range s.acmeDNS01ChallengeIntents {
		intent := s.acmeDNS01ChallengeIntents[index]
		if intent.ZoneID != zoneID ||
			intent.ChallengeFQDN != normalizedChallenge ||
			intent.ValueFingerprint != valueFingerprint {
			continue
		}
		if !acmeDNS01ChallengeIntentHasRetainedPublicationIdentityProof(intent, zone.Name) {
			continue
		}
		if acmeDNS01ChallengeIntentHasCleanupRequestReplayProof(intent) {
			intent.Replayed = true
			requested = append(requested, intent)
			continue
		}
		if intent.Status != ACMEDNS01ChallengeIntentObserved ||
			!acmeDNS01ChallengeIntentHasCleanObservedProof(intent) ||
			!acmeDNS01ChallengeIntentCanAdvanceAt(intent, now) {
			continue
		}
		before := intent
		intent.Status = ACMEDNS01ChallengeIntentCleanupRequested
		intent.CleanupRequestedAt = now.Format(time.RFC3339Nano)
		intent.UpdatedAt = now.Format(time.RFC3339Nano)
		s.acmeDNS01ChallengeIntents[index] = intent
		intentEvent := event
		intentEvent.ObjectType = "acme_dns01_challenge_intent"
		intentEvent.ObjectID = intent.ID
		intentEvent.BeforeValue = acmeDNS01ChallengeIntentAuditValue(before)
		intentEvent.AfterValue = acmeDNS01ChallengeIntentAuditValue(intent)
		s.appendAuditLocked(intentEvent)
		requested = append(requested, intent)
	}
	sort.SliceStable(requested, func(i, j int) bool {
		if requested[i].ChallengeFQDN != requested[j].ChallengeFQDN {
			return requested[i].ChallengeFQDN < requested[j].ChallengeFQDN
		}
		if requested[i].ValueFingerprint != requested[j].ValueFingerprint {
			return requested[i].ValueFingerprint < requested[j].ValueFingerprint
		}
		return requested[i].ID < requested[j].ID
	})
	return requested, nil
}

func (s *SeedStore) MarkStaleACMEDNS01ChallengeIntentsCleanupRequested(ctx context.Context, zoneID string, staleBefore time.Time, event audit.Event) ([]ACMEDNS01ChallengeIntent, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := validateACMEDNS01ChallengeIntentAuditEvent(event, "acme_dns01.intent.cleanup_requested"); err != nil {
		return nil, err
	}
	if zoneID == "" || zoneID != strings.TrimSpace(zoneID) {
		return nil, ErrNotFound
	}
	now := time.Now().UTC()
	if staleBefore.IsZero() || staleBefore.After(now) {
		return nil, ErrConflict
	}
	staleBefore = staleBefore.UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	zone, ok := s.zoneLocked(zoneID)
	if !ok {
		return nil, ErrNotFound
	}
	requested := []ACMEDNS01ChallengeIntent{}
	for index := range s.acmeDNS01ChallengeIntents {
		intent := s.acmeDNS01ChallengeIntents[index]
		if intent.ZoneID != zoneID ||
			(intent.Status != ACMEDNS01ChallengeIntentObserved &&
				intent.Status != ACMEDNS01ChallengeIntentCleanupRequested &&
				intent.Status != ACMEDNS01ChallengeIntentCleanupDesired) {
			continue
		}
		if !acmeDNS01ChallengeIntentHasRetainedPublicationIdentityProof(intent, zone.Name) {
			continue
		}
		if intent.Status == ACMEDNS01ChallengeIntentObserved &&
			(!acmeDNS01ChallengeIntentHasCleanObservedProof(intent) ||
				!acmeDNS01ChallengeIntentCanAdvanceAt(intent, now)) {
			continue
		}
		presentRequestedAt, err := time.Parse(time.RFC3339Nano, intent.PresentRequestedAt)
		if err != nil {
			return nil, ErrConflict
		}
		if presentRequestedAt.After(staleBefore) {
			continue
		}
		if intent.Status == ACMEDNS01ChallengeIntentCleanupRequested || intent.Status == ACMEDNS01ChallengeIntentCleanupDesired {
			if !acmeDNS01ChallengeIntentHasCleanupRequestReplayProof(intent) {
				continue
			}
			intent.Replayed = true
			requested = append(requested, intent)
			continue
		}
		before := intent
		intent.Status = ACMEDNS01ChallengeIntentCleanupRequested
		intent.CleanupRequestedAt = now.Format(time.RFC3339Nano)
		intent.UpdatedAt = now.Format(time.RFC3339Nano)
		s.acmeDNS01ChallengeIntents[index] = intent
		intentEvent := event
		intentEvent.ObjectType = "acme_dns01_challenge_intent"
		intentEvent.ObjectID = intent.ID
		intentEvent.BeforeValue = acmeDNS01ChallengeIntentAuditValue(before)
		intentEvent.AfterValue = acmeDNS01ChallengeIntentAuditValue(intent)
		s.appendAuditLocked(intentEvent)
		requested = append(requested, intent)
	}
	sort.SliceStable(requested, func(i, j int) bool {
		if requested[i].ChallengeFQDN != requested[j].ChallengeFQDN {
			return requested[i].ChallengeFQDN < requested[j].ChallengeFQDN
		}
		if requested[i].ValueFingerprint != requested[j].ValueFingerprint {
			return requested[i].ValueFingerprint < requested[j].ValueFingerprint
		}
		return requested[i].ID < requested[j].ID
	})
	return requested, nil
}

func (s *SeedStore) MarkACMEDNS01ChallengeIntentsCleaned(ctx context.Context, zoneID string, challengeFQDN string, valueFingerprint string, event audit.Event) ([]ACMEDNS01ChallengeIntent, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := validateACMEDNS01ChallengeIntentAuditEvent(event, "acme_dns01.intent.cleaned"); err != nil {
		return nil, err
	}
	zoneID, valueFingerprint, err := normalizeACMEDNS01ChallengeIntentTransitionScope(zoneID, valueFingerprint)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	zone, ok := s.zoneLocked(zoneID)
	if !ok {
		return nil, ErrNotFound
	}
	normalizedChallenge, err := normalizeACMEDNS01ChallengeFQDN(challengeFQDN, zone.Name)
	if err != nil {
		return nil, ErrConflict
	}
	cleaned := []ACMEDNS01ChallengeIntent{}
	for index := range s.acmeDNS01ChallengeIntents {
		intent := s.acmeDNS01ChallengeIntents[index]
		if intent.ZoneID != zoneID ||
			intent.ChallengeFQDN != normalizedChallenge ||
			intent.ValueFingerprint != valueFingerprint {
			continue
		}
		if !acmeDNS01ChallengeIntentHasRetainedPublicationIdentityProof(intent, zone.Name) {
			continue
		}
		if intent.Status == ACMEDNS01ChallengeIntentCleaned {
			if !acmeDNS01ChallengeIntentHasCleanedReplayProof(intent) {
				continue
			}
			intent.Replayed = true
			cleaned = append(cleaned, intent)
			continue
		}
		if !acmeDNS01ChallengeIntentHasCleanCleanupDeliveredProof(intent) ||
			!acmeDNS01ChallengeIntentCanAdvanceAt(intent, now) {
			continue
		}
		before := intent
		intent.Status = ACMEDNS01ChallengeIntentCleaned
		intent.CleanedAt = now.Format(time.RFC3339Nano)
		intent.UpdatedAt = now.Format(time.RFC3339Nano)
		s.acmeDNS01ChallengeIntents[index] = intent
		intentEvent := event
		intentEvent.ObjectType = "acme_dns01_challenge_intent"
		intentEvent.ObjectID = intent.ID
		intentEvent.BeforeValue = acmeDNS01ChallengeIntentAuditValue(before)
		intentEvent.AfterValue = acmeDNS01ChallengeIntentAuditValue(intent)
		s.appendAuditLocked(intentEvent)
		cleaned = append(cleaned, intent)
	}
	sort.SliceStable(cleaned, func(i, j int) bool {
		if cleaned[i].ChallengeFQDN != cleaned[j].ChallengeFQDN {
			return cleaned[i].ChallengeFQDN < cleaned[j].ChallengeFQDN
		}
		if cleaned[i].ValueFingerprint != cleaned[j].ValueFingerprint {
			return cleaned[i].ValueFingerprint < cleaned[j].ValueFingerprint
		}
		return cleaned[i].ID < cleaned[j].ID
	})
	return cleaned, nil
}

func normalizeACMEDNS01ChallengeIntentCreate(input ACMEDNS01ChallengeIntentCreate, zoneName string, now time.Time) (ACMEDNS01ChallengeIntentCreate, error) {
	input.ZoneID = strings.TrimSpace(input.ZoneID)
	challengeFQDN, err := normalizeACMEDNS01ChallengeFQDN(input.ChallengeFQDN, zoneName)
	if err != nil {
		return ACMEDNS01ChallengeIntentCreate{}, err
	}
	input.ChallengeFQDN = challengeFQDN
	if input.ValueFingerprint != strings.TrimSpace(input.ValueFingerprint) {
		return ACMEDNS01ChallengeIntentCreate{}, fmt.Errorf("ACME DNS-01 value fingerprint must be SHA-256")
	}
	if !validSHA256Hex(input.ValueFingerprint) {
		return ACMEDNS01ChallengeIntentCreate{}, fmt.Errorf("ACME DNS-01 value fingerprint must be SHA-256")
	}
	protectedValue, protectedValueKeyID, err := normalizeACMEDNS01ProtectedValue(input.ProtectedValue, input.ProtectedValueKeyID)
	if err != nil {
		return ACMEDNS01ChallengeIntentCreate{}, err
	}
	input.ProtectedValue = protectedValue
	input.ProtectedValueKeyID = protectedValueKeyID
	if input.Owner != strings.TrimSpace(input.Owner) {
		return ACMEDNS01ChallengeIntentCreate{}, fmt.Errorf("invalid ACME DNS-01 owner")
	}
	if !validACMEDNS01Owner(input.Owner) {
		return ACMEDNS01ChallengeIntentCreate{}, fmt.Errorf("invalid ACME DNS-01 owner")
	}
	if input.RequesterIdentity != strings.TrimSpace(input.RequesterIdentity) {
		return ACMEDNS01ChallengeIntentCreate{}, fmt.Errorf("invalid ACME DNS-01 requester identity")
	}
	if !validACMEDNS01RequesterIdentity(input.RequesterIdentity) {
		return ACMEDNS01ChallengeIntentCreate{}, fmt.Errorf("invalid ACME DNS-01 requester identity")
	}
	if input.CertificateRequestID != strings.TrimSpace(input.CertificateRequestID) {
		return ACMEDNS01ChallengeIntentCreate{}, fmt.Errorf("invalid ACME DNS-01 certificate request identity")
	}
	if input.CertificateRequestID != "" && !validACMEDNS01OptionalIdentity(input.CertificateRequestID) {
		return ACMEDNS01ChallengeIntentCreate{}, fmt.Errorf("invalid ACME DNS-01 certificate request identity")
	}
	if !validACMEDNS01TTL(input.TTL) {
		return ACMEDNS01ChallengeIntentCreate{}, fmt.Errorf("invalid ACME DNS-01 TTL")
	}
	if input.ExpiresAt.IsZero() || !input.ExpiresAt.After(now) {
		return ACMEDNS01ChallengeIntentCreate{}, fmt.Errorf("ACME DNS-01 intent expiry must be in the future")
	}
	if err := validateACMEDNS01ChallengeIntentIdempotencyKey(input.IdempotencyKey); err != nil {
		return ACMEDNS01ChallengeIntentCreate{}, err
	}
	if input.CorrelationID != strings.TrimSpace(input.CorrelationID) {
		return ACMEDNS01ChallengeIntentCreate{}, fmt.Errorf("invalid ACME DNS-01 correlation identity")
	}
	if input.CorrelationID != "" && !validACMEDNS01OptionalIdentity(input.CorrelationID) {
		return ACMEDNS01ChallengeIntentCreate{}, fmt.Errorf("invalid ACME DNS-01 correlation identity")
	}
	return input, nil
}

func normalizeACMEDNS01ChallengeIntentTransitionScope(zoneID string, valueFingerprint string) (string, string, error) {
	if zoneID == "" || zoneID != strings.TrimSpace(zoneID) {
		return "", "", ErrNotFound
	}
	if valueFingerprint != strings.TrimSpace(valueFingerprint) || !validSHA256Hex(valueFingerprint) {
		return "", "", ErrConflict
	}
	return zoneID, valueFingerprint, nil
}

func normalizeACMEDNS01ChallengeIntentIDScope(id string) (string, error) {
	if !validACMEDNS01ChallengeIntentID(id) {
		return "", ErrNotFound
	}
	return id, nil
}

func normalizeACMEDNS01ProtectedValue(protectedValue string, keyID string) (string, string, error) {
	if protectedValue != strings.TrimSpace(protectedValue) {
		return "", "", fmt.Errorf("ACME DNS-01 protected value must be encrypted")
	}
	if keyID != strings.TrimSpace(keyID) {
		return "", "", fmt.Errorf("invalid ACME DNS-01 protected value key identity")
	}
	if protectedValue == "" || !secrets.IsEncryptedPayload(protectedValue) {
		return "", "", fmt.Errorf("ACME DNS-01 protected value must be encrypted")
	}
	if !validACMEDNS01OptionalIdentity(keyID) {
		return "", "", fmt.Errorf("invalid ACME DNS-01 protected value key identity")
	}
	var payload secrets.Payload
	if err := json.Unmarshal([]byte(protectedValue), &payload); err != nil {
		return "", "", err
	}
	if payload.KeyID != keyID {
		return "", "", fmt.Errorf("ACME DNS-01 protected value key identity mismatch")
	}
	return protectedValue, keyID, nil
}

func normalizeACMEDNS01ChallengeIntentDesiredInput(input ACMEDNS01ChallengeIntentDesiredInput) (ACMEDNS01ChallengeIntentDesiredInput, error) {
	if input.DesiredGeneration <= 0 {
		return ACMEDNS01ChallengeIntentDesiredInput{}, fmt.Errorf("ACME DNS-01 desired generation must be positive")
	}
	if !validACMEDNS01ChallengeIntentDeliveryID(input.DeliveryID) {
		return ACMEDNS01ChallengeIntentDesiredInput{}, fmt.Errorf("invalid ACME DNS-01 delivery identity")
	}
	return input, nil
}

func normalizeACMEDNS01ChallengeIntentDesiredStateCompile(input ACMEDNS01ChallengeIntentDesiredStateCompile) (ACMEDNS01ChallengeIntentDesiredInput, []ACMEDNS01ChallengeIntentDesiredValue, error) {
	desired, err := normalizeACMEDNS01ChallengeIntentDesiredInput(ACMEDNS01ChallengeIntentDesiredInput{
		DesiredGeneration: input.DesiredGeneration,
		DeliveryID:        input.DeliveryID,
	})
	if err != nil {
		return ACMEDNS01ChallengeIntentDesiredInput{}, nil, err
	}
	if len(input.Values) == 0 || len(input.Values) > models.ZoneChangeSetMaxValues {
		return ACMEDNS01ChallengeIntentDesiredInput{}, nil, fmt.Errorf("ACME DNS-01 desired compile requires bounded values")
	}
	seen := make(map[string]struct{}, len(input.Values))
	values := make([]ACMEDNS01ChallengeIntentDesiredValue, len(input.Values))
	for index, value := range input.Values {
		if value.ChallengeFQDN != strings.TrimSpace(value.ChallengeFQDN) ||
			value.ValueFingerprint != strings.TrimSpace(value.ValueFingerprint) ||
			value.Value != strings.TrimSpace(value.Value) {
			return ACMEDNS01ChallengeIntentDesiredInput{}, nil, fmt.Errorf("invalid ACME DNS-01 desired value")
		}
		if !validACMEDNS01ChallengeIntentID(value.ID) {
			return ACMEDNS01ChallengeIntentDesiredInput{}, nil, fmt.Errorf("invalid ACME DNS-01 intent identity")
		}
		if _, duplicate := seen[value.ID]; duplicate {
			return ACMEDNS01ChallengeIntentDesiredInput{}, nil, fmt.Errorf("duplicate ACME DNS-01 intent identity")
		}
		seen[value.ID] = struct{}{}
		if !validSHA256Hex(value.ValueFingerprint) || !validACMEDNS01Value(value.Value) || !validACMEDNS01TTL(value.TTL) {
			return ACMEDNS01ChallengeIntentDesiredInput{}, nil, fmt.Errorf("invalid ACME DNS-01 desired value")
		}
		if fingerprintACMEDNS01ChallengeValue(value.Value) != value.ValueFingerprint {
			return ACMEDNS01ChallengeIntentDesiredInput{}, nil, fmt.Errorf("ACME DNS-01 desired value fingerprint mismatch")
		}
		values[index] = value
	}
	return desired, values, nil
}

func compileACMEDNS01ChallengeIntentDesiredState(current models.ZoneDesiredState, values []ACMEDNS01ChallengeIntentDesiredValue, retained []ACMEDNS01ChallengeIntent, now time.Time, desiredInput ACMEDNS01ChallengeIntentDesiredInput) (models.ZoneDesiredState, []ACMEDNS01ChallengeIntent, error) {
	byID := make(map[string]ACMEDNS01ChallengeIntent, len(retained))
	for _, intent := range retained {
		byID[intent.ID] = intent
	}
	recordSets := make(map[string]dns.RecordSet, len(current.RecordSets)+len(values))
	for _, recordSet := range current.RecordSets {
		set := dns.RecordSet{Name: recordSet.Name, Type: recordSet.Type, TTL: recordSet.TTL, Values: append([]string(nil), recordSet.Values...)}
		recordSets[dns.RecordSetKey(set.Name, set.Type)] = set
	}
	updated := make([]ACMEDNS01ChallengeIntent, 0, len(values))
	for _, value := range values {
		intent, ok := byID[value.ID]
		if !ok || intent.ZoneID != current.ZoneID ||
			!acmeDNS01ChallengeIntentHasRetainedPublicationIdentityProof(intent, current.ZoneName) ||
			!acmeDNS01ChallengeIntentHasCleanRequestedProof(intent) ||
			acmeDNS01ChallengeIntentExpired(intent, now) ||
			!acmeDNS01ChallengeIntentCanAdvanceAt(intent, now) ||
			intent.ChallengeFQDN != value.ChallengeFQDN ||
			intent.ValueFingerprint != value.ValueFingerprint ||
			intent.TTL != value.TTL ||
			!validACMEDNS01Owner(intent.Owner) {
			return models.ZoneDesiredState{}, nil, ErrConflict
		}
		recordName, err := acmeDNS01ChallengeIntentRecordName(intent.ChallengeFQDN, current.ZoneName)
		if err != nil {
			return models.ZoneDesiredState{}, nil, ErrConflict
		}
		key := dns.RecordSetKey(recordName, models.RecordTypeTXT)
		set, ok := recordSets[key]
		if !ok {
			set = dns.RecordSet{Name: recordName, Type: models.RecordTypeTXT}
		}
		for _, retainedValue := range set.Values {
			if retainedValue == value.Value {
				return models.ZoneDesiredState{}, nil, ErrConflict
			}
		}
		set.TTL = intent.TTL
		set.Values = append(set.Values, value.Value)
		recordSets[key] = set

		intent.Status = ACMEDNS01ChallengeIntentDesired
		intent.DesiredGeneration = desiredInput.DesiredGeneration
		intent.DeliveryID = desiredInput.DeliveryID
		intent.UpdatedAt = now.UTC().Format(time.RFC3339Nano)
		updated = append(updated, intent)
	}
	nextSets := make([]dns.RecordSet, 0, len(recordSets))
	if err := advanceACMEDNS01DesiredSOASerial(recordSets, current.ZoneName); err != nil {
		return models.ZoneDesiredState{}, nil, ErrConflict
	}
	for _, recordSet := range recordSets {
		nextSets = append(nextSets, recordSet)
	}
	next, err := desiredStateFromRecordSets(current.ZoneID, current.ZoneName, nextSets, current.ZoneGeneration+1, true)
	if err != nil {
		return models.ZoneDesiredState{}, nil, ErrConflict
	}
	return next, updated, nil
}

func compileACMEDNS01ChallengeIntentCleanupDesiredState(current models.ZoneDesiredState, values []ACMEDNS01ChallengeIntentDesiredValue, retained []ACMEDNS01ChallengeIntent, now time.Time, desiredInput ACMEDNS01ChallengeIntentDesiredInput) (models.ZoneDesiredState, []ACMEDNS01ChallengeIntent, error) {
	byID := make(map[string]ACMEDNS01ChallengeIntent, len(retained))
	for _, intent := range retained {
		byID[intent.ID] = intent
	}
	recordSets := make(map[string]dns.RecordSet, len(current.RecordSets))
	for _, recordSet := range current.RecordSets {
		set := dns.RecordSet{Name: recordSet.Name, Type: recordSet.Type, TTL: recordSet.TTL, Values: append([]string(nil), recordSet.Values...)}
		recordSets[dns.RecordSetKey(set.Name, set.Type)] = set
	}
	updated := make([]ACMEDNS01ChallengeIntent, 0, len(values))
	for _, value := range values {
		intent, ok := byID[value.ID]
		if !ok || intent.ZoneID != current.ZoneID ||
			!acmeDNS01ChallengeIntentHasRetainedPublicationIdentityProof(intent, current.ZoneName) ||
			!acmeDNS01ChallengeIntentHasCleanCleanupRequestedProof(intent) ||
			!acmeDNS01ChallengeIntentCanAdvanceAt(intent, now) ||
			intent.ChallengeFQDN != value.ChallengeFQDN ||
			intent.ValueFingerprint != value.ValueFingerprint ||
			intent.TTL != value.TTL ||
			desiredInput.DesiredGeneration <= intent.DesiredGeneration ||
			!validACMEDNS01Owner(intent.Owner) {
			return models.ZoneDesiredState{}, nil, ErrConflict
		}
		recordName, err := acmeDNS01ChallengeIntentRecordName(intent.ChallengeFQDN, current.ZoneName)
		if err != nil {
			return models.ZoneDesiredState{}, nil, ErrConflict
		}
		key := dns.RecordSetKey(recordName, models.RecordTypeTXT)
		set, ok := recordSets[key]
		if !ok {
			return models.ZoneDesiredState{}, nil, ErrConflict
		}
		filtered := make([]string, 0, len(set.Values))
		removed := false
		for _, retainedValue := range set.Values {
			if retainedValue == value.Value {
				removed = true
				continue
			}
			filtered = append(filtered, retainedValue)
		}
		if !removed {
			return models.ZoneDesiredState{}, nil, ErrConflict
		}
		if len(filtered) == 0 {
			delete(recordSets, key)
		} else {
			set.Values = filtered
			recordSets[key] = set
		}

		intent.Status = ACMEDNS01ChallengeIntentCleanupDesired
		intent.CleanupGeneration = desiredInput.DesiredGeneration
		intent.DeliveryID = desiredInput.DeliveryID
		intent.UpdatedAt = now.UTC().Format(time.RFC3339Nano)
		updated = append(updated, intent)
	}
	nextSets := make([]dns.RecordSet, 0, len(recordSets))
	if err := advanceACMEDNS01DesiredSOASerial(recordSets, current.ZoneName); err != nil {
		return models.ZoneDesiredState{}, nil, ErrConflict
	}
	for _, recordSet := range recordSets {
		nextSets = append(nextSets, recordSet)
	}
	next, err := desiredStateFromRecordSets(current.ZoneID, current.ZoneName, nextSets, current.ZoneGeneration+1, true)
	if err != nil {
		return models.ZoneDesiredState{}, nil, ErrConflict
	}
	return next, updated, nil
}

func advanceACMEDNS01DesiredSOASerial(recordSets map[string]dns.RecordSet, zoneName string) error {
	canonicalZone := dns.CanonicalZoneName(zoneName)
	for key, recordSet := range recordSets {
		if recordSet.Type != models.RecordTypeSOA || (recordSet.Name != "@" && dns.CanonicalZoneName(recordSet.Name) != canonicalZone) || len(recordSet.Values) != 1 {
			continue
		}
		serial, ok := parseNodeDesiredStateSOASerial(recordSet.Values[0])
		if !ok || serial == ^uint32(0) {
			return ErrConflict
		}
		fields := strings.Fields(recordSet.Values[0])
		if len(fields) < 3 {
			return ErrConflict
		}
		fields[2] = strconv.FormatUint(uint64(serial+1), 10)
		recordSet.Values = []string{strings.Join(fields, " ")}
		recordSets[key] = recordSet
		return nil
	}
	return ErrConflict
}

func acmeDNS01ChallengeIntentRecordName(challengeFQDN string, zoneName string) (string, error) {
	zone := dns.CanonicalZoneName(zoneName)
	suffix := "." + zone
	if !strings.HasSuffix(challengeFQDN, suffix) {
		return "", fmt.Errorf("ACME DNS-01 challenge FQDN outside zone")
	}
	recordName := strings.TrimSuffix(challengeFQDN, suffix)
	if !validACMEDNS01Name(recordName) {
		return "", fmt.Errorf("invalid ACME DNS-01 challenge record name")
	}
	return recordName, nil
}

func fingerprintACMEDNS01ChallengeValue(value string) string {
	sum := sha256.Sum256([]byte(value))
	return fmt.Sprintf("%x", sum[:])
}

func normalizeACMEDNS01ChallengeFQDN(value string, zoneName string) (string, error) {
	if value == "" || strings.TrimSpace(value) != value || !utf8.ValidString(value) || strings.ContainsRune(value, utf8.RuneError) {
		return "", fmt.Errorf("invalid ACME DNS-01 challenge FQDN")
	}
	for _, char := range value {
		if unicode.IsControl(char) {
			return "", fmt.Errorf("invalid ACME DNS-01 challenge FQDN")
		}
	}
	canonical := strings.ToLower(value)
	if value != canonical || !strings.HasSuffix(canonical, ".") {
		return "", fmt.Errorf("invalid ACME DNS-01 challenge FQDN")
	}
	zone := dns.CanonicalZoneName(zoneName)
	suffix := "." + zone
	if !strings.HasSuffix(canonical, suffix) {
		return "", fmt.Errorf("ACME DNS-01 challenge FQDN is outside zone")
	}
	relative := strings.TrimSuffix(canonical, suffix)
	if !validACMEDNS01Name(relative) {
		return "", fmt.Errorf("invalid ACME DNS-01 challenge FQDN")
	}
	return canonical, nil
}

func validACMEDNS01OptionalIdentity(value string) bool {
	if value == "" || value != strings.TrimSpace(value) || strings.Contains(value, ",") || !utf8.ValidString(value) || strings.ContainsRune(value, utf8.RuneError) {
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

func validACMEDNS01RequesterIdentity(value string) bool {
	return validZoneProviderMutationActorIdentity(value) && !strings.Contains(value, ",")
}

func validACMEDNS01ChallengeIntentID(value string) bool {
	if value == "" || value != strings.TrimSpace(value) || strings.Contains(value, ",") || !utf8.ValidString(value) || strings.ContainsRune(value, utf8.RuneError) {
		return false
	}
	if utf8.RuneCountInString(value) > 128 {
		return false
	}
	for _, char := range value {
		if unicode.IsControl(char) {
			return false
		}
	}
	return true
}

func validateACMEDNS01ChallengeIntentIdempotencyKey(value string) error {
	if err := validateZoneProviderMutationIdempotencyKey(value, true); err != nil {
		return err
	}
	if strings.Contains(value, ",") {
		return fmt.Errorf("invalid ACME DNS-01 idempotency key")
	}
	return nil
}

func validACMEDNS01ChallengeIntentDeliveryID(value string) bool {
	return validNodeDesiredStateClaimIdentity(value) && !strings.Contains(value, ",")
}

func validateACMEDNS01ChallengeIntentAuditEvent(event audit.Event, expectedAction string) error {
	if err := validateZoneProviderMutationActorIdentity(event.ActorID, event.ActorType); err != nil {
		return err
	}
	if event.Action != "" && event.Action != expectedAction {
		return fmt.Errorf("invalid ACME DNS-01 intent audit action")
	}
	if event.Result != "" && event.Result != "success" {
		return fmt.Errorf("invalid ACME DNS-01 intent audit result")
	}
	return nil
}

func acmeDNS01ChallengeIntentCreateMatches(intent ACMEDNS01ChallengeIntent, input ACMEDNS01ChallengeIntentCreate) bool {
	return intent.ZoneID == input.ZoneID &&
		intent.ChallengeFQDN == input.ChallengeFQDN &&
		intent.ValueFingerprint == input.ValueFingerprint &&
		intent.Owner == input.Owner &&
		intent.RequesterIdentity == input.RequesterIdentity &&
		intent.CertificateRequestID == input.CertificateRequestID &&
		intent.TTL == input.TTL &&
		intent.protectedValueKeyID == input.ProtectedValueKeyID &&
		intent.IdempotencyKey == input.IdempotencyKey &&
		intent.CorrelationID == input.CorrelationID
}

func acmeDNS01ChallengeIntentPresentReplayPending(intent ACMEDNS01ChallengeIntent, now time.Time) bool {
	if intent.FailureCode != "" ||
		intent.FailureReason != "" ||
		intent.ObservedAt != "" ||
		intent.CleanupRequestedAt != "" ||
		intent.CleanupGeneration != 0 ||
		intent.CleanupDeliveredAt != "" ||
		intent.CleanedAt != "" ||
		!acmeDNS01ChallengeIntentHasExpiryDeadlineProof(intent) ||
		acmeDNS01ChallengeIntentExpired(intent, now) {
		return false
	}
	switch intent.Status {
	case ACMEDNS01ChallengeIntentRequested:
		return acmeDNS01ChallengeIntentHasCleanRequestedProof(intent)
	case ACMEDNS01ChallengeIntentDesired:
		return acmeDNS01ChallengeIntentHasCleanDesiredProof(intent)
	case ACMEDNS01ChallengeIntentQueued:
		return acmeDNS01ChallengeIntentHasCleanQueuedProof(intent)
	case ACMEDNS01ChallengeIntentDelivered:
		return acmeDNS01ChallengeIntentHasCleanDeliveredProof(intent)
	case ACMEDNS01ChallengeIntentAgentAcknowledged:
		return acmeDNS01ChallengeIntentHasCleanAgentAcknowledgedProof(intent)
	default:
		return false
	}
}

func acmeDNS01ChallengeIntentHasActiveValueConflict(intent ACMEDNS01ChallengeIntent, input ACMEDNS01ChallengeIntentCreate, zoneName string) bool {
	return intent.ZoneID == input.ZoneID &&
		intent.ChallengeFQDN == input.ChallengeFQDN &&
		intent.ValueFingerprint == input.ValueFingerprint &&
		intent.IdempotencyKey != input.IdempotencyKey &&
		acmeDNS01ChallengeIntentHasLiveValueConflictProof(intent, zoneName, time.Now().UTC())
}

func acmeDNS01ChallengeIntentHasLiveValueConflictProof(intent ACMEDNS01ChallengeIntent, zoneName string, now time.Time) bool {
	if !acmeDNS01ChallengeIntentHasRetainedPublicationIdentityProof(intent, zoneName) {
		return false
	}
	switch intent.Status {
	case ACMEDNS01ChallengeIntentRequested:
		return acmeDNS01ChallengeIntentHasCleanRequestedProof(intent) && !acmeDNS01ChallengeIntentExpired(intent, now)
	case ACMEDNS01ChallengeIntentDesired:
		return acmeDNS01ChallengeIntentHasCleanDesiredProof(intent) && !acmeDNS01ChallengeIntentExpired(intent, now)
	case ACMEDNS01ChallengeIntentQueued:
		return acmeDNS01ChallengeIntentHasCleanQueuedProof(intent) && !acmeDNS01ChallengeIntentExpired(intent, now)
	case ACMEDNS01ChallengeIntentDelivered:
		return acmeDNS01ChallengeIntentHasCleanDeliveredProof(intent) && !acmeDNS01ChallengeIntentExpired(intent, now)
	case ACMEDNS01ChallengeIntentAgentAcknowledged:
		return acmeDNS01ChallengeIntentHasCleanAgentAcknowledgedProof(intent) && !acmeDNS01ChallengeIntentExpired(intent, now)
	case ACMEDNS01ChallengeIntentObservationPending:
		return acmeDNS01ChallengeIntentHasCleanObservationPendingProof(intent) && !acmeDNS01ChallengeIntentExpired(intent, now)
	case ACMEDNS01ChallengeIntentObserved:
		return acmeDNS01ChallengeIntentHasCleanObservedProof(intent)
	case ACMEDNS01ChallengeIntentCleanupRequested:
		return acmeDNS01ChallengeIntentHasCleanCleanupRequestedProof(intent)
	case ACMEDNS01ChallengeIntentCleanupDesired:
		return acmeDNS01ChallengeIntentHasCleanCleanupDesiredProof(intent)
	case ACMEDNS01ChallengeIntentCleanupDelivered:
		return acmeDNS01ChallengeIntentHasCleanCleanupDeliveredProof(intent)
	default:
		return false
	}
}

func acmeDNS01ChallengeIntentStatusHasLiveValue(status ACMEDNS01ChallengeIntentStatus) bool {
	switch status {
	case ACMEDNS01ChallengeIntentRequested,
		ACMEDNS01ChallengeIntentDesired,
		ACMEDNS01ChallengeIntentQueued,
		ACMEDNS01ChallengeIntentDelivered,
		ACMEDNS01ChallengeIntentAgentAcknowledged,
		ACMEDNS01ChallengeIntentObservationPending,
		ACMEDNS01ChallengeIntentObserved,
		ACMEDNS01ChallengeIntentCleanupRequested,
		ACMEDNS01ChallengeIntentCleanupDesired,
		ACMEDNS01ChallengeIntentCleanupDelivered,
		ACMEDNS01ChallengeIntentAmbiguous:
		return true
	default:
		return false
	}
}

func acmeDNS01ChallengeIntentProtectedValue(intent ACMEDNS01ChallengeIntent) ACMEDNS01ChallengeIntentProtectedValue {
	return ACMEDNS01ChallengeIntentProtectedValue{
		ID:                  intent.ID,
		ZoneID:              intent.ZoneID,
		ChallengeFQDN:       intent.ChallengeFQDN,
		ValueFingerprint:    intent.ValueFingerprint,
		ProtectedValue:      intent.protectedValue,
		ProtectedValueKeyID: intent.protectedValueKeyID,
		TTL:                 intent.TTL,
		ExpiresAt:           intent.ExpiresAt,
	}
}

func sortACMEDNS01ChallengeIntentProtectedValues(values []ACMEDNS01ChallengeIntentProtectedValue) {
	sort.Slice(values, func(i, j int) bool {
		if values[i].ChallengeFQDN != values[j].ChallengeFQDN {
			return values[i].ChallengeFQDN < values[j].ChallengeFQDN
		}
		if values[i].ValueFingerprint != values[j].ValueFingerprint {
			return values[i].ValueFingerprint < values[j].ValueFingerprint
		}
		return values[i].ID < values[j].ID
	})
}

func acmeDNS01ChallengeIntentExpired(intent ACMEDNS01ChallengeIntent, now time.Time) bool {
	expiresAt, err := time.Parse(time.RFC3339Nano, intent.ExpiresAt)
	return err != nil || !expiresAt.After(now)
}

func validACMEDNS01ProofTimestamp(value string) bool {
	if value == "" || value != strings.TrimSpace(value) {
		return false
	}
	parsed, err := time.Parse(time.RFC3339Nano, value)
	return err == nil && !parsed.IsZero() && parsed.UTC().Format(time.RFC3339Nano) == value
}

func validACMEDNS01FailureReason(value string) bool {
	return value != "" && value == strings.TrimSpace(value) &&
		utf8.ValidString(value) &&
		!strings.ContainsRune(value, utf8.RuneError) &&
		!strings.ContainsFunc(value, unicode.IsControl)
}

func acmeDNS01ChallengeIntentCanExpire(intent ACMEDNS01ChallengeIntent, now time.Time) bool {
	if !acmeDNS01ChallengeIntentHasExpiredAtProof(intent, now) {
		return false
	}
	switch intent.Status {
	case ACMEDNS01ChallengeIntentRequested:
		return acmeDNS01ChallengeIntentHasCleanRequestedProof(intent)
	case ACMEDNS01ChallengeIntentDesired:
		return acmeDNS01ChallengeIntentHasCleanDesiredProof(intent)
	case ACMEDNS01ChallengeIntentQueued:
		return acmeDNS01ChallengeIntentHasCleanQueuedProof(intent)
	case ACMEDNS01ChallengeIntentDelivered:
		return acmeDNS01ChallengeIntentHasCleanDeliveredProof(intent)
	case ACMEDNS01ChallengeIntentAgentAcknowledged:
		return acmeDNS01ChallengeIntentHasCleanAgentAcknowledgedProof(intent)
	case ACMEDNS01ChallengeIntentObservationPending:
		return acmeDNS01ChallengeIntentHasCleanObservationPendingProof(intent)
	default:
		return false
	}
}

func acmeDNS01ChallengeIntentHasRequestedPublicationProof(intent ACMEDNS01ChallengeIntent, zoneName string) bool {
	return acmeDNS01ChallengeIntentHasCleanRequestedProof(intent) &&
		acmeDNS01ChallengeIntentHasRetainedPublicationIdentityProof(intent, zoneName)
}

func acmeDNS01ChallengeIntentHasCleanupPublicationProof(intent ACMEDNS01ChallengeIntent, zoneName string) bool {
	return acmeDNS01ChallengeIntentHasCleanCleanupRequestedProof(intent) &&
		acmeDNS01ChallengeIntentHasRetainedPublicationIdentityProof(intent, zoneName)
}

func (s *SeedStore) ACMEDNS01ChallengeIntentHasRetainedPublicationIdentityProof(ctx context.Context, intent ACMEDNS01ChallengeIntent, zoneName string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return acmeDNS01ChallengeIntentHasRetainedPublicationIdentityProof(intent, zoneName), nil
}

func acmeDNS01ChallengeIntentHasRetainedPublicationIdentityProof(intent ACMEDNS01ChallengeIntent, zoneName string) bool {
	if !validACMEDNS01RetainedPublicationZoneName(zoneName) {
		return false
	}
	if !validACMEDNS01ChallengeIntentID(intent.ID) {
		return false
	}
	challengeFQDN, err := normalizeACMEDNS01ChallengeFQDN(intent.ChallengeFQDN, zoneName)
	if err != nil || challengeFQDN != intent.ChallengeFQDN {
		return false
	}
	protectedValue, protectedValueKeyID, err := normalizeACMEDNS01ProtectedValue(intent.protectedValue, intent.protectedValueKeyID)
	if err != nil || protectedValue != intent.protectedValue || protectedValueKeyID != intent.protectedValueKeyID {
		return false
	}
	if !validSHA256Hex(intent.ValueFingerprint) ||
		!validACMEDNS01Owner(intent.Owner) ||
		!validACMEDNS01RequesterIdentity(intent.RequesterIdentity) ||
		!validACMEDNS01TTL(intent.TTL) ||
		validateACMEDNS01ChallengeIntentIdempotencyKey(intent.IdempotencyKey) != nil ||
		!validACMEDNS01ProofTimestamp(intent.CreatedAt) ||
		!validACMEDNS01ProofTimestamp(intent.UpdatedAt) ||
		!acmeDNS01ChallengeIntentProofTimestampNotBefore(intent.CreatedAt, intent.UpdatedAt) {
		return false
	}
	if intent.CertificateRequestID != "" && !validACMEDNS01OptionalIdentity(intent.CertificateRequestID) {
		return false
	}
	if intent.CorrelationID != "" && !validACMEDNS01OptionalIdentity(intent.CorrelationID) {
		return false
	}
	return true
}

func validACMEDNS01RetainedPublicationZoneName(value string) bool {
	if value == "" || value != strings.TrimSpace(value) || !utf8.ValidString(value) || strings.ContainsRune(value, utf8.RuneError) || value != strings.ToLower(value) || dns.CanonicalZoneName(value) == "" {
		return false
	}
	for _, char := range value {
		if unicode.IsControl(char) {
			return false
		}
	}
	return true
}

func acmeDNS01ChallengeIntentHasCleanRequestedProof(intent ACMEDNS01ChallengeIntent) bool {
	return intent.Status == ACMEDNS01ChallengeIntentRequested &&
		acmeDNS01ChallengeIntentHasExpiryDeadlineProof(intent) &&
		intent.DesiredGeneration == 0 &&
		intent.DeliveryID == "" &&
		intent.AgentAcknowledgedAt == "" &&
		intent.ObservationPendingAt == "" &&
		intent.ObservedAt == "" &&
		intent.CleanupRequestedAt == "" &&
		intent.CleanupGeneration == 0 &&
		intent.CleanupDeliveredAt == "" &&
		intent.CleanedAt == "" &&
		intent.FailureCode == "" &&
		intent.FailureReason == ""
}

func acmeDNS01ChallengeIntentHasDesiredReplayProof(intent ACMEDNS01ChallengeIntent, input ACMEDNS01ChallengeIntentDesiredInput) bool {
	return acmeDNS01ChallengeIntentHasCleanDesiredProof(intent) &&
		intent.DesiredGeneration == input.DesiredGeneration &&
		intent.DeliveryID == input.DeliveryID
}

func acmeDNS01ChallengeIntentHasCleanDesiredProof(intent ACMEDNS01ChallengeIntent) bool {
	return intent.Status == ACMEDNS01ChallengeIntentDesired &&
		intent.DesiredGeneration > 0 &&
		acmeDNS01ChallengeIntentHasExpiryDeadlineProof(intent) &&
		acmeDNS01ChallengeIntentHasDeliveryTransitionUpdatedAtProof(intent) &&
		validACMEDNS01ChallengeIntentDeliveryID(intent.DeliveryID) &&
		intent.AgentAcknowledgedAt == "" &&
		intent.ObservationPendingAt == "" &&
		intent.ObservedAt == "" &&
		intent.CleanupRequestedAt == "" &&
		intent.CleanupGeneration == 0 &&
		intent.CleanupDeliveredAt == "" &&
		intent.CleanedAt == "" &&
		intent.FailureCode == "" &&
		intent.FailureReason == ""
}

func acmeDNS01ChallengeIntentHasCleanQueuedProof(intent ACMEDNS01ChallengeIntent) bool {
	return intent.Status == ACMEDNS01ChallengeIntentQueued &&
		intent.DesiredGeneration > 0 &&
		acmeDNS01ChallengeIntentHasExpiryDeadlineProof(intent) &&
		acmeDNS01ChallengeIntentHasDeliveryTransitionUpdatedAtProof(intent) &&
		validACMEDNS01ChallengeIntentDeliveryID(intent.DeliveryID) &&
		intent.AgentAcknowledgedAt == "" &&
		intent.ObservationPendingAt == "" &&
		intent.ObservedAt == "" &&
		intent.CleanupRequestedAt == "" &&
		intent.CleanupGeneration == 0 &&
		intent.CleanupDeliveredAt == "" &&
		intent.CleanedAt == "" &&
		intent.FailureCode == "" &&
		intent.FailureReason == ""
}

func acmeDNS01ChallengeIntentHasCleanDeliveredProof(intent ACMEDNS01ChallengeIntent) bool {
	return intent.Status == ACMEDNS01ChallengeIntentDelivered &&
		intent.DesiredGeneration > 0 &&
		acmeDNS01ChallengeIntentHasExpiryDeadlineProof(intent) &&
		acmeDNS01ChallengeIntentHasDeliveryTransitionUpdatedAtProof(intent) &&
		validACMEDNS01ChallengeIntentDeliveryID(intent.DeliveryID) &&
		intent.AgentAcknowledgedAt == "" &&
		intent.ObservationPendingAt == "" &&
		intent.ObservedAt == "" &&
		intent.CleanupRequestedAt == "" &&
		intent.CleanupGeneration == 0 &&
		intent.CleanupDeliveredAt == "" &&
		intent.CleanedAt == "" &&
		intent.FailureCode == "" &&
		intent.FailureReason == ""
}

func acmeDNS01ChallengeIntentHasExpiredReplayProof(intent ACMEDNS01ChallengeIntent, now time.Time) bool {
	return intent.Status == ACMEDNS01ChallengeIntentExpired &&
		acmeDNS01ChallengeIntentHasExpiredPendingProgressProof(intent) &&
		acmeDNS01ChallengeIntentHasExpiredAtProof(intent, now) &&
		intent.ObservedAt == "" &&
		intent.CleanupRequestedAt == "" &&
		intent.CleanupDeliveredAt == "" &&
		intent.CleanedAt == "" &&
		intent.CleanupGeneration == 0 &&
		intent.FailureCode == "ACME_DNS01_INTENT_EXPIRED" &&
		validACMEDNS01FailureReason(intent.FailureReason)
}

func acmeDNS01ChallengeIntentHasExpiredAtProof(intent ACMEDNS01ChallengeIntent, now time.Time) bool {
	if !acmeDNS01ChallengeIntentHasExpiryDeadlineProof(intent) {
		return false
	}
	expiresAt, err := time.Parse(time.RFC3339Nano, intent.ExpiresAt)
	return err == nil &&
		!expiresAt.After(now) &&
		acmeDNS01ChallengeIntentProofTimestampCoveredByUpdatedAt(intent, intent.ExpiresAt)
}

func acmeDNS01ChallengeIntentHasDeliveryTransitionUpdatedAtProof(intent ACMEDNS01ChallengeIntent) bool {
	if !validACMEDNS01ProofTimestamp(intent.PresentRequestedAt) || !validACMEDNS01ProofTimestamp(intent.UpdatedAt) {
		return false
	}
	presentRequestedAt, err := time.Parse(time.RFC3339Nano, intent.PresentRequestedAt)
	if err != nil {
		return false
	}
	updatedAt, err := time.Parse(time.RFC3339Nano, intent.UpdatedAt)
	if err != nil {
		return false
	}
	return updatedAt.After(presentRequestedAt)
}

func acmeDNS01ChallengeIntentHasExpiryDeadlineProof(intent ACMEDNS01ChallengeIntent) bool {
	if !validACMEDNS01ProofTimestamp(intent.CreatedAt) ||
		!validACMEDNS01ProofTimestamp(intent.PresentRequestedAt) ||
		!validACMEDNS01ProofTimestamp(intent.UpdatedAt) ||
		!validACMEDNS01ProofTimestamp(intent.ExpiresAt) {
		return false
	}
	createdAt, err := time.Parse(time.RFC3339Nano, intent.CreatedAt)
	if err != nil {
		return false
	}
	presentRequestedAt, err := time.Parse(time.RFC3339Nano, intent.PresentRequestedAt)
	if err != nil {
		return false
	}
	updatedAt, err := time.Parse(time.RFC3339Nano, intent.UpdatedAt)
	if err != nil {
		return false
	}
	expiresAt, err := time.Parse(time.RFC3339Nano, intent.ExpiresAt)
	if err != nil {
		return false
	}
	return !presentRequestedAt.Before(createdAt) &&
		!updatedAt.Before(presentRequestedAt) &&
		expiresAt.After(presentRequestedAt)
}

func acmeDNS01ChallengeIntentHasExpiredPendingProgressProof(intent ACMEDNS01ChallengeIntent) bool {
	if intent.DesiredGeneration == 0 {
		return intent.DeliveryID == "" &&
			intent.AgentAcknowledgedAt == "" &&
			intent.ObservationPendingAt == ""
	}
	if intent.DesiredGeneration < 0 || !validACMEDNS01ChallengeIntentDeliveryID(intent.DeliveryID) {
		return false
	}
	if intent.AgentAcknowledgedAt == "" && intent.ObservationPendingAt == "" {
		return true
	}
	if validACMEDNS01ProofTimestamp(intent.AgentAcknowledgedAt) && intent.ObservationPendingAt == "" {
		return acmeDNS01ChallengeIntentProofTimestampAfter(intent.PresentRequestedAt, intent.AgentAcknowledgedAt) &&
			acmeDNS01ChallengeIntentProofTimestampCoveredByUpdatedAt(intent, intent.AgentAcknowledgedAt)
	}
	return validACMEDNS01ProofTimestamp(intent.AgentAcknowledgedAt) &&
		acmeDNS01ChallengeIntentProofTimestampAfter(intent.PresentRequestedAt, intent.AgentAcknowledgedAt) &&
		acmeDNS01ChallengeIntentProofTimestampCoveredByUpdatedAt(intent, intent.AgentAcknowledgedAt) &&
		validACMEDNS01ProofTimestamp(intent.ObservationPendingAt) &&
		acmeDNS01ChallengeIntentProofTimestampAfter(intent.AgentAcknowledgedAt, intent.ObservationPendingAt) &&
		acmeDNS01ChallengeIntentProofTimestampCoveredByUpdatedAt(intent, intent.ObservationPendingAt)
}

func acmeDNS01ChallengeIntentProofTimestampNotBefore(previous string, next string) bool {
	if !validACMEDNS01ProofTimestamp(previous) || !validACMEDNS01ProofTimestamp(next) {
		return false
	}
	previousTime, err := time.Parse(time.RFC3339Nano, previous)
	if err != nil {
		return false
	}
	nextTime, err := time.Parse(time.RFC3339Nano, next)
	if err != nil {
		return false
	}
	return !nextTime.Before(previousTime)
}

func acmeDNS01ChallengeIntentProofTimestampAfter(previous string, next string) bool {
	if !validACMEDNS01ProofTimestamp(previous) || !validACMEDNS01ProofTimestamp(next) {
		return false
	}
	previousTime, err := time.Parse(time.RFC3339Nano, previous)
	if err != nil {
		return false
	}
	nextTime, err := time.Parse(time.RFC3339Nano, next)
	if err != nil {
		return false
	}
	return nextTime.After(previousTime)
}

func acmeDNS01ChallengeIntentCanAdvanceAt(intent ACMEDNS01ChallengeIntent, now time.Time) bool {
	if now.IsZero() {
		return false
	}
	next := now.UTC().Format(time.RFC3339Nano)
	return validACMEDNS01ProofTimestamp(next) &&
		acmeDNS01ChallengeIntentProofTimestampNotBefore(intent.UpdatedAt, next)
}

func acmeDNS01ChallengeIntentQueuedEventFromDeliveryClaim(event audit.Event) audit.Event {
	queued := event
	if queued.ActorID == "" {
		queued.ActorID = "system"
	}
	if queued.ActorType == "" {
		queued.ActorType = "system"
	}
	if queued.ActorDisplayName == "" && queued.ActorID == "system" && queued.ActorType == "system" {
		queued.ActorDisplayName = "System"
	}
	queued.Action = "acme_dns01.intent.queued"
	queued.ObjectType = "acme_dns01_challenge_intent"
	queued.ObjectID = ""
	queued.Result = "success"
	queued.ErrorCode = ""
	queued.ErrorMessage = ""
	queued.BeforeValue = nil
	queued.AfterValue = nil
	return queued
}

func acmeDNS01ChallengeIntentAgentAcknowledgedEventFromNodeApply(event audit.Event) audit.Event {
	acknowledged := event
	if acknowledged.ActorID == "" {
		acknowledged.ActorID = "system"
	}
	if acknowledged.ActorType == "" {
		acknowledged.ActorType = "system"
	}
	if acknowledged.ActorDisplayName == "" && acknowledged.ActorID == "system" && acknowledged.ActorType == "system" {
		acknowledged.ActorDisplayName = "System"
	}
	acknowledged.Action = "acme_dns01.intent.agent_acknowledged"
	acknowledged.ObjectType = "acme_dns01_challenge_intent"
	acknowledged.ObjectID = ""
	acknowledged.Result = "success"
	acknowledged.ErrorCode = ""
	acknowledged.ErrorMessage = ""
	acknowledged.BeforeValue = nil
	acknowledged.AfterValue = nil
	return acknowledged
}

func acmeDNS01ChallengeIntentObservationPendingEventFromNodeApply(event audit.Event) audit.Event {
	pending := event
	if pending.ActorID == "" {
		pending.ActorID = "system"
	}
	if pending.ActorType == "" {
		pending.ActorType = "system"
	}
	if pending.ActorDisplayName == "" && pending.ActorID == "system" && pending.ActorType == "system" {
		pending.ActorDisplayName = "System"
	}
	pending.Action = "acme_dns01.intent.observation_pending"
	pending.ObjectType = "acme_dns01_challenge_intent"
	pending.ObjectID = ""
	pending.Result = "success"
	pending.ErrorCode = ""
	pending.ErrorMessage = ""
	pending.BeforeValue = nil
	pending.AfterValue = nil
	return pending
}

func acmeDNS01ChallengeIntentCleanupDeliveredEventFromNodeApply(event audit.Event) audit.Event {
	delivered := event
	if delivered.ActorID == "" {
		delivered.ActorID = "system"
	}
	if delivered.ActorType == "" {
		delivered.ActorType = "system"
	}
	if delivered.ActorDisplayName == "" && delivered.ActorID == "system" && delivered.ActorType == "system" {
		delivered.ActorDisplayName = "System"
	}
	delivered.Action = "acme_dns01.intent.cleanup_delivered"
	delivered.ObjectType = "acme_dns01_challenge_intent"
	delivered.ObjectID = ""
	delivered.Result = "success"
	delivered.ErrorCode = ""
	delivered.ErrorMessage = ""
	delivered.BeforeValue = nil
	delivered.AfterValue = nil
	return delivered
}

type acmeDNS01ChallengeIntentAudit struct {
	ID                   string
	ZoneID               string
	ChallengeFQDN        string
	ValueFingerprint     string
	ProtectedValueKeyID  string
	Owner                string
	RequesterIdentity    string
	CertificateRequestID string
	Status               ACMEDNS01ChallengeIntentStatus
	TTL                  int
	PresentRequestedAt   string
	DesiredGeneration    int64
	DeliveryID           string
	AgentAcknowledgedAt  string
	ObservationPendingAt string
	ObservedAt           string
	CleanupRequestedAt   string
	CleanupGeneration    int64
	CleanupDeliveredAt   string
	CleanedAt            string
	FailureCode          string
	FailureReason        string
	ExpiresAt            string
	IdempotencyKey       string
	CorrelationID        string
	CreatedAt            string
	UpdatedAt            string
}

func acmeDNS01ChallengeIntentAuditValue(intent ACMEDNS01ChallengeIntent) acmeDNS01ChallengeIntentAudit {
	return acmeDNS01ChallengeIntentAudit{
		ID:                   intent.ID,
		ZoneID:               intent.ZoneID,
		ChallengeFQDN:        intent.ChallengeFQDN,
		ValueFingerprint:     intent.ValueFingerprint,
		ProtectedValueKeyID:  intent.protectedValueKeyID,
		Owner:                intent.Owner,
		RequesterIdentity:    intent.RequesterIdentity,
		CertificateRequestID: intent.CertificateRequestID,
		Status:               intent.Status,
		TTL:                  intent.TTL,
		PresentRequestedAt:   intent.PresentRequestedAt,
		DesiredGeneration:    intent.DesiredGeneration,
		DeliveryID:           intent.DeliveryID,
		AgentAcknowledgedAt:  intent.AgentAcknowledgedAt,
		ObservationPendingAt: intent.ObservationPendingAt,
		ObservedAt:           intent.ObservedAt,
		CleanupRequestedAt:   intent.CleanupRequestedAt,
		CleanupGeneration:    intent.CleanupGeneration,
		CleanupDeliveredAt:   intent.CleanupDeliveredAt,
		CleanedAt:            intent.CleanedAt,
		FailureCode:          intent.FailureCode,
		FailureReason:        intent.FailureReason,
		ExpiresAt:            intent.ExpiresAt,
		IdempotencyKey:       intent.IdempotencyKey,
		CorrelationID:        intent.CorrelationID,
		CreatedAt:            intent.CreatedAt,
		UpdatedAt:            intent.UpdatedAt,
	}
}
