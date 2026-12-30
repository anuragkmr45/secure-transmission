package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"time"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/dns"
	"hexdns.local/manager-api/internal/models"
)

const acmeDNS01ChallengeIntentSelect = `
	SELECT id::text, zone_id::text, challenge_fqdn, value_fingerprint,
		COALESCE(protected_value::text, ''), COALESCE(protected_value_key_id, ''),
		owner, requester_identity,
		COALESCE(certificate_request_id, ''), status, ttl, present_requested_at,
		desired_generation, COALESCE(delivery_id, ''), agent_acknowledged_at, observation_pending_at, observed_at,
		cleanup_requested_at, cleanup_generation, cleanup_delivered_at, cleaned_at,
		COALESCE(failure_code, ''), COALESCE(failure_reason, ''), expires_at, idempotency_key,
		COALESCE(correlation_id, ''), created_at, updated_at
	FROM acme_dns01_challenge_intents`

func (s *PostgresStore) CreateACMEDNS01ChallengeIntent(ctx context.Context, input ACMEDNS01ChallengeIntentCreate, event audit.Event) (ACMEDNS01ChallengeIntent, error) {
	if err := validateACMEDNS01ChallengeIntentAuditEvent(event, "acme_dns01.intent.created"); err != nil {
		return ACMEDNS01ChallengeIntent{}, err
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return ACMEDNS01ChallengeIntent{}, err
	}
	defer rollback(tx)
	zone, err := s.getZone(ctx, tx, input.ZoneID)
	if err != nil {
		return ACMEDNS01ChallengeIntent{}, err
	}
	now := time.Now().UTC()
	normalized, err := normalizeACMEDNS01ChallengeIntentCreate(input, zone.Name, now)
	if err != nil {
		return ACMEDNS01ChallengeIntent{}, ErrConflict
	}
	retained, replayErr := getACMEDNS01ChallengeIntentByIdempotencyTx(ctx, tx, normalized.ZoneID, normalized.IdempotencyKey, true)
	if replayErr == nil {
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
		if err := tx.Commit(); err != nil {
			return ACMEDNS01ChallengeIntent{}, err
		}
		return retained, nil
	}
	if !errors.Is(replayErr, ErrNotFound) {
		return ACMEDNS01ChallengeIntent{}, replayErr
	}
	if _, conflictErr := getActiveACMEDNS01ChallengeIntentByValueTx(ctx, tx, normalized.ZoneID, zone.Name, normalized.ChallengeFQDN, normalized.ValueFingerprint, normalized.IdempotencyKey); conflictErr == nil {
		return ACMEDNS01ChallengeIntent{}, ErrConflict
	} else if !errors.Is(conflictErr, ErrNotFound) {
		return ACMEDNS01ChallengeIntent{}, conflictErr
	}
	intent, err := scanACMEDNS01ChallengeIntent(tx.QueryRowContext(ctx, `
		INSERT INTO acme_dns01_challenge_intents (
			zone_id, challenge_fqdn, value_fingerprint, protected_value, protected_value_key_id, owner, requester_identity,
			certificate_request_id, status, ttl, expires_at, idempotency_key, correlation_id
		)
		VALUES ($1, $2, $3, $4::jsonb, $5, $6, $7, NULLIF($8, ''), 'requested', $9, $10, $11, NULLIF($12, ''))
		ON CONFLICT (zone_id, idempotency_key) DO NOTHING
		RETURNING id::text, zone_id::text, challenge_fqdn, value_fingerprint,
			COALESCE(protected_value::text, ''), COALESCE(protected_value_key_id, ''),
			owner, requester_identity,
			COALESCE(certificate_request_id, ''), status, ttl, present_requested_at,
			desired_generation, COALESCE(delivery_id, ''), agent_acknowledged_at, observation_pending_at, observed_at,
			cleanup_requested_at, cleanup_generation, cleanup_delivered_at, cleaned_at,
			COALESCE(failure_code, ''), COALESCE(failure_reason, ''), expires_at, idempotency_key,
			COALESCE(correlation_id, ''), created_at, updated_at`,
		normalized.ZoneID, normalized.ChallengeFQDN, normalized.ValueFingerprint, normalized.ProtectedValue, normalized.ProtectedValueKeyID,
		normalized.Owner, normalized.RequesterIdentity, normalized.CertificateRequestID, normalized.TTL, normalized.ExpiresAt.UTC(),
		normalized.IdempotencyKey, normalized.CorrelationID))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			retained, replayErr := getACMEDNS01ChallengeIntentByIdempotencyTx(ctx, tx, normalized.ZoneID, normalized.IdempotencyKey, true)
			if replayErr != nil {
				return ACMEDNS01ChallengeIntent{}, replayErr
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
			if err := tx.Commit(); err != nil {
				return ACMEDNS01ChallengeIntent{}, err
			}
			return retained, nil
		}
		mapped := mapWriteErr(err)
		if errors.Is(mapped, ErrDuplicate) {
			return ACMEDNS01ChallengeIntent{}, ErrConflict
		}
		return ACMEDNS01ChallengeIntent{}, mapped
	}
	event.ObjectType = "acme_dns01_challenge_intent"
	event.ObjectID = intent.ID
	event.AfterValue = acmeDNS01ChallengeIntentAuditValue(intent)
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return ACMEDNS01ChallengeIntent{}, err
	}
	if err := tx.Commit(); err != nil {
		return ACMEDNS01ChallengeIntent{}, err
	}
	return intent, nil
}

func (s *PostgresStore) GetACMEDNS01ChallengeIntent(ctx context.Context, id string) (ACMEDNS01ChallengeIntent, error) {
	return getACMEDNS01ChallengeIntentTx(ctx, s.db, id, false)
}

func (s *PostgresStore) ListRequestedACMEDNS01ChallengeIntentProtectedValues(ctx context.Context, zoneID string, now time.Time) ([]ACMEDNS01ChallengeIntentProtectedValue, error) {
	if zoneID == "" || zoneID != strings.TrimSpace(zoneID) {
		return nil, ErrConflict
	}
	var err error
	now, err = normalizeACMEDNS01ChallengeIntentListNow(now)
	if err != nil {
		return nil, err
	}
	zone, err := s.getZone(ctx, s.db, zoneID)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, acmeDNS01ChallengeIntentSelect+`
		 WHERE zone_id = $1
		   AND status = 'requested'
		   AND desired_generation IS NULL
		   AND delivery_id IS NULL
		   AND agent_acknowledged_at IS NULL
		   AND observation_pending_at IS NULL
		   AND observed_at IS NULL
		   AND cleanup_requested_at IS NULL
		   AND cleanup_generation IS NULL
		   AND cleanup_delivered_at IS NULL
		   AND cleaned_at IS NULL
		   AND failure_code IS NULL
		   AND failure_reason IS NULL
		   AND expires_at > $2
		 ORDER BY challenge_fqdn ASC, value_fingerprint ASC, id ASC`, zoneID, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	values := []ACMEDNS01ChallengeIntentProtectedValue{}
	for rows.Next() {
		intent, err := scanACMEDNS01ChallengeIntent(rows)
		if err != nil {
			return nil, err
		}
		if !acmeDNS01ChallengeIntentHasRequestedPublicationProof(intent, zone.Name) {
			continue
		}
		values = append(values, acmeDNS01ChallengeIntentProtectedValue(intent))
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return values, nil
}

func (s *PostgresStore) ListCleanupRequestedACMEDNS01ChallengeIntentProtectedValues(ctx context.Context, zoneID string, now time.Time) ([]ACMEDNS01ChallengeIntentProtectedValue, error) {
	if zoneID == "" || zoneID != strings.TrimSpace(zoneID) {
		return nil, ErrConflict
	}
	if _, err := normalizeACMEDNS01ChallengeIntentListNow(now); err != nil {
		return nil, err
	}
	zone, err := s.getZone(ctx, s.db, zoneID)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, acmeDNS01ChallengeIntentSelect+`
		 WHERE zone_id = $1
		   AND status = 'cleanup_requested'
		   AND desired_generation > 0
		   AND delivery_id IS NOT NULL
		   AND agent_acknowledged_at IS NOT NULL
		   AND observation_pending_at IS NOT NULL
		   AND observed_at IS NOT NULL
		   AND cleanup_requested_at IS NOT NULL
		   AND cleanup_generation IS NULL
		   AND cleanup_delivered_at IS NULL
		   AND cleaned_at IS NULL
		   AND failure_code IS NULL
		   AND failure_reason IS NULL
		 ORDER BY challenge_fqdn ASC, value_fingerprint ASC, id ASC`, zoneID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	values := []ACMEDNS01ChallengeIntentProtectedValue{}
	for rows.Next() {
		intent, err := scanACMEDNS01ChallengeIntent(rows)
		if err != nil {
			return nil, err
		}
		if !acmeDNS01ChallengeIntentHasCleanupPublicationProof(intent, zone.Name) {
			continue
		}
		values = append(values, acmeDNS01ChallengeIntentProtectedValue(intent))
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return values, nil
}

func (s *PostgresStore) CompileACMEDNS01ChallengeIntentDesiredState(ctx context.Context, zoneID string, input ACMEDNS01ChallengeIntentDesiredStateCompile, event audit.Event) (models.ZoneDesiredState, []ACMEDNS01ChallengeIntent, error) {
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
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return models.ZoneDesiredState{}, nil, err
	}
	defer rollback(tx)
	zone, err := zoneForDesiredState(ctx, tx, zoneID, true)
	if err != nil {
		return models.ZoneDesiredState{}, nil, err
	}
	current, managed, err := zoneDesiredStateTx(ctx, tx, zone)
	if err != nil {
		return models.ZoneDesiredState{}, nil, err
	}
	if !managed || current.ZoneGeneration <= 0 || current.ZoneName != dns.CanonicalZoneName(zone.Name) {
		return models.ZoneDesiredState{}, nil, ErrConflict
	}
	actual, err := zoneDesiredStateFromDatabase(ctx, tx, zone, current.ZoneGeneration, true)
	if err != nil {
		return models.ZoneDesiredState{}, nil, err
	}
	if actual.DesiredZoneHash != current.DesiredZoneHash {
		return models.ZoneDesiredState{}, nil, ErrZoneDesiredStateDrift
	}
	retained := make([]ACMEDNS01ChallengeIntent, 0, len(values))
	for _, value := range values {
		intent, err := getACMEDNS01ChallengeIntentTx(ctx, tx, value.ID, true)
		if err != nil {
			return models.ZoneDesiredState{}, nil, err
		}
		retained = append(retained, intent)
	}
	now := time.Now().UTC()
	next, updated, err := compileACMEDNS01ChallengeIntentDesiredState(current, values, retained, now, desiredInput)
	if err != nil {
		return models.ZoneDesiredState{}, nil, err
	}
	if err := applyZoneDesiredStateRecordProjectionTx(ctx, tx, zone, current, next); err != nil {
		return models.ZoneDesiredState{}, nil, err
	}
	recordSetsJSON, err := json.Marshal(next.RecordSets)
	if err != nil {
		return models.ZoneDesiredState{}, nil, err
	}
	result, err := tx.ExecContext(ctx, `
		UPDATE zone_desired_states
		   SET zone_generation = $2,
		       desired_zone_hash = $3,
		       schema_version = $4,
		       canonicalizer_version = $5,
		       record_sets = $6::jsonb
		 WHERE zone_id = $1`,
		zoneID, next.ZoneGeneration, next.DesiredZoneHash, next.SchemaVersion, next.CanonicalizerVersion, string(recordSetsJSON))
	if err != nil {
		return models.ZoneDesiredState{}, nil, mapWriteErr(err)
	}
	if affected, err := result.RowsAffected(); err != nil || affected != 1 {
		return models.ZoneDesiredState{}, nil, ErrConflict
	}
	storedUpdated := make([]ACMEDNS01ChallengeIntent, 0, len(updated))
	for _, intent := range updated {
		before, ok := findACMEDNS01ChallengeIntentByID(retained, intent.ID)
		if !ok {
			return models.ZoneDesiredState{}, nil, ErrConflict
		}
		stored, err := scanACMEDNS01ChallengeIntent(tx.QueryRowContext(ctx, `
			UPDATE acme_dns01_challenge_intents
			   SET status = 'desired',
			       desired_generation = $2,
			       delivery_id = $3
			 WHERE id = $1
			   AND status = 'requested'
			   AND desired_generation IS NULL
			   AND delivery_id IS NULL
			   AND agent_acknowledged_at IS NULL
			   AND observation_pending_at IS NULL
			   AND observed_at IS NULL
			   AND cleanup_requested_at IS NULL
			   AND cleanup_generation IS NULL
			   AND cleanup_delivered_at IS NULL
			   AND cleaned_at IS NULL
			   AND failure_code IS NULL
			   AND failure_reason IS NULL
			   AND now() > present_requested_at
			   AND expires_at > now()
			RETURNING id::text, zone_id::text, challenge_fqdn, value_fingerprint,
				COALESCE(protected_value::text, ''), COALESCE(protected_value_key_id, ''),
				owner, requester_identity,
				COALESCE(certificate_request_id, ''), status, ttl, present_requested_at,
				desired_generation, COALESCE(delivery_id, ''), agent_acknowledged_at, observation_pending_at, observed_at,
				cleanup_requested_at, cleanup_generation, cleanup_delivered_at, cleaned_at,
				COALESCE(failure_code, ''), COALESCE(failure_reason, ''), expires_at, idempotency_key,
				COALESCE(correlation_id, ''), created_at, updated_at`,
			intent.ID, intent.DesiredGeneration, intent.DeliveryID))
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return models.ZoneDesiredState{}, nil, ErrConflict
			}
			return models.ZoneDesiredState{}, nil, mapWriteErr(err)
		}
		intentEvent := event
		intentEvent.ObjectType = "acme_dns01_challenge_intent"
		intentEvent.ObjectID = stored.ID
		intentEvent.BeforeValue = acmeDNS01ChallengeIntentAuditValue(before)
		intentEvent.AfterValue = acmeDNS01ChallengeIntentAuditValue(stored)
		if err := appendAuditTx(ctx, tx, intentEvent); err != nil {
			return models.ZoneDesiredState{}, nil, err
		}
		storedUpdated = append(storedUpdated, stored)
	}
	updated = storedUpdated
	if err := tx.Commit(); err != nil {
		return models.ZoneDesiredState{}, nil, err
	}
	return next, updated, nil
}

func (s *PostgresStore) CompileACMEDNS01ChallengeIntentCleanupDesiredState(ctx context.Context, zoneID string, input ACMEDNS01ChallengeIntentDesiredStateCompile, event audit.Event) (models.ZoneDesiredState, []ACMEDNS01ChallengeIntent, error) {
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
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return models.ZoneDesiredState{}, nil, err
	}
	defer rollback(tx)
	zone, err := zoneForDesiredState(ctx, tx, zoneID, true)
	if err != nil {
		return models.ZoneDesiredState{}, nil, err
	}
	current, managed, err := zoneDesiredStateTx(ctx, tx, zone)
	if err != nil {
		return models.ZoneDesiredState{}, nil, err
	}
	if !managed || current.ZoneGeneration <= 0 || current.ZoneName != dns.CanonicalZoneName(zone.Name) {
		return models.ZoneDesiredState{}, nil, ErrConflict
	}
	actual, err := zoneDesiredStateFromDatabase(ctx, tx, zone, current.ZoneGeneration, true)
	if err != nil {
		return models.ZoneDesiredState{}, nil, err
	}
	if actual.DesiredZoneHash != current.DesiredZoneHash {
		return models.ZoneDesiredState{}, nil, ErrZoneDesiredStateDrift
	}
	retained := make([]ACMEDNS01ChallengeIntent, 0, len(values))
	for _, value := range values {
		intent, err := getACMEDNS01ChallengeIntentTx(ctx, tx, value.ID, true)
		if err != nil {
			return models.ZoneDesiredState{}, nil, err
		}
		retained = append(retained, intent)
	}
	now := time.Now().UTC()
	next, updated, err := compileACMEDNS01ChallengeIntentCleanupDesiredState(current, values, retained, now, desiredInput)
	if err != nil {
		return models.ZoneDesiredState{}, nil, err
	}
	if err := applyZoneDesiredStateRecordProjectionTx(ctx, tx, zone, current, next); err != nil {
		return models.ZoneDesiredState{}, nil, err
	}
	recordSetsJSON, err := json.Marshal(next.RecordSets)
	if err != nil {
		return models.ZoneDesiredState{}, nil, err
	}
	result, err := tx.ExecContext(ctx, `
		UPDATE zone_desired_states
		   SET zone_generation = $2,
		       desired_zone_hash = $3,
		       schema_version = $4,
		       canonicalizer_version = $5,
		       record_sets = $6::jsonb
		 WHERE zone_id = $1`,
		zoneID, next.ZoneGeneration, next.DesiredZoneHash, next.SchemaVersion, next.CanonicalizerVersion, string(recordSetsJSON))
	if err != nil {
		return models.ZoneDesiredState{}, nil, mapWriteErr(err)
	}
	if affected, err := result.RowsAffected(); err != nil || affected != 1 {
		return models.ZoneDesiredState{}, nil, ErrConflict
	}
	storedUpdated := make([]ACMEDNS01ChallengeIntent, 0, len(updated))
	for _, intent := range updated {
		before, ok := findACMEDNS01ChallengeIntentByID(retained, intent.ID)
		if !ok {
			return models.ZoneDesiredState{}, nil, ErrConflict
		}
		stored, err := scanACMEDNS01ChallengeIntent(tx.QueryRowContext(ctx, `
			UPDATE acme_dns01_challenge_intents
			   SET status = 'cleanup_desired',
			       cleanup_generation = $2,
			       delivery_id = $3
			 WHERE id = $1
			   AND status = 'cleanup_requested'
			   AND desired_generation > 0
			   AND $2 > desired_generation
			   AND delivery_id IS NOT NULL
			   AND agent_acknowledged_at IS NOT NULL
			   AND observation_pending_at IS NOT NULL
			   AND observed_at IS NOT NULL
			   AND cleanup_requested_at IS NOT NULL
			   AND cleanup_generation IS NULL
			   AND cleanup_delivered_at IS NULL
			   AND cleaned_at IS NULL
			   AND failure_code IS NULL
			   AND failure_reason IS NULL
			RETURNING id::text, zone_id::text, challenge_fqdn, value_fingerprint,
				COALESCE(protected_value::text, ''), COALESCE(protected_value_key_id, ''),
				owner, requester_identity,
				COALESCE(certificate_request_id, ''), status, ttl, present_requested_at,
				desired_generation, COALESCE(delivery_id, ''), agent_acknowledged_at, observation_pending_at, observed_at,
				cleanup_requested_at, cleanup_generation, cleanup_delivered_at, cleaned_at,
				COALESCE(failure_code, ''), COALESCE(failure_reason, ''), expires_at, idempotency_key,
				COALESCE(correlation_id, ''), created_at, updated_at`,
			intent.ID, intent.CleanupGeneration, intent.DeliveryID))
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return models.ZoneDesiredState{}, nil, ErrConflict
			}
			return models.ZoneDesiredState{}, nil, mapWriteErr(err)
		}
		intentEvent := event
		intentEvent.ObjectType = "acme_dns01_challenge_intent"
		intentEvent.ObjectID = stored.ID
		intentEvent.BeforeValue = acmeDNS01ChallengeIntentAuditValue(before)
		intentEvent.AfterValue = acmeDNS01ChallengeIntentAuditValue(stored)
		if err := appendAuditTx(ctx, tx, intentEvent); err != nil {
			return models.ZoneDesiredState{}, nil, err
		}
		storedUpdated = append(storedUpdated, stored)
	}
	updated = storedUpdated
	if err := tx.Commit(); err != nil {
		return models.ZoneDesiredState{}, nil, err
	}
	return next, updated, nil
}

func applyZoneDesiredStateRecordProjectionTx(ctx context.Context, tx *sql.Tx, zone models.Zone, current models.ZoneDesiredState, next models.ZoneDesiredState) error {
	nextByKey := make(map[string]models.ZoneDesiredRecordSet, len(next.RecordSets))
	keys := make([]string, 0, len(next.RecordSets)+len(current.RecordSets))
	seen := make(map[string]struct{}, len(next.RecordSets)+len(current.RecordSets))
	for _, recordSet := range next.RecordSets {
		key := dns.RecordSetKey(recordSet.Name, recordSet.Type)
		nextByKey[key] = recordSet
		if _, ok := seen[key]; !ok {
			keys = append(keys, key)
			seen[key] = struct{}{}
		}
	}
	for _, recordSet := range current.RecordSets {
		key := dns.RecordSetKey(recordSet.Name, recordSet.Type)
		if _, ok := seen[key]; !ok {
			keys = append(keys, key)
			seen[key] = struct{}{}
		}
	}
	sort.Strings(keys)
	operations := make([]models.ZoneChangeSetOperation, 0, len(keys))
	for _, key := range keys {
		if recordSet, ok := nextByKey[key]; ok {
			operations = append(operations, models.ZoneChangeSetOperation{
				Action: models.ZoneChangeSetReplace,
				Name:   recordSet.Name,
				Type:   recordSet.Type,
				TTL:    recordSet.TTL,
				Values: append([]string(nil), recordSet.Values...),
			})
			continue
		}
		name, recordType := splitZoneRecordSetKey(key)
		operations = append(operations, models.ZoneChangeSetOperation{
			Action: models.ZoneChangeSetDelete,
			Name:   name,
			Type:   recordType,
		})
	}
	if len(operations) == 0 {
		return nil
	}
	return applyZoneRecordOperationsTx(ctx, tx, zone, operations)
}

func splitZoneRecordSetKey(key string) (string, models.RecordType) {
	name, recordType, found := strings.Cut(key, "|")
	if !found {
		return key, ""
	}
	return name, models.RecordType(recordType)
}

func (s *PostgresStore) MarkACMEDNS01ChallengeIntentDesired(ctx context.Context, id string, input ACMEDNS01ChallengeIntentDesiredInput, event audit.Event) (ACMEDNS01ChallengeIntent, error) {
	if err := validateACMEDNS01ChallengeIntentAuditEvent(event, "acme_dns01.intent.desired"); err != nil {
		return ACMEDNS01ChallengeIntent{}, err
	}
	input, err := normalizeACMEDNS01ChallengeIntentDesiredInput(input)
	if err != nil {
		return ACMEDNS01ChallengeIntent{}, ErrConflict
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return ACMEDNS01ChallengeIntent{}, err
	}
	defer rollback(tx)
	before, err := getACMEDNS01ChallengeIntentTx(ctx, tx, id, true)
	if err != nil {
		return ACMEDNS01ChallengeIntent{}, err
	}
	now := time.Now().UTC()
	zone, err := s.getZone(ctx, tx, before.ZoneID)
	if err != nil {
		return ACMEDNS01ChallengeIntent{}, err
	}
	if !acmeDNS01ChallengeIntentHasRetainedPublicationIdentityProof(before, zone.Name) {
		return ACMEDNS01ChallengeIntent{}, ErrConflict
	}
	if before.Status == ACMEDNS01ChallengeIntentDesired {
		if acmeDNS01ChallengeIntentHasDesiredReplayProof(before, input) && !acmeDNS01ChallengeIntentExpired(before, now) {
			before.Replayed = true
			if err := tx.Commit(); err != nil {
				return ACMEDNS01ChallengeIntent{}, err
			}
			return before, nil
		}
		return ACMEDNS01ChallengeIntent{}, ErrConflict
	}
	if !acmeDNS01ChallengeIntentHasCleanRequestedProof(before) ||
		acmeDNS01ChallengeIntentExpired(before, now) ||
		!acmeDNS01ChallengeIntentCanAdvanceAt(before, now) {
		return ACMEDNS01ChallengeIntent{}, ErrConflict
	}
	desired, err := scanACMEDNS01ChallengeIntent(tx.QueryRowContext(ctx, `
		UPDATE acme_dns01_challenge_intents
		SET status = 'desired',
			desired_generation = $2,
			delivery_id = $3
		WHERE id = $1
		  AND status = 'requested'
		  AND desired_generation IS NULL
		  AND delivery_id IS NULL
		  AND agent_acknowledged_at IS NULL
		  AND observation_pending_at IS NULL
		  AND observed_at IS NULL
		  AND cleanup_requested_at IS NULL
		  AND cleanup_generation IS NULL
		  AND cleanup_delivered_at IS NULL
		  AND cleaned_at IS NULL
		  AND failure_code IS NULL
		  AND failure_reason IS NULL
		  AND now() > present_requested_at
		  AND expires_at > now()
		RETURNING id::text, zone_id::text, challenge_fqdn, value_fingerprint,
			COALESCE(protected_value::text, ''), COALESCE(protected_value_key_id, ''),
			owner, requester_identity,
			COALESCE(certificate_request_id, ''), status, ttl, present_requested_at,
			desired_generation, COALESCE(delivery_id, ''), agent_acknowledged_at, observation_pending_at, observed_at,
			cleanup_requested_at, cleanup_generation, cleanup_delivered_at, cleaned_at,
			COALESCE(failure_code, ''), COALESCE(failure_reason, ''), expires_at, idempotency_key,
			COALESCE(correlation_id, ''), created_at, updated_at`,
		id, input.DesiredGeneration, input.DeliveryID))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ACMEDNS01ChallengeIntent{}, ErrConflict
		}
		return ACMEDNS01ChallengeIntent{}, mapWriteErr(err)
	}
	event.ObjectType = "acme_dns01_challenge_intent"
	event.ObjectID = desired.ID
	event.BeforeValue = acmeDNS01ChallengeIntentAuditValue(before)
	event.AfterValue = acmeDNS01ChallengeIntentAuditValue(desired)
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return ACMEDNS01ChallengeIntent{}, err
	}
	if err := tx.Commit(); err != nil {
		return ACMEDNS01ChallengeIntent{}, err
	}
	return desired, nil
}

func findACMEDNS01ChallengeIntentByID(intents []ACMEDNS01ChallengeIntent, id string) (ACMEDNS01ChallengeIntent, bool) {
	for _, intent := range intents {
		if intent.ID == id {
			return intent, true
		}
	}
	return ACMEDNS01ChallengeIntent{}, false
}

func (s *PostgresStore) MarkACMEDNS01ChallengeIntentQueued(ctx context.Context, id string, event audit.Event) (ACMEDNS01ChallengeIntent, error) {
	if err := validateACMEDNS01ChallengeIntentAuditEvent(event, "acme_dns01.intent.queued"); err != nil {
		return ACMEDNS01ChallengeIntent{}, err
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return ACMEDNS01ChallengeIntent{}, err
	}
	defer rollback(tx)
	before, err := getACMEDNS01ChallengeIntentTx(ctx, tx, id, true)
	if err != nil {
		return ACMEDNS01ChallengeIntent{}, err
	}
	now := time.Now().UTC()
	zone, err := s.getZone(ctx, tx, before.ZoneID)
	if err != nil {
		return ACMEDNS01ChallengeIntent{}, err
	}
	if !acmeDNS01ChallengeIntentHasRetainedPublicationIdentityProof(before, zone.Name) {
		return ACMEDNS01ChallengeIntent{}, ErrConflict
	}
	if before.Status == ACMEDNS01ChallengeIntentQueued {
		if acmeDNS01ChallengeIntentHasCleanQueuedProof(before) && !acmeDNS01ChallengeIntentExpired(before, now) {
			before.Replayed = true
			if err := tx.Commit(); err != nil {
				return ACMEDNS01ChallengeIntent{}, err
			}
			return before, nil
		}
		return ACMEDNS01ChallengeIntent{}, ErrConflict
	}
	if !acmeDNS01ChallengeIntentHasCleanDesiredProof(before) ||
		acmeDNS01ChallengeIntentExpired(before, now) ||
		!acmeDNS01ChallengeIntentCanAdvanceAt(before, now) {
		return ACMEDNS01ChallengeIntent{}, ErrConflict
	}
	queued, err := scanACMEDNS01ChallengeIntent(tx.QueryRowContext(ctx, `
		UPDATE acme_dns01_challenge_intents
		SET status = 'queued'
		WHERE id = $1
		  AND status = 'desired'
		  AND desired_generation > 0
		  AND delivery_id IS NOT NULL
		  AND delivery_id = btrim(delivery_id)
		  AND char_length(delivery_id) BETWEEN 1 AND 128
		  AND delivery_id !~ '[[:cntrl:]]'
		  AND agent_acknowledged_at IS NULL
		  AND observation_pending_at IS NULL
		  AND observed_at IS NULL
		  AND cleanup_requested_at IS NULL
		  AND cleanup_generation IS NULL
		  AND cleanup_delivered_at IS NULL
		  AND cleaned_at IS NULL
		  AND failure_code IS NULL
		  AND failure_reason IS NULL
		  AND expires_at > now()
		RETURNING id::text, zone_id::text, challenge_fqdn, value_fingerprint,
			COALESCE(protected_value::text, ''), COALESCE(protected_value_key_id, ''),
			owner, requester_identity,
			COALESCE(certificate_request_id, ''), status, ttl, present_requested_at,
			desired_generation, COALESCE(delivery_id, ''), agent_acknowledged_at, observation_pending_at, observed_at,
			cleanup_requested_at, cleanup_generation, cleanup_delivered_at, cleaned_at,
			COALESCE(failure_code, ''), COALESCE(failure_reason, ''), expires_at, idempotency_key,
			COALESCE(correlation_id, ''), created_at, updated_at`, id))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ACMEDNS01ChallengeIntent{}, ErrConflict
		}
		return ACMEDNS01ChallengeIntent{}, mapWriteErr(err)
	}
	event.ObjectType = "acme_dns01_challenge_intent"
	event.ObjectID = queued.ID
	event.BeforeValue = acmeDNS01ChallengeIntentAuditValue(before)
	event.AfterValue = acmeDNS01ChallengeIntentAuditValue(queued)
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return ACMEDNS01ChallengeIntent{}, err
	}
	if err := tx.Commit(); err != nil {
		return ACMEDNS01ChallengeIntent{}, err
	}
	return queued, nil
}

func markACMEDNS01ChallengeIntentsQueuedForDeliveryTx(ctx context.Context, tx *sql.Tx, deliveryID string, generation int64, now time.Time, event audit.Event) (int, error) {
	queuedEvent := acmeDNS01ChallengeIntentQueuedEventFromDeliveryClaim(event)
	if err := validateACMEDNS01ChallengeIntentAuditEvent(queuedEvent, "acme_dns01.intent.queued"); err != nil {
		return 0, err
	}
	if generation <= 0 || !validACMEDNS01ChallengeIntentDeliveryID(deliveryID) {
		return 0, ErrConflict
	}
	rows, err := tx.QueryContext(ctx, acmeDNS01ChallengeIntentSelect+`
		 WHERE status = 'desired'
		   AND desired_generation = $1
		   AND delivery_id = $2
		 ORDER BY challenge_fqdn ASC, value_fingerprint ASC, id ASC
		 FOR UPDATE`, generation, deliveryID)
	if err != nil {
		return 0, err
	}
	intents := []ACMEDNS01ChallengeIntent{}
	for rows.Next() {
		intent, err := scanACMEDNS01ChallengeIntent(rows)
		if err != nil {
			rows.Close()
			return 0, err
		}
		intents = append(intents, intent)
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	queued := 0
	for _, before := range intents {
		retainedProof, err := acmeDNS01ChallengeIntentHasRetainedPublicationIdentityProofTx(ctx, tx, before)
		if err != nil {
			return 0, err
		}
		if !retainedProof {
			continue
		}
		if !acmeDNS01ChallengeIntentHasCleanDesiredProof(before) ||
			acmeDNS01ChallengeIntentExpired(before, now) ||
			!acmeDNS01ChallengeIntentCanAdvanceAt(before, now) {
			return 0, ErrConflict
		}
		intent, err := scanACMEDNS01ChallengeIntent(tx.QueryRowContext(ctx, `
			UPDATE acme_dns01_challenge_intents
			   SET status = 'queued'
			 WHERE id = $1
			   AND status = 'desired'
			   AND desired_generation = $2
			   AND delivery_id = $3
			   AND agent_acknowledged_at IS NULL
			   AND observation_pending_at IS NULL
			   AND observed_at IS NULL
			   AND cleanup_requested_at IS NULL
			   AND cleanup_generation IS NULL
			   AND cleanup_delivered_at IS NULL
			   AND cleaned_at IS NULL
			   AND failure_code IS NULL
			   AND failure_reason IS NULL
			   AND expires_at > $4
			RETURNING id::text, zone_id::text, challenge_fqdn, value_fingerprint,
				COALESCE(protected_value::text, ''), COALESCE(protected_value_key_id, ''),
				owner, requester_identity,
				COALESCE(certificate_request_id, ''), status, ttl, present_requested_at,
				desired_generation, COALESCE(delivery_id, ''), agent_acknowledged_at, observation_pending_at, observed_at,
				cleanup_requested_at, cleanup_generation, cleanup_delivered_at, cleaned_at,
				COALESCE(failure_code, ''), COALESCE(failure_reason, ''), expires_at, idempotency_key,
				COALESCE(correlation_id, ''), created_at, updated_at`,
			before.ID, generation, deliveryID, now))
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return 0, ErrConflict
			}
			return 0, mapWriteErr(err)
		}
		intentEvent := queuedEvent
		intentEvent.ObjectType = "acme_dns01_challenge_intent"
		intentEvent.ObjectID = intent.ID
		intentEvent.BeforeValue = acmeDNS01ChallengeIntentAuditValue(before)
		intentEvent.AfterValue = acmeDNS01ChallengeIntentAuditValue(intent)
		if err := appendAuditTx(ctx, tx, intentEvent); err != nil {
			return 0, err
		}
		queued++
	}
	return queued, nil
}

func markACMEDNS01ChallengeIntentsAgentAcknowledgedForDeliveryTx(ctx context.Context, tx *sql.Tx, deliveryID string, generation int64, now time.Time, event audit.Event) (int, error) {
	ackEvent := acmeDNS01ChallengeIntentAgentAcknowledgedEventFromNodeApply(event)
	if err := validateACMEDNS01ChallengeIntentAuditEvent(ackEvent, "acme_dns01.intent.agent_acknowledged"); err != nil {
		return 0, err
	}
	if generation <= 0 || !validACMEDNS01ChallengeIntentDeliveryID(deliveryID) {
		return 0, ErrConflict
	}
	rows, err := tx.QueryContext(ctx, acmeDNS01ChallengeIntentSelect+`
		 WHERE status = 'queued'
		   AND desired_generation = $1
		   AND delivery_id = $2
		   AND expires_at > $3
		 ORDER BY challenge_fqdn ASC, value_fingerprint ASC, id ASC
		 FOR UPDATE`, generation, deliveryID, now)
	if err != nil {
		return 0, err
	}
	intents := []ACMEDNS01ChallengeIntent{}
	for rows.Next() {
		intent, err := scanACMEDNS01ChallengeIntent(rows)
		if err != nil {
			rows.Close()
			return 0, err
		}
		intents = append(intents, intent)
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	acknowledged := 0
	for _, before := range intents {
		retainedProof, err := acmeDNS01ChallengeIntentHasRetainedPublicationIdentityProofTx(ctx, tx, before)
		if err != nil {
			return 0, err
		}
		if !retainedProof {
			continue
		}
		if !acmeDNS01ChallengeIntentHasCleanQueuedProof(before) ||
			!acmeDNS01ChallengeIntentCanAdvanceAt(before, now) {
			continue
		}
		intent, err := scanACMEDNS01ChallengeIntent(tx.QueryRowContext(ctx, `
				UPDATE acme_dns01_challenge_intents
				   SET status = 'agent_acknowledged',
				       agent_acknowledged_at = $4,
				       updated_at = $4
				 WHERE id = $1
				   AND status = 'queued'
				   AND desired_generation = $2
				   AND delivery_id = $3
			   AND agent_acknowledged_at IS NULL
			   AND observation_pending_at IS NULL
			   AND observed_at IS NULL
			   AND cleanup_requested_at IS NULL
			   AND cleanup_generation IS NULL
			   AND cleanup_delivered_at IS NULL
				   AND cleaned_at IS NULL
				   AND failure_code IS NULL
				   AND failure_reason IS NULL
				   AND $4 > present_requested_at
				   AND expires_at > $4
				RETURNING id::text, zone_id::text, challenge_fqdn, value_fingerprint,
					COALESCE(protected_value::text, ''), COALESCE(protected_value_key_id, ''),
					owner, requester_identity,
				COALESCE(certificate_request_id, ''), status, ttl, present_requested_at,
				desired_generation, COALESCE(delivery_id, ''), agent_acknowledged_at, observation_pending_at, observed_at,
				cleanup_requested_at, cleanup_generation, cleanup_delivered_at, cleaned_at,
					COALESCE(failure_code, ''), COALESCE(failure_reason, ''), expires_at, idempotency_key,
					COALESCE(correlation_id, ''), created_at, updated_at`,
			before.ID, generation, deliveryID, now))
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			return 0, mapWriteErr(err)
		}
		intentEvent := ackEvent
		intentEvent.ObjectType = "acme_dns01_challenge_intent"
		intentEvent.ObjectID = intent.ID
		intentEvent.BeforeValue = acmeDNS01ChallengeIntentAuditValue(before)
		intentEvent.AfterValue = acmeDNS01ChallengeIntentAuditValue(intent)
		if err := appendAuditTx(ctx, tx, intentEvent); err != nil {
			return 0, err
		}
		acknowledged++
	}
	return acknowledged, nil
}

func markACMEDNS01ChallengeIntentsObservationPendingForDeliveryTx(ctx context.Context, tx *sql.Tx, deliveryID string, generation int64, now time.Time, event audit.Event) (int, error) {
	pendingEvent := acmeDNS01ChallengeIntentObservationPendingEventFromNodeApply(event)
	if err := validateACMEDNS01ChallengeIntentAuditEvent(pendingEvent, "acme_dns01.intent.observation_pending"); err != nil {
		return 0, err
	}
	if generation <= 0 || !validACMEDNS01ChallengeIntentDeliveryID(deliveryID) {
		return 0, ErrConflict
	}
	rows, err := tx.QueryContext(ctx, acmeDNS01ChallengeIntentSelect+`
		 WHERE status = 'agent_acknowledged'
		   AND desired_generation = $1
		   AND delivery_id = $2
		   AND agent_acknowledged_at IS NOT NULL
		   AND expires_at > $3
		 ORDER BY challenge_fqdn ASC, value_fingerprint ASC, id ASC
		 FOR UPDATE`, generation, deliveryID, now)
	if err != nil {
		return 0, err
	}
	intents := []ACMEDNS01ChallengeIntent{}
	for rows.Next() {
		intent, err := scanACMEDNS01ChallengeIntent(rows)
		if err != nil {
			rows.Close()
			return 0, err
		}
		intents = append(intents, intent)
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	pending := 0
	for _, before := range intents {
		retainedProof, err := acmeDNS01ChallengeIntentHasRetainedPublicationIdentityProofTx(ctx, tx, before)
		if err != nil {
			return 0, err
		}
		if !retainedProof {
			continue
		}
		if !acmeDNS01ChallengeIntentHasCleanAgentAcknowledgedProof(before) ||
			!acmeDNS01ChallengeIntentCanAdvanceAt(before, now) {
			continue
		}
		intent, err := scanACMEDNS01ChallengeIntent(tx.QueryRowContext(ctx, `
				UPDATE acme_dns01_challenge_intents
				   SET status = 'observation_pending',
				       observation_pending_at = $4,
				       updated_at = $4
				 WHERE id = $1
				   AND status = 'agent_acknowledged'
				   AND desired_generation = $2
			   AND delivery_id = $3
			   AND agent_acknowledged_at IS NOT NULL
			   AND observation_pending_at IS NULL
			   AND observed_at IS NULL
			   AND cleanup_requested_at IS NULL
			   AND cleanup_generation IS NULL
			   AND cleanup_delivered_at IS NULL
				   AND cleaned_at IS NULL
				   AND failure_code IS NULL
				   AND failure_reason IS NULL
				   AND $4 > agent_acknowledged_at
				   AND expires_at > $4
				RETURNING id::text, zone_id::text, challenge_fqdn, value_fingerprint,
					COALESCE(protected_value::text, ''), COALESCE(protected_value_key_id, ''),
					owner, requester_identity,
				COALESCE(certificate_request_id, ''), status, ttl, present_requested_at,
				desired_generation, COALESCE(delivery_id, ''), agent_acknowledged_at, observation_pending_at, observed_at,
				cleanup_requested_at, cleanup_generation, cleanup_delivered_at, cleaned_at,
					COALESCE(failure_code, ''), COALESCE(failure_reason, ''), expires_at, idempotency_key,
					COALESCE(correlation_id, ''), created_at, updated_at`,
			before.ID, generation, deliveryID, now))
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			return 0, mapWriteErr(err)
		}
		intentEvent := pendingEvent
		intentEvent.ObjectType = "acme_dns01_challenge_intent"
		intentEvent.ObjectID = intent.ID
		intentEvent.BeforeValue = acmeDNS01ChallengeIntentAuditValue(before)
		intentEvent.AfterValue = acmeDNS01ChallengeIntentAuditValue(intent)
		if err := appendAuditTx(ctx, tx, intentEvent); err != nil {
			return 0, err
		}
		pending++
	}
	return pending, nil
}

func markACMEDNS01ChallengeIntentsCleanupDeliveredForDeliveryTx(ctx context.Context, tx *sql.Tx, deliveryID string, generation int64, now time.Time, event audit.Event) (int, error) {
	deliveredEvent := acmeDNS01ChallengeIntentCleanupDeliveredEventFromNodeApply(event)
	if err := validateACMEDNS01ChallengeIntentAuditEvent(deliveredEvent, "acme_dns01.intent.cleanup_delivered"); err != nil {
		return 0, err
	}
	if generation <= 0 || !validACMEDNS01ChallengeIntentDeliveryID(deliveryID) {
		return 0, ErrConflict
	}
	rows, err := tx.QueryContext(ctx, acmeDNS01ChallengeIntentSelect+`
		 WHERE status = 'cleanup_desired'
		   AND cleanup_generation = $1
		   AND cleanup_generation > desired_generation
		   AND delivery_id = $2
		 ORDER BY challenge_fqdn ASC, value_fingerprint ASC, id ASC
		 FOR UPDATE`, generation, deliveryID)
	if err != nil {
		return 0, err
	}
	intents := []ACMEDNS01ChallengeIntent{}
	for rows.Next() {
		intent, err := scanACMEDNS01ChallengeIntent(rows)
		if err != nil {
			rows.Close()
			return 0, err
		}
		intents = append(intents, intent)
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	delivered := 0
	for _, before := range intents {
		retainedProof, err := acmeDNS01ChallengeIntentHasRetainedPublicationIdentityProofTx(ctx, tx, before)
		if err != nil {
			return 0, err
		}
		if !retainedProof {
			continue
		}
		if !acmeDNS01ChallengeIntentHasCleanCleanupDesiredProof(before) ||
			!acmeDNS01ChallengeIntentCanAdvanceAt(before, now) {
			continue
		}
		intent, err := scanACMEDNS01ChallengeIntent(tx.QueryRowContext(ctx, `
				UPDATE acme_dns01_challenge_intents
				   SET status = 'cleanup_delivered',
				       cleanup_delivered_at = $4,
				       updated_at = $4
				 WHERE id = $1
				   AND status = 'cleanup_desired'
				   AND cleanup_generation = $2
			   AND cleanup_generation > desired_generation
			   AND delivery_id = $3
			   AND desired_generation > 0
			   AND agent_acknowledged_at IS NOT NULL
			   AND observation_pending_at IS NOT NULL
			   AND observed_at IS NOT NULL
			   AND cleanup_requested_at IS NOT NULL
			   AND cleanup_delivered_at IS NULL
				   AND cleaned_at IS NULL
				   AND failure_code IS NULL
				   AND failure_reason IS NULL
				   AND $4 > cleanup_requested_at
				RETURNING id::text, zone_id::text, challenge_fqdn, value_fingerprint,
					COALESCE(protected_value::text, ''), COALESCE(protected_value_key_id, ''),
					owner, requester_identity,
				COALESCE(certificate_request_id, ''), status, ttl, present_requested_at,
				desired_generation, COALESCE(delivery_id, ''), agent_acknowledged_at, observation_pending_at, observed_at,
				cleanup_requested_at, cleanup_generation, cleanup_delivered_at, cleaned_at,
					COALESCE(failure_code, ''), COALESCE(failure_reason, ''), expires_at, idempotency_key,
					COALESCE(correlation_id, ''), created_at, updated_at`,
			before.ID, generation, deliveryID, now))
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			return 0, mapWriteErr(err)
		}
		intentEvent := deliveredEvent
		intentEvent.ObjectType = "acme_dns01_challenge_intent"
		intentEvent.ObjectID = intent.ID
		intentEvent.BeforeValue = acmeDNS01ChallengeIntentAuditValue(before)
		intentEvent.AfterValue = acmeDNS01ChallengeIntentAuditValue(intent)
		if err := appendAuditTx(ctx, tx, intentEvent); err != nil {
			return 0, err
		}
		delivered++
	}
	return delivered, nil
}

func acmeDNS01ChallengeIntentHasRetainedPublicationIdentityProofTx(ctx context.Context, tx *sql.Tx, intent ACMEDNS01ChallengeIntent) (bool, error) {
	var zoneName string
	if err := tx.QueryRowContext(ctx, `SELECT name FROM zones WHERE id = $1`, intent.ZoneID).Scan(&zoneName); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	return acmeDNS01ChallengeIntentHasRetainedPublicationIdentityProof(intent, zoneName), nil
}

func (s *PostgresStore) ACMEDNS01ChallengeIntentHasRetainedPublicationIdentityProof(ctx context.Context, intent ACMEDNS01ChallengeIntent, zoneName string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	return acmeDNS01ChallengeIntentHasRetainedPublicationIdentityProof(intent, zoneName), nil
}

func (s *PostgresStore) MarkACMEDNS01ChallengeIntentsObserved(ctx context.Context, zoneID string, challengeFQDN string, valueFingerprint string, event audit.Event) ([]ACMEDNS01ChallengeIntent, error) {
	if err := validateACMEDNS01ChallengeIntentAuditEvent(event, "acme_dns01.intent.observed"); err != nil {
		return nil, err
	}
	zoneID, valueFingerprint, err := normalizeACMEDNS01ChallengeIntentTransitionScope(zoneID, valueFingerprint)
	if err != nil {
		return nil, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer rollback(tx)
	zone, err := s.getZone(ctx, tx, zoneID)
	if err != nil {
		return nil, err
	}
	challengeFQDN, err = normalizeACMEDNS01ChallengeFQDN(challengeFQDN, zone.Name)
	if err != nil {
		return nil, ErrConflict
	}
	now := time.Now().UTC()
	rows, err := tx.QueryContext(ctx, acmeDNS01ChallengeIntentSelect+`
		 WHERE zone_id = $1
		   AND challenge_fqdn = $2
		   AND value_fingerprint = $3
		   AND status IN ('observation_pending', 'observed')
		   AND desired_generation > 0
		   AND delivery_id IS NOT NULL
		   AND agent_acknowledged_at IS NOT NULL
		   AND observation_pending_at IS NOT NULL
		   AND cleanup_requested_at IS NULL
		   AND cleanup_generation IS NULL
		   AND cleanup_delivered_at IS NULL
		   AND cleaned_at IS NULL
		   AND failure_code IS NULL
		   AND failure_reason IS NULL
		   AND (
		       (status = 'observation_pending' AND observed_at IS NULL AND expires_at > $4)
		       OR (status = 'observed' AND observed_at IS NOT NULL)
		   )
		 ORDER BY challenge_fqdn ASC, value_fingerprint ASC, id ASC
		 FOR UPDATE`, zoneID, challengeFQDN, valueFingerprint, now)
	if err != nil {
		return nil, err
	}
	intents := []ACMEDNS01ChallengeIntent{}
	for rows.Next() {
		intent, err := scanACMEDNS01ChallengeIntent(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		intents = append(intents, intent)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	observed := make([]ACMEDNS01ChallengeIntent, 0, len(intents))
	for _, before := range intents {
		if !acmeDNS01ChallengeIntentHasRetainedPublicationIdentityProof(before, zone.Name) {
			continue
		}
		if before.Status == ACMEDNS01ChallengeIntentObserved {
			if acmeDNS01ChallengeIntentHasCleanObservedProof(before) {
				before.Replayed = true
				observed = append(observed, before)
			}
			continue
		}
		if !acmeDNS01ChallengeIntentHasCleanObservationPendingProof(before) ||
			!acmeDNS01ChallengeIntentCanAdvanceAt(before, now) {
			continue
		}
		intent, err := scanACMEDNS01ChallengeIntent(tx.QueryRowContext(ctx, `
			UPDATE acme_dns01_challenge_intents
			   SET status = 'observed',
			       observed_at = now()
			 WHERE id = $1
			   AND zone_id = $2
			   AND challenge_fqdn = $3
			   AND status = 'observation_pending'
			   AND value_fingerprint = $4
			   AND desired_generation > 0
			   AND delivery_id IS NOT NULL
			   AND agent_acknowledged_at IS NOT NULL
			   AND observation_pending_at IS NOT NULL
			   AND observed_at IS NULL
			   AND cleanup_requested_at IS NULL
			   AND cleanup_generation IS NULL
			   AND cleanup_delivered_at IS NULL
			   AND cleaned_at IS NULL
			   AND failure_code IS NULL
			   AND failure_reason IS NULL
			   AND now() > observation_pending_at
			   AND expires_at > now()
			RETURNING id::text, zone_id::text, challenge_fqdn, value_fingerprint,
				COALESCE(protected_value::text, ''), COALESCE(protected_value_key_id, ''),
				owner, requester_identity,
				COALESCE(certificate_request_id, ''), status, ttl, present_requested_at,
				desired_generation, COALESCE(delivery_id, ''), agent_acknowledged_at, observation_pending_at, observed_at,
				cleanup_requested_at, cleanup_generation, cleanup_delivered_at, cleaned_at,
				COALESCE(failure_code, ''), COALESCE(failure_reason, ''), expires_at, idempotency_key,
				COALESCE(correlation_id, ''), created_at, updated_at`,
			before.ID, zoneID, challengeFQDN, valueFingerprint))
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			return nil, mapWriteErr(err)
		}
		intentEvent := event
		intentEvent.ObjectType = "acme_dns01_challenge_intent"
		intentEvent.ObjectID = intent.ID
		intentEvent.BeforeValue = acmeDNS01ChallengeIntentAuditValue(before)
		intentEvent.AfterValue = acmeDNS01ChallengeIntentAuditValue(intent)
		if err := appendAuditTx(ctx, tx, intentEvent); err != nil {
			return nil, err
		}
		observed = append(observed, intent)
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return observed, nil
}

func (s *PostgresStore) MarkACMEDNS01ChallengeIntentsExpired(ctx context.Context, zoneID string, challengeFQDN string, valueFingerprint string, event audit.Event) ([]ACMEDNS01ChallengeIntent, error) {
	if err := validateACMEDNS01ChallengeIntentAuditEvent(event, "acme_dns01.intent.expired"); err != nil {
		return nil, err
	}
	zoneID, valueFingerprint, err := normalizeACMEDNS01ChallengeIntentTransitionScope(zoneID, valueFingerprint)
	if err != nil {
		return nil, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer rollback(tx)
	zone, err := s.getZone(ctx, tx, zoneID)
	if err != nil {
		return nil, err
	}
	challengeFQDN, err = normalizeACMEDNS01ChallengeFQDN(challengeFQDN, zone.Name)
	if err != nil {
		return nil, ErrConflict
	}
	now := time.Now().UTC()
	rows, err := tx.QueryContext(ctx, acmeDNS01ChallengeIntentSelect+`
		 WHERE zone_id = $1
		   AND challenge_fqdn = $2
		   AND value_fingerprint = $3
		   AND status IN ('requested', 'desired', 'queued', 'delivered', 'agent_acknowledged', 'observation_pending', 'expired')
		   AND (
		       status <> 'expired'
		       OR (
		           observed_at IS NULL
		           AND cleanup_requested_at IS NULL
		           AND cleanup_delivered_at IS NULL
		           AND cleaned_at IS NULL
		           AND cleanup_generation IS NULL
		           AND failure_code = 'ACME_DNS01_INTENT_EXPIRED'
		           AND failure_reason IS NOT NULL
		       )
		   )
		   AND (
		       status = 'expired'
		       OR (
		           observed_at IS NULL
		           AND cleanup_requested_at IS NULL
		           AND cleanup_generation IS NULL
		           AND cleanup_delivered_at IS NULL
		           AND cleaned_at IS NULL
		           AND failure_code IS NULL
		           AND failure_reason IS NULL
		       )
		   )
		 ORDER BY challenge_fqdn ASC, value_fingerprint ASC, id ASC
		 FOR UPDATE`, zoneID, challengeFQDN, valueFingerprint)
	if err != nil {
		return nil, err
	}
	intents := []ACMEDNS01ChallengeIntent{}
	for rows.Next() {
		intent, err := scanACMEDNS01ChallengeIntent(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		intents = append(intents, intent)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	expired := make([]ACMEDNS01ChallengeIntent, 0, len(intents))
	for _, before := range intents {
		if !acmeDNS01ChallengeIntentHasRetainedPublicationIdentityProof(before, zone.Name) {
			continue
		}
		if before.Status == ACMEDNS01ChallengeIntentExpired {
			if acmeDNS01ChallengeIntentHasExpiredReplayProof(before, now) {
				before.Replayed = true
				expired = append(expired, before)
			}
			continue
		}
		if !acmeDNS01ChallengeIntentCanExpire(before, now) ||
			!acmeDNS01ChallengeIntentCanAdvanceAt(before, now) {
			continue
		}
		intent, err := scanACMEDNS01ChallengeIntent(tx.QueryRowContext(ctx, `
			UPDATE acme_dns01_challenge_intents
			   SET status = 'expired',
			       failure_code = 'ACME_DNS01_INTENT_EXPIRED',
			       failure_reason = 'ACME DNS-01 challenge intent expired before authoritative observation'
			 WHERE id = $1
			   AND zone_id = $2
			   AND challenge_fqdn = $3
			   AND expires_at <= $4
			   AND value_fingerprint = $5
			   AND status IN ('requested', 'desired', 'queued', 'delivered', 'agent_acknowledged', 'observation_pending')
			   AND observed_at IS NULL
			   AND cleanup_requested_at IS NULL
			   AND cleanup_generation IS NULL
			   AND cleanup_delivered_at IS NULL
			   AND cleaned_at IS NULL
			   AND failure_code IS NULL
			   AND failure_reason IS NULL
			   AND (
			       (status = 'requested' AND desired_generation IS NULL AND delivery_id IS NULL AND agent_acknowledged_at IS NULL AND observation_pending_at IS NULL)
			    OR (status IN ('desired', 'queued', 'delivered') AND desired_generation > 0 AND delivery_id IS NOT NULL AND agent_acknowledged_at IS NULL AND observation_pending_at IS NULL)
			    OR (status = 'agent_acknowledged' AND desired_generation > 0 AND delivery_id IS NOT NULL AND agent_acknowledged_at IS NOT NULL AND observation_pending_at IS NULL)
			    OR (status = 'observation_pending' AND desired_generation > 0 AND delivery_id IS NOT NULL AND agent_acknowledged_at IS NOT NULL AND observation_pending_at IS NOT NULL)
			   )
			RETURNING id::text, zone_id::text, challenge_fqdn, value_fingerprint,
				COALESCE(protected_value::text, ''), COALESCE(protected_value_key_id, ''),
				owner, requester_identity,
				COALESCE(certificate_request_id, ''), status, ttl, present_requested_at,
				desired_generation, COALESCE(delivery_id, ''), agent_acknowledged_at, observation_pending_at, observed_at,
				cleanup_requested_at, cleanup_generation, cleanup_delivered_at, cleaned_at,
				COALESCE(failure_code, ''), COALESCE(failure_reason, ''), expires_at, idempotency_key,
				COALESCE(correlation_id, ''), created_at, updated_at`,
			before.ID, zoneID, challengeFQDN, now, valueFingerprint))
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			return nil, mapWriteErr(err)
		}
		intentEvent := event
		intentEvent.ObjectType = "acme_dns01_challenge_intent"
		intentEvent.ObjectID = intent.ID
		intentEvent.BeforeValue = acmeDNS01ChallengeIntentAuditValue(before)
		intentEvent.AfterValue = acmeDNS01ChallengeIntentAuditValue(intent)
		if err := appendAuditTx(ctx, tx, intentEvent); err != nil {
			return nil, err
		}
		expired = append(expired, intent)
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return expired, nil
}

func (s *PostgresStore) MarkACMEDNS01ChallengeIntentsCleanupRequested(ctx context.Context, zoneID string, challengeFQDN string, valueFingerprint string, event audit.Event) ([]ACMEDNS01ChallengeIntent, error) {
	if err := validateACMEDNS01ChallengeIntentAuditEvent(event, "acme_dns01.intent.cleanup_requested"); err != nil {
		return nil, err
	}
	zoneID, valueFingerprint, err := normalizeACMEDNS01ChallengeIntentTransitionScope(zoneID, valueFingerprint)
	if err != nil {
		return nil, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer rollback(tx)
	zone, err := s.getZone(ctx, tx, zoneID)
	if err != nil {
		return nil, err
	}
	challengeFQDN, err = normalizeACMEDNS01ChallengeFQDN(challengeFQDN, zone.Name)
	if err != nil {
		return nil, ErrConflict
	}
	now := time.Now().UTC()
	rows, err := tx.QueryContext(ctx, acmeDNS01ChallengeIntentSelect+`
		 WHERE zone_id = $1
		   AND challenge_fqdn = $2
		   AND value_fingerprint = $3
		   AND status IN ('observed', 'cleanup_requested', 'cleanup_desired')
		   AND desired_generation > 0
		   AND delivery_id IS NOT NULL
		   AND agent_acknowledged_at IS NOT NULL
		   AND observation_pending_at IS NOT NULL
		   AND observed_at IS NOT NULL
		   AND (
		       (
		           status = 'observed'
		           AND cleanup_requested_at IS NULL
		           AND cleanup_generation IS NULL
		           AND cleanup_delivered_at IS NULL
		           AND cleaned_at IS NULL
		           AND failure_code IS NULL
		           AND failure_reason IS NULL
		       )
		       OR (
		           cleanup_requested_at IS NOT NULL
		           AND (
		               (status = 'cleanup_requested' AND cleanup_generation IS NULL)
		               OR (status = 'cleanup_desired' AND cleanup_generation > 0)
		           )
		           AND cleanup_delivered_at IS NULL
		           AND cleaned_at IS NULL
		           AND failure_code IS NULL
		           AND failure_reason IS NULL
		       )
		   )
		 ORDER BY challenge_fqdn ASC, value_fingerprint ASC, id ASC
		 FOR UPDATE`, zoneID, challengeFQDN, valueFingerprint)
	if err != nil {
		return nil, err
	}
	intents := []ACMEDNS01ChallengeIntent{}
	for rows.Next() {
		intent, err := scanACMEDNS01ChallengeIntent(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		intents = append(intents, intent)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	requested := make([]ACMEDNS01ChallengeIntent, 0, len(intents))
	for _, before := range intents {
		if !acmeDNS01ChallengeIntentHasRetainedPublicationIdentityProof(before, zone.Name) {
			continue
		}
		if before.Status == ACMEDNS01ChallengeIntentCleanupRequested || before.Status == ACMEDNS01ChallengeIntentCleanupDesired {
			if !acmeDNS01ChallengeIntentHasCleanupRequestReplayProof(before) {
				continue
			}
			before.Replayed = true
			requested = append(requested, before)
			continue
		}
		if !acmeDNS01ChallengeIntentHasCleanObservedProof(before) ||
			!acmeDNS01ChallengeIntentCanAdvanceAt(before, now) {
			continue
		}
		intent, err := scanACMEDNS01ChallengeIntent(tx.QueryRowContext(ctx, `
			UPDATE acme_dns01_challenge_intents
			   SET status = 'cleanup_requested',
			       cleanup_requested_at = now()
			 WHERE id = $1
			   AND zone_id = $2
			   AND challenge_fqdn = $3
			   AND status = 'observed'
			   AND value_fingerprint = $4
			   AND desired_generation > 0
			   AND delivery_id IS NOT NULL
			   AND agent_acknowledged_at IS NOT NULL
			   AND observation_pending_at IS NOT NULL
			   AND observed_at IS NOT NULL
			   AND cleanup_requested_at IS NULL
			   AND cleanup_generation IS NULL
			   AND cleanup_delivered_at IS NULL
			   AND cleaned_at IS NULL
			   AND failure_code IS NULL
			   AND failure_reason IS NULL
			   AND now() > observed_at
			RETURNING id::text, zone_id::text, challenge_fqdn, value_fingerprint,
				COALESCE(protected_value::text, ''), COALESCE(protected_value_key_id, ''),
				owner, requester_identity,
				COALESCE(certificate_request_id, ''), status, ttl, present_requested_at,
				desired_generation, COALESCE(delivery_id, ''), agent_acknowledged_at, observation_pending_at, observed_at,
				cleanup_requested_at, cleanup_generation, cleanup_delivered_at, cleaned_at,
				COALESCE(failure_code, ''), COALESCE(failure_reason, ''), expires_at, idempotency_key,
				COALESCE(correlation_id, ''), created_at, updated_at`,
			before.ID, zoneID, challengeFQDN, valueFingerprint))
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			return nil, mapWriteErr(err)
		}
		intentEvent := event
		intentEvent.ObjectType = "acme_dns01_challenge_intent"
		intentEvent.ObjectID = intent.ID
		intentEvent.BeforeValue = acmeDNS01ChallengeIntentAuditValue(before)
		intentEvent.AfterValue = acmeDNS01ChallengeIntentAuditValue(intent)
		if err := appendAuditTx(ctx, tx, intentEvent); err != nil {
			return nil, err
		}
		requested = append(requested, intent)
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return requested, nil
}

func (s *PostgresStore) MarkStaleACMEDNS01ChallengeIntentsCleanupRequested(ctx context.Context, zoneID string, staleBefore time.Time, event audit.Event) ([]ACMEDNS01ChallengeIntent, error) {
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
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer rollback(tx)
	zone, err := s.getZone(ctx, tx, zoneID)
	if err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, acmeDNS01ChallengeIntentSelect+`
		 WHERE zone_id = $1
		   AND present_requested_at <= $2
		   AND status IN ('observed', 'cleanup_requested', 'cleanup_desired')
		   AND desired_generation > 0
		   AND delivery_id IS NOT NULL
		   AND agent_acknowledged_at IS NOT NULL
		   AND observation_pending_at IS NOT NULL
		   AND observed_at IS NOT NULL
		   AND (
		       (
		           status = 'observed'
		           AND cleanup_requested_at IS NULL
		           AND cleanup_generation IS NULL
		           AND cleanup_delivered_at IS NULL
		           AND cleaned_at IS NULL
		           AND failure_code IS NULL
		           AND failure_reason IS NULL
		       )
		       OR (
		           cleanup_requested_at IS NOT NULL
		           AND (
		               (status = 'cleanup_requested' AND cleanup_generation IS NULL)
		               OR (status = 'cleanup_desired' AND cleanup_generation > 0)
		           )
		           AND cleanup_delivered_at IS NULL
		           AND cleaned_at IS NULL
		           AND failure_code IS NULL
		           AND failure_reason IS NULL
		       )
		   )
		 ORDER BY challenge_fqdn ASC, value_fingerprint ASC, id ASC
		 FOR UPDATE`, zoneID, staleBefore)
	if err != nil {
		return nil, err
	}
	intents := []ACMEDNS01ChallengeIntent{}
	for rows.Next() {
		intent, err := scanACMEDNS01ChallengeIntent(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		intents = append(intents, intent)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	requested := make([]ACMEDNS01ChallengeIntent, 0, len(intents))
	for _, before := range intents {
		if !acmeDNS01ChallengeIntentHasRetainedPublicationIdentityProof(before, zone.Name) {
			continue
		}
		if before.Status == ACMEDNS01ChallengeIntentCleanupRequested || before.Status == ACMEDNS01ChallengeIntentCleanupDesired {
			if !acmeDNS01ChallengeIntentHasCleanupRequestReplayProof(before) {
				continue
			}
			before.Replayed = true
			requested = append(requested, before)
			continue
		}
		if !acmeDNS01ChallengeIntentHasCleanObservedProof(before) ||
			!acmeDNS01ChallengeIntentCanAdvanceAt(before, now) {
			continue
		}
		intent, err := scanACMEDNS01ChallengeIntent(tx.QueryRowContext(ctx, `
			UPDATE acme_dns01_challenge_intents
			   SET status = 'cleanup_requested',
			       cleanup_requested_at = now()
			 WHERE id = $1
			   AND zone_id = $2
			   AND status = 'observed'
			   AND present_requested_at <= $3
			   AND desired_generation > 0
			   AND delivery_id IS NOT NULL
			   AND agent_acknowledged_at IS NOT NULL
			   AND observation_pending_at IS NOT NULL
			   AND observed_at IS NOT NULL
			   AND cleanup_requested_at IS NULL
			   AND cleanup_generation IS NULL
			   AND cleanup_delivered_at IS NULL
			   AND cleaned_at IS NULL
			   AND failure_code IS NULL
			   AND failure_reason IS NULL
			   AND now() > observed_at
			RETURNING id::text, zone_id::text, challenge_fqdn, value_fingerprint,
				COALESCE(protected_value::text, ''), COALESCE(protected_value_key_id, ''),
				owner, requester_identity,
				COALESCE(certificate_request_id, ''), status, ttl, present_requested_at,
				desired_generation, COALESCE(delivery_id, ''), agent_acknowledged_at, observation_pending_at, observed_at,
				cleanup_requested_at, cleanup_generation, cleanup_delivered_at, cleaned_at,
				COALESCE(failure_code, ''), COALESCE(failure_reason, ''), expires_at, idempotency_key,
				COALESCE(correlation_id, ''), created_at, updated_at`,
			before.ID, zoneID, staleBefore))
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			return nil, mapWriteErr(err)
		}
		intentEvent := event
		intentEvent.ObjectType = "acme_dns01_challenge_intent"
		intentEvent.ObjectID = intent.ID
		intentEvent.BeforeValue = acmeDNS01ChallengeIntentAuditValue(before)
		intentEvent.AfterValue = acmeDNS01ChallengeIntentAuditValue(intent)
		if err := appendAuditTx(ctx, tx, intentEvent); err != nil {
			return nil, err
		}
		requested = append(requested, intent)
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return requested, nil
}

func (s *PostgresStore) MarkACMEDNS01ChallengeIntentsCleaned(ctx context.Context, zoneID string, challengeFQDN string, valueFingerprint string, event audit.Event) ([]ACMEDNS01ChallengeIntent, error) {
	if err := validateACMEDNS01ChallengeIntentAuditEvent(event, "acme_dns01.intent.cleaned"); err != nil {
		return nil, err
	}
	zoneID, valueFingerprint, err := normalizeACMEDNS01ChallengeIntentTransitionScope(zoneID, valueFingerprint)
	if err != nil {
		return nil, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer rollback(tx)
	zone, err := s.getZone(ctx, tx, zoneID)
	if err != nil {
		return nil, err
	}
	challengeFQDN, err = normalizeACMEDNS01ChallengeFQDN(challengeFQDN, zone.Name)
	if err != nil {
		return nil, ErrConflict
	}
	now := time.Now().UTC()
	rows, err := tx.QueryContext(ctx, acmeDNS01ChallengeIntentSelect+`
		 WHERE zone_id = $1
		   AND challenge_fqdn = $2
		   AND value_fingerprint = $3
		   AND status IN ('cleanup_delivered', 'cleaned')
		   AND desired_generation > 0
		   AND delivery_id IS NOT NULL
		   AND agent_acknowledged_at IS NOT NULL
		   AND observation_pending_at IS NOT NULL
		   AND observed_at IS NOT NULL
		   AND cleanup_requested_at IS NOT NULL
		   AND cleanup_generation IS NOT NULL
		   AND cleanup_generation > 0
		   AND cleanup_generation > desired_generation
		   AND cleanup_delivered_at IS NOT NULL
		   AND failure_code IS NULL
		   AND failure_reason IS NULL
		   AND (
		         (status = 'cleanup_delivered' AND cleaned_at IS NULL)
		      OR (status = 'cleaned' AND cleaned_at IS NOT NULL)
		   )
		 ORDER BY challenge_fqdn ASC, value_fingerprint ASC, id ASC
		 FOR UPDATE`, zoneID, challengeFQDN, valueFingerprint)
	if err != nil {
		return nil, err
	}
	intents := []ACMEDNS01ChallengeIntent{}
	for rows.Next() {
		intent, err := scanACMEDNS01ChallengeIntent(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		intents = append(intents, intent)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	cleaned := make([]ACMEDNS01ChallengeIntent, 0, len(intents))
	for _, before := range intents {
		if !acmeDNS01ChallengeIntentHasRetainedPublicationIdentityProof(before, zone.Name) {
			continue
		}
		if before.Status == ACMEDNS01ChallengeIntentCleaned {
			if !acmeDNS01ChallengeIntentHasCleanedReplayProof(before) {
				continue
			}
			before.Replayed = true
			cleaned = append(cleaned, before)
			continue
		}
		if !acmeDNS01ChallengeIntentHasCleanCleanupDeliveredProof(before) ||
			!acmeDNS01ChallengeIntentCanAdvanceAt(before, now) {
			continue
		}
		intent, err := scanACMEDNS01ChallengeIntent(tx.QueryRowContext(ctx, `
			UPDATE acme_dns01_challenge_intents
			   SET status = 'cleaned',
			       cleaned_at = now()
			 WHERE id = $1
			   AND zone_id = $2
			   AND challenge_fqdn = $3
			   AND status = 'cleanup_delivered'
			   AND value_fingerprint = $4
			   AND desired_generation > 0
			   AND delivery_id IS NOT NULL
			   AND agent_acknowledged_at IS NOT NULL
			   AND observation_pending_at IS NOT NULL
			   AND observed_at IS NOT NULL
			   AND cleanup_requested_at IS NOT NULL
			   AND cleanup_generation IS NOT NULL
			   AND cleanup_generation > 0
			   AND cleanup_generation > desired_generation
			   AND cleanup_delivered_at IS NOT NULL
			   AND cleaned_at IS NULL
			   AND failure_code IS NULL
			   AND failure_reason IS NULL
			   AND now() > cleanup_delivered_at
			RETURNING id::text, zone_id::text, challenge_fqdn, value_fingerprint,
				COALESCE(protected_value::text, ''), COALESCE(protected_value_key_id, ''),
				owner, requester_identity,
				COALESCE(certificate_request_id, ''), status, ttl, present_requested_at,
				desired_generation, COALESCE(delivery_id, ''), agent_acknowledged_at, observation_pending_at, observed_at,
				cleanup_requested_at, cleanup_generation, cleanup_delivered_at, cleaned_at,
				COALESCE(failure_code, ''), COALESCE(failure_reason, ''), expires_at, idempotency_key,
				COALESCE(correlation_id, ''), created_at, updated_at`,
			before.ID, zoneID, challengeFQDN, valueFingerprint))
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			return nil, mapWriteErr(err)
		}
		intentEvent := event
		intentEvent.ObjectType = "acme_dns01_challenge_intent"
		intentEvent.ObjectID = intent.ID
		intentEvent.BeforeValue = acmeDNS01ChallengeIntentAuditValue(before)
		intentEvent.AfterValue = acmeDNS01ChallengeIntentAuditValue(intent)
		if err := appendAuditTx(ctx, tx, intentEvent); err != nil {
			return nil, err
		}
		cleaned = append(cleaned, intent)
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return cleaned, nil
}

func getACMEDNS01ChallengeIntentTx(ctx context.Context, q queryer, id string, forUpdate bool) (ACMEDNS01ChallengeIntent, error) {
	id, err := normalizeACMEDNS01ChallengeIntentIDScope(id)
	if err != nil {
		return ACMEDNS01ChallengeIntent{}, err
	}
	query := acmeDNS01ChallengeIntentSelect + ` WHERE id = $1`
	if forUpdate {
		query += ` FOR UPDATE`
	}
	intent, err := scanACMEDNS01ChallengeIntent(q.QueryRowContext(ctx, query, id))
	if err != nil {
		return ACMEDNS01ChallengeIntent{}, mapReadErr(err)
	}
	return intent, nil
}

func getACMEDNS01ChallengeIntentByIdempotencyTx(ctx context.Context, q queryer, zoneID string, idempotencyKey string, forUpdate bool) (ACMEDNS01ChallengeIntent, error) {
	query := acmeDNS01ChallengeIntentSelect + ` WHERE zone_id = $1 AND idempotency_key = $2`
	if forUpdate {
		query += ` FOR UPDATE`
	}
	intent, err := scanACMEDNS01ChallengeIntent(q.QueryRowContext(ctx, query, zoneID, idempotencyKey))
	if err != nil {
		return ACMEDNS01ChallengeIntent{}, mapReadErr(err)
	}
	return intent, nil
}

func getActiveACMEDNS01ChallengeIntentByValueTx(ctx context.Context, q authQueryer, zoneID string, zoneName string, challengeFQDN string, valueFingerprint string, idempotencyKey string) (ACMEDNS01ChallengeIntent, error) {
	query := acmeDNS01ChallengeIntentSelect + `
		WHERE zone_id = $1
		  AND challenge_fqdn = $2
		  AND value_fingerprint = $3
		  AND idempotency_key <> $4
		  AND status IN (
		    'requested',
		    'desired',
		    'queued',
		    'delivered',
		    'agent_acknowledged',
		    'observation_pending',
		    'observed',
		    'cleanup_requested',
		    'cleanup_desired',
		    'cleanup_delivered',
		    'ambiguous'
		  )
		FOR UPDATE`
	rows, err := q.QueryContext(ctx, query, zoneID, challengeFQDN, valueFingerprint, idempotencyKey)
	if err != nil {
		return ACMEDNS01ChallengeIntent{}, err
	}
	defer rows.Close()
	for rows.Next() {
		intent, err := scanACMEDNS01ChallengeIntent(rows)
		if err != nil {
			return ACMEDNS01ChallengeIntent{}, err
		}
		if acmeDNS01ChallengeIntentHasRetainedPublicationIdentityProof(intent, zoneName) {
			return intent, nil
		}
	}
	if err := rows.Err(); err != nil {
		return ACMEDNS01ChallengeIntent{}, err
	}
	return ACMEDNS01ChallengeIntent{}, ErrNotFound
}

type acmeDNS01ChallengeIntentScanner interface {
	Scan(dest ...any) error
}

func scanACMEDNS01ChallengeIntent(row acmeDNS01ChallengeIntentScanner) (ACMEDNS01ChallengeIntent, error) {
	var intent ACMEDNS01ChallengeIntent
	var desiredGeneration sql.NullInt64
	var cleanupGeneration sql.NullInt64
	var presentRequestedAt, expiresAt, createdAt, updatedAt time.Time
	var agentAcknowledgedAt, observationPendingAt, observedAt, cleanupRequestedAt, cleanupDeliveredAt, cleanedAt sql.NullTime
	err := row.Scan(
		&intent.ID, &intent.ZoneID, &intent.ChallengeFQDN, &intent.ValueFingerprint,
		&intent.protectedValue, &intent.protectedValueKeyID, &intent.Owner, &intent.RequesterIdentity,
		&intent.CertificateRequestID, &intent.Status, &intent.TTL, &presentRequestedAt,
		&desiredGeneration, &intent.DeliveryID, &agentAcknowledgedAt, &observationPendingAt, &observedAt,
		&cleanupRequestedAt, &cleanupGeneration, &cleanupDeliveredAt, &cleanedAt,
		&intent.FailureCode, &intent.FailureReason, &expiresAt, &intent.IdempotencyKey,
		&intent.CorrelationID, &createdAt, &updatedAt,
	)
	if err != nil {
		return ACMEDNS01ChallengeIntent{}, err
	}
	intent.PresentRequestedAt = presentRequestedAt.UTC().Format(time.RFC3339Nano)
	if desiredGeneration.Valid {
		intent.DesiredGeneration = desiredGeneration.Int64
	}
	if agentAcknowledgedAt.Valid {
		intent.AgentAcknowledgedAt = agentAcknowledgedAt.Time.UTC().Format(time.RFC3339Nano)
	}
	if observationPendingAt.Valid {
		intent.ObservationPendingAt = observationPendingAt.Time.UTC().Format(time.RFC3339Nano)
	}
	if observedAt.Valid {
		intent.ObservedAt = observedAt.Time.UTC().Format(time.RFC3339Nano)
	}
	if cleanupRequestedAt.Valid {
		intent.CleanupRequestedAt = cleanupRequestedAt.Time.UTC().Format(time.RFC3339Nano)
	}
	if cleanupGeneration.Valid {
		intent.CleanupGeneration = cleanupGeneration.Int64
	}
	if cleanupDeliveredAt.Valid {
		intent.CleanupDeliveredAt = cleanupDeliveredAt.Time.UTC().Format(time.RFC3339Nano)
	}
	if cleanedAt.Valid {
		intent.CleanedAt = cleanedAt.Time.UTC().Format(time.RFC3339Nano)
	}
	intent.ExpiresAt = expiresAt.UTC().Format(time.RFC3339Nano)
	intent.CreatedAt = createdAt.UTC().Format(time.RFC3339Nano)
	intent.UpdatedAt = updatedAt.UTC().Format(time.RFC3339Nano)
	return intent, nil
}
