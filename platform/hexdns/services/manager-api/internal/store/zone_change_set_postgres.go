package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/dns"
	"hexdns.local/manager-api/internal/models"
)

func (s *PostgresStore) GetZoneDesiredState(ctx context.Context, zoneID string) (models.ZoneDesiredState, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return models.ZoneDesiredState{}, err
	}
	defer rollback(tx)
	zone, err := zoneForDesiredState(ctx, tx, zoneID, false)
	if err != nil {
		return models.ZoneDesiredState{}, err
	}
	state, managed, err := zoneDesiredStateTx(ctx, tx, zone)
	if err != nil {
		return models.ZoneDesiredState{}, err
	}
	if managed {
		actual, err := zoneDesiredStateFromDatabase(ctx, tx, zone, state.ZoneGeneration, true)
		if err != nil {
			return models.ZoneDesiredState{}, err
		}
		if actual.DesiredZoneHash != state.DesiredZoneHash {
			return models.ZoneDesiredState{}, ErrZoneDesiredStateDrift
		}
	}
	if err := tx.Commit(); err != nil {
		return models.ZoneDesiredState{}, err
	}
	return state, nil
}

func (s *PostgresStore) IsZoneChangeSetManaged(ctx context.Context, zoneID string) (bool, error) {
	var zoneExists bool
	var managed bool
	err := s.db.QueryRowContext(ctx, `
		SELECT
			EXISTS (SELECT 1 FROM zones WHERE id = $1),
			EXISTS (SELECT 1 FROM zone_desired_states WHERE zone_id = $1)`, zoneID).Scan(&zoneExists, &managed)
	if err != nil {
		return false, err
	}
	if !zoneExists {
		return false, ErrNotFound
	}
	return managed, nil
}

func (s *PostgresStore) GetZoneChangeSet(ctx context.Context, changeSetID string) (models.ZoneChangeSetResult, error) {
	var noOp bool
	var stateJSON []byte
	var integrationKind string
	var integrationMetadataJSON []byte
	var integrationSourceGeneration sql.NullInt64
	var createdAt time.Time
	err := s.db.QueryRowContext(ctx, `
		SELECT no_op, result_state, COALESCE(integration_kind, ''), COALESCE(integration_metadata, '{}'::jsonb), integration_source_generation, created_at
		FROM zone_change_sets
		WHERE id = $1`, changeSetID).Scan(&noOp, &stateJSON, &integrationKind, &integrationMetadataJSON, &integrationSourceGeneration, &createdAt)
	if err != nil {
		return models.ZoneChangeSetResult{}, mapReadErr(err)
	}
	var state models.ZoneDesiredState
	if err := json.Unmarshal(stateJSON, &state); err != nil {
		return models.ZoneChangeSetResult{}, err
	}
	integrationMetadata, err := decodeIntegrationMetadata(integrationMetadataJSON)
	if err != nil {
		return models.ZoneChangeSetResult{}, err
	}
	return models.ZoneChangeSetResult{
		ZoneDesiredState:            cloneZoneDesiredState(state),
		ChangeSetID:                 changeSetID,
		NoOp:                        noOp,
		CreatedAt:                   createdAt.UTC().Format(time.RFC3339Nano),
		IntegrationKind:             strings.TrimSpace(integrationKind),
		IntegrationMetadata:         integrationMetadata,
		IntegrationSourceGeneration: nullInt64Value(integrationSourceGeneration),
	}, nil
}

func (s *PostgresStore) GetZoneChangeSetReplay(ctx context.Context, zoneID string, idempotencyKey string, requestHash string) (models.ZoneChangeSetResult, bool, error) {
	return zoneChangeSetReplayTx(ctx, s.db, zoneID, idempotencyKey, requestHash)
}

func (s *PostgresStore) ApplyZoneChangeSet(ctx context.Context, zoneID string, input ZoneChangeSetApply, event audit.Event) (models.ZoneChangeSetResult, error) {
	// The zone row is the writer fence. READ COMMITTED deliberately gives a
	// waiter a fresh snapshot after it acquires that fence, so a concurrent
	// winner is reported through the generation/hash stale contract instead of
	// leaking PostgreSQL SQLSTATE 40001 as an internal error.
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return models.ZoneChangeSetResult{}, err
	}
	defer rollback(tx)

	zone, err := zoneForDesiredState(ctx, tx, zoneID, true)
	if err != nil {
		return models.ZoneChangeSetResult{}, err
	}
	if replay, found, err := zoneChangeSetReplayTx(ctx, tx, zoneID, input.IdempotencyKey, input.RequestHash); err != nil {
		return models.ZoneChangeSetResult{}, err
	} else if found {
		if err := tx.Commit(); err != nil {
			return models.ZoneChangeSetResult{}, err
		}
		return replay, nil
	}
	if unresolved, err := zoneProviderMutationUnresolvedTx(ctx, tx, zoneID); err != nil {
		return models.ZoneChangeSetResult{}, err
	} else if unresolved {
		return models.ZoneChangeSetResult{}, ErrZoneProviderMutationUnresolved
	}

	current, managed, err := zoneDesiredStateTx(ctx, tx, zone)
	if err != nil {
		return models.ZoneChangeSetResult{}, err
	}
	if managed {
		actual, err := zoneDesiredStateFromDatabase(ctx, tx, zone, current.ZoneGeneration, true)
		if err != nil {
			return models.ZoneChangeSetResult{}, err
		}
		if actual.DesiredZoneHash != current.DesiredZoneHash {
			return models.ZoneChangeSetResult{}, ErrZoneDesiredStateDrift
		}
	}
	if current.ZoneGeneration != input.ExpectedZoneGeneration || current.DesiredZoneHash != input.ExpectedDesiredZoneHash {
		return models.ZoneChangeSetResult{}, &ZoneDesiredStateConflictError{Current: cloneZoneDesiredState(current)}
	}

	if key, required := removalRecordKey(input); required {
		// Under the same zone lock as the generation/hash fence. Include
		// non-integration edits, even if they restored the original values.
		var kind string
		var raw []byte
		err := tx.QueryRowContext(ctx, `
			SELECT COALESCE(integration_kind, ''), COALESCE(integration_metadata, '{}'::jsonb)
			FROM zone_change_sets
			WHERE zone_id = $1 AND NOT no_op AND after_record_set_hashes ? $2
			ORDER BY result_zone_generation DESC LIMIT 1`, zoneID, key).Scan(&kind, &raw)
		if errors.Is(err, sql.ErrNoRows) {
			return models.ZoneChangeSetResult{}, ErrRemovalOwnerConflict
		}
		if err != nil {
			return models.ZoneChangeSetResult{}, err
		}
		prior, err := decodeIntegrationMetadata(raw)
		if err != nil || !matchesRemovalOwner(input, kind, prior) {
			return models.ZoneChangeSetResult{}, ErrRemovalOwnerConflict
		}
	}
	next, beforeHashes, afterHashes, noOp, err := applyZoneChangeSetOperations(current, input.Operations)
	if err != nil {
		return models.ZoneChangeSetResult{}, &ZoneChangeSetValidationError{Cause: err}
	}
	if !noOp {
		if err := applyZoneRecordOperationsTx(ctx, tx, zone, input.Operations); err != nil {
			return models.ZoneChangeSetResult{}, err
		}
		recordSetsJSON, err := json.Marshal(next.RecordSets)
		if err != nil {
			return models.ZoneChangeSetResult{}, err
		}
		_, err = tx.ExecContext(ctx, `
			INSERT INTO zone_desired_states (
				zone_id, zone_generation, desired_zone_hash, schema_version, canonicalizer_version, record_sets
			)
			VALUES ($1, $2, $3, $4, $5, $6::jsonb)
			ON CONFLICT (zone_id)
			DO UPDATE SET
				zone_generation = EXCLUDED.zone_generation,
				desired_zone_hash = EXCLUDED.desired_zone_hash,
				schema_version = EXCLUDED.schema_version,
				canonicalizer_version = EXCLUDED.canonicalizer_version,
				record_sets = EXCLUDED.record_sets`,
			zoneID, next.ZoneGeneration, next.DesiredZoneHash, next.SchemaVersion, next.CanonicalizerVersion, string(recordSetsJSON))
		if err != nil {
			return models.ZoneChangeSetResult{}, mapWriteErr(err)
		}
	}

	operationsJSON, err := json.Marshal(input.Operations)
	if err != nil {
		return models.ZoneChangeSetResult{}, err
	}
	beforeJSON, err := json.Marshal(beforeHashes)
	if err != nil {
		return models.ZoneChangeSetResult{}, err
	}
	afterJSON, err := json.Marshal(afterHashes)
	if err != nil {
		return models.ZoneChangeSetResult{}, err
	}
	stateJSON, err := json.Marshal(next)
	if err != nil {
		return models.ZoneChangeSetResult{}, err
	}
	integrationKind := strings.TrimSpace(input.IntegrationKind)
	integrationMetadata := cloneIntegrationMetadata(input.IntegrationMetadata)
	if integrationMetadata == nil {
		integrationMetadata = map[string]any{}
	}
	integrationMetadataJSON, err := json.Marshal(integrationMetadata)
	if err != nil {
		return models.ZoneChangeSetResult{}, err
	}
	integrationSource := ""
	var integrationSourceGeneration int64
	if isSecureTransmissionIntegrationKind(integrationKind) {
		integrationSource = "hexdns"
		integrationSourceGeneration, err = allocateIntegrationSourceGenerationTx(ctx, tx, integrationSource)
		if err != nil {
			return models.ZoneChangeSetResult{}, err
		}
	}
	var changeSetID string
	var createdAt time.Time
	err = tx.QueryRowContext(ctx, `
		INSERT INTO zone_change_sets (
			zone_id, idempotency_key, request_hash, schema_version, canonicalizer_version,
			expected_zone_generation, expected_desired_zone_hash,
			result_zone_generation, result_desired_zone_hash,
			operations, before_record_set_hashes, after_record_set_hashes, result_state,
			no_op, actor_id, actor_type, integration_kind, integration_metadata,
			integration_source, integration_source_generation
		)
		VALUES (
			$1, $2, $3, $4, $5, $6, $7, $8, $9,
			$10::jsonb, $11::jsonb, $12::jsonb, $13::jsonb,
			$14, NULLIF($15, ''), NULLIF($16, ''), NULLIF($17, ''), $18::jsonb,
			NULLIF($19, ''), NULLIF($20, 0)
		)
		RETURNING id::text, created_at`,
		zoneID, input.IdempotencyKey, input.RequestHash, input.SchemaVersion, input.CanonicalizerVersion,
		input.ExpectedZoneGeneration, input.ExpectedDesiredZoneHash,
		next.ZoneGeneration, next.DesiredZoneHash,
		string(operationsJSON), string(beforeJSON), string(afterJSON), string(stateJSON),
		noOp, event.ActorID, event.ActorType, integrationKind, string(integrationMetadataJSON),
		integrationSource, integrationSourceGeneration).Scan(&changeSetID, &createdAt)
	if err != nil {
		return models.ZoneChangeSetResult{}, mapWriteErr(err)
	}

	event.ObjectID = zoneID
	event.BeforeValue = zoneStateAuditSummary(current, "", false, len(input.Operations))
	event.AfterValue = zoneStateAuditSummary(next, changeSetID, noOp, len(input.Operations))
	if event.Action == "" {
		event.Action = "zone.change_set.apply"
	}
	if event.Result == "" {
		event.Result = "success"
	}
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return models.ZoneChangeSetResult{}, err
	}
	if err := tx.Commit(); err != nil {
		return models.ZoneChangeSetResult{}, err
	}
	return models.ZoneChangeSetResult{
		ZoneDesiredState:            cloneZoneDesiredState(next),
		ChangeSetID:                 changeSetID,
		NoOp:                        noOp,
		CreatedAt:                   createdAt.UTC().Format(time.RFC3339Nano),
		IntegrationKind:             integrationKind,
		IntegrationMetadata:         integrationMetadata,
		IntegrationSourceGeneration: integrationSourceGeneration,
	}, nil
}

func zoneChangeSetReplayTx(ctx context.Context, q queryer, zoneID string, idempotencyKey string, requestHash string) (models.ZoneChangeSetResult, bool, error) {
	var storedHash string
	var changeSetID string
	var noOp bool
	var stateJSON []byte
	var integrationKind string
	var integrationMetadataJSON []byte
	var integrationSourceGeneration sql.NullInt64
	var createdAt time.Time
	err := q.QueryRowContext(ctx, `
		SELECT request_hash, id::text, no_op, result_state, COALESCE(integration_kind, ''), COALESCE(integration_metadata, '{}'::jsonb), integration_source_generation, created_at
		FROM zone_change_sets
		WHERE zone_id = $1 AND idempotency_key = $2`, zoneID, idempotencyKey).Scan(
		&storedHash, &changeSetID, &noOp, &stateJSON, &integrationKind, &integrationMetadataJSON, &integrationSourceGeneration, &createdAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return models.ZoneChangeSetResult{}, false, nil
	}
	if err != nil {
		return models.ZoneChangeSetResult{}, false, err
	}
	if storedHash != requestHash {
		return models.ZoneChangeSetResult{}, false, ErrZoneChangeSetIdempotency
	}
	var state models.ZoneDesiredState
	if err := json.Unmarshal(stateJSON, &state); err != nil {
		return models.ZoneChangeSetResult{}, false, err
	}
	integrationMetadata, err := decodeIntegrationMetadata(integrationMetadataJSON)
	if err != nil {
		return models.ZoneChangeSetResult{}, false, err
	}
	return models.ZoneChangeSetResult{
		ZoneDesiredState:            cloneZoneDesiredState(state),
		ChangeSetID:                 changeSetID,
		NoOp:                        noOp,
		Replayed:                    true,
		CreatedAt:                   createdAt.UTC().Format(time.RFC3339Nano),
		IntegrationKind:             strings.TrimSpace(integrationKind),
		IntegrationMetadata:         integrationMetadata,
		IntegrationSourceGeneration: nullInt64Value(integrationSourceGeneration),
	}, true, nil
}

func (s *PostgresStore) GetIntegrationSourceGeneration(ctx context.Context, source string) (int64, error) {
	source = strings.TrimSpace(source)
	if source == "" {
		return 0, nil
	}
	var generation int64
	err := s.db.QueryRowContext(ctx, `
		SELECT source_generation
		FROM integration_source_generations
		WHERE source = $1`, source).Scan(&generation)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return generation, nil
}

func (s *PostgresStore) ListIntegrationApplicationRecordChangeSets(ctx context.Context, source string) ([]models.ZoneChangeSetResult, error) {
	source = strings.TrimSpace(source)
	if source == "" {
		source = "hexdns"
	}
	return listIntegrationApplicationRecordChangeSetsTx(ctx, s.db, source)
}

func listIntegrationApplicationRecordChangeSetsTx(ctx context.Context, q authQueryer, source string) ([]models.ZoneChangeSetResult, error) {
	rows, err := q.QueryContext(ctx, `
		SELECT no_op, result_state, COALESCE(integration_kind, ''), COALESCE(integration_metadata, '{}'::jsonb),
		       integration_source_generation, id::text, created_at
		FROM zone_change_sets
		WHERE integration_source = $1
		  AND integration_kind IN ('hexshield_application_record', 'hexshield_application_record_removal')
		  AND integration_source_generation IS NOT NULL
		ORDER BY integration_source_generation ASC, created_at ASC, id ASC`, source)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.ZoneChangeSetResult{}
	for rows.Next() {
		var noOp bool
		var stateJSON []byte
		var integrationKind string
		var integrationMetadataJSON []byte
		var generation sql.NullInt64
		var changeSetID string
		var createdAt time.Time
		if err := rows.Scan(&noOp, &stateJSON, &integrationKind, &integrationMetadataJSON, &generation, &changeSetID, &createdAt); err != nil {
			return nil, err
		}
		var state models.ZoneDesiredState
		if err := json.Unmarshal(stateJSON, &state); err != nil {
			return nil, err
		}
		metadata, err := decodeIntegrationMetadata(integrationMetadataJSON)
		if err != nil {
			return nil, err
		}
		out = append(out, models.ZoneChangeSetResult{
			ZoneDesiredState:            cloneZoneDesiredState(state),
			ChangeSetID:                 changeSetID,
			NoOp:                        noOp,
			CreatedAt:                   createdAt.UTC().Format(time.RFC3339Nano),
			IntegrationKind:             strings.TrimSpace(integrationKind),
			IntegrationMetadata:         metadata,
			IntegrationSourceGeneration: nullInt64Value(generation),
		})
	}
	return out, rows.Err()
}

func (s *PostgresStore) GetSecureTransmissionProjection(ctx context.Context, source string) (models.SecureTransmissionProjection, error) {
	source = strings.TrimSpace(source)
	if source == "" {
		source = "hexdns"
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return models.SecureTransmissionProjection{}, err
	}
	defer rollback(tx)
	projection := models.SecureTransmissionProjection{}
	err = tx.QueryRowContext(ctx, `
		SELECT source_generation
		FROM integration_source_generations
		WHERE source = $1`, source).Scan(&projection.SourceGeneration)
	if errors.Is(err, sql.ErrNoRows) {
		projection.SourceGeneration = 0
	} else if err != nil {
		return models.SecureTransmissionProjection{}, err
	}
	changes, err := listIntegrationApplicationRecordChangeSetsTx(ctx, tx, source)
	if err != nil {
		return models.SecureTransmissionProjection{}, err
	}
	latest := map[string]models.ZoneChangeSetResult{}
	for _, change := range changes {
		key := secureTransmissionStoreBindingKey(change)
		if key == "" {
			continue
		}
		latest[key] = change
	}
	for _, change := range latest {
		zone, err := zoneForDesiredState(ctx, tx, change.ZoneID, false)
		if err != nil {
			return models.SecureTransmissionProjection{}, err
		}
		record := models.SecureTransmissionProjectionRecord{ChangeSet: change, Zone: zone}
		observed, err := scanZoneObservedState(tx.QueryRowContext(ctx, zoneObservedStateSelectSQL()+`
			WHERE zone_id = $1 AND fqdn = $2 AND record_type = $3
			  AND integration_source = $4 AND integration_source_generation > $5
			ORDER BY integration_source_generation DESC
			LIMIT 1`, change.ZoneID, hexStringFromMetadata(change.IntegrationMetadata, "fqdn"), hexStringFromMetadata(change.IntegrationMetadata, "recordType"), source, change.IntegrationSourceGeneration))
		if err == nil {
			record.ObservedState = &observed
		} else if !errors.Is(err, sql.ErrNoRows) {
			return models.SecureTransmissionProjection{}, err
		}
		projection.Records = append(projection.Records, record)
	}
	sort.SliceStable(projection.Records, func(i, j int) bool {
		return projection.Records[i].ChangeSet.IntegrationSourceGeneration < projection.Records[j].ChangeSet.IntegrationSourceGeneration
	})
	if err := tx.Commit(); err != nil {
		return models.SecureTransmissionProjection{}, err
	}
	return projection, nil
}

func allocateIntegrationSourceGenerationTx(ctx context.Context, tx *sql.Tx, source string) (int64, error) {
	var generation int64
	err := tx.QueryRowContext(ctx, `
		INSERT INTO integration_source_generations (source, source_generation)
		VALUES ($1, 1)
		ON CONFLICT (source)
		DO UPDATE SET source_generation = integration_source_generations.source_generation + 1,
		              updated_at = now()
		RETURNING source_generation`, source).Scan(&generation)
	return generation, err
}

func nullInt64Value(value sql.NullInt64) int64 {
	if !value.Valid {
		return 0
	}
	return value.Int64
}

func decodeIntegrationMetadata(data []byte) (map[string]any, error) {
	if len(data) == 0 {
		return nil, nil
	}
	var metadata map[string]any
	if err := json.Unmarshal(data, &metadata); err != nil {
		return nil, err
	}
	return cloneIntegrationMetadata(metadata), nil
}

func zoneForDesiredState(ctx context.Context, q queryer, zoneID string, forUpdate bool) (models.Zone, error) {
	query := `
		SELECT id::text, name, kind, status, default_ttl, COALESCE(soa_serial, 0), COALESCE(owner_team, ''), updated_at, 0
		FROM zones WHERE id = $1`
	if forUpdate {
		query += " FOR UPDATE"
	}
	var zone models.Zone
	err := q.QueryRowContext(ctx, query, zoneID).Scan(
		&zone.ID, &zone.Name, &zone.Type, &zone.Status, &zone.DefaultTTL, &zone.Serial, &zone.Owner,
		&sqlTime{target: &zone.LastChanged}, &zone.Records,
	)
	if err != nil {
		return models.Zone{}, mapReadErr(err)
	}
	return normalizeZoneForAPI(zone), nil
}

func zoneDesiredStateTx(ctx context.Context, q authQueryer, zone models.Zone) (models.ZoneDesiredState, bool, error) {
	var generation int64
	var desiredHash string
	var schemaVersion string
	var canonicalizerVersion string
	var recordSetsJSON []byte
	err := q.QueryRowContext(ctx, `
		SELECT zone_generation, desired_zone_hash, schema_version, canonicalizer_version, record_sets
		FROM zone_desired_states WHERE zone_id = $1`, zone.ID).Scan(
		&generation, &desiredHash, &schemaVersion, &canonicalizerVersion, &recordSetsJSON,
	)
	if errors.Is(err, sql.ErrNoRows) {
		state, err := zoneDesiredStateFromDatabase(ctx, q, zone, 0, false)
		return state, false, err
	}
	if err != nil {
		return models.ZoneDesiredState{}, false, err
	}
	var recordSets []models.ZoneDesiredRecordSet
	if err := json.Unmarshal(recordSetsJSON, &recordSets); err != nil {
		return models.ZoneDesiredState{}, false, zoneDesiredStateProjectionError(zone.ID, err)
	}
	if schemaVersion != models.ZoneChangeSetSchemaVersion || canonicalizerVersion != dns.CanonicalizerVersion {
		return models.ZoneDesiredState{}, false, zoneDesiredStateProjectionError(zone.ID, errors.New("unsupported stored schema or canonicalizer version"))
	}
	canonicalInput := make([]dns.RecordSet, 0, len(recordSets))
	for _, recordSet := range recordSets {
		canonicalInput = append(canonicalInput, dns.RecordSet{
			Name: recordSet.Name, Type: recordSet.Type, TTL: recordSet.TTL, Values: append([]string(nil), recordSet.Values...),
		})
	}
	canonical, err := desiredStateFromRecordSets(zone.ID, zone.Name, canonicalInput, generation, true)
	if err != nil {
		return models.ZoneDesiredState{}, false, zoneDesiredStateProjectionError(zone.ID, err)
	}
	if canonical.DesiredZoneHash != desiredHash || !equalZoneDesiredRecordSets(canonical.RecordSets, recordSets) {
		return models.ZoneDesiredState{}, false, zoneDesiredStateProjectionError(zone.ID, errors.New("stored projection does not match its canonical hash"))
	}
	return canonical, true, nil
}

func equalZoneDesiredRecordSets(left []models.ZoneDesiredRecordSet, right []models.ZoneDesiredRecordSet) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index].Name != right[index].Name || left[index].Type != right[index].Type ||
			left[index].TTL != right[index].TTL || left[index].RecordSetHash != right[index].RecordSetHash ||
			len(left[index].Values) != len(right[index].Values) {
			return false
		}
		for valueIndex := range left[index].Values {
			if left[index].Values[valueIndex] != right[index].Values[valueIndex] {
				return false
			}
		}
	}
	return true
}

func zoneDesiredStateFromDatabase(ctx context.Context, q authQueryer, zone models.Zone, generation int64, managed bool) (models.ZoneDesiredState, error) {
	records, err := listZoneDesiredRecords(ctx, q, zone.ID)
	if err != nil {
		return models.ZoneDesiredState{}, err
	}
	return desiredStateFromRecords(zone, records, generation, managed)
}

func listZoneDesiredRecords(ctx context.Context, q authQueryer, zoneID string) ([]models.DNSRecord, error) {
	rows, err := q.QueryContext(ctx, `
		SELECT
			rv.id::text, rs.zone_id::text, rs.name, rs.record_type, rs.ttl, rv.content,
			CASE WHEN rv.disabled THEN 'disabled' ELSE rs.status END,
			GREATEST(rs.updated_at, rv.updated_at),
			COALESCE(rv.metadata->>'owner', z.owner_team, '')
		FROM record_values rv
		JOIN record_sets rs ON rs.id = rv.record_set_id
		JOIN zones z ON z.id = rs.zone_id
		WHERE rs.zone_id = $1
			AND rv.disabled = false
			AND rs.status <> 'disabled'
			AND (
				CASE
					WHEN rv.metadata->>'managed_by' = 'acme_dns01' AND rv.metadata->>'status' IN ('active', 'pending') THEN rv.metadata->>'status'
					ELSE rs.status
				END
			) = 'active'
		ORDER BY rs.name, rs.record_type, rv.content`, zoneID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	records := make([]models.DNSRecord, 0)
	for rows.Next() {
		record, err := scanRecord(rows)
		if err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	return records, rows.Err()
}

func applyZoneRecordOperationsTx(ctx context.Context, tx *sql.Tx, zone models.Zone, operations []models.ZoneChangeSetOperation) error {
	for _, operation := range operations {
		owner := zone.Owner
		var existingOwner string
		err := tx.QueryRowContext(ctx, `
			SELECT COALESCE(rv.metadata->>'owner', '')
			FROM record_values rv
			JOIN record_sets rs ON rs.id = rv.record_set_id
			WHERE rs.zone_id = $1 AND rs.name = $2 AND rs.record_type = $3
				AND rv.disabled = false AND rs.status <> 'disabled'
			ORDER BY rv.id
			LIMIT 1`, zone.ID, operation.Name, operation.Type).Scan(&existingOwner)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if strings.TrimSpace(existingOwner) != "" {
			owner = existingOwner
		}

		if operation.Action == models.ZoneChangeSetDelete {
			_, err := tx.ExecContext(ctx, `
				UPDATE record_values SET disabled = true
				WHERE record_set_id = (
					SELECT id FROM record_sets WHERE zone_id = $1 AND name = $2 AND record_type = $3
				)`, zone.ID, operation.Name, operation.Type)
			if err != nil {
				return mapWriteErr(err)
			}
			_, err = tx.ExecContext(ctx, `
				UPDATE record_sets SET status = 'disabled'
				WHERE zone_id = $1 AND name = $2 AND record_type = $3`, zone.ID, operation.Name, operation.Type)
			if err != nil {
				return mapWriteErr(err)
			}
			continue
		}

		canonical, err := dns.CanonicalizeRecordSet(dns.RecordSet{Name: operation.Name, Type: operation.Type, TTL: operation.TTL, Values: operation.Values})
		if err != nil {
			return err
		}
		var recordSetID string
		err = tx.QueryRowContext(ctx, `
			INSERT INTO record_sets (zone_id, name, record_type, ttl, status)
			VALUES ($1, $2, $3, $4, 'active')
			ON CONFLICT (zone_id, name, record_type)
			DO UPDATE SET ttl = EXCLUDED.ttl, status = 'active'
			RETURNING id::text`, zone.ID, canonical.Name, canonical.Type, canonical.TTL).Scan(&recordSetID)
		if err != nil {
			return mapWriteErr(err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE record_values SET disabled = true WHERE record_set_id = $1`, recordSetID); err != nil {
			return mapWriteErr(err)
		}
		metadata, err := json.Marshal(map[string]string{"owner": owner})
		if err != nil {
			return err
		}
		for _, value := range canonical.Values {
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO record_values (record_set_id, content, metadata)
				VALUES ($1, $2, $3::jsonb)`, recordSetID, value, string(metadata)); err != nil {
				return mapWriteErr(err)
			}
		}
	}
	return nil
}

func ensureZoneLegacyMutationAllowedTx(ctx context.Context, tx *sql.Tx, zoneID string) error {
	var lockedID string
	if err := tx.QueryRowContext(ctx, `SELECT id::text FROM zones WHERE id = $1 FOR UPDATE`, zoneID).Scan(&lockedID); err != nil {
		return mapReadErr(err)
	}
	var managed bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM zone_desired_states WHERE zone_id = $1)`, zoneID).Scan(&managed); err != nil {
		return err
	}
	if managed {
		return ErrZoneChangeSetManaged
	}
	if unresolved, err := zoneProviderMutationUnresolvedTx(ctx, tx, zoneID); err != nil {
		return err
	} else if unresolved {
		return ErrZoneProviderMutationUnresolved
	}
	return nil
}

func zoneDesiredStateProjectionError(zoneID string, cause error) error {
	return fmt.Errorf("%w for zone %s: %v", ErrZoneDesiredStateDrift, zoneID, cause)
}
