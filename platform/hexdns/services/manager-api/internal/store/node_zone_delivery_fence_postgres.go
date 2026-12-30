package store

import (
	"context"
	"database/sql"
	"errors"
	"math"
	"time"

	"hexdns.local/manager-api/internal/models"
)

func (s *PostgresStore) AllocateNodeDesiredStateZoneDeliveryFences(ctx context.Context, nodeID string, requests []NodeDesiredStateZoneDeliveryFenceRequest, notBefore time.Time, expiresAt time.Time) ([]models.DesiredStateZoneDeliveryFence, error) {
	normalized, err := normalizeNodeDesiredStateZoneDeliveryFenceRequests(requests, notBefore, expiresAt)
	if err != nil {
		return nil, err
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return nil, err
	}
	defer rollback(tx)

	var roles []models.NodeRole
	if err := tx.QueryRowContext(ctx, `
		SELECT COALESCE(array_to_json(roles)::text, '[]')
		FROM nodes WHERE id = $1 FOR UPDATE`, nodeID).Scan(&nodeRoleSliceJSON{target: &roles}); err != nil {
		return nil, mapReadErr(err)
	}
	if !nodeHasRole(roles, models.NodeRoleAuthPrimary) {
		return nil, zoneDeliveryFenceError(ErrZoneDeliveryFenceNodeRole)
	}

	out := make([]models.DesiredStateZoneDeliveryFence, 0, len(normalized))
	for _, request := range normalized {
		var zoneName string
		var generation sql.NullInt64
		var desiredHash sql.NullString
		err := tx.QueryRowContext(ctx, `
			SELECT zone.name, desired.zone_generation, desired.desired_zone_hash
			FROM zones AS zone
			LEFT JOIN zone_desired_states AS desired ON desired.zone_id = zone.id
			WHERE zone.id = $1
			FOR UPDATE OF zone`, request.ZoneID).Scan(&zoneName, &generation, &desiredHash)
		if err != nil {
			return nil, mapReadErr(err)
		}
		if !generation.Valid || generation.Int64 <= 0 || !desiredHash.Valid || zoneName != request.ZoneName ||
			generation.Int64 != request.ZoneGeneration || desiredHash.String != request.DesiredZoneHash {
			return nil, zoneDeliveryFenceError(ErrZoneDeliveryFenceStale)
		}

		sequence, err := allocateZoneDeliveryFenceSequenceTx(ctx, tx, request.ZoneID, nodeID, notBefore, expiresAt)
		if err != nil {
			return nil, err
		}
		out = append(out, desiredStateZoneDeliveryFence(request, sequence, notBefore, expiresAt))
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return out, nil
}

func allocateZoneDeliveryFenceSequenceTx(ctx context.Context, tx *sql.Tx, zoneID string, nodeID string, notBefore time.Time, expiresAt time.Time) (seedZoneDeliveryFenceSequence, error) {
	sequence := seedZoneDeliveryFenceSequence{ZoneID: zoneID}
	err := tx.QueryRowContext(ctx, `
		SELECT zone_id::text, assigned_node_id::text, zone_epoch, recovery_epoch, last_fencing_token, lease_expires_at
		FROM zone_desired_state_delivery_fence_sequences
		WHERE zone_id = $1 FOR UPDATE`, zoneID).Scan(
		&sequence.ZoneID, &sequence.AssignedNodeID, &sequence.ZoneEpoch,
		&sequence.RecoveryEpoch, &sequence.LastFencingToken, &sequence.LeaseExpiresAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		err = tx.QueryRowContext(ctx, `
			INSERT INTO zone_desired_state_delivery_fence_sequences (
				zone_id, assigned_node_id, zone_epoch, recovery_epoch, last_fencing_token, lease_expires_at
			) VALUES ($1, $2, 1, 1, 1, $3)
			RETURNING zone_id::text, assigned_node_id::text, zone_epoch, recovery_epoch, last_fencing_token, lease_expires_at`,
			zoneID, nodeID, expiresAt).Scan(
			&sequence.ZoneID, &sequence.AssignedNodeID, &sequence.ZoneEpoch,
			&sequence.RecoveryEpoch, &sequence.LastFencingToken, &sequence.LeaseExpiresAt,
		)
		if err != nil {
			return seedZoneDeliveryFenceSequence{}, mapWriteErr(err)
		}
		return sequence, nil
	}
	if err != nil {
		return seedZoneDeliveryFenceSequence{}, mapReadErr(err)
	}
	if sequence.AssignedNodeID != nodeID {
		if !notBefore.After(sequence.LeaseExpiresAt) {
			return seedZoneDeliveryFenceSequence{}, zoneDeliveryFenceError(ErrZoneDeliveryFenceOwnership)
		}
		if sequence.ZoneEpoch == math.MaxInt64 || sequence.RecoveryEpoch == math.MaxInt64 {
			return seedZoneDeliveryFenceSequence{}, ErrConflict
		}
		sequence.AssignedNodeID = nodeID
		sequence.ZoneEpoch++
		sequence.RecoveryEpoch++
	} else if notBefore.After(sequence.LeaseExpiresAt) {
		if sequence.RecoveryEpoch == math.MaxInt64 {
			return seedZoneDeliveryFenceSequence{}, ErrConflict
		}
		sequence.RecoveryEpoch++
	}
	if sequence.LastFencingToken == math.MaxInt64 {
		return seedZoneDeliveryFenceSequence{}, ErrConflict
	}
	sequence.LastFencingToken++
	if expiresAt.After(sequence.LeaseExpiresAt) {
		sequence.LeaseExpiresAt = expiresAt
	}
	if err := tx.QueryRowContext(ctx, `
		UPDATE zone_desired_state_delivery_fence_sequences
		   SET assigned_node_id = $2,
		       zone_epoch = $3,
		       recovery_epoch = $4,
		       last_fencing_token = $5,
		       lease_expires_at = $6,
		       updated_at = now()
		 WHERE zone_id = $1
		 RETURNING zone_id::text, assigned_node_id::text, zone_epoch, recovery_epoch, last_fencing_token, lease_expires_at`,
		zoneID, sequence.AssignedNodeID, sequence.ZoneEpoch, sequence.RecoveryEpoch,
		sequence.LastFencingToken, sequence.LeaseExpiresAt).Scan(
		&sequence.ZoneID, &sequence.AssignedNodeID, &sequence.ZoneEpoch,
		&sequence.RecoveryEpoch, &sequence.LastFencingToken, &sequence.LeaseExpiresAt,
	); err != nil {
		return seedZoneDeliveryFenceSequence{}, mapWriteErr(err)
	}
	return sequence, nil
}

func validateNodeDesiredStateZoneDeliveryFencesTx(ctx context.Context, tx *sql.Tx, nodeID string, input NodeDesiredStateSet) error {
	if len(input.ZoneDeliveryFences) == 0 {
		return nil
	}
	if err := validateNodeDesiredStateZoneDeliveryFencesForStorage(input); err != nil {
		return err
	}
	var roles []models.NodeRole
	if err := tx.QueryRowContext(ctx, `
		SELECT COALESCE(array_to_json(roles)::text, '[]')
		FROM nodes WHERE id = $1 FOR UPDATE`, nodeID).Scan(&nodeRoleSliceJSON{target: &roles}); err != nil {
		return mapReadErr(err)
	}
	if !nodeHasRole(roles, models.NodeRoleAuthPrimary) {
		return zoneDeliveryFenceError(ErrZoneDeliveryFenceNodeRole)
	}
	for _, fence := range input.ZoneDeliveryFences {
		var zoneName string
		var generation sql.NullInt64
		var desiredHash sql.NullString
		if err := tx.QueryRowContext(ctx, `
			SELECT zone.name, desired.zone_generation, desired.desired_zone_hash
			FROM zones AS zone
			LEFT JOIN zone_desired_states AS desired ON desired.zone_id = zone.id
			WHERE zone.id = $1
			FOR UPDATE OF zone`, fence.ZoneID).Scan(&zoneName, &generation, &desiredHash); err != nil {
			return mapReadErr(err)
		}
		if !generation.Valid || generation.Int64 <= 0 || !desiredHash.Valid || zoneName != fence.ZoneName ||
			generation.Int64 != fence.ZoneGeneration || desiredHash.String != fence.DesiredZoneHash {
			return zoneDeliveryFenceError(ErrZoneDeliveryFenceStale)
		}
		var assignedNodeID string
		var zoneEpoch int64
		var recoveryEpoch int64
		var lastFencingToken int64
		if err := tx.QueryRowContext(ctx, `
			SELECT assigned_node_id::text, zone_epoch, recovery_epoch, last_fencing_token
			FROM zone_desired_state_delivery_fence_sequences
			WHERE zone_id = $1 FOR UPDATE`, fence.ZoneID).Scan(
			&assignedNodeID, &zoneEpoch, &recoveryEpoch, &lastFencingToken,
		); err != nil {
			return mapReadErr(err)
		}
		if assignedNodeID != nodeID {
			return zoneDeliveryFenceError(ErrZoneDeliveryFenceOwnership)
		}
		if zoneEpoch != fence.ZoneEpoch || recoveryEpoch != fence.RecoveryEpoch || lastFencingToken != fence.FencingToken {
			return zoneDeliveryFenceError(ErrZoneDeliveryFenceStale)
		}
	}
	return nil
}
