package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/models"
)

func (s *PostgresStore) CreateNodeEnrollmentToken(ctx context.Context, input NodeEnrollmentTokenCreate, event audit.Event) (models.NodeEnrollmentToken, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return models.NodeEnrollmentToken{}, err
	}
	defer rollback(tx)

	token, err := insertNodeEnrollmentTokenTx(ctx, tx, input)
	if err != nil {
		return models.NodeEnrollmentToken{}, mapWriteErr(err)
	}
	event.ObjectID = token.ID
	event.AfterValue = token
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return models.NodeEnrollmentToken{}, err
	}
	if err := tx.Commit(); err != nil {
		return models.NodeEnrollmentToken{}, err
	}
	return token, nil
}

func (s *PostgresStore) ListNodeEnrollmentTokens(ctx context.Context) ([]models.NodeEnrollmentToken, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id::text, token_prefix, COALESCE(array_to_json(allowed_roles)::text, '[]'), COALESCE(allowed_site, ''),
		       expires_at, used_at, revoked_at, COALESCE(created_by, ''), created_at
		FROM node_enrollment_tokens
		ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.NodeEnrollmentToken{}
	for rows.Next() {
		token, err := scanNodeEnrollmentToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, token)
	}
	return out, rows.Err()
}

func (s *PostgresStore) RevokeNodeEnrollmentToken(ctx context.Context, id string, event audit.Event) (models.NodeEnrollmentToken, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return models.NodeEnrollmentToken{}, err
	}
	defer rollback(tx)
	var token models.NodeEnrollmentToken
	err = tx.QueryRowContext(ctx, `
		UPDATE node_enrollment_tokens
		SET revoked_at = COALESCE(revoked_at, now())
		WHERE id = $1
		RETURNING id::text, token_prefix, COALESCE(array_to_json(allowed_roles)::text, '[]'), COALESCE(allowed_site, ''),
		          expires_at, used_at, revoked_at, COALESCE(created_by, ''), created_at`, id).Scan(
		&token.ID,
		&token.TokenPrefix,
		&nodeRoleSliceJSON{target: &token.AllowedRoles},
		&token.AllowedSite,
		&nullableStringTime{target: &token.ExpiresAt},
		&nullableStringTime{target: &token.UsedAt},
		&nullableStringTime{target: &token.RevokedAt},
		&token.CreatedBy,
		&sqlTime{target: &token.CreatedAt},
	)
	if err != nil {
		return models.NodeEnrollmentToken{}, mapReadErr(err)
	}
	event.ObjectID = token.ID
	event.AfterValue = token
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return models.NodeEnrollmentToken{}, err
	}
	if err := tx.Commit(); err != nil {
		return models.NodeEnrollmentToken{}, err
	}
	return token, nil
}

func (s *PostgresStore) EnrollNode(ctx context.Context, input NodeEnroll, event audit.Event) (models.Node, NodeCredential, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return models.Node{}, NodeCredential{}, err
	}
	defer rollback(tx)

	var tokenID string
	var allowedRoles []models.NodeRole
	var allowedSite string
	err = tx.QueryRowContext(ctx, `
		SELECT id::text, COALESCE(array_to_json(allowed_roles)::text, '[]'), COALESCE(allowed_site, '')
		FROM node_enrollment_tokens
		WHERE token_hash = $1
		  AND used_at IS NULL
		  AND revoked_at IS NULL
		  AND (expires_at IS NULL OR expires_at > now())
		FOR UPDATE`, input.TokenHash).Scan(
		&tokenID,
		&nodeRoleSliceJSON{target: &allowedRoles},
		&allowedSite,
	)
	if err != nil {
		if mapReadErr(err) == ErrNotFound {
			var count int
			countErr := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM node_enrollment_tokens WHERE token_hash = $1`, input.TokenHash).Scan(&count)
			if countErr == nil && count > 0 {
				return models.Node{}, NodeCredential{}, ErrConflict
			}
		}
		return models.Node{}, NodeCredential{}, mapReadErr(err)
	}

	roles := input.Roles
	if len(roles) == 0 {
		roles = allowedRoles
	}
	if len(allowedRoles) > 0 && !nodeRolesAllowed(roles, allowedRoles) {
		return models.Node{}, NodeCredential{}, ErrConflict
	}
	site := strings.TrimSpace(input.Site)
	if site == "" {
		site = allowedSite
	}
	if allowedSite != "" && !strings.EqualFold(site, allowedSite) {
		return models.Node{}, NodeCredential{}, ErrConflict
	}

	node, err := insertNodeTx(ctx, tx, input, roles, site)
	if err != nil {
		return models.Node{}, NodeCredential{}, mapWriteErr(err)
	}
	credential, err := insertNodeCredentialTx(ctx, tx, node, input)
	if err != nil {
		return models.Node{}, NodeCredential{}, mapWriteErr(err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE node_enrollment_tokens SET used_at = now() WHERE id = $1`, tokenID); err != nil {
		return models.Node{}, NodeCredential{}, err
	}
	event.ObjectID = node.ID
	event.AfterValue = node
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return models.Node{}, NodeCredential{}, err
	}
	if err := tx.Commit(); err != nil {
		return models.Node{}, NodeCredential{}, err
	}
	return node, safeNodeCredential(credential), nil
}

func (s *PostgresStore) GetNodeCredentialByHash(ctx context.Context, tokenHash string) (NodeCredential, error) {
	var credential NodeCredential
	var expiresAt, revokedAt *time.Time
	var node models.Node
	err := s.db.QueryRowContext(ctx, `
		SELECT nc.id::text, nc.node_id::text, nc.token_hash, nc.token_prefix, nc.expires_at, nc.revoked_at, nc.created_at,
		       n.id::text, n.hostname, COALESCE(n.site, ''), COALESCE(n.management_ip::text, ''),
		       COALESCE(array_to_json(n.roles)::text, '[]'), COALESCE(array_to_json(n.capabilities)::text, '[]'),
		       n.status, COALESCE(n.agent_version, ''),
		       COALESCE(n.config_version, ''), COALESCE(n.last_known_good_version, ''),
		       n.last_heartbeat_at, n.credential_expires_at,
		       COALESCE(n.cert_fingerprint, ''), COALESCE(n.cert_subject, ''), n.cert_expires_at,
		       n.created_at, n.updated_at
		FROM node_credentials nc
		JOIN nodes n ON n.id = nc.node_id
		WHERE nc.token_hash = $1
		  AND nc.revoked_at IS NULL
		  AND (nc.expires_at IS NULL OR nc.expires_at > now())
		  AND n.status <> 'disabled'`, tokenHash).Scan(
		&credential.ID,
		&credential.NodeID,
		&credential.TokenHash,
		&credential.TokenPrefix,
		&nullableTime{target: &expiresAt},
		&nullableTime{target: &revokedAt},
		&sqlTime{target: &credential.CreatedAt},
		&node.ID,
		&node.Hostname,
		&node.Site,
		&node.ManagementIP,
		&nodeRoleSliceJSON{target: &node.Roles},
		&stringSliceJSON{target: &node.Capabilities},
		&node.Status,
		&node.AgentVersion,
		&node.ConfigVersion,
		&node.LastKnownGoodVersion,
		&nullableStringTime{target: &node.LastHeartbeatAt},
		&nullableStringTime{target: &node.CredentialExpiresAt},
		&node.CertFingerprint,
		&node.CertSubject,
		&nullableStringTime{target: &node.CertExpiresAt},
		&sqlTime{target: &node.CreatedAt},
		&sqlTime{target: &node.UpdatedAt},
	)
	if err != nil {
		return NodeCredential{}, mapReadErr(err)
	}
	if expiresAt != nil {
		credential.ExpiresAt = expiresAt.UTC().Format(time.RFC3339Nano)
	}
	if revokedAt != nil {
		credential.RevokedAt = revokedAt.UTC().Format(time.RFC3339Nano)
	}
	credential.Node = node
	_, _ = s.db.ExecContext(ctx, `UPDATE node_credentials SET last_used_at = now() WHERE id = $1`, credential.ID)
	return credential, nil
}

func (s *PostgresStore) RotateNodeCredential(ctx context.Context, input NodeCredentialRotate, event audit.Event) (NodeCredential, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return NodeCredential{}, err
	}
	defer rollback(tx)
	before, err := getNodeByID(ctx, tx, input.NodeID)
	if err != nil {
		return NodeCredential{}, mapReadErr(err)
	}
	if before.Status == models.NodeStatusDisabled {
		return NodeCredential{}, ErrNotFound
	}
	var currentID string
	err = tx.QueryRowContext(ctx, `
		SELECT id::text
		FROM node_credentials
		WHERE id = $1
		  AND node_id = $2
		  AND revoked_at IS NULL
		  AND (expires_at IS NULL OR expires_at > now())
		FOR UPDATE`, input.CurrentCredentialID, input.NodeID).Scan(&currentID)
	if err != nil {
		return NodeCredential{}, mapReadErr(err)
	}
	var credential NodeCredential
	err = tx.QueryRowContext(ctx, `
		INSERT INTO node_credentials (node_id, token_hash, token_prefix, expires_at)
		VALUES ($1, $2, $3, $4)
		RETURNING id::text, node_id::text, token_hash, token_prefix, expires_at, revoked_at, created_at`,
		input.NodeID,
		input.CredentialHash,
		input.CredentialPrefix,
		input.CredentialExpiresAt,
	).Scan(
		&credential.ID,
		&credential.NodeID,
		&credential.TokenHash,
		&credential.TokenPrefix,
		&nullableStringTime{target: &credential.ExpiresAt},
		&nullableStringTime{target: &credential.RevokedAt},
		&sqlTime{target: &credential.CreatedAt},
	)
	if err != nil {
		return NodeCredential{}, mapWriteErr(err)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE node_credentials
		SET expires_at = CASE
			WHEN expires_at IS NULL OR expires_at > $3 THEN $3
			ELSE expires_at
		END
		WHERE id = $1 AND node_id = $2`, input.CurrentCredentialID, input.NodeID, input.PreviousExpiresAt.UTC()); err != nil {
		return NodeCredential{}, mapWriteErr(err)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE nodes
		SET credential_expires_at = $2, updated_at = now()
		WHERE id = $1`, input.NodeID, input.CredentialExpiresAt); err != nil {
		return NodeCredential{}, mapWriteErr(err)
	}
	node, err := getNodeByID(ctx, tx, input.NodeID)
	if err != nil {
		return NodeCredential{}, err
	}
	credential.Node = node
	event.ObjectID = node.ID
	event.BeforeValue = before
	event.AfterValue = map[string]any{
		"node":                        node,
		"credentialPrefix":            credential.TokenPrefix,
		"credentialExpiresAt":         credential.ExpiresAt,
		"previousCredentialId":        input.CurrentCredentialID,
		"previousCredentialExpiresAt": input.PreviousExpiresAt.UTC().Format(time.RFC3339Nano),
	}
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return NodeCredential{}, err
	}
	if err := tx.Commit(); err != nil {
		return NodeCredential{}, err
	}
	return safeNodeCredential(credential), nil
}

func (s *PostgresStore) GetNodeByCertificateFingerprint(ctx context.Context, fingerprint string) (models.Node, error) {
	if !validCanonicalNodeCertificateFingerprint(fingerprint) {
		return models.Node{}, ErrNotFound
	}
	var id string
	err := s.db.QueryRowContext(ctx, `
		SELECT n.id::text
		FROM nodes n
		WHERE n.status <> 'disabled'
		  AND (
		    (n.cert_fingerprint = $1 AND (n.cert_expires_at IS NULL OR n.cert_expires_at > now()))
		    OR EXISTS (
		      SELECT 1
		      FROM node_certificate_overlaps nco
		      WHERE nco.node_id = n.id
		        AND nco.cert_fingerprint = $1
		        AND nco.valid_until > now()
		        AND nco.revoked_at IS NULL
			  )
		  )`, fingerprint).Scan(&id)
	if err != nil {
		return models.Node{}, mapReadErr(err)
	}
	return getNodeByID(ctx, s.db, id)
}

func (s *PostgresStore) ListNodes(ctx context.Context) ([]models.Node, error) {
	rows, err := s.db.QueryContext(ctx, nodeSelectSQL()+` ORDER BY n.hostname`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.Node{}
	for rows.Next() {
		node, err := scanNode(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, node)
	}
	return out, rows.Err()
}

func (s *PostgresStore) GetNode(ctx context.Context, id string) (models.Node, error) {
	node, err := getNodeByID(ctx, s.db, id)
	if err != nil {
		return models.Node{}, mapReadErr(err)
	}
	return node, nil
}

func (s *PostgresStore) UpdateNode(ctx context.Context, id string, input NodeUpdate, event audit.Event) (models.Node, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return models.Node{}, err
	}
	defer rollback(tx)
	before, err := getNodeByID(ctx, tx, id)
	if err != nil {
		return models.Node{}, mapReadErr(err)
	}
	hostname := before.Hostname
	site := before.Site
	managementIP := before.ManagementIP
	roles := before.Roles
	status := before.Status
	if input.Hostname != nil {
		hostname = strings.TrimSpace(*input.Hostname)
	}
	if input.Site != nil {
		site = strings.TrimSpace(*input.Site)
	}
	if input.ManagementIP != nil {
		managementIP = strings.TrimSpace(*input.ManagementIP)
	}
	if input.Roles != nil {
		roles = append([]models.NodeRole(nil), (*input.Roles)...)
	}
	if input.Status != nil {
		status = *input.Status
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE nodes
		SET hostname = $2, site = NULLIF($3, ''), management_ip = NULLIF($4, '')::inet,
		    roles = $5::text[], status = $6
		WHERE id = $1`, id, hostname, site, managementIP, postgresTextArray(nodeRolesToStrings(roles)), status); err != nil {
		return models.Node{}, mapWriteErr(err)
	}
	if err := replaceNodeRolesTx(ctx, tx, id, roles); err != nil {
		return models.Node{}, err
	}
	node, err := getNodeByID(ctx, tx, id)
	if err != nil {
		return models.Node{}, err
	}
	event.ObjectID = id
	event.BeforeValue = before
	event.AfterValue = node
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return models.Node{}, err
	}
	if err := tx.Commit(); err != nil {
		return models.Node{}, err
	}
	return node, nil
}

func (s *PostgresStore) DisableNode(ctx context.Context, id string, event audit.Event) (models.Node, error) {
	status := models.NodeStatusDisabled
	return s.UpdateNode(ctx, id, NodeUpdate{Status: &status}, event)
}

func (s *PostgresStore) UpdateNodeCertificate(ctx context.Context, nodeID string, input NodeCertificateUpdate, event audit.Event) (models.Node, error) {
	if !validCanonicalNodeCertificateFingerprint(input.Fingerprint) {
		return models.Node{}, ErrConflict
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return models.Node{}, err
	}
	defer rollback(tx)
	before, err := getNodeByID(ctx, tx, nodeID)
	if err != nil {
		return models.Node{}, mapReadErr(err)
	}
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM node_certificate_overlaps
		WHERE node_id = $1
		  AND (revoked_at IS NOT NULL OR valid_until <= now())`, nodeID); err != nil {
		return models.Node{}, mapWriteErr(err)
	}
	if before.CertFingerprint != "" && input.OverlapUntil != nil && input.OverlapUntil.After(time.Now().UTC()) {
		if !validCanonicalNodeCertificateFingerprint(before.CertFingerprint) {
			return models.Node{}, ErrConflict
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO node_certificate_overlaps (node_id, cert_fingerprint, valid_until)
			VALUES ($1, $2, $3)`, nodeID, before.CertFingerprint, input.OverlapUntil.UTC()); err != nil {
			return models.Node{}, mapWriteErr(err)
		}
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE nodes
		SET cert_fingerprint = NULLIF($2, ''), cert_subject = NULLIF($3, ''), cert_expires_at = $4
		WHERE id = $1`, nodeID, strings.TrimSpace(input.Fingerprint), strings.TrimSpace(input.Subject), input.ExpiresAt); err != nil {
		return models.Node{}, mapWriteErr(err)
	}
	node, err := getNodeByID(ctx, tx, nodeID)
	if err != nil {
		return models.Node{}, err
	}
	event.ObjectID = nodeID
	event.BeforeValue = before
	event.AfterValue = node
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return models.Node{}, err
	}
	if err := tx.Commit(); err != nil {
		return models.Node{}, err
	}
	return node, nil
}

func (s *PostgresStore) RevokeNodeCertificateOverlap(ctx context.Context, nodeID string, fingerprint string, event audit.Event) (models.Node, error) {
	if !validCanonicalNodeCertificateFingerprint(fingerprint) {
		return models.Node{}, ErrConflict
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return models.Node{}, err
	}
	defer rollback(tx)
	node, err := getNodeByID(ctx, tx, nodeID)
	if err != nil {
		return models.Node{}, mapReadErr(err)
	}
	if strings.EqualFold(node.CertFingerprint, fingerprint) {
		return models.Node{}, ErrConflict
	}
	result, err := tx.ExecContext(ctx, `
		UPDATE node_certificate_overlaps
		SET revoked_at = now()
		WHERE node_id = $1
		  AND cert_fingerprint = $2
		  AND valid_until > now()
		  AND revoked_at IS NULL`, nodeID, fingerprint)
	if err != nil {
		return models.Node{}, mapWriteErr(err)
	}
	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return models.Node{}, err
	}
	// The schema intentionally permits historical duplicate overlap rows. Revoke
	// every matching live row and only fail when none matched, preserving the
	// fail-closed behavior of the SeedStore implementation.
	if rowsAffected < 1 {
		return models.Node{}, ErrNotFound
	}
	event.ObjectID = nodeID
	event.BeforeValue = map[string]any{"fingerprintPrefix": nodeCertificateFingerprintAuditPrefix(fingerprint)}
	event.AfterValue = map[string]any{"fingerprintPrefix": nodeCertificateFingerprintAuditPrefix(fingerprint), "revoked": true}
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return models.Node{}, err
	}
	if err := tx.Commit(); err != nil {
		return models.Node{}, err
	}
	return node, nil
}

func (s *PostgresStore) ListNodeCertificateOverlaps(ctx context.Context, nodeID string) ([]models.NodeCertificateOverlap, error) {
	if _, err := getNodeByID(ctx, s.db, nodeID); err != nil {
		return nil, mapReadErr(err)
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT node_id::text, cert_fingerprint, valid_until
		FROM node_certificate_overlaps
		WHERE node_id = $1
		  AND valid_until > now()
		  AND revoked_at IS NULL
		ORDER BY valid_until ASC, cert_fingerprint ASC`, nodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.NodeCertificateOverlap{}
	for rows.Next() {
		var item models.NodeCertificateOverlap
		if err := rows.Scan(&item.NodeID, &item.Fingerprint, &sqlTime{target: &item.ValidUntil}); err != nil {
			return nil, err
		}
		if !validCanonicalNodeCertificateFingerprint(item.Fingerprint) {
			continue
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *PostgresStore) PurgeExpiredNodeCertificateOverlaps(ctx context.Context) (int64, error) {
	result, err := s.db.ExecContext(ctx, `
		DELETE FROM node_certificate_overlaps
		WHERE revoked_at IS NOT NULL OR valid_until <= now()`)
	if err != nil {
		return 0, mapWriteErr(err)
	}
	return result.RowsAffected()
}

func (s *PostgresStore) SetNodeDesiredState(ctx context.Context, nodeID string, input NodeDesiredStateSet, event audit.Event) (models.NodeDesiredState, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return models.NodeDesiredState{}, err
	}
	defer rollback(tx)
	if _, err := getNodeByID(ctx, tx, nodeID); err != nil {
		return models.NodeDesiredState{}, mapReadErr(err)
	}
	if input.ConfigVersion != "" && !validNodeConfigVersion(input.ConfigVersion) {
		return models.NodeDesiredState{}, ErrConflict
	}
	if input.NotBefore == "" {
		input.NotBefore = input.IssuedAt
	} else if input.NotBefore != input.IssuedAt {
		return models.NodeDesiredState{}, ErrConflict
	}
	if err := validateNodeDesiredStateEnvelopeForStorage(input); err != nil {
		return models.NodeDesiredState{}, err
	}
	if len(input.ZoneDeliveryFences) > 0 && len(input.ZoneEpochs) == 0 {
		input.ZoneEpochs = normalizeNodeDesiredStateZoneEpochsFromFences(input.ZoneDeliveryFences)
	}
	if len(input.ZoneDeliveryFences) > 0 && len(input.RecoveryEpochs) == 0 {
		input.RecoveryEpochs = normalizeNodeDesiredStateRecoveryEpochsFromFences(input.ZoneDeliveryFences)
	}
	if len(input.ZoneDeliveryFences) > 0 && len(input.FencingTokens) == 0 {
		input.FencingTokens = normalizeNodeDesiredStateFencingTokensFromFences(input.ZoneDeliveryFences)
	}
	if len(input.ZoneRecordSets) > 0 && len(input.ZoneDigests) == 0 {
		input.ZoneDigests = normalizeNodeDesiredStateZoneDigestsFromRecordSets(input.ZoneRecordSets)
	}
	if len(input.ZoneRecordSets) > 0 && len(input.RecordSetDigests) == 0 {
		input.RecordSetDigests = normalizeNodeDesiredStateRecordSetDigestsFromRecordSets(input.ZoneRecordSets)
	}
	if err := validateNodeDesiredStateZoneDeliveryFencesTx(ctx, tx, nodeID, input); err != nil {
		return models.NodeDesiredState{}, fmt.Errorf("validate node desired-state zone delivery fences: %w", err)
	}
	if err := validateNodeDesiredStateZoneRecordSetsForStorage(input); err != nil {
		return models.NodeDesiredState{}, fmt.Errorf("validate node desired-state zone record sets: %w", err)
	}
	if err := validateNodeDesiredStateSignedPayloadForStorage(nodeID, input); err != nil {
		return models.NodeDesiredState{}, err
	}
	desired, err := upsertNodeDesiredStateTx(ctx, tx, nodeID, input)
	if err != nil {
		return models.NodeDesiredState{}, mapWriteErr(err)
	}
	deliveryDesired := nodeDesiredStateSetDeliveryModel(nodeID, input)
	if err := insertNodeDesiredStateDeliveryTx(ctx, tx, deliveryDesired, input.CreatedBy); err != nil {
		return models.NodeDesiredState{}, mapWriteErr(err)
	}
	if len(deliveryDesired.ZoneRecordSets) > 0 {
		if err := supersedeOlderNodeDesiredStateDeliveryTasksTx(ctx, tx, deliveryDesired.NodeID, deliveryDesired.Generation); err != nil {
			return models.NodeDesiredState{}, mapWriteErr(err)
		}
	}
	event.ObjectID = nodeID
	event.AfterValue = nodeDesiredStateAuditValue(desired)
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return models.NodeDesiredState{}, err
	}
	if err := tx.Commit(); err != nil {
		return models.NodeDesiredState{}, err
	}
	return desired, nil
}

func (s *PostgresStore) AllocateNodeDesiredStateGeneration(ctx context.Context, nodeID string) (int64, error) {
	var generation int64
	err := s.db.QueryRowContext(ctx, `
		INSERT INTO node_desired_state_generations (node_id, last_generation, updated_at)
		SELECT id, 1, now()
		FROM nodes
		WHERE id = $1
		ON CONFLICT (node_id)
		DO UPDATE SET last_generation = node_desired_state_generations.last_generation + 1,
		              updated_at = now()
		RETURNING last_generation`, nodeID).Scan(&generation)
	if err != nil {
		return 0, mapReadErr(err)
	}
	return generation, nil
}

func (s *PostgresStore) GetNodeDesiredState(ctx context.Context, nodeID string) (models.NodeDesiredState, error) {
	desired, err := getNodeDesiredState(ctx, s.db, nodeID)
	if err != nil {
		if err == ErrNotFound {
			node, nodeErr := getNodeByID(ctx, s.db, nodeID)
			if nodeErr != nil {
				return models.NodeDesiredState{}, mapReadErr(nodeErr)
			}
			return defaultDesiredState(node), nil
		}
		return models.NodeDesiredState{}, err
	}
	return desired, nil
}

func (s *PostgresStore) RecordNodeHeartbeat(ctx context.Context, nodeID string, input models.NodeHeartbeat, event audit.Event) (models.NodeHeartbeat, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return models.NodeHeartbeat{}, err
	}
	defer rollback(tx)
	if _, err := getNodeByID(ctx, tx, nodeID); err != nil {
		return models.NodeHeartbeat{}, mapReadErr(err)
	}
	hb, err := insertNodeHeartbeatTx(ctx, tx, nodeID, input)
	if err != nil {
		return models.NodeHeartbeat{}, err
	}
	status := models.NodeStatusHealthy
	if len(input.Errors) > 0 {
		status = models.NodeStatusCritical
	} else if len(input.Warnings) > 0 {
		status = models.NodeStatusWarning
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE nodes
		SET last_heartbeat_at = now(), agent_version = NULLIF($2, ''),
		    config_version = NULLIF($3, ''), last_known_good_version = NULLIF($4, ''),
		    status = $5, capabilities = $6::text[]
		WHERE id = $1`, nodeID, input.AgentVersion, input.ActiveConfigVersion, input.LastKnownGoodVersion, status,
		postgresTextArray(input.Capabilities)); err != nil {
		return models.NodeHeartbeat{}, err
	}
	event.ObjectID = nodeID
	event.AfterValue = hb
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return models.NodeHeartbeat{}, err
	}
	if err := tx.Commit(); err != nil {
		return models.NodeHeartbeat{}, err
	}
	return hb, nil
}

func (s *PostgresStore) RecordNodePreflight(ctx context.Context, nodeID string, input models.NodePreflightResult, event audit.Event) (models.NodePreflightResult, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return models.NodePreflightResult{}, err
	}
	defer rollback(tx)
	checks, err := json.Marshal(input.Checks)
	if err != nil {
		return models.NodePreflightResult{}, err
	}
	var result models.NodePreflightResult
	err = tx.QueryRowContext(ctx, `
		INSERT INTO node_preflight_results (node_id, checks)
		VALUES ($1, $2::jsonb)
		RETURNING id::text, node_id::text, checks::text, created_at`, nodeID, string(checks)).Scan(
		&result.ID,
		&result.NodeID,
		&preflightChecksJSON{target: &result.Checks},
		&sqlTime{target: &result.CreatedAt},
	)
	if err != nil {
		return models.NodePreflightResult{}, mapWriteErr(err)
	}
	event.ObjectID = nodeID
	event.AfterValue = result
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return models.NodePreflightResult{}, err
	}
	if err := tx.Commit(); err != nil {
		return models.NodePreflightResult{}, err
	}
	return result, nil
}

func (s *PostgresStore) RecordNodeConfigApply(ctx context.Context, nodeID string, input NodeConfigApplyResult, event audit.Event) (models.NodeConfigApply, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return models.NodeConfigApply{}, err
	}
	defer rollback(tx)
	if err := validateNodeConfigApplyIdentities(input); err != nil {
		return models.NodeConfigApply{}, err
	}
	if err := validateNodeConfigApplyCertFingerprint(input); err != nil {
		return models.NodeConfigApply{}, err
	}
	if err := validateNodeConfigApplyTimestamps(input); err != nil {
		return models.NodeConfigApply{}, err
	}
	if err := validateNodeConfigApplyUnboundEvidence(input); err != nil {
		return models.NodeConfigApply{}, err
	}
	if input.DeliveryID == "" {
		return models.NodeConfigApply{}, ErrDeliveryClaim
	}
	input = normalizeNodeConfigApplyInput(input)
	if err := validateNodeConfigApplyStatusFields(input); err != nil {
		return models.NodeConfigApply{}, err
	}
	if err := validateNodeConfigApplyResultMetadata(input); err != nil {
		return models.NodeConfigApply{}, err
	}
	resultJSON, err := json.Marshal(input.Result)
	if err != nil {
		return models.NodeConfigApply{}, err
	}
	var delivery models.NodeDesiredStateDelivery
	deliveryMatched := false
	if input.DeliveryID != "" {
		var deliveryErr error
		delivery, deliveryErr = getNodeDesiredStateDelivery(ctx, tx, nodeID, input.DeliveryID)
		if deliveryErr != nil {
			if errors.Is(deliveryErr, ErrNotFound) {
				return models.NodeConfigApply{}, ErrUnknownDelivery
			}
			return models.NodeConfigApply{}, deliveryErr
		}
		if delivery.ConfigVersion != input.ConfigVersion {
			return models.NodeConfigApply{}, ErrDeliveryMismatch
		}
		if input.DeliveryClaimToken == "" {
			return models.NodeConfigApply{}, ErrDeliveryClaim
		}
		var status, tokenHash string
		err := tx.QueryRowContext(ctx, `
				SELECT status, COALESCE(claim_token_hash, '')
				FROM node_desired_state_delivery_tasks
				WHERE node_id = $1 AND delivery_id = $2
				FOR UPDATE`, nodeID, input.DeliveryID).Scan(&status, &tokenHash)
		if errors.Is(err, sql.ErrNoRows) {
			return models.NodeConfigApply{}, ErrDeliveryClaim
		}
		if err != nil {
			return models.NodeConfigApply{}, err
		}
		if (status != string(NodeDesiredStateTaskClaimed) && status != string(NodeDesiredStateTaskDelivered) && status != string(NodeDesiredStateTaskDeadLetter)) || !nodeDesiredStateClaimTokenMatches(tokenHash, input.DeliveryClaimToken) {
			return models.NodeConfigApply{}, ErrDeliveryClaim
		}
		if err := validateNodeConfigApplyDeliveryResult(input, delivery); err != nil {
			return models.NodeConfigApply{}, err
		}
		deliveryMatched = true
	}
	apply, err := scanNodeConfigApply(tx.QueryRowContext(ctx, `
		INSERT INTO node_config_applies (
			node_id, delivery_id, config_version, status, result, signature_status, health_gate_status,
			service_reload_status, rollback_status, validation_status, dns_probe_status, cert_fingerprint, started_at_agent, finished_at_agent
		)
		VALUES ($1, NULLIF($2, ''), NULLIF($3, ''), $4, $5::jsonb, NULLIF($6, ''), NULLIF($7, ''),
		        NULLIF($8, ''), NULLIF($9, ''), NULLIF($10, ''), NULLIF($11, ''), NULLIF($12, ''), NULLIF($13, ''), NULLIF($14, ''))
		ON CONFLICT (node_id, delivery_id) WHERE delivery_id IS NOT NULL
		DO NOTHING
		RETURNING id::text, node_id::text, COALESCE(delivery_id, ''), COALESCE(config_version, ''), status, result::text,
		          COALESCE(signature_status, ''), COALESCE(health_gate_status, ''), COALESCE(service_reload_status, ''),
		          COALESCE(rollback_status, ''), COALESCE(validation_status, ''), COALESCE(dns_probe_status, ''),
		          COALESCE(cert_fingerprint, ''), COALESCE(started_at_agent, ''), COALESCE(finished_at_agent, ''), created_at`,
		nodeID, input.DeliveryID, input.ConfigVersion, input.Status, string(resultJSON), input.SignatureStatus, input.HealthGateStatus,
		input.ServiceReloadStatus, input.RollbackStatus, input.ValidationStatus, input.DNSProbeStatus, input.CertFingerprint, input.StartedAt, input.FinishedAt))
	if errors.Is(err, sql.ErrNoRows) && input.DeliveryID != "" {
		apply, err = getNodeConfigApplyByDelivery(ctx, tx, nodeID, input.DeliveryID)
		if err == nil && !nodeConfigApplyMatchesInput(apply, input) {
			return models.NodeConfigApply{}, ErrConflict
		}
		if err == nil {
			return apply, nil
		}
	}
	if err != nil {
		return models.NodeConfigApply{}, mapWriteErr(err)
	}
	if input.Status == "succeeded" {
		if _, err := tx.ExecContext(ctx, `
			UPDATE nodes
			SET config_version = NULLIF($2, ''), last_known_good_version = NULLIF($2, '')
			WHERE id = $1`, nodeID, input.ConfigVersion); err != nil {
			return models.NodeConfigApply{}, err
		}
	}
	if input.DeliveryID != "" {
		if input.Status == "succeeded" {
			if _, err := tx.ExecContext(ctx, `
				UPDATE node_desired_state_delivery_tasks
				SET status = 'delivered', delivered_at = now(), dead_lettered_at = NULL, superseded_at = NULL,
					last_error_code = NULLIF($3, '')
				WHERE node_id = $1 AND delivery_id = $2`, nodeID, input.DeliveryID, ""); err != nil {
				return models.NodeConfigApply{}, mapWriteErr(err)
			}
		} else {
			if _, err := tx.ExecContext(ctx, `
				UPDATE node_desired_state_delivery_tasks
				SET status = 'dead_letter', delivered_at = NULL, dead_lettered_at = now(), superseded_at = NULL,
					last_error_code = 'DESIRED_STATE_APPLY_FAILED'
				WHERE node_id = $1 AND delivery_id = $2`, nodeID, input.DeliveryID); err != nil {
				return models.NodeConfigApply{}, mapWriteErr(err)
			}
		}
	}
	acknowledgedACMEIntents := 0
	observationPendingACMEIntents := 0
	cleanupDeliveredACMEIntents := 0
	if deliveryMatched && apply.Status == "succeeded" && len(delivery.DesiredState.ZoneRecordSets) > 0 {
		proofTime := time.Now().UTC()
		acknowledged, err := markACMEDNS01ChallengeIntentsAgentAcknowledgedForDeliveryTx(ctx, tx, input.DeliveryID, delivery.Generation, proofTime, event)
		if err != nil {
			return models.NodeConfigApply{}, err
		}
		acknowledgedACMEIntents = acknowledged
		pending, err := markACMEDNS01ChallengeIntentsObservationPendingForDeliveryTx(ctx, tx, input.DeliveryID, delivery.Generation, proofTime.Add(time.Microsecond), event)
		if err != nil {
			return models.NodeConfigApply{}, err
		}
		observationPendingACMEIntents = pending
		cleanupDelivered, err := markACMEDNS01ChallengeIntentsCleanupDeliveredForDeliveryTx(ctx, tx, input.DeliveryID, delivery.Generation, proofTime.Add(2*time.Microsecond), event)
		if err != nil {
			return models.NodeConfigApply{}, err
		}
		cleanupDeliveredACMEIntents = cleanupDelivered
	}
	event.ObjectID = nodeID
	event.AfterValue = apply
	if acknowledgedACMEIntents > 0 || cleanupDeliveredACMEIntents > 0 {
		event.AfterValue = map[string]any{
			"apply":                              apply,
			"acmeDNS01IntentsAcknowledged":       acknowledgedACMEIntents,
			"acmeDNS01IntentsObservationPending": observationPendingACMEIntents,
			"acmeDNS01IntentsCleanupDelivered":   cleanupDeliveredACMEIntents,
		}
	}
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return models.NodeConfigApply{}, err
	}
	if err := tx.Commit(); err != nil {
		return models.NodeConfigApply{}, err
	}
	return apply, nil
}

func (s *PostgresStore) RecordNodeServiceHealth(ctx context.Context, nodeID string, input []models.NodeServiceHealth, event audit.Event) ([]models.NodeServiceHealth, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer rollback(tx)
	if _, err := getNodeByID(ctx, tx, nodeID); err != nil {
		return nil, mapReadErr(err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM node_service_health WHERE node_id = $1`, nodeID); err != nil {
		return nil, err
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	for i := range input {
		if input[i].CheckedAt == "" {
			input[i].CheckedAt = now
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO node_service_health (node_id, service, status, detail, checked_at)
			VALUES ($1, $2, $3, NULLIF($4, ''), NULLIF($5, '')::timestamptz)`,
			nodeID, input[i].Service, input[i].Status, input[i].Detail, input[i].CheckedAt); err != nil {
			return nil, err
		}
	}
	event.ObjectID = nodeID
	event.AfterValue = input
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return cloneServiceHealth(input), nil
}

func (s *PostgresStore) GetNodeHealth(ctx context.Context, nodeID string) (NodeHealth, error) {
	node, err := getNodeByID(ctx, s.db, nodeID)
	if err != nil {
		return NodeHealth{}, mapReadErr(err)
	}
	health := NodeHealth{Node: node, ServiceHealth: []models.NodeServiceHealth{}}
	hb, err := latestHeartbeat(ctx, s.db, nodeID)
	if err == nil {
		health.Heartbeat = &hb
	} else if err != ErrNotFound {
		return NodeHealth{}, err
	}
	pf, err := latestPreflight(ctx, s.db, nodeID)
	if err == nil {
		health.Preflight = &pf
	} else if err != ErrNotFound {
		return NodeHealth{}, err
	}
	serviceHealth, err := listServiceHealth(ctx, s.db, nodeID)
	if err != nil {
		return NodeHealth{}, err
	}
	health.ServiceHealth = serviceHealth
	applies, err := s.ListNodeConfigApplies(ctx, nodeID)
	if err != nil {
		return NodeHealth{}, err
	}
	health.ConfigApplies = applies
	return health, nil
}

func (s *PostgresStore) ListNodeConfigApplies(ctx context.Context, nodeID string) ([]models.NodeConfigApply, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id::text, node_id::text, COALESCE(delivery_id, ''), COALESCE(config_version, ''), status, result::text,
		       COALESCE(signature_status, ''), COALESCE(health_gate_status, ''), COALESCE(service_reload_status, ''),
		       COALESCE(rollback_status, ''), COALESCE(validation_status, ''), COALESCE(dns_probe_status, ''),
		       COALESCE(cert_fingerprint, ''),
		       COALESCE(started_at_agent, ''), COALESCE(finished_at_agent, ''), created_at
		FROM node_config_applies
		WHERE node_id = $1
		ORDER BY created_at DESC`, nodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.NodeConfigApply{}
	for rows.Next() {
		apply, err := scanNodeConfigApply(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, apply)
	}
	return out, rows.Err()
}

func getNodeConfigApplyByDelivery(ctx context.Context, q queryer, nodeID string, deliveryID string) (models.NodeConfigApply, error) {
	apply, err := scanNodeConfigApply(q.QueryRowContext(ctx, `
		SELECT id::text, node_id::text, COALESCE(delivery_id, ''), COALESCE(config_version, ''), status, result::text,
		       COALESCE(signature_status, ''), COALESCE(health_gate_status, ''), COALESCE(service_reload_status, ''),
		       COALESCE(rollback_status, ''), COALESCE(validation_status, ''), COALESCE(dns_probe_status, ''),
		       COALESCE(cert_fingerprint, ''), COALESCE(started_at_agent, ''), COALESCE(finished_at_agent, ''), created_at
		FROM node_config_applies
		WHERE node_id = $1 AND delivery_id = $2`, nodeID, deliveryID))
	if err != nil {
		return models.NodeConfigApply{}, mapReadErr(err)
	}
	return apply, nil
}

func insertNodeDesiredStateDeliveryTx(ctx context.Context, tx *sql.Tx, desired models.NodeDesiredState, createdBy string) error {
	if strings.TrimSpace(desired.Nonce) == "" {
		return nil
	}
	payload, err := json.Marshal(desired)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO node_desired_state_deliveries (
			node_id, delivery_id, config_version, generation, payload_hash, desired_state, issued_at, created_by
		)
		VALUES ($1, $2, $3, $4, NULLIF($5, ''), $6::jsonb, NULLIF($7, '')::timestamptz, NULLIF($8, ''))`,
		desired.NodeID, desired.Nonce, desired.ConfigVersion, desired.Generation, desired.PayloadHash, string(payload), desired.IssuedAt, createdBy)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO node_desired_state_delivery_tasks (
			node_id, delivery_id, generation, status, available_at, attempt_count, max_attempts
		)
		VALUES ($1, $2, $3, 'pending', now(), 0, $4)`,
		desired.NodeID, desired.Nonce, desired.Generation, DefaultNodeDesiredStateDeliveryMaxAttempts)
	return err
}

func supersedeOlderNodeDesiredStateDeliveryTasksTx(ctx context.Context, tx *sql.Tx, nodeID string, generation int64) error {
	_, err := tx.ExecContext(ctx, `
		UPDATE node_desired_state_delivery_tasks
		SET status = 'superseded',
		    claim_token_hash = NULL,
		    claim_expires_at = NULL,
		    superseded_at = now(),
		    last_error_code = 'SUPERSEDED_BY_COMPLETE_ZONE_RECORD_SET_SNAPSHOT'
		WHERE node_id = $1
		  AND generation < $2
		  AND status IN ('pending', 'retry_wait')`,
		nodeID, generation)
	return err
}

func supersedeOlderNodeDesiredStateDeliveryTasksCoveredByLatestZoneSnapshotTx(ctx context.Context, tx *sql.Tx, nodeID string, now time.Time) error {
	_, err := tx.ExecContext(ctx, `
		WITH latest_snapshot AS (
			SELECT task.generation
			FROM node_desired_state_delivery_tasks task
			JOIN node_desired_state_deliveries delivery
			  ON delivery.node_id = task.node_id
			 AND delivery.delivery_id = task.delivery_id
			WHERE task.node_id = $1
			  AND task.status IN ('pending', 'retry_wait')
			  AND task.available_at <= $2
			  AND task.attempt_count < task.max_attempts
			  AND jsonb_typeof(delivery.desired_state->'zoneRecordSets') = 'array'
			  AND jsonb_array_length(delivery.desired_state->'zoneRecordSets') > 0
			ORDER BY task.generation DESC, task.created_at DESC, task.id DESC
			LIMIT 1
		)
		UPDATE node_desired_state_delivery_tasks task
		SET status = 'superseded',
		    claim_token_hash = NULL,
		    claim_expires_at = NULL,
		    superseded_at = $2,
		    last_error_code = 'SUPERSEDED_BY_COMPLETE_ZONE_RECORD_SET_SNAPSHOT'
		FROM latest_snapshot
		WHERE task.node_id = $1
		  AND task.generation < latest_snapshot.generation
		  AND task.status IN ('pending', 'retry_wait')`,
		nodeID, now)
	return err
}

func getNodeDesiredStateDelivery(ctx context.Context, q queryer, nodeID string, deliveryID string) (models.NodeDesiredStateDelivery, error) {
	var delivery models.NodeDesiredStateDelivery
	var desiredJSON []byte
	err := q.QueryRowContext(ctx, `
		SELECT id::text, node_id::text, delivery_id, config_version, generation, COALESCE(payload_hash, ''),
		       desired_state, issued_at, COALESCE(created_by, ''), created_at
		FROM node_desired_state_deliveries
		WHERE node_id = $1 AND delivery_id = $2`, nodeID, deliveryID).Scan(
		&delivery.ID,
		&delivery.NodeID,
		&delivery.DeliveryID,
		&delivery.ConfigVersion,
		&delivery.Generation,
		&delivery.PayloadHash,
		&desiredJSON,
		&nullableStringTime{target: &delivery.IssuedAt},
		&delivery.CreatedBy,
		&sqlTime{target: &delivery.CreatedAt},
	)
	if err != nil {
		return models.NodeDesiredStateDelivery{}, mapReadErr(err)
	}
	if err := json.Unmarshal(desiredJSON, &delivery.DesiredState); err != nil {
		return models.NodeDesiredStateDelivery{}, err
	}
	return delivery, nil
}

func scanNodeConfigApply(scanner interface{ Scan(dest ...any) error }) (models.NodeConfigApply, error) {
	var apply models.NodeConfigApply
	err := scanner.Scan(
		&apply.ID,
		&apply.NodeID,
		&apply.DeliveryID,
		&apply.ConfigVersion,
		&apply.Status,
		&anyMapJSON{target: &apply.Result},
		&apply.SignatureStatus,
		&apply.HealthGateStatus,
		&apply.ServiceReloadStatus,
		&apply.RollbackStatus,
		&apply.ValidationStatus,
		&apply.DNSProbeStatus,
		&apply.CertFingerprint,
		&apply.StartedAt,
		&apply.FinishedAt,
		&sqlTime{target: &apply.CreatedAt},
	)
	return apply, err
}

func insertNodeEnrollmentTokenTx(ctx context.Context, tx *sql.Tx, input NodeEnrollmentTokenCreate) (models.NodeEnrollmentToken, error) {
	var token models.NodeEnrollmentToken
	err := tx.QueryRowContext(ctx, `
		INSERT INTO node_enrollment_tokens (token_hash, token_prefix, allowed_roles, allowed_site, expires_at, created_by)
		VALUES ($1, $2, $3::text[], NULLIF($4, ''), $5, NULLIF($6, ''))
		RETURNING id::text, token_prefix, COALESCE(array_to_json(allowed_roles)::text, '[]'), COALESCE(allowed_site, ''),
		          expires_at, used_at, revoked_at, COALESCE(created_by, ''), created_at`,
		input.TokenHash,
		input.TokenPrefix,
		postgresTextArray(nodeRolesToStrings(input.AllowedRoles)),
		strings.TrimSpace(input.AllowedSite),
		input.ExpiresAt,
		input.CreatedBy,
	).Scan(
		&token.ID,
		&token.TokenPrefix,
		&nodeRoleSliceJSON{target: &token.AllowedRoles},
		&token.AllowedSite,
		&nullableStringTime{target: &token.ExpiresAt},
		&nullableStringTime{target: &token.UsedAt},
		&nullableStringTime{target: &token.RevokedAt},
		&token.CreatedBy,
		&sqlTime{target: &token.CreatedAt},
	)
	return token, err
}

func insertNodeTx(ctx context.Context, tx *sql.Tx, input NodeEnroll, roles []models.NodeRole, site string) (models.Node, error) {
	var node models.Node
	status := models.NodeStatusHealthy
	err := tx.QueryRowContext(ctx, `
		INSERT INTO nodes (hostname, site, management_ip, roles, capabilities, status, agent_version, last_heartbeat_at, credential_expires_at, cert_fingerprint, cert_subject, cert_expires_at)
		VALUES ($1, NULLIF($2, ''), NULLIF($3, '')::inet, $4::text[], $5::text[], $6, NULLIF($7, ''), now(), $8, NULLIF($9, ''), NULLIF($10, ''), $11)
		RETURNING id::text, hostname, COALESCE(site, ''), COALESCE(management_ip::text, ''),
		          COALESCE(array_to_json(roles)::text, '[]'), COALESCE(array_to_json(capabilities)::text, '[]'),
		          status, COALESCE(agent_version, ''),
		          COALESCE(config_version, ''), COALESCE(last_known_good_version, ''),
		          last_heartbeat_at, credential_expires_at, COALESCE(cert_fingerprint, ''), COALESCE(cert_subject, ''), cert_expires_at,
		          created_at, updated_at`,
		strings.TrimSpace(input.Hostname),
		site,
		strings.TrimSpace(input.ManagementIP),
		postgresTextArray(nodeRolesToStrings(roles)),
		postgresTextArray(input.Capabilities),
		status,
		strings.TrimSpace(input.AgentVersion),
		input.CredentialExpiresAt,
		strings.TrimSpace(input.CertFingerprint),
		strings.TrimSpace(input.CertSubject),
		input.CertExpiresAt,
	).Scan(
		&node.ID,
		&node.Hostname,
		&node.Site,
		&node.ManagementIP,
		&nodeRoleSliceJSON{target: &node.Roles},
		&stringSliceJSON{target: &node.Capabilities},
		&node.Status,
		&node.AgentVersion,
		&node.ConfigVersion,
		&node.LastKnownGoodVersion,
		&nullableStringTime{target: &node.LastHeartbeatAt},
		&nullableStringTime{target: &node.CredentialExpiresAt},
		&node.CertFingerprint,
		&node.CertSubject,
		&nullableStringTime{target: &node.CertExpiresAt},
		&sqlTime{target: &node.CreatedAt},
		&sqlTime{target: &node.UpdatedAt},
	)
	if err != nil {
		return models.Node{}, err
	}
	if err := replaceNodeRolesTx(ctx, tx, node.ID, roles); err != nil {
		return models.Node{}, err
	}
	return node, nil
}

func insertNodeCredentialTx(ctx context.Context, tx *sql.Tx, node models.Node, input NodeEnroll) (NodeCredential, error) {
	var credential NodeCredential
	err := tx.QueryRowContext(ctx, `
		INSERT INTO node_credentials (node_id, token_hash, token_prefix, expires_at)
		VALUES ($1, $2, $3, $4)
		RETURNING id::text, node_id::text, token_hash, token_prefix, expires_at, revoked_at, created_at`,
		node.ID,
		input.CredentialHash,
		input.CredentialPrefix,
		input.CredentialExpiresAt,
	).Scan(
		&credential.ID,
		&credential.NodeID,
		&credential.TokenHash,
		&credential.TokenPrefix,
		&nullableStringTime{target: &credential.ExpiresAt},
		&nullableStringTime{target: &credential.RevokedAt},
		&sqlTime{target: &credential.CreatedAt},
	)
	credential.Node = node
	return credential, err
}

func nodeSelectSQL() string {
	return `SELECT n.id::text, n.hostname, COALESCE(n.site, ''), COALESCE(n.management_ip::text, ''),
		       COALESCE(array_to_json(n.roles)::text, '[]'), COALESCE(array_to_json(n.capabilities)::text, '[]'),
		       n.status, COALESCE(n.agent_version, ''),
		       COALESCE(n.config_version, ''), COALESCE(n.last_known_good_version, ''),
		       n.last_heartbeat_at, n.credential_expires_at, COALESCE(n.cert_fingerprint, ''), COALESCE(n.cert_subject, ''),
		       n.cert_expires_at, n.created_at, n.updated_at
		FROM nodes n`
}

func getNodeByID(ctx context.Context, q queryer, id string) (models.Node, error) {
	return scanNode(q.QueryRowContext(ctx, nodeSelectSQL()+` WHERE n.id = $1`, id))
}

func scanNode(scanner interface{ Scan(dest ...any) error }) (models.Node, error) {
	var node models.Node
	err := scanner.Scan(
		&node.ID,
		&node.Hostname,
		&node.Site,
		&node.ManagementIP,
		&nodeRoleSliceJSON{target: &node.Roles},
		&stringSliceJSON{target: &node.Capabilities},
		&node.Status,
		&node.AgentVersion,
		&node.ConfigVersion,
		&node.LastKnownGoodVersion,
		&nullableStringTime{target: &node.LastHeartbeatAt},
		&nullableStringTime{target: &node.CredentialExpiresAt},
		&node.CertFingerprint,
		&node.CertSubject,
		&nullableStringTime{target: &node.CertExpiresAt},
		&sqlTime{target: &node.CreatedAt},
		&sqlTime{target: &node.UpdatedAt},
	)
	return node, err
}

func replaceNodeRolesTx(ctx context.Context, tx *sql.Tx, nodeID string, roles []models.NodeRole) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM node_roles WHERE node_id = $1`, nodeID); err != nil {
		return err
	}
	for _, role := range roles {
		if _, err := tx.ExecContext(ctx, `INSERT INTO node_roles (node_id, role) VALUES ($1, $2) ON CONFLICT DO NOTHING`, nodeID, role); err != nil {
			return err
		}
	}
	return nil
}

func upsertNodeDesiredStateTx(ctx context.Context, tx *sql.Tx, nodeID string, input NodeDesiredStateSet) (models.NodeDesiredState, error) {
	if input.Generation <= 0 || strings.TrimSpace(input.Nonce) == "" {
		return models.NodeDesiredState{}, ErrConflict
	}
	servicePorts, err := json.Marshal(input.ServicePorts)
	if err != nil {
		return models.NodeDesiredState{}, err
	}
	rendered, err := json.Marshal(input.RenderedConfig)
	if err != nil {
		return models.NodeDesiredState{}, err
	}
	signature, err := json.Marshal(input.Signature)
	if err != nil {
		return models.NodeDesiredState{}, err
	}
	trustAnchors, err := json.Marshal(input.TrustAnchors)
	if err != nil {
		return models.NodeDesiredState{}, err
	}
	secureDNSListeners, err := json.Marshal(input.SecureDNSListeners)
	if err != nil {
		return models.NodeDesiredState{}, err
	}
	if input.ActivationProbes == nil {
		input.ActivationProbes = []models.DesiredStateActivationProbe{}
	}
	activationProbes, err := json.Marshal(input.ActivationProbes)
	if err != nil {
		return models.NodeDesiredState{}, err
	}
	if input.ZoneDeliveryFences == nil {
		input.ZoneDeliveryFences = []models.DesiredStateZoneDeliveryFence{}
	}
	zoneDeliveryFences, err := json.Marshal(input.ZoneDeliveryFences)
	if err != nil {
		return models.NodeDesiredState{}, err
	}
	if input.ZoneEpochs == nil {
		input.ZoneEpochs = []models.DesiredStateZoneEpoch{}
	}
	zoneEpochs, err := json.Marshal(input.ZoneEpochs)
	if err != nil {
		return models.NodeDesiredState{}, err
	}
	if input.RecoveryEpochs == nil {
		input.RecoveryEpochs = []models.DesiredStateRecoveryEpoch{}
	}
	recoveryEpochs, err := json.Marshal(input.RecoveryEpochs)
	if err != nil {
		return models.NodeDesiredState{}, err
	}
	if input.FencingTokens == nil {
		input.FencingTokens = []models.DesiredStateFencingToken{}
	}
	fencingTokens, err := json.Marshal(input.FencingTokens)
	if err != nil {
		return models.NodeDesiredState{}, err
	}
	if input.ZoneDigests == nil {
		input.ZoneDigests = []models.DesiredStateZoneDigest{}
	}
	zoneDigests, err := json.Marshal(input.ZoneDigests)
	if err != nil {
		return models.NodeDesiredState{}, err
	}
	if input.RecordSetDigests == nil {
		input.RecordSetDigests = []models.DesiredStateRecordSetDigest{}
	}
	recordSetDigests, err := json.Marshal(input.RecordSetDigests)
	if err != nil {
		return models.NodeDesiredState{}, err
	}
	if input.ZoneRecordSets == nil {
		input.ZoneRecordSets = []models.NodeDesiredStateZone{}
	}
	zoneRecordSets, err := json.Marshal(input.ZoneRecordSets)
	if err != nil {
		return models.NodeDesiredState{}, err
	}
	var desired models.NodeDesiredState
	err = tx.QueryRowContext(ctx, `
			INSERT INTO node_desired_states (
				node_id, schema_version, contract_version, environment, config_version, generation, roles, site, internal_zones, trusted_cidrs, auth_servers,
				resolver_pool, dnssec_trust_anchors, secure_dns_listeners, activation_probes, zone_epochs, recovery_epochs, fencing_tokens, zone_digests, record_set_digests, zone_delivery_fences, zone_record_sets, service_ports, strict_airgap, rendered_config, checksum,
				issued_at, not_before, expires_at, nonce, signing_key_id, payload_hash, signature, created_by
			)
			VALUES ($1, NULLIF($2, ''), NULLIF($3, ''), NULLIF($4, ''), $5, $6, $7::text[], NULLIF($8, ''), $9::text[], $10::text[], $11::text[],
			        $12::text[], $13::jsonb, $14::jsonb, $15::jsonb, $16::jsonb, $17::jsonb, $18::jsonb, $19::jsonb, $20::jsonb, $21::jsonb, $22::jsonb, $23::jsonb, $24, $25::jsonb, NULLIF($26, ''),
			        NULLIF($27, '')::timestamptz, NULLIF($28, '')::timestamptz, NULLIF($29, '')::timestamptz, NULLIF($30, ''), NULLIF($31, ''), NULLIF($32, ''), $33::jsonb, NULLIF($34, ''))
			ON CONFLICT (node_id)
			DO UPDATE SET generation = EXCLUDED.generation,
			              schema_version = EXCLUDED.schema_version,
			              contract_version = EXCLUDED.contract_version,
			              environment = EXCLUDED.environment,
			              config_version = EXCLUDED.config_version,
		              roles = EXCLUDED.roles,
		              site = EXCLUDED.site,
		              internal_zones = EXCLUDED.internal_zones,
		              trusted_cidrs = EXCLUDED.trusted_cidrs,
		              auth_servers = EXCLUDED.auth_servers,
		              resolver_pool = EXCLUDED.resolver_pool,
		              dnssec_trust_anchors = EXCLUDED.dnssec_trust_anchors,
		              secure_dns_listeners = EXCLUDED.secure_dns_listeners,
		              activation_probes = EXCLUDED.activation_probes,
		              zone_epochs = EXCLUDED.zone_epochs,
		              recovery_epochs = EXCLUDED.recovery_epochs,
		              fencing_tokens = EXCLUDED.fencing_tokens,
		              zone_digests = EXCLUDED.zone_digests,
		              record_set_digests = EXCLUDED.record_set_digests,
		              zone_delivery_fences = EXCLUDED.zone_delivery_fences,
		              zone_record_sets = EXCLUDED.zone_record_sets,
		              service_ports = EXCLUDED.service_ports,
		              strict_airgap = EXCLUDED.strict_airgap,
		              rendered_config = EXCLUDED.rendered_config,
		              checksum = EXCLUDED.checksum,
		              issued_at = EXCLUDED.issued_at,
		              not_before = EXCLUDED.not_before,
		              expires_at = EXCLUDED.expires_at,
		              nonce = EXCLUDED.nonce,
		              signing_key_id = EXCLUDED.signing_key_id,
		              payload_hash = EXCLUDED.payload_hash,
		              signature = EXCLUDED.signature,
		              created_by = EXCLUDED.created_by
		WHERE node_desired_states.generation < EXCLUDED.generation
			RETURNING id::text, node_id::text, COALESCE(schema_version, ''), COALESCE(contract_version, ''), COALESCE(environment, ''), config_version, generation, COALESCE(array_to_json(roles)::text, '[]'),
		          COALESCE(site, ''), COALESCE(array_to_json(internal_zones)::text, '[]'),
		          COALESCE(array_to_json(trusted_cidrs)::text, '[]'), COALESCE(array_to_json(auth_servers)::text, '[]'),
		          COALESCE(array_to_json(resolver_pool)::text, '[]'), COALESCE(dnssec_trust_anchors, '[]'::jsonb)::text,
		          COALESCE(secure_dns_listeners, '[]'::jsonb)::text, COALESCE(activation_probes, '[]'::jsonb)::text,
		          COALESCE(zone_epochs, '[]'::jsonb)::text, COALESCE(recovery_epochs, '[]'::jsonb)::text, COALESCE(fencing_tokens, '[]'::jsonb)::text,
		          COALESCE(zone_digests, '[]'::jsonb)::text, COALESCE(record_set_digests, '[]'::jsonb)::text,
		          COALESCE(zone_delivery_fences, '[]'::jsonb)::text, COALESCE(zone_record_sets, '[]'::jsonb)::text, service_ports::text, strict_airgap,
		          rendered_config::text, COALESCE(checksum, ''), issued_at, not_before, expires_at, COALESCE(nonce, ''),
		          COALESCE(signing_key_id, ''), COALESCE(payload_hash, ''), signature::text, COALESCE(created_by, ''), created_at, updated_at`,
		nodeID,
		input.SchemaVersion,
		input.ContractVersion,
		input.Environment,
		input.ConfigVersion,
		input.Generation,
		postgresTextArray(nodeRolesToStrings(input.Roles)),
		input.Site,
		postgresTextArray(input.InternalZones),
		postgresTextArray(input.TrustedCIDRs),
		postgresTextArray(input.AuthServers),
		postgresTextArray(input.ResolverPool),
		string(trustAnchors),
		string(secureDNSListeners),
		string(activationProbes),
		string(zoneEpochs),
		string(recoveryEpochs),
		string(fencingTokens),
		string(zoneDigests),
		string(recordSetDigests),
		string(zoneDeliveryFences),
		string(zoneRecordSets),
		string(servicePorts),
		input.StrictAirgap,
		string(rendered),
		input.Checksum,
		input.IssuedAt,
		input.NotBefore,
		input.ExpiresAt,
		input.Nonce,
		input.SigningKeyID,
		input.PayloadHash,
		string(signature),
		input.CreatedBy,
	).Scan(
		&desired.ID,
		&desired.NodeID,
		&desired.SchemaVersion,
		&desired.ContractVersion,
		&desired.Environment,
		&desired.ConfigVersion,
		&desired.Generation,
		&nodeRoleSliceJSON{target: &desired.Roles},
		&desired.Site,
		&stringSliceJSON{target: &desired.InternalZones},
		&stringSliceJSON{target: &desired.TrustedCIDRs},
		&stringSliceJSON{target: &desired.AuthServers},
		&stringSliceJSON{target: &desired.ResolverPool},
		&trustAnchorsJSON{target: &desired.TrustAnchors},
		&secureDNSListenersJSON{target: &desired.SecureDNSListeners},
		&activationProbesJSON{target: &desired.ActivationProbes},
		&zoneEpochsJSON{target: &desired.ZoneEpochs},
		&recoveryEpochsJSON{target: &desired.RecoveryEpochs},
		&fencingTokensJSON{target: &desired.FencingTokens},
		&zoneDigestsJSON{target: &desired.ZoneDigests},
		&recordSetDigestsJSON{target: &desired.RecordSetDigests},
		&zoneDeliveryFencesJSON{target: &desired.ZoneDeliveryFences},
		&nodeDesiredStateZonesJSON{target: &desired.ZoneRecordSets},
		&stringIntMapJSON{target: &desired.ServicePorts},
		&desired.StrictAirgap,
		&stringMapJSON{target: &desired.RenderedConfig},
		&desired.Checksum,
		&nullableStringTime{target: &desired.IssuedAt},
		&nullableStringTime{target: &desired.NotBefore},
		&nullableStringTime{target: &desired.ExpiresAt},
		&desired.Nonce,
		&desired.SigningKeyID,
		&desired.PayloadHash,
		&desiredStateSignatureJSON{target: &desired.Signature},
		&desired.CreatedBy,
		&sqlTime{target: &desired.CreatedAt},
		&sqlTime{target: &desired.UpdatedAt},
	)
	if errors.Is(err, sql.ErrNoRows) {
		return models.NodeDesiredState{}, ErrConflict
	}
	return desired, err
}

func getNodeDesiredState(ctx context.Context, q queryer, nodeID string) (models.NodeDesiredState, error) {
	var desired models.NodeDesiredState
	err := q.QueryRowContext(ctx, `
			SELECT id::text, node_id::text, COALESCE(schema_version, ''), COALESCE(contract_version, ''), COALESCE(environment, ''), config_version, generation, COALESCE(array_to_json(roles)::text, '[]'),
		       COALESCE(site, ''), COALESCE(array_to_json(internal_zones)::text, '[]'),
		       COALESCE(array_to_json(trusted_cidrs)::text, '[]'), COALESCE(array_to_json(auth_servers)::text, '[]'),
		       COALESCE(array_to_json(resolver_pool)::text, '[]'), COALESCE(dnssec_trust_anchors, '[]'::jsonb)::text,
		       COALESCE(secure_dns_listeners, '[]'::jsonb)::text, COALESCE(activation_probes, '[]'::jsonb)::text,
		       COALESCE(zone_epochs, '[]'::jsonb)::text, COALESCE(recovery_epochs, '[]'::jsonb)::text, COALESCE(fencing_tokens, '[]'::jsonb)::text,
		       COALESCE(zone_digests, '[]'::jsonb)::text, COALESCE(record_set_digests, '[]'::jsonb)::text,
		       COALESCE(zone_delivery_fences, '[]'::jsonb)::text, COALESCE(zone_record_sets, '[]'::jsonb)::text, service_ports::text, strict_airgap,
		       rendered_config::text, COALESCE(checksum, ''), issued_at, not_before, expires_at, COALESCE(nonce, ''),
		       COALESCE(signing_key_id, ''), COALESCE(payload_hash, ''), signature::text, COALESCE(created_by, ''), created_at, updated_at
		FROM node_desired_states
		WHERE node_id = $1`, nodeID).Scan(
		&desired.ID,
		&desired.NodeID,
		&desired.SchemaVersion,
		&desired.ContractVersion,
		&desired.Environment,
		&desired.ConfigVersion,
		&desired.Generation,
		&nodeRoleSliceJSON{target: &desired.Roles},
		&desired.Site,
		&stringSliceJSON{target: &desired.InternalZones},
		&stringSliceJSON{target: &desired.TrustedCIDRs},
		&stringSliceJSON{target: &desired.AuthServers},
		&stringSliceJSON{target: &desired.ResolverPool},
		&trustAnchorsJSON{target: &desired.TrustAnchors},
		&secureDNSListenersJSON{target: &desired.SecureDNSListeners},
		&activationProbesJSON{target: &desired.ActivationProbes},
		&zoneEpochsJSON{target: &desired.ZoneEpochs},
		&recoveryEpochsJSON{target: &desired.RecoveryEpochs},
		&fencingTokensJSON{target: &desired.FencingTokens},
		&zoneDigestsJSON{target: &desired.ZoneDigests},
		&recordSetDigestsJSON{target: &desired.RecordSetDigests},
		&zoneDeliveryFencesJSON{target: &desired.ZoneDeliveryFences},
		&nodeDesiredStateZonesJSON{target: &desired.ZoneRecordSets},
		&stringIntMapJSON{target: &desired.ServicePorts},
		&desired.StrictAirgap,
		&stringMapJSON{target: &desired.RenderedConfig},
		&desired.Checksum,
		&nullableStringTime{target: &desired.IssuedAt},
		&nullableStringTime{target: &desired.NotBefore},
		&nullableStringTime{target: &desired.ExpiresAt},
		&desired.Nonce,
		&desired.SigningKeyID,
		&desired.PayloadHash,
		&desiredStateSignatureJSON{target: &desired.Signature},
		&desired.CreatedBy,
		&sqlTime{target: &desired.CreatedAt},
		&sqlTime{target: &desired.UpdatedAt},
	)
	if err != nil {
		return models.NodeDesiredState{}, mapReadErr(err)
	}
	return desired, nil
}

func insertNodeHeartbeatTx(ctx context.Context, tx *sql.Tx, nodeID string, input models.NodeHeartbeat) (models.NodeHeartbeat, error) {
	serviceHealth, err := json.Marshal(input.ServiceHealth)
	if err != nil {
		return models.NodeHeartbeat{}, err
	}
	metadata, err := json.Marshal(input.Metadata)
	if err != nil {
		return models.NodeHeartbeat{}, err
	}
	currentTime := any(nil)
	if input.CurrentTime != "" {
		currentTime = input.CurrentTime
	}
	var hb models.NodeHeartbeat
	err = tx.QueryRowContext(ctx, `
		INSERT INTO node_heartbeats (
			node_id, hostname, roles, agent_version, active_config_version, last_known_good_version,
			service_health, disk_free_bytes, reported_time, warnings, errors, cert_fingerprint, cert_expires_at,
			signature_status, health_gate_status, service_reload_status, rollback_status, metadata
		)
		VALUES ($1, $2, $3::text[], NULLIF($4, ''), NULLIF($5, ''), NULLIF($6, ''),
		        $7::jsonb, $8, $9::timestamptz, $10::text[], $11::text[], NULLIF($12, ''), NULLIF($13, '')::timestamptz,
		        NULLIF($14, ''), NULLIF($15, ''), NULLIF($16, ''), NULLIF($17, ''), $18::jsonb)
		RETURNING id::text, node_id::text, hostname, COALESCE(array_to_json(roles)::text, '[]'),
		          COALESCE(agent_version, ''), COALESCE(active_config_version, ''),
		          COALESCE(last_known_good_version, ''), service_health::text, COALESCE(disk_free_bytes, 0),
		          reported_time, COALESCE(array_to_json(warnings)::text, '[]'), COALESCE(array_to_json(errors)::text, '[]'),
		          COALESCE(cert_fingerprint, ''), cert_expires_at, COALESCE(signature_status, ''), COALESCE(health_gate_status, ''),
		          COALESCE(service_reload_status, ''), COALESCE(rollback_status, ''), metadata::text, created_at`,
		nodeID,
		input.Hostname,
		postgresTextArray(nodeRolesToStrings(input.Roles)),
		input.AgentVersion,
		input.ActiveConfigVersion,
		input.LastKnownGoodVersion,
		string(serviceHealth),
		input.DiskFreeBytes,
		currentTime,
		postgresTextArray(input.Warnings),
		postgresTextArray(input.Errors),
		input.CertFingerprint,
		input.CertExpiresAt,
		input.SignatureStatus,
		input.HealthGateStatus,
		input.ServiceReloadStatus,
		input.RollbackStatus,
		string(metadata),
	).Scan(
		&hb.ID,
		&hb.NodeID,
		&hb.Hostname,
		&nodeRoleSliceJSON{target: &hb.Roles},
		&hb.AgentVersion,
		&hb.ActiveConfigVersion,
		&hb.LastKnownGoodVersion,
		&serviceHealthJSON{target: &hb.ServiceHealth},
		&hb.DiskFreeBytes,
		&nullableStringTime{target: &hb.CurrentTime},
		&stringSliceJSON{target: &hb.Warnings},
		&stringSliceJSON{target: &hb.Errors},
		&hb.CertFingerprint,
		&nullableStringTime{target: &hb.CertExpiresAt},
		&hb.SignatureStatus,
		&hb.HealthGateStatus,
		&hb.ServiceReloadStatus,
		&hb.RollbackStatus,
		&anyMapJSON{target: &hb.Metadata},
		&sqlTime{target: &hb.CreatedAt},
	)
	return hb, err
}

func latestHeartbeat(ctx context.Context, q queryer, nodeID string) (models.NodeHeartbeat, error) {
	var hb models.NodeHeartbeat
	err := q.QueryRowContext(ctx, `
		SELECT id::text, node_id::text, hostname, COALESCE(array_to_json(roles)::text, '[]'),
		       COALESCE(agent_version, ''), COALESCE(active_config_version, ''),
		       COALESCE(last_known_good_version, ''), service_health::text, COALESCE(disk_free_bytes, 0),
		       reported_time, COALESCE(array_to_json(warnings)::text, '[]'), COALESCE(array_to_json(errors)::text, '[]'),
		       COALESCE(cert_fingerprint, ''), cert_expires_at, COALESCE(signature_status, ''), COALESCE(health_gate_status, ''),
		       COALESCE(service_reload_status, ''), COALESCE(rollback_status, ''), metadata::text, created_at
		FROM node_heartbeats
		WHERE node_id = $1
		ORDER BY created_at DESC
		LIMIT 1`, nodeID).Scan(
		&hb.ID,
		&hb.NodeID,
		&hb.Hostname,
		&nodeRoleSliceJSON{target: &hb.Roles},
		&hb.AgentVersion,
		&hb.ActiveConfigVersion,
		&hb.LastKnownGoodVersion,
		&serviceHealthJSON{target: &hb.ServiceHealth},
		&hb.DiskFreeBytes,
		&nullableStringTime{target: &hb.CurrentTime},
		&stringSliceJSON{target: &hb.Warnings},
		&stringSliceJSON{target: &hb.Errors},
		&hb.CertFingerprint,
		&nullableStringTime{target: &hb.CertExpiresAt},
		&hb.SignatureStatus,
		&hb.HealthGateStatus,
		&hb.ServiceReloadStatus,
		&hb.RollbackStatus,
		&anyMapJSON{target: &hb.Metadata},
		&sqlTime{target: &hb.CreatedAt},
	)
	if err != nil {
		return models.NodeHeartbeat{}, mapReadErr(err)
	}
	return hb, nil
}

func latestPreflight(ctx context.Context, q queryer, nodeID string) (models.NodePreflightResult, error) {
	var result models.NodePreflightResult
	err := q.QueryRowContext(ctx, `
		SELECT id::text, node_id::text, checks::text, created_at
		FROM node_preflight_results
		WHERE node_id = $1
		ORDER BY created_at DESC
		LIMIT 1`, nodeID).Scan(
		&result.ID,
		&result.NodeID,
		&preflightChecksJSON{target: &result.Checks},
		&sqlTime{target: &result.CreatedAt},
	)
	if err != nil {
		return models.NodePreflightResult{}, mapReadErr(err)
	}
	return result, nil
}

func listServiceHealth(ctx context.Context, q authQueryer, nodeID string) ([]models.NodeServiceHealth, error) {
	rows, err := q.QueryContext(ctx, `
		SELECT service, status, COALESCE(detail, ''), checked_at
		FROM node_service_health
		WHERE node_id = $1
		ORDER BY service`, nodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.NodeServiceHealth{}
	for rows.Next() {
		var health models.NodeServiceHealth
		if err := rows.Scan(&health.Service, &health.Status, &health.Detail, &nullableStringTime{target: &health.CheckedAt}); err != nil {
			return nil, err
		}
		out = append(out, health)
	}
	return out, rows.Err()
}

func scanNodeEnrollmentToken(scanner interface{ Scan(dest ...any) error }) (models.NodeEnrollmentToken, error) {
	var token models.NodeEnrollmentToken
	err := scanner.Scan(
		&token.ID,
		&token.TokenPrefix,
		&nodeRoleSliceJSON{target: &token.AllowedRoles},
		&token.AllowedSite,
		&nullableStringTime{target: &token.ExpiresAt},
		&nullableStringTime{target: &token.UsedAt},
		&nullableStringTime{target: &token.RevokedAt},
		&token.CreatedBy,
		&sqlTime{target: &token.CreatedAt},
	)
	return token, err
}

func nodeRolesToStrings(roles []models.NodeRole) []string {
	out := make([]string, 0, len(roles))
	for _, role := range roles {
		if role != "" {
			out = append(out, string(role))
		}
	}
	return out
}

type nullableStringTime struct {
	target *string
}

func (n *nullableStringTime) Scan(value any) error {
	switch v := value.(type) {
	case time.Time:
		*n.target = v.UTC().Format(time.RFC3339Nano)
	case nil:
		*n.target = ""
	}
	return nil
}

type nodeRoleSliceJSON struct {
	target *[]models.NodeRole
}

func (s *nodeRoleSliceJSON) Scan(value any) error {
	var raw []byte
	switch v := value.(type) {
	case string:
		raw = []byte(v)
	case []byte:
		raw = v
	case nil:
		*s.target = nil
		return nil
	}
	var values []string
	if err := json.Unmarshal(raw, &values); err != nil {
		return err
	}
	roles := make([]models.NodeRole, 0, len(values))
	for _, value := range values {
		roles = append(roles, models.NodeRole(value))
	}
	*s.target = roles
	return nil
}

type stringIntMapJSON struct {
	target *map[string]int
}

func (s *stringIntMapJSON) Scan(value any) error {
	return scanJSON(value, s.target)
}

type stringMapJSON struct {
	target *map[string]string
}

func (s *stringMapJSON) Scan(value any) error {
	return scanJSON(value, s.target)
}

type trustAnchorsJSON struct {
	target *[]models.TrustAnchor
}

func (s *trustAnchorsJSON) Scan(value any) error {
	return scanJSON(value, s.target)
}

type secureDNSListenersJSON struct {
	target *[]models.SecureDNSListener
}

type activationProbesJSON struct {
	target *[]models.DesiredStateActivationProbe
}

type zoneEpochsJSON struct {
	target *[]models.DesiredStateZoneEpoch
}

type recoveryEpochsJSON struct {
	target *[]models.DesiredStateRecoveryEpoch
}

type fencingTokensJSON struct {
	target *[]models.DesiredStateFencingToken
}

type zoneDigestsJSON struct {
	target *[]models.DesiredStateZoneDigest
}

type recordSetDigestsJSON struct {
	target *[]models.DesiredStateRecordSetDigest
}

type zoneDeliveryFencesJSON struct {
	target *[]models.DesiredStateZoneDeliveryFence
}

type nodeDesiredStateZonesJSON struct {
	target *[]models.NodeDesiredStateZone
}

func (s *zoneDeliveryFencesJSON) Scan(value any) error {
	return scanJSON(value, s.target)
}

func (s *zoneEpochsJSON) Scan(value any) error {
	return scanJSON(value, s.target)
}

func (s *recoveryEpochsJSON) Scan(value any) error {
	return scanJSON(value, s.target)
}

func (s *fencingTokensJSON) Scan(value any) error {
	return scanJSON(value, s.target)
}

func (s *zoneDigestsJSON) Scan(value any) error {
	return scanJSON(value, s.target)
}

func (s *recordSetDigestsJSON) Scan(value any) error {
	return scanJSON(value, s.target)
}

func (s *nodeDesiredStateZonesJSON) Scan(value any) error {
	return scanJSON(value, s.target)
}

func (s *activationProbesJSON) Scan(value any) error {
	return scanJSON(value, s.target)
}

func (s *secureDNSListenersJSON) Scan(value any) error {
	return scanJSON(value, s.target)
}

type anyMapJSON struct {
	target *map[string]any
}

func (s *anyMapJSON) Scan(value any) error {
	return scanJSON(value, s.target)
}

type serviceHealthJSON struct {
	target *[]models.NodeServiceHealth
}

func (s *serviceHealthJSON) Scan(value any) error {
	return scanJSON(value, s.target)
}

type preflightChecksJSON struct {
	target *[]models.NodePreflightCheck
}

func (s *preflightChecksJSON) Scan(value any) error {
	return scanJSON(value, s.target)
}

type desiredStateSignatureJSON struct {
	target **models.DesiredStateSignature
}

func (s *desiredStateSignatureJSON) Scan(value any) error {
	var raw []byte
	switch v := value.(type) {
	case string:
		raw = []byte(v)
	case []byte:
		raw = v
	case nil:
		*s.target = nil
		return nil
	}
	if len(raw) == 0 || string(raw) == "null" {
		*s.target = nil
		return nil
	}
	var signature models.DesiredStateSignature
	if err := json.Unmarshal(raw, &signature); err != nil {
		return err
	}
	if signature.Algorithm == "" && signature.Signature == "" {
		*s.target = nil
		return nil
	}
	*s.target = &signature
	return nil
}

func scanJSON(value any, target any) error {
	var raw []byte
	switch v := value.(type) {
	case string:
		raw = []byte(v)
	case []byte:
		raw = v
	case nil:
		raw = []byte("null")
	}
	if len(raw) == 0 {
		raw = []byte("null")
	}
	return json.Unmarshal(raw, target)
}
