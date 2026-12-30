package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"time"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/models"
	topologydomain "hexdns.local/manager-api/internal/topology"
)

func (s *PostgresStore) CreateTopologySite(ctx context.Context, input TopologySiteCreate, event audit.Event) (models.Site, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return models.Site{}, err
	}
	defer rollback(tx)
	status := input.Status
	if status == "" {
		status = models.SiteStatusActive
	}
	site, err := scanTopologySite(tx.QueryRowContext(ctx, `
		INSERT INTO sites (name, code, location, network_cidrs, status, production)
		VALUES ($1, $2, NULLIF($3, ''), $4::cidr[], $5, $6)
		RETURNING id::text, name, code, COALESCE(location, ''), to_json(network_cidrs)::text, status, production, created_at, updated_at`,
		strings.TrimSpace(input.Name), strings.ToUpper(strings.TrimSpace(input.Code)), strings.TrimSpace(input.Location),
		postgresTextArray(input.NetworkCIDRs), status, input.Production))
	if err != nil {
		return models.Site{}, mapWriteErr(err)
	}
	event.ObjectID = site.ID
	event.AfterValue = site
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return models.Site{}, err
	}
	if err := tx.Commit(); err != nil {
		return models.Site{}, err
	}
	return site, nil
}

func (s *PostgresStore) ListTopologySites(ctx context.Context) ([]models.Site, error) {
	rows, err := s.db.QueryContext(ctx, topologySiteSelectSQL()+` ORDER BY code`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.Site{}
	for rows.Next() {
		site, err := scanTopologySite(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, site)
	}
	return out, rows.Err()
}

func (s *PostgresStore) GetTopologySite(ctx context.Context, id string) (models.Site, error) {
	site, err := scanTopologySite(s.db.QueryRowContext(ctx, topologySiteSelectSQL()+` WHERE id::text = $1 OR code = $1`, id))
	if err != nil {
		return models.Site{}, mapReadErr(err)
	}
	return site, nil
}

func (s *PostgresStore) UpdateTopologySite(ctx context.Context, id string, input TopologySiteUpdate, event audit.Event) (models.Site, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return models.Site{}, err
	}
	defer rollback(tx)
	before, err := scanTopologySite(tx.QueryRowContext(ctx, topologySiteSelectSQL()+` WHERE id::text = $1 OR code = $1`, id))
	if err != nil {
		return models.Site{}, mapReadErr(err)
	}
	site, err := scanTopologySite(tx.QueryRowContext(ctx, `
		UPDATE sites
		SET name = COALESCE(NULLIF($2, ''), name),
		    code = COALESCE(NULLIF($3, ''), code),
		    location = COALESCE(NULLIF($4, ''), location),
		    network_cidrs = CASE WHEN $5 = '' THEN network_cidrs ELSE $5::cidr[] END,
		    status = COALESCE(NULLIF($6, '')::text, status),
		    production = COALESCE($7, production)
		WHERE id::text = $1
		RETURNING id::text, name, code, COALESCE(location, ''), to_json(network_cidrs)::text, status, production, created_at, updated_at`,
		before.ID, optionalString(input.Name), upperOptionalString(input.Code), optionalString(input.Location),
		optionalStringArray(input.NetworkCIDRs), optionalSiteStatus(input.Status), input.Production))
	if err != nil {
		return models.Site{}, mapWriteErr(err)
	}
	event.ObjectID = site.ID
	event.BeforeValue = before
	event.AfterValue = site
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return models.Site{}, err
	}
	if err := tx.Commit(); err != nil {
		return models.Site{}, err
	}
	return site, nil
}

func (s *PostgresStore) DisableTopologySite(ctx context.Context, id string, event audit.Event) (models.Site, error) {
	status := models.SiteStatusDisabled
	return s.UpdateTopologySite(ctx, id, TopologySiteUpdate{Status: &status}, event)
}

func (s *PostgresStore) GetTopology(ctx context.Context) (models.TopologySnapshot, error) {
	sites, err := s.ListTopologySites(ctx)
	if err != nil {
		return models.TopologySnapshot{}, err
	}
	nodes, err := s.ListNodes(ctx)
	if err != nil {
		return models.TopologySnapshot{}, err
	}
	clusters, err := s.ListAuthoritativeClusters(ctx)
	if err != nil {
		return models.TopologySnapshot{}, err
	}
	resolvers, err := s.ListResolverPools(ctx)
	if err != nil {
		return models.TopologySnapshot{}, err
	}
	edges, err := s.ListEdgePools(ctx)
	if err != nil {
		return models.TopologySnapshot{}, err
	}
	keys, err := s.ListTSIGKeys(ctx)
	if err != nil {
		return models.TopologySnapshot{}, err
	}
	failovers, err := s.ListFailoverEvents(ctx)
	if err != nil {
		return models.TopologySnapshot{}, err
	}
	policies, statuses, err := s.listAllReplication(ctx)
	if err != nil {
		return models.TopologySnapshot{}, err
	}
	topologyNodes := make([]models.TopologyNode, 0, len(nodes))
	for _, node := range nodes {
		topologyNodes = append(topologyNodes, topologyNodeFromNode(node))
	}
	return models.TopologySnapshot{
		Sites:                   sites,
		Nodes:                   topologyNodes,
		AuthoritativeClusters:   clusters,
		ResolverPools:           resolvers,
		EdgePools:               edges,
		ZoneReplicationPolicies: policies,
		ZoneReplicationStatus:   statuses,
		TSIGKeys:                keys,
		FailoverEvents:          failovers,
		Health:                  siteHealthLocked(sites, nodes, resolvers, edges),
	}, nil
}

func (s *PostgresStore) CreateAuthoritativeCluster(ctx context.Context, input AuthoritativeClusterCreate, event audit.Event) (models.AuthoritativeCluster, error) {
	membersJSON, _ := json.Marshal(input.Members)
	cluster, err := scanAuthoritativeCluster(s.db.QueryRowContext(ctx, `
		INSERT INTO authoritative_clusters (name, zone_names, primary_node_id, hidden_primary, members, tsig_key_id, status)
		VALUES ($1, $2::text[], NULLIF($3, ''), $4, $5::jsonb, NULLIF($6, ''), $7)
		RETURNING id::text, name, to_json(zone_names)::text, COALESCE(primary_node_id, ''), hidden_primary,
		          members::text, COALESCE(tsig_key_id, ''), status, created_at, updated_at`,
		input.Name, postgresTextArray(input.ZoneNames), input.PrimaryNodeID, input.HiddenPrimary, string(membersJSON), input.TSIGKeyID, defaultString(input.Status, "active")))
	if err != nil {
		return models.AuthoritativeCluster{}, mapWriteErr(err)
	}
	event.ObjectID = cluster.ID
	event.AfterValue = cluster
	if _, err := s.AppendAudit(ctx, event); err != nil {
		return models.AuthoritativeCluster{}, err
	}
	return cluster, nil
}

func (s *PostgresStore) ListAuthoritativeClusters(ctx context.Context) ([]models.AuthoritativeCluster, error) {
	rows, err := s.db.QueryContext(ctx, authoritativeClusterSelectSQL()+` ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.AuthoritativeCluster{}
	for rows.Next() {
		cluster, err := scanAuthoritativeCluster(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, cluster)
	}
	return out, rows.Err()
}

func (s *PostgresStore) GetAuthoritativeCluster(ctx context.Context, id string) (models.AuthoritativeCluster, error) {
	cluster, err := scanAuthoritativeCluster(s.db.QueryRowContext(ctx, authoritativeClusterSelectSQL()+` WHERE id::text = $1 OR name = $1`, id))
	if err != nil {
		return models.AuthoritativeCluster{}, mapReadErr(err)
	}
	return cluster, nil
}

func (s *PostgresStore) CreateResolverPool(ctx context.Context, input ResolverPoolCreate, event audit.Event) (models.ResolverPool, error) {
	membersJSON, _ := json.Marshal(input.Members)
	pool, err := scanResolverPool(s.db.QueryRowContext(ctx, `
		INSERT INTO resolver_pools (name, site, members, auth_servers, trusted_cidrs, strict_airgap, status)
		VALUES ($1, $2, $3::jsonb, $4::text[], $5::text[], $6, $7)
		RETURNING id::text, name, site, members::text, to_json(auth_servers)::text, to_json(trusted_cidrs)::text,
		          strict_airgap, status, created_at, updated_at`,
		input.Name, input.Site, string(membersJSON), postgresTextArray(input.AuthServers), postgresTextArray(input.TrustedCIDRs),
		input.StrictAirgap, defaultString(input.Status, "active")))
	if err != nil {
		return models.ResolverPool{}, mapWriteErr(err)
	}
	event.ObjectID = pool.ID
	event.AfterValue = pool
	if _, err := s.AppendAudit(ctx, event); err != nil {
		return models.ResolverPool{}, err
	}
	return pool, nil
}

func (s *PostgresStore) ListResolverPools(ctx context.Context) ([]models.ResolverPool, error) {
	rows, err := s.db.QueryContext(ctx, resolverPoolSelectSQL()+` ORDER BY site, name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.ResolverPool{}
	for rows.Next() {
		pool, err := scanResolverPool(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, pool)
	}
	return out, rows.Err()
}

func (s *PostgresStore) CreateEdgePool(ctx context.Context, input EdgePoolCreate, event audit.Event) (models.EdgePool, error) {
	membersJSON, _ := json.Marshal(input.Members)
	pool, err := scanEdgePool(s.db.QueryRowContext(ctx, `
		INSERT INTO edge_pools (name, site, members, resolver_pool_id, backends, status)
		VALUES ($1, $2, $3::jsonb, NULLIF($4, ''), $5::text[], $6)
		RETURNING id::text, name, site, members::text, COALESCE(resolver_pool_id, ''), to_json(backends)::text,
		          status, created_at, updated_at`,
		input.Name, input.Site, string(membersJSON), input.ResolverPoolID, postgresTextArray(input.Backends), defaultString(input.Status, "active")))
	if err != nil {
		return models.EdgePool{}, mapWriteErr(err)
	}
	event.ObjectID = pool.ID
	event.AfterValue = pool
	if _, err := s.AppendAudit(ctx, event); err != nil {
		return models.EdgePool{}, err
	}
	return pool, nil
}

func (s *PostgresStore) ListEdgePools(ctx context.Context) ([]models.EdgePool, error) {
	rows, err := s.db.QueryContext(ctx, edgePoolSelectSQL()+` ORDER BY site, name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.EdgePool{}
	for rows.Next() {
		pool, err := scanEdgePool(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, pool)
	}
	return out, rows.Err()
}

func (s *PostgresStore) SetZoneReplicationPolicy(ctx context.Context, zoneID string, input ZoneReplicationPolicySet, event audit.Event) (models.ZoneReplicationPolicy, error) {
	policy, err := scanReplicationPolicy(s.db.QueryRowContext(ctx, `
		INSERT INTO zone_replication_policies (zone_id, zone_name, source_node_id, target_node_ids, tsig_key_id, mode, status)
		VALUES ($1, $2, $3, $4::text[], NULLIF($5, ''), $6, $7)
		ON CONFLICT (zone_id) DO UPDATE SET
		  zone_name = EXCLUDED.zone_name,
		  source_node_id = EXCLUDED.source_node_id,
		  target_node_ids = EXCLUDED.target_node_ids,
		  tsig_key_id = EXCLUDED.tsig_key_id,
		  mode = EXCLUDED.mode,
		  status = EXCLUDED.status,
		  updated_at = now()
		RETURNING id::text, zone_id, zone_name, source_node_id, to_json(target_node_ids)::text,
		          COALESCE(tsig_key_id, ''), mode, status, created_at, updated_at`,
		zoneID, input.ZoneName, input.SourceNodeID, postgresTextArray(input.TargetNodeIDs), input.TSIGKeyID,
		defaultString(input.Mode, "axfr-ixfr"), defaultString(input.Status, "planned")))
	if err != nil {
		return models.ZoneReplicationPolicy{}, mapWriteErr(err)
	}
	event.ObjectID = policy.ID
	event.AfterValue = policy
	if _, err := s.AppendAudit(ctx, event); err != nil {
		return models.ZoneReplicationPolicy{}, err
	}
	return policy, nil
}

func (s *PostgresStore) GetZoneReplicationPolicy(ctx context.Context, zoneID string) (models.ZoneReplicationPolicy, error) {
	policy, err := scanReplicationPolicy(s.db.QueryRowContext(ctx, replicationPolicySelectSQL()+` WHERE zone_id = $1`, zoneID))
	if err != nil {
		return models.ZoneReplicationPolicy{}, mapReadErr(err)
	}
	return policy, nil
}

func (s *PostgresStore) GetZoneReplicationStatus(ctx context.Context, zoneID string) ([]models.ZoneReplicationStatus, error) {
	rows, err := s.db.QueryContext(ctx, replicationStatusSelectSQL()+` WHERE zone_id = $1 ORDER BY last_checked_at DESC NULLS LAST, target_node_id`, zoneID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanReplicationStatuses(rows)
}

func (s *PostgresStore) ListZoneReplicationStatus(ctx context.Context) ([]models.ZoneReplicationStatus, error) {
	rows, err := s.db.QueryContext(ctx, replicationStatusSelectSQL()+` ORDER BY zone_id, last_checked_at DESC NULLS LAST`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanReplicationStatuses(rows)
}

func (s *PostgresStore) RecordZoneReplicationStatus(ctx context.Context, input models.ZoneReplicationStatus, event audit.Event) (models.ZoneReplicationStatus, error) {
	messagesJSON, _ := json.Marshal(input.Messages)
	status, err := scanReplicationStatus(s.db.QueryRowContext(ctx, `
		INSERT INTO zone_replication_status (
		  policy_id, zone_id, source_node_id, target_node_id, status, soa_serial,
		  source_soa_serial, target_soa_serial, serial_match, lag_seconds,
		  slo_status, slo_warning_seconds, slo_critical_seconds,
		  last_checked_at, last_success_at, last_error, transfer_mode,
		  tsig_required, tsig_validated, messages, detail
		)
		VALUES (
		  NULLIF($1, '')::uuid, $2, $3, $4, $5, NULLIF($6, 0),
		  NULLIF($7, 0), NULLIF($8, 0), $9, $10,
		  NULLIF($11, ''), $12, $13,
		  NULLIF($14, '')::timestamptz, NULLIF($15, '')::timestamptz, NULLIF($16, ''),
		  NULLIF($17, ''), $18, $19, $20::jsonb, NULLIF($21, '')
		)
		RETURNING `+replicationStatusReturnSQL(),
		input.PolicyID, input.ZoneID, input.SourceNodeID, input.TargetNodeID, defaultString(input.Status, "unknown"), input.SOASerial,
		input.SourceSOASerial, input.TargetSOASerial, input.SerialMatch, input.LagSeconds, input.SLOStatus, input.SLOWarningSec,
		input.SLOCriticalSec, input.LastCheckedAt, input.LastSuccessAt, input.LastError, input.TransferMode, input.TSIGRequired,
		input.TSIGValidated, string(messagesJSON), input.Detail))
	if err != nil {
		return models.ZoneReplicationStatus{}, mapWriteErr(err)
	}
	event.ObjectID = status.ID
	event.AfterValue = status
	if _, err := s.AppendAudit(ctx, event); err != nil {
		return models.ZoneReplicationStatus{}, err
	}
	return status, nil
}

func (s *PostgresStore) RecordZoneObservedState(ctx context.Context, zoneID string, input models.ZoneObservedStateArtifact, event audit.Event) (models.ZoneObservedState, error) {
	artifactJSON, _ := json.Marshal(input)
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return models.ZoneObservedState{}, err
	}
	defer rollback(tx)
	integrationSource := ""
	var integrationSourceGeneration int64
	if zoneObservedStateMatchesIntegrationApplicationRecordTx(ctx, tx, zoneID, input.FQDN, input.RecordType) {
		integrationSource = "hexdns"
		integrationSourceGeneration, err = allocateIntegrationSourceGenerationTx(ctx, tx, integrationSource)
		if err != nil {
			return models.ZoneObservedState{}, err
		}
	}
	observed, err := scanZoneObservedState(tx.QueryRowContext(ctx, `
		INSERT INTO zone_observed_states (
		  zone_id, zone_name, fqdn, record_type, rrset_digest, zone_digest,
		  soa_serial, desired_generation, best_known_observed_generation,
		  convergence_state, drift_state, dnssec_state, secondary_transfer_state,
		  dnsdist_vip_result, resolver_result, observed_at, artifact,
		  integration_source, integration_source_generation
		)
		VALUES (
		  $1, $2, $3, $4, $5, $6,
		  $7, $8, $9,
		  $10, $11, $12, $13,
		  $14, $15, $16::timestamptz, $17::jsonb,
		  NULLIF($18, ''), NULLIF($19, 0)
		)
		RETURNING `+zoneObservedStateReturnSQL(),
		zoneID, input.Zone, input.FQDN, input.RecordType, input.RRSetDigest, input.ZoneDigest,
		input.SOASerial, input.DesiredGeneration, input.BestKnownObservedGeneration,
		input.ConvergenceState, input.DriftState, input.DNSSECState, input.SecondaryTransferState,
		input.DNSDistVIPResult, input.ResolverResult, input.ObservationTimestamp, string(artifactJSON),
		integrationSource, integrationSourceGeneration))
	if err != nil {
		return models.ZoneObservedState{}, mapWriteErr(err)
	}
	if err := recordIntegrationApplicationRecordTombstoneTx(ctx, tx, observed, integrationSourceGeneration); err != nil {
		return models.ZoneObservedState{}, mapWriteErr(err)
	}
	event.ObjectID = observed.ID
	event.AfterValue = observed
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return models.ZoneObservedState{}, err
	}
	if err := tx.Commit(); err != nil {
		return models.ZoneObservedState{}, err
	}
	return observed, nil
}

func zoneObservedStateMatchesIntegrationApplicationRecordTx(ctx context.Context, q queryer, zoneID string, fqdn string, recordType string) bool {
	var exists bool
	err := q.QueryRowContext(ctx, `
		SELECT EXISTS (
			SELECT 1
			FROM zone_change_sets
			WHERE zone_id = $1
			  AND integration_kind IN ('hexshield_application_record', 'hexshield_application_record_removal')
			  AND integration_metadata->>'fqdn' = $2
			  AND integration_metadata->>'recordType' = $3
		)`, zoneID, fqdn, recordType).Scan(&exists)
	return err == nil && exists
}

func (s *PostgresStore) GetZoneObservedState(ctx context.Context, zoneID string) (models.ZoneObservedState, error) {
	observed, err := scanZoneObservedState(s.db.QueryRowContext(ctx, zoneObservedStateSelectSQL()+`
		WHERE zone_id = $1
		ORDER BY observed_at DESC, created_at DESC
		LIMIT 1`, zoneID))
	if err != nil {
		return models.ZoneObservedState{}, mapReadErr(err)
	}
	return observed, nil
}

func (s *PostgresStore) ListZoneObservedStates(ctx context.Context) ([]models.ZoneObservedState, error) {
	rows, err := s.db.QueryContext(ctx, zoneObservedStateSelectSQL()+` ORDER BY observed_at DESC, created_at DESC LIMIT 200`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.ZoneObservedState{}
	for rows.Next() {
		observed, err := scanZoneObservedState(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, observed)
	}
	return out, rows.Err()
}

func (s *PostgresStore) ListZoneObservedStateHistory(ctx context.Context, zoneID string, limit int) ([]models.ZoneObservedState, error) {
	if limit <= 0 || limit > 200 {
		limit = 200
	}
	rows, err := s.db.QueryContext(ctx, zoneObservedStateSelectSQL()+`
		WHERE zone_id = $1
		ORDER BY observed_at DESC, created_at DESC
		LIMIT $2`, zoneID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.ZoneObservedState{}
	for rows.Next() {
		observed, err := scanZoneObservedState(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, observed)
	}
	return out, rows.Err()
}

func (s *PostgresStore) CreateTSIGKey(ctx context.Context, input TSIGKeyCreate, event audit.Event) (models.TSIGKey, error) {
	key, err := scanTSIGKey(s.db.QueryRowContext(ctx, `
		INSERT INTO tsig_keys (
		  name, algorithm, secret, secret_preview, status, encryption_status,
		  encryption_key_id, custody_warning, rotation_due_at
		)
		VALUES ($1, $2, $3, $4, $5, $6, NULLIF($7, ''), NULLIF($8, ''), NULLIF($9, '')::timestamptz)
		RETURNING `+tsigKeyReturnSQL(),
		input.Name, defaultString(input.Algorithm, "hmac-sha256"), input.Secret, secretPreview(input.Secret),
		defaultString(input.Status, "active"), defaultString(input.EncryptionStatus, "unencrypted"), input.EncryptionKeyID,
		input.CustodyWarning, input.RotationDueAt))
	if err != nil {
		return models.TSIGKey{}, mapWriteErr(err)
	}
	event.ObjectID = key.ID
	event.AfterValue = topologydomain.RedactTSIGKey(key)
	if _, err := s.AppendAudit(ctx, event); err != nil {
		return models.TSIGKey{}, err
	}
	return topologydomain.RedactTSIGKey(key), nil
}

func (s *PostgresStore) ListTSIGKeys(ctx context.Context) ([]models.TSIGKey, error) {
	rows, err := s.db.QueryContext(ctx, tsigKeySelectSQL()+` ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.TSIGKey{}
	for rows.Next() {
		key, err := scanTSIGKey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, topologydomain.RedactTSIGKey(key))
	}
	return out, rows.Err()
}

func (s *PostgresStore) RotateTSIGKey(ctx context.Context, id string, input TSIGKeyRotate, event audit.Event) (models.TSIGKey, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return models.TSIGKey{}, err
	}
	defer rollback(tx)
	before, err := scanTSIGKey(tx.QueryRowContext(ctx, tsigKeySelectSQL()+` WHERE id::text = $1`, id))
	if err != nil {
		return models.TSIGKey{}, mapReadErr(err)
	}
	_, err = tx.ExecContext(ctx, `
		UPDATE tsig_keys
		SET status = 'deprecated', rotated_at = now(), deprecated_at = now(), updated_at = now()
		WHERE id::text = $1`, id)
	if err != nil {
		return models.TSIGKey{}, mapWriteErr(err)
	}
	algorithm := defaultString(input.Algorithm, before.Algorithm)
	newName := before.Name + "-rotated-" + time.Now().UTC().Format("20060102150405")
	key, err := scanTSIGKey(tx.QueryRowContext(ctx, `
		INSERT INTO tsig_keys (
		  name, algorithm, secret, secret_preview, status, previous_key_id,
		  encryption_status, encryption_key_id, custody_warning, rotation_due_at
		)
		VALUES ($1, $2, $3, $4, 'active', $5, $6, NULLIF($7, ''), NULLIF($8, ''), NULLIF($9, '')::timestamptz)
		RETURNING `+tsigKeyReturnSQL(),
		newName, algorithm, input.Secret, secretPreview(input.Secret), before.ID,
		defaultString(input.EncryptionStatus, "unencrypted"), input.EncryptionKeyID, input.CustodyWarning, input.RotationDueAt))
	if err != nil {
		return models.TSIGKey{}, mapWriteErr(err)
	}
	event.ObjectID = key.ID
	event.BeforeValue = topologydomain.RedactTSIGKey(before)
	event.AfterValue = topologydomain.RedactTSIGKey(key)
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return models.TSIGKey{}, err
	}
	if err := tx.Commit(); err != nil {
		return models.TSIGKey{}, err
	}
	return topologydomain.RedactTSIGKey(key), nil
}

func (s *PostgresStore) DeprecateTSIGKey(ctx context.Context, id string, event audit.Event) (models.TSIGKey, error) {
	key, err := scanTSIGKey(s.db.QueryRowContext(ctx, `
		UPDATE tsig_keys SET status = 'deprecated', deprecated_at = now(), updated_at = now()
		WHERE id::text = $1
		RETURNING `+tsigKeyReturnSQL(), id))
	if err != nil {
		return models.TSIGKey{}, mapReadErr(err)
	}
	event.ObjectID = key.ID
	event.AfterValue = topologydomain.RedactTSIGKey(key)
	if _, err := s.AppendAudit(ctx, event); err != nil {
		return models.TSIGKey{}, err
	}
	return topologydomain.RedactTSIGKey(key), nil
}

func (s *PostgresStore) RevokeTSIGKey(ctx context.Context, id string, event audit.Event) (models.TSIGKey, error) {
	key, err := scanTSIGKey(s.db.QueryRowContext(ctx, `
		UPDATE tsig_keys SET status = 'revoked', revoked_at = now(), updated_at = now()
		WHERE id::text = $1
		RETURNING `+tsigKeyReturnSQL(), id))
	if err != nil {
		return models.TSIGKey{}, mapReadErr(err)
	}
	event.ObjectID = key.ID
	event.AfterValue = topologydomain.RedactTSIGKey(key)
	if _, err := s.AppendAudit(ctx, event); err != nil {
		return models.TSIGKey{}, err
	}
	return topologydomain.RedactTSIGKey(key), nil
}

func (s *PostgresStore) CreateTopologyVersion(ctx context.Context, input TopologyVersionCreate, event audit.Event) (models.TopologyPlan, error) {
	planJSON, _ := json.Marshal(input.Plan)
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO topology_versions (version, status, risk, plan, applied_by)
		VALUES ($1, 'applied', $2, $3::jsonb, NULLIF($4, ''))`,
		input.Plan.Version, input.Plan.Risk, string(planJSON), input.AppliedBy)
	if err != nil {
		return models.TopologyPlan{}, mapWriteErr(err)
	}
	event.ObjectID = input.Plan.Version
	event.AfterValue = input.Plan
	if _, err := s.AppendAudit(ctx, event); err != nil {
		return models.TopologyPlan{}, err
	}
	return input.Plan, nil
}

func (s *PostgresStore) CreateFailoverEvent(ctx context.Context, input FailoverEventCreate, event audit.Event) (models.FailoverEvent, error) {
	metadataJSON, _ := json.Marshal(input.Metadata)
	failover, err := scanFailoverEvent(s.db.QueryRowContext(ctx, `
		INSERT INTO failover_events (site_id, event_type, result, detail, metadata, recorded_by)
		VALUES (NULLIF($1, ''), $2, $3, NULLIF($4, ''), $5::jsonb, NULLIF($6, ''))
		RETURNING id::text, COALESCE(site_id, ''), event_type, result, COALESCE(detail, ''),
		          metadata::text, COALESCE(recorded_by, ''), recorded_at, created_at`,
		input.SiteID, input.EventType, input.Result, input.Detail, string(metadataJSON), input.RecordedBy))
	if err != nil {
		return models.FailoverEvent{}, mapWriteErr(err)
	}
	event.ObjectID = failover.ID
	event.AfterValue = failover
	if _, err := s.AppendAudit(ctx, event); err != nil {
		return models.FailoverEvent{}, err
	}
	return failover, nil
}

func (s *PostgresStore) ListFailoverEvents(ctx context.Context) ([]models.FailoverEvent, error) {
	rows, err := s.db.QueryContext(ctx, failoverEventSelectSQL()+` ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.FailoverEvent{}
	for rows.Next() {
		event, err := scanFailoverEvent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, event)
	}
	return out, rows.Err()
}

func (s *PostgresStore) listAllReplication(ctx context.Context) ([]models.ZoneReplicationPolicy, []models.ZoneReplicationStatus, error) {
	policyRows, err := s.db.QueryContext(ctx, replicationPolicySelectSQL()+` ORDER BY zone_name`)
	if err != nil {
		return nil, nil, err
	}
	defer policyRows.Close()
	policies := []models.ZoneReplicationPolicy{}
	for policyRows.Next() {
		policy, err := scanReplicationPolicy(policyRows)
		if err != nil {
			return nil, nil, err
		}
		policies = append(policies, policy)
	}
	statusRows, err := s.db.QueryContext(ctx, replicationStatusSelectSQL()+` ORDER BY zone_id, target_node_id`)
	if err != nil {
		return nil, nil, err
	}
	defer statusRows.Close()
	statuses, err := scanReplicationStatuses(statusRows)
	if err != nil {
		return nil, nil, err
	}
	return policies, statuses, policyRows.Err()
}

func topologySiteSelectSQL() string {
	return `SELECT id::text, name, code, COALESCE(location, ''), to_json(network_cidrs)::text, status, production, created_at, updated_at FROM sites`
}

func scanTopologySite(scanner interface{ Scan(dest ...any) error }) (models.Site, error) {
	var site models.Site
	err := scanner.Scan(&site.ID, &site.Name, &site.Code, &site.Location, &stringSliceJSON{target: &site.NetworkCIDRs}, &site.Status, &site.Production, &sqlTime{target: &site.CreatedAt}, &sqlTime{target: &site.UpdatedAt})
	return site, err
}

func authoritativeClusterSelectSQL() string {
	return `SELECT id::text, name, to_json(zone_names)::text, COALESCE(primary_node_id, ''), hidden_primary,
	          members::text, COALESCE(tsig_key_id, ''), status, created_at, updated_at
	        FROM authoritative_clusters`
}

func scanAuthoritativeCluster(scanner interface{ Scan(dest ...any) error }) (models.AuthoritativeCluster, error) {
	var cluster models.AuthoritativeCluster
	err := scanner.Scan(&cluster.ID, &cluster.Name, &stringSliceJSON{target: &cluster.ZoneNames}, &cluster.PrimaryNodeID, &cluster.HiddenPrimary, &clusterMembersJSON{target: &cluster.Members}, &cluster.TSIGKeyID, &cluster.Status, &sqlTime{target: &cluster.CreatedAt}, &sqlTime{target: &cluster.UpdatedAt})
	return cluster, err
}

func resolverPoolSelectSQL() string {
	return `SELECT id::text, name, site, members::text, to_json(auth_servers)::text, to_json(trusted_cidrs)::text,
	          strict_airgap, status, created_at, updated_at FROM resolver_pools`
}

func scanResolverPool(scanner interface{ Scan(dest ...any) error }) (models.ResolverPool, error) {
	var pool models.ResolverPool
	err := scanner.Scan(&pool.ID, &pool.Name, &pool.Site, &resolverMembersJSON{target: &pool.Members}, &stringSliceJSON{target: &pool.AuthServers}, &stringSliceJSON{target: &pool.TrustedCIDRs}, &pool.StrictAirgap, &pool.Status, &sqlTime{target: &pool.CreatedAt}, &sqlTime{target: &pool.UpdatedAt})
	return pool, err
}

func edgePoolSelectSQL() string {
	return `SELECT id::text, name, site, members::text, COALESCE(resolver_pool_id, ''), to_json(backends)::text,
	          status, created_at, updated_at FROM edge_pools`
}

func scanEdgePool(scanner interface{ Scan(dest ...any) error }) (models.EdgePool, error) {
	var pool models.EdgePool
	err := scanner.Scan(&pool.ID, &pool.Name, &pool.Site, &edgeMembersJSON{target: &pool.Members}, &pool.ResolverPoolID, &stringSliceJSON{target: &pool.Backends}, &pool.Status, &sqlTime{target: &pool.CreatedAt}, &sqlTime{target: &pool.UpdatedAt})
	return pool, err
}

func replicationPolicySelectSQL() string {
	return `SELECT id::text, zone_id, zone_name, source_node_id, to_json(target_node_ids)::text,
	          COALESCE(tsig_key_id, ''), mode, status, created_at, updated_at FROM zone_replication_policies`
}

func scanReplicationPolicy(scanner interface{ Scan(dest ...any) error }) (models.ZoneReplicationPolicy, error) {
	var policy models.ZoneReplicationPolicy
	err := scanner.Scan(&policy.ID, &policy.ZoneID, &policy.ZoneName, &policy.SourceNodeID, &stringSliceJSON{target: &policy.TargetNodeIDs}, &policy.TSIGKeyID, &policy.Mode, &policy.Status, &sqlTime{target: &policy.CreatedAt}, &sqlTime{target: &policy.UpdatedAt})
	return policy, err
}

func replicationStatusSelectSQL() string {
	return `SELECT ` + replicationStatusReturnSQL() + ` FROM zone_replication_status`
}

func replicationStatusReturnSQL() string {
	return `id::text, COALESCE(policy_id::text, ''), zone_id, source_node_id, target_node_id, status,
	          COALESCE(soa_serial, 0), COALESCE(source_soa_serial, 0), COALESCE(target_soa_serial, 0),
	          COALESCE(serial_match, false), COALESCE(lag_seconds, 0), COALESCE(slo_status, ''),
	          COALESCE(slo_warning_seconds, 0), COALESCE(slo_critical_seconds, 0), last_checked_at, last_success_at,
	          COALESCE(last_error, ''), COALESCE(transfer_mode, ''), COALESCE(tsig_required, false),
	          COALESCE(tsig_validated, false), COALESCE(messages, '[]'::jsonb)::text, COALESCE(detail, ''),
	          created_at, updated_at`
}

func scanReplicationStatuses(rows *sql.Rows) ([]models.ZoneReplicationStatus, error) {
	out := []models.ZoneReplicationStatus{}
	for rows.Next() {
		status, err := scanReplicationStatus(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, status)
	}
	return out, rows.Err()
}

func scanReplicationStatus(scanner interface{ Scan(dest ...any) error }) (models.ZoneReplicationStatus, error) {
	var status models.ZoneReplicationStatus
	err := scanner.Scan(&status.ID, &status.PolicyID, &status.ZoneID, &status.SourceNodeID, &status.TargetNodeID, &status.Status, &status.SOASerial, &status.SourceSOASerial, &status.TargetSOASerial, &status.SerialMatch, &status.LagSeconds, &status.SLOStatus, &status.SLOWarningSec, &status.SLOCriticalSec, &nullableStringTime{target: &status.LastCheckedAt}, &nullableStringTime{target: &status.LastSuccessAt}, &status.LastError, &status.TransferMode, &status.TSIGRequired, &status.TSIGValidated, &stringSliceJSON{target: &status.Messages}, &status.Detail, &sqlTime{target: &status.CreatedAt}, &sqlTime{target: &status.UpdatedAt})
	return status, err
}

func zoneObservedStateSelectSQL() string {
	return `SELECT ` + zoneObservedStateReturnSQL() + ` FROM zone_observed_states`
}

func zoneObservedStateReturnSQL() string {
	return `id::text, zone_id::text, zone_name, fqdn, record_type, rrset_digest, zone_digest,
	          soa_serial, desired_generation, best_known_observed_generation,
	          convergence_state, drift_state, dnssec_state, secondary_transfer_state,
	          dnsdist_vip_result, resolver_result, observed_at, artifact::text, created_at,
	          COALESCE(integration_source_generation, 0)`
}

func scanZoneObservedState(scanner interface{ Scan(dest ...any) error }) (models.ZoneObservedState, error) {
	var observed models.ZoneObservedState
	err := scanner.Scan(
		&observed.ID, &observed.ZoneID, &observed.ZoneName, &observed.FQDN, &observed.RecordType,
		&observed.RRSetDigest, &observed.ZoneDigest, &observed.SOASerial,
		&observed.DesiredGeneration, &observed.BestKnownObservedGeneration,
		&observed.ConvergenceState, &observed.DriftState, &observed.DNSSECState,
		&observed.SecondaryTransferState, &observed.DNSDistVIPResult, &observed.ResolverResult,
		&sqlTime{target: &observed.ObservationTimestamp}, &zoneObservedStateArtifactJSON{target: &observed.Artifact},
		&sqlTime{target: &observed.CreatedAt}, &observed.IntegrationSourceGeneration,
	)
	return observed, err
}

func tsigKeySelectSQL() string {
	return `SELECT ` + tsigKeyReturnSQL() + ` FROM tsig_keys`
}

func tsigKeyReturnSQL() string {
	return `id::text, name, algorithm, secret, COALESCE(secret_preview, ''), status,
	          COALESCE(encryption_status, 'unencrypted'), COALESCE(encryption_key_id, ''),
	          COALESCE(custody_warning, ''), created_at, updated_at, rotated_at, deprecated_at, revoked_at,
	          rotation_due_at, COALESCE(previous_key_id, '')`
}

func scanTSIGKey(scanner interface{ Scan(dest ...any) error }) (models.TSIGKey, error) {
	var key models.TSIGKey
	err := scanner.Scan(&key.ID, &key.Name, &key.Algorithm, &key.Secret, &key.SecretPreview, &key.Status, &key.EncryptionStatus, &key.EncryptionKeyID, &key.CustodyWarning, &sqlTime{target: &key.CreatedAt}, &sqlTime{target: &key.UpdatedAt}, &nullableStringTime{target: &key.RotatedAt}, &nullableStringTime{target: &key.DeprecatedAt}, &nullableStringTime{target: &key.RevokedAt}, &nullableStringTime{target: &key.RotationDueAt}, &key.PreviousKeyID)
	key.SecretRedacted = true
	return key, err
}

func failoverEventSelectSQL() string {
	return `SELECT id::text, COALESCE(site_id, ''), event_type, result, COALESCE(detail, ''),
	          metadata::text, COALESCE(recorded_by, ''), recorded_at, created_at FROM failover_events`
}

func scanFailoverEvent(scanner interface{ Scan(dest ...any) error }) (models.FailoverEvent, error) {
	var event models.FailoverEvent
	err := scanner.Scan(&event.ID, &event.SiteID, &event.EventType, &event.Result, &event.Detail, &jsonMapScanner{target: &event.Metadata}, &event.RecordedBy, &sqlTime{target: &event.RecordedAt}, &sqlTime{target: &event.CreatedAt})
	return event, err
}

type clusterMembersJSON struct {
	target *[]models.AuthoritativeClusterMember
}
type resolverMembersJSON struct{ target *[]models.ResolverPoolMember }
type edgeMembersJSON struct{ target *[]models.EdgePoolMember }
type zoneObservedStateArtifactJSON struct {
	target *models.ZoneObservedStateArtifact
}

func (s *clusterMembersJSON) Scan(value any) error  { return scanJSON(value, s.target) }
func (s *resolverMembersJSON) Scan(value any) error { return scanJSON(value, s.target) }
func (s *edgeMembersJSON) Scan(value any) error     { return scanJSON(value, s.target) }
func (s *zoneObservedStateArtifactJSON) Scan(value any) error {
	return scanJSON(value, s.target)
}

func optionalString(value *string) string {
	if value == nil {
		return ""
	}
	return strings.TrimSpace(*value)
}

func upperOptionalString(value *string) string {
	if value == nil {
		return ""
	}
	return strings.ToUpper(strings.TrimSpace(*value))
}

func optionalStringArray(value *[]string) string {
	if value == nil {
		return ""
	}
	return postgresTextArray(*value)
}

func optionalSiteStatus(value *models.SiteStatus) string {
	if value == nil {
		return ""
	}
	return string(*value)
}

func topologyNow() string {
	return time.Now().UTC().Format(time.RFC3339Nano)
}
