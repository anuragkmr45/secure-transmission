package store

import (
	"context"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/models"
)

func (s *PostgresStore) GetDNSSECPolicy(ctx context.Context, zoneID string) (models.DNSSECPolicy, error) {
	policy, err := scanDNSSECPolicy(s.db.QueryRowContext(ctx, dnssecPolicySelectSQL()+` WHERE zone_id::text = $1`, zoneID))
	if err == nil {
		return policy, nil
	}
	if mapped := mapReadErr(err); mapped != ErrNotFound {
		return models.DNSSECPolicy{}, mapped
	}
	zone, zoneErr := s.GetZone(ctx, zoneID)
	if zoneErr != nil {
		return models.DNSSECPolicy{}, zoneErr
	}
	return defaultDNSSECPolicy(zone), nil
}

func (s *PostgresStore) SaveDNSSECPolicy(ctx context.Context, input DNSSECPolicySet, event audit.Event) (models.DNSSECPolicy, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return models.DNSSECPolicy{}, err
	}
	defer rollback(tx)
	zone, err := s.getZone(ctx, tx, input.ZoneID)
	if err != nil {
		return models.DNSSECPolicy{}, err
	}
	policy, err := scanDNSSECPolicy(tx.QueryRowContext(ctx, `
		INSERT INTO dnssec_policies (
		  zone_id, zone_name, enabled, mode, algorithm, ksk_algorithm,
		  zsk_algorithm, nsec_mode, status, provider_status, warnings
		)
		VALUES ($1::uuid, $2, $3, $4, $5, NULLIF($6, ''), NULLIF($7, ''), $8, $9, NULLIF($10, ''), $11::text[])
		ON CONFLICT (zone_id) DO UPDATE SET
		  zone_name = EXCLUDED.zone_name,
		  enabled = EXCLUDED.enabled,
		  mode = EXCLUDED.mode,
		  algorithm = EXCLUDED.algorithm,
		  ksk_algorithm = EXCLUDED.ksk_algorithm,
		  zsk_algorithm = EXCLUDED.zsk_algorithm,
		  nsec_mode = EXCLUDED.nsec_mode,
		  status = EXCLUDED.status,
		  provider_status = EXCLUDED.provider_status,
		  warnings = EXCLUDED.warnings,
		  updated_at = now()
		RETURNING `+dnssecPolicyReturnSQL(),
		zone.ID, firstNonEmptyStore(input.ZoneName, zone.Name), input.Enabled, firstNonEmptyStore(input.Mode, "planned"),
		firstNonEmptyStore(input.Algorithm, "ecdsa256"), input.KSKAlgorithm, input.ZSKAlgorithm, firstNonEmptyStore(input.NSECMode, "nsec"),
		firstNonEmptyStore(input.Status, "planned"), input.ProviderStatus, postgresTextArray(input.Warnings)))
	if err != nil {
		return models.DNSSECPolicy{}, mapWriteErr(err)
	}
	event.ObjectID = policy.ID
	event.AfterValue = policy
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return models.DNSSECPolicy{}, err
	}
	if err := tx.Commit(); err != nil {
		return models.DNSSECPolicy{}, err
	}
	return policy, nil
}

func (s *PostgresStore) GetDNSSECZoneStatus(ctx context.Context, zoneID string) (models.DNSSECZoneStatus, error) {
	status, err := scanDNSSECStatus(s.db.QueryRowContext(ctx, dnssecStatusSelectSQL()+` WHERE zone_id::text = $1`, zoneID))
	if err == nil {
		return status, nil
	}
	if mapped := mapReadErr(err); mapped != ErrNotFound {
		return models.DNSSECZoneStatus{}, mapped
	}
	zone, zoneErr := s.GetZone(ctx, zoneID)
	if zoneErr != nil {
		return models.DNSSECZoneStatus{}, zoneErr
	}
	return defaultDNSSECStatus(zone), nil
}

func (s *PostgresStore) ListDNSSECZoneStatus(ctx context.Context) ([]models.DNSSECZoneStatus, error) {
	rows, err := s.db.QueryContext(ctx, dnssecStatusSelectSQL()+` ORDER BY zone_name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.DNSSECZoneStatus{}
	for rows.Next() {
		status, err := scanDNSSECStatus(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, status)
	}
	return out, rows.Err()
}

func (s *PostgresStore) SaveDNSSECZoneStatus(ctx context.Context, input models.DNSSECZoneStatus, event audit.Event) (models.DNSSECZoneStatus, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return models.DNSSECZoneStatus{}, err
	}
	defer rollback(tx)
	zone, err := s.getZone(ctx, tx, input.ZoneID)
	if err != nil {
		return models.DNSSECZoneStatus{}, err
	}
	status, err := scanDNSSECStatus(tx.QueryRowContext(ctx, `
		INSERT INTO dnssec_zone_status (
		  zone_id, zone_name, enabled, signed, provider_supported, provider_status,
		  trust_anchor_published, key_count, validation_status, last_validated_at, warnings
		)
		VALUES ($1::uuid, $2, $3, $4, $5, $6, $7, $8, $9, NULLIF($10, '')::timestamptz, $11::text[])
		ON CONFLICT (zone_id) DO UPDATE SET
		  zone_name = EXCLUDED.zone_name,
		  enabled = EXCLUDED.enabled,
		  signed = EXCLUDED.signed,
		  provider_supported = EXCLUDED.provider_supported,
		  provider_status = EXCLUDED.provider_status,
		  trust_anchor_published = EXCLUDED.trust_anchor_published,
		  key_count = EXCLUDED.key_count,
		  validation_status = EXCLUDED.validation_status,
		  last_validated_at = EXCLUDED.last_validated_at,
		  warnings = EXCLUDED.warnings,
		  updated_at = now()
		RETURNING `+dnssecStatusReturnSQL(),
		zone.ID, firstNonEmptyStore(input.ZoneName, zone.Name), input.Enabled, input.Signed, input.ProviderSupported,
		firstNonEmptyStore(input.ProviderStatus, "unknown"), input.TrustAnchorPublished, input.KeyCount,
		firstNonEmptyStore(input.ValidationStatus, "not_validated"), input.LastValidatedAt, postgresTextArray(input.Warnings)))
	if err != nil {
		return models.DNSSECZoneStatus{}, mapWriteErr(err)
	}
	event.ObjectID = status.ZoneID
	event.AfterValue = status
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return models.DNSSECZoneStatus{}, err
	}
	if err := tx.Commit(); err != nil {
		return models.DNSSECZoneStatus{}, err
	}
	return status, nil
}

func (s *PostgresStore) ListDNSSECKeys(ctx context.Context, zoneID string) ([]models.DNSSECKey, error) {
	rows, err := s.db.QueryContext(ctx, dnssecKeySelectSQL()+` WHERE zone_id::text = $1 ORDER BY key_type, key_tag`, zoneID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.DNSSECKey{}
	for rows.Next() {
		key, err := scanDNSSECKey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, key)
	}
	return out, rows.Err()
}

func (s *PostgresStore) ReplaceDNSSECKeys(ctx context.Context, zoneID string, keys []models.DNSSECKey, event audit.Event) ([]models.DNSSECKey, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer rollback(tx)
	if _, err := s.getZone(ctx, tx, zoneID); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM dnssec_keys WHERE zone_id::text = $1`, zoneID); err != nil {
		return nil, mapWriteErr(err)
	}
	out := make([]models.DNSSECKey, 0, len(keys))
	for _, key := range keys {
		inserted, err := scanDNSSECKey(tx.QueryRowContext(ctx, `
			INSERT INTO dnssec_keys (zone_id, key_type, algorithm, key_tag, dnskey, ds, status, active, activated_at, retired_at)
			VALUES ($1::uuid, $2, $3, NULLIF($4, 0), NULLIF($5, ''), NULLIF($6, ''), $7, $8, NULLIF($9, '')::timestamptz, NULLIF($10, '')::timestamptz)
			RETURNING `+dnssecKeyReturnSQL(),
			zoneID, firstNonEmptyStore(key.KeyType, "zsk"), firstNonEmptyStore(key.Algorithm, "unknown"), key.KeyTag,
			key.DNSKEY, key.DS, firstNonEmptyStore(key.Status, "active"), key.Active, key.ActivatedAt, key.RetiredAt))
		if err != nil {
			return nil, mapWriteErr(err)
		}
		out = append(out, inserted)
	}
	event.ObjectID = zoneID
	event.AfterValue = out
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *PostgresStore) GetTrustAnchor(ctx context.Context, zoneID string) (models.TrustAnchor, error) {
	anchor, err := scanTrustAnchor(s.db.QueryRowContext(ctx, trustAnchorSelectSQL()+` WHERE zone_id::text = $1`, zoneID))
	if err != nil {
		return models.TrustAnchor{}, mapReadErr(err)
	}
	return anchor, nil
}

func (s *PostgresStore) SaveTrustAnchor(ctx context.Context, input models.TrustAnchor, event audit.Event) (models.TrustAnchor, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return models.TrustAnchor{}, err
	}
	defer rollback(tx)
	zone, err := s.getZone(ctx, tx, input.ZoneID)
	if err != nil {
		return models.TrustAnchor{}, err
	}
	anchor, err := scanTrustAnchor(tx.QueryRowContext(ctx, `
		INSERT INTO trust_anchors (zone_id, zone_name, name, anchor_type, dnskey, ds, status)
		VALUES ($1::uuid, $2, $3, $4, NULLIF($5, ''), NULLIF($6, ''), $7)
		ON CONFLICT (zone_id) DO UPDATE SET
		  zone_name = EXCLUDED.zone_name,
		  name = EXCLUDED.name,
		  anchor_type = EXCLUDED.anchor_type,
		  dnskey = EXCLUDED.dnskey,
		  ds = EXCLUDED.ds,
		  status = EXCLUDED.status,
		  updated_at = now()
		RETURNING `+trustAnchorReturnSQL(),
		zone.ID, firstNonEmptyStore(input.ZoneName, zone.Name), firstNonEmptyStore(input.Name, zone.Name+"."),
		firstNonEmptyStore(input.Type, "DS"), input.DNSKEY, input.DS, firstNonEmptyStore(input.Status, "published")))
	if err != nil {
		return models.TrustAnchor{}, mapWriteErr(err)
	}
	event.ObjectID = anchor.ID
	event.AfterValue = anchor
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return models.TrustAnchor{}, err
	}
	if err := tx.Commit(); err != nil {
		return models.TrustAnchor{}, err
	}
	return anchor, nil
}

func dnssecPolicySelectSQL() string {
	return `SELECT ` + dnssecPolicyReturnSQL() + ` FROM dnssec_policies`
}

func dnssecPolicyReturnSQL() string {
	return `id::text, zone_id::text, zone_name, enabled, mode, algorithm, COALESCE(ksk_algorithm, ''),
	          COALESCE(zsk_algorithm, ''), nsec_mode, status, COALESCE(provider_status, ''),
	          to_json(warnings)::text, created_at, updated_at`
}

func scanDNSSECPolicy(scanner interface{ Scan(dest ...any) error }) (models.DNSSECPolicy, error) {
	var policy models.DNSSECPolicy
	err := scanner.Scan(&policy.ID, &policy.ZoneID, &policy.ZoneName, &policy.Enabled, &policy.Mode, &policy.Algorithm,
		&policy.KSKAlgorithm, &policy.ZSKAlgorithm, &policy.NSECMode, &policy.Status, &policy.ProviderStatus,
		&stringSliceJSON{target: &policy.Warnings}, &sqlTime{target: &policy.CreatedAt}, &sqlTime{target: &policy.UpdatedAt})
	return policy, err
}

func dnssecStatusSelectSQL() string {
	return `SELECT ` + dnssecStatusReturnSQL() + ` FROM dnssec_zone_status`
}

func dnssecStatusReturnSQL() string {
	return `zone_id::text, zone_name, enabled, signed, provider_supported, provider_status,
	          trust_anchor_published, key_count, validation_status, COALESCE(last_validated_at::text, ''),
	          to_json(warnings)::text, updated_at`
}

func scanDNSSECStatus(scanner interface{ Scan(dest ...any) error }) (models.DNSSECZoneStatus, error) {
	var status models.DNSSECZoneStatus
	err := scanner.Scan(&status.ZoneID, &status.ZoneName, &status.Enabled, &status.Signed, &status.ProviderSupported,
		&status.ProviderStatus, &status.TrustAnchorPublished, &status.KeyCount, &status.ValidationStatus,
		&status.LastValidatedAt, &stringSliceJSON{target: &status.Warnings}, &sqlTime{target: &status.UpdatedAt})
	return status, err
}

func dnssecKeySelectSQL() string {
	return `SELECT ` + dnssecKeyReturnSQL() + ` FROM dnssec_keys`
}

func dnssecKeyReturnSQL() string {
	return `id::text, zone_id::text, key_type, algorithm, COALESCE(key_tag, 0), COALESCE(dnskey, ''),
	          COALESCE(ds, ''), status, active, created_at, COALESCE(activated_at::text, ''), COALESCE(retired_at::text, '')`
}

func scanDNSSECKey(scanner interface{ Scan(dest ...any) error }) (models.DNSSECKey, error) {
	var key models.DNSSECKey
	err := scanner.Scan(&key.ID, &key.ZoneID, &key.KeyType, &key.Algorithm, &key.KeyTag, &key.DNSKEY, &key.DS,
		&key.Status, &key.Active, &sqlTime{target: &key.CreatedAt}, &key.ActivatedAt, &key.RetiredAt)
	return key, err
}

func trustAnchorSelectSQL() string {
	return `SELECT ` + trustAnchorReturnSQL() + ` FROM trust_anchors`
}

func trustAnchorReturnSQL() string {
	return `id::text, zone_id::text, zone_name, name, anchor_type, COALESCE(dnskey, ''),
	          COALESCE(ds, ''), status, created_at, updated_at`
}

func scanTrustAnchor(scanner interface{ Scan(dest ...any) error }) (models.TrustAnchor, error) {
	var anchor models.TrustAnchor
	err := scanner.Scan(&anchor.ID, &anchor.ZoneID, &anchor.ZoneName, &anchor.Name, &anchor.Type, &anchor.DNSKEY,
		&anchor.DS, &anchor.Status, &sqlTime{target: &anchor.CreatedAt}, &sqlTime{target: &anchor.UpdatedAt})
	return anchor, err
}
