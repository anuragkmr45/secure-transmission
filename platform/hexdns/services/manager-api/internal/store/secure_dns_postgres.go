package store

import (
	"context"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/models"
)

func (s *PostgresStore) ListSecureDNSPolicies(ctx context.Context) ([]models.SecureDNSPolicy, error) {
	rows, err := s.db.QueryContext(ctx, secureDNSPolicySelectSQL()+` ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.SecureDNSPolicy{}
	for rows.Next() {
		policy, err := scanSecureDNSPolicy(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, policy)
	}
	return out, rows.Err()
}

func (s *PostgresStore) SaveSecureDNSPolicy(ctx context.Context, input SecureDNSPolicySet, event audit.Event) (models.SecureDNSPolicy, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return models.SecureDNSPolicy{}, err
	}
	defer rollback(tx)
	protocols := normalizeSecureDNSProtocols(input.Protocols)
	if len(protocols) == 0 {
		protocols = []string{"dot", "doh"}
	}
	policy, err := scanSecureDNSPolicy(tx.QueryRowContext(ctx, `
		INSERT INTO secure_dns_policies (
		  name, enabled, mode, site, protocols, ca_mode, min_tls_version,
		  require_client_auth, status, warnings
		)
		VALUES ($1, $2, $3, NULLIF($4, ''), $5::text[], $6, $7, $8, $9, $10::text[])
		RETURNING `+secureDNSPolicyReturnSQL(),
		firstNonEmptyStore(input.Name, "default-secure-dns-policy"), input.Enabled,
		firstNonEmptyStore(input.Mode, "planning"), input.Site, postgresTextArray(protocols),
		firstNonEmptyStore(input.CAMode, "internal-ca"), firstNonEmptyStore(input.MinTLSVersion, "1.2"),
		input.RequireClientAuth, firstNonEmptyStore(input.Status, statusForEnabled(input.Enabled)),
		postgresTextArray(input.Warnings)))
	if err != nil {
		return models.SecureDNSPolicy{}, mapWriteErr(err)
	}
	event.ObjectID = policy.ID
	event.AfterValue = policy
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return models.SecureDNSPolicy{}, err
	}
	if err := tx.Commit(); err != nil {
		return models.SecureDNSPolicy{}, err
	}
	return policy, nil
}

func (s *PostgresStore) ListSecureDNSListeners(ctx context.Context) ([]models.SecureDNSListener, error) {
	rows, err := s.db.QueryContext(ctx, secureDNSListenerSelectSQL()+` ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.SecureDNSListener{}
	for rows.Next() {
		listener, err := scanSecureDNSListener(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, listener)
	}
	return out, rows.Err()
}

func (s *PostgresStore) GetSecureDNSListener(ctx context.Context, id string) (models.SecureDNSListener, error) {
	listener, err := scanSecureDNSListener(s.db.QueryRowContext(ctx, secureDNSListenerSelectSQL()+` WHERE id::text = $1`, id))
	if err != nil {
		return models.SecureDNSListener{}, mapReadErr(err)
	}
	return listener, nil
}

func (s *PostgresStore) SaveSecureDNSListener(ctx context.Context, input SecureDNSListenerSet, event audit.Event) (models.SecureDNSListener, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return models.SecureDNSListener{}, err
	}
	defer rollback(tx)
	protocol := normalizeSecureDNSProtocol(input.Protocol)
	supported := secureDNSProtocolSupported(protocol)
	warnings := append([]string(nil), input.Warnings...)
	if !supported {
		warnings = append(warnings, protocol+" is not proven in the current lab/runtime foundation")
	}
	listener, err := scanSecureDNSListener(tx.QueryRowContext(ctx, `
		INSERT INTO secure_dns_listeners (
		  policy_id, name, node_id, site, service, protocol, address, port,
		  cert_id, cert_file, key_file, ca_file, path, enabled, supported, status, warnings
		)
		VALUES (NULLIF($1, '')::uuid, $2, NULLIF($3, '')::uuid, NULLIF($4, ''), $5, $6, $7, $8,
		        NULLIF($9, '')::uuid, NULLIF($10, ''), NULLIF($11, ''), NULLIF($12, ''), NULLIF($13, ''),
		        $14, $15, $16, $17::text[])
		RETURNING `+secureDNSListenerReturnSQL(),
		input.PolicyID, firstNonEmptyStore(input.Name, protocol+"-listener"), input.NodeID, input.Site,
		firstNonEmptyStore(input.Service, "dnsdist"), protocol, firstNonEmptyStore(input.Address, "0.0.0.0"),
		secureDNSPort(input.Port, protocol), input.CertID, input.CertFile, input.KeyFile, input.CAFile,
		firstNonEmptyStore(input.Path, "/dns-query"), input.Enabled, supported,
		firstNonEmptyStore(input.Status, secureDNSListenerStatus(input.Enabled, supported)), postgresTextArray(warnings)))
	if err != nil {
		return models.SecureDNSListener{}, mapWriteErr(err)
	}
	event.ObjectID = listener.ID
	event.AfterValue = listener
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return models.SecureDNSListener{}, err
	}
	if err := tx.Commit(); err != nil {
		return models.SecureDNSListener{}, err
	}
	return listener, nil
}

func (s *PostgresStore) ListSecureDNSCertificates(ctx context.Context) ([]models.SecureDNSCertificate, error) {
	rows, err := s.db.QueryContext(ctx, secureDNSCertificateSelectSQL()+` ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.SecureDNSCertificate{}
	for rows.Next() {
		cert, err := scanSecureDNSCertificate(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, cert)
	}
	return out, rows.Err()
}

func (s *PostgresStore) SaveSecureDNSCertificate(ctx context.Context, input SecureDNSCertificateSet, event audit.Event) (models.SecureDNSCertificate, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return models.SecureDNSCertificate{}, err
	}
	defer rollback(tx)
	cert, err := scanSecureDNSCertificate(tx.QueryRowContext(ctx, `
		INSERT INTO secure_dns_certificates (
		  name, common_name, sans, issuer, ca_mode, cert_file, key_file, ca_file,
		  fingerprint, not_after, status
		)
		VALUES ($1, $2, $3::text[], NULLIF($4, ''), $5, NULLIF($6, ''), NULLIF($7, ''),
		        NULLIF($8, ''), NULLIF($9, ''), NULLIF($10, '')::timestamptz, $11)
		RETURNING `+secureDNSCertificateReturnSQL(),
		firstNonEmptyStore(input.Name, "secure-dns-certificate"), input.CommonName, postgresTextArray(input.SANs),
		input.Issuer, firstNonEmptyStore(input.CAMode, "internal-ca"), input.CertFile, input.KeyFile, input.CAFile,
		input.Fingerprint, input.NotAfter, firstNonEmptyStore(input.Status, "planned")))
	if err != nil {
		return models.SecureDNSCertificate{}, mapWriteErr(err)
	}
	event.ObjectID = cert.ID
	event.AfterValue = cert
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return models.SecureDNSCertificate{}, err
	}
	if err := tx.Commit(); err != nil {
		return models.SecureDNSCertificate{}, err
	}
	return cert, nil
}

func (s *PostgresStore) RecordSecureDNSProbeResult(ctx context.Context, input SecureDNSProbeResultSet, event audit.Event) (models.SecureDNSProbeResult, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return models.SecureDNSProbeResult{}, err
	}
	defer rollback(tx)
	result, err := scanSecureDNSProbeResult(tx.QueryRowContext(ctx, `
		INSERT INTO secure_dns_probe_results (listener_id, protocol, status, supported, message, latency_ms)
		VALUES ($1::uuid, $2, $3, $4, NULLIF($5, ''), $6)
		RETURNING `+secureDNSProbeReturnSQL(),
		input.ListenerID, normalizeSecureDNSProtocol(input.Protocol), firstNonEmptyStore(input.Status, "unknown"),
		input.Supported, input.Message, input.LatencyMs))
	if err != nil {
		return models.SecureDNSProbeResult{}, mapWriteErr(err)
	}
	event.ObjectID = result.ID
	event.AfterValue = result
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return models.SecureDNSProbeResult{}, err
	}
	if err := tx.Commit(); err != nil {
		return models.SecureDNSProbeResult{}, err
	}
	return result, nil
}

func (s *PostgresStore) ListSecureDNSProbeResults(ctx context.Context, listenerID string, limit int) ([]models.SecureDNSProbeResult, error) {
	if limit <= 0 || limit > 100 {
		limit = 25
	}
	query := secureDNSProbeSelectSQL()
	args := []any{}
	if listenerID != "" {
		query += ` WHERE listener_id::text = $1`
		args = append(args, listenerID)
	}
	query += ` ORDER BY checked_at DESC LIMIT $` + string(rune('1'+len(args)))
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.SecureDNSProbeResult{}
	for rows.Next() {
		result, err := scanSecureDNSProbeResult(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, result)
	}
	return out, rows.Err()
}

func secureDNSPolicySelectSQL() string {
	return `SELECT ` + secureDNSPolicyReturnSQL() + ` FROM secure_dns_policies`
}

func secureDNSPolicyReturnSQL() string {
	return `id::text, name, enabled, mode, COALESCE(site, ''), COALESCE(array_to_json(protocols)::text, '[]'),
	        ca_mode, min_tls_version, require_client_auth, status, COALESCE(array_to_json(warnings)::text, '[]'), created_at, updated_at`
}

func scanSecureDNSPolicy(scanner interface{ Scan(dest ...any) error }) (models.SecureDNSPolicy, error) {
	var policy models.SecureDNSPolicy
	err := scanner.Scan(&policy.ID, &policy.Name, &policy.Enabled, &policy.Mode, &policy.Site,
		&stringSliceJSON{target: &policy.Protocols}, &policy.CAMode, &policy.MinTLSVersion,
		&policy.RequireClientAuth, &policy.Status, &stringSliceJSON{target: &policy.Warnings},
		&sqlTime{target: &policy.CreatedAt}, &sqlTime{target: &policy.UpdatedAt})
	return policy, err
}

func secureDNSListenerSelectSQL() string {
	return `SELECT ` + secureDNSListenerReturnSQL() + ` FROM secure_dns_listeners`
}

func secureDNSListenerReturnSQL() string {
	return `id::text, COALESCE(policy_id::text, ''), name, COALESCE(node_id::text, ''), COALESCE(site, ''),
	        service, protocol, address, port, COALESCE(cert_id::text, ''), COALESCE(cert_file, ''),
	        COALESCE(key_file, ''), COALESCE(ca_file, ''), COALESCE(path, ''), enabled, supported, status,
	        COALESCE(array_to_json(warnings)::text, '[]'), created_at, updated_at`
}

func scanSecureDNSListener(scanner interface{ Scan(dest ...any) error }) (models.SecureDNSListener, error) {
	var listener models.SecureDNSListener
	err := scanner.Scan(&listener.ID, &listener.PolicyID, &listener.Name, &listener.NodeID, &listener.Site,
		&listener.Service, &listener.Protocol, &listener.Address, &listener.Port, &listener.CertID,
		&listener.CertFile, &listener.KeyFile, &listener.CAFile, &listener.Path, &listener.Enabled,
		&listener.Supported, &listener.Status, &stringSliceJSON{target: &listener.Warnings},
		&sqlTime{target: &listener.CreatedAt}, &sqlTime{target: &listener.UpdatedAt})
	return listener, err
}

func secureDNSCertificateSelectSQL() string {
	return `SELECT ` + secureDNSCertificateReturnSQL() + ` FROM secure_dns_certificates`
}

func secureDNSCertificateReturnSQL() string {
	return `id::text, name, common_name, COALESCE(array_to_json(sans)::text, '[]'), COALESCE(issuer, ''), ca_mode,
	        COALESCE(cert_file, ''), COALESCE(key_file, ''), COALESCE(ca_file, ''), COALESCE(fingerprint, ''),
	        COALESCE(not_after::text, ''), status, created_at, updated_at`
}

func scanSecureDNSCertificate(scanner interface{ Scan(dest ...any) error }) (models.SecureDNSCertificate, error) {
	var cert models.SecureDNSCertificate
	err := scanner.Scan(&cert.ID, &cert.Name, &cert.CommonName, &stringSliceJSON{target: &cert.SANs},
		&cert.Issuer, &cert.CAMode, &cert.CertFile, &cert.KeyFile, &cert.CAFile, &cert.Fingerprint,
		&cert.NotAfter, &cert.Status, &sqlTime{target: &cert.CreatedAt}, &sqlTime{target: &cert.UpdatedAt})
	return cert, err
}

func secureDNSProbeSelectSQL() string {
	return `SELECT ` + secureDNSProbeReturnSQL() + ` FROM secure_dns_probe_results`
}

func secureDNSProbeReturnSQL() string {
	return `id::text, listener_id::text, protocol, status, supported, COALESCE(message, ''), latency_ms, checked_at`
}

func scanSecureDNSProbeResult(scanner interface{ Scan(dest ...any) error }) (models.SecureDNSProbeResult, error) {
	var result models.SecureDNSProbeResult
	err := scanner.Scan(&result.ID, &result.ListenerID, &result.Protocol, &result.Status, &result.Supported,
		&result.Message, &result.LatencyMs, &sqlTime{target: &result.CheckedAt})
	return result, err
}
