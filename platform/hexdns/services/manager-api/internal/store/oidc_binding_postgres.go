package store

import (
	"context"
	"strings"

	"hexdns.local/manager-api/internal/audit"
)

func (s *PostgresStore) GetUserByOIDCIdentity(ctx context.Context, issuer string, subject string) (AuthUser, error) {
	return scanAuthUser(s.db.QueryRowContext(ctx, `
		SELECT
			u.id::text,
			u.username,
			COALESCE(u.display_name, ''),
			COALESCE(u.email, ''),
			u.status,
			COALESCE(u.password_hash, ''),
			COALESCE(u.password_algorithm, ''),
			u.last_login_at,
			u.failed_login_attempts,
			u.locked_until,
			u.password_changed_at,
			COALESCE(json_agg(r.name ORDER BY r.name) FILTER (WHERE r.name IS NOT NULL), '[]')::text
		FROM oidc_identity_bindings b
		JOIN users u ON u.id = b.user_id
		LEFT JOIN user_roles ur ON ur.user_id = u.id
		LEFT JOIN roles r ON r.id = ur.role_id
		WHERE b.issuer = $1 AND b.subject = $2 AND b.status = 'active'
		GROUP BY u.id`, strings.TrimSpace(issuer), strings.TrimSpace(subject)))
}

func (s *PostgresStore) CreateOIDCIdentityBinding(ctx context.Context, input OIDCIdentityBindingCreate, event audit.Event) (OIDCIdentityBinding, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return OIDCIdentityBinding{}, err
	}
	defer rollback(tx)

	user, err := getAuthUserByTextID(ctx, tx, input.UserID)
	if err != nil || user.Status != "active" {
		if err == nil {
			err = ErrNotFound
		}
		return OIDCIdentityBinding{}, err
	}
	var binding OIDCIdentityBinding
	err = tx.QueryRowContext(ctx, `
		INSERT INTO oidc_identity_bindings (issuer, subject, user_id)
		VALUES ($1, $2, $3::uuid)
		RETURNING id::text, issuer, subject, user_id::text, status, created_at, revoked_at`,
		strings.TrimSpace(input.Issuer), strings.TrimSpace(input.Subject), user.ID).Scan(
		&binding.ID, &binding.Issuer, &binding.Subject, &binding.UserID,
		&binding.Status, &sqlTime{target: &binding.CreatedAt}, &sqlTime{target: &binding.RevokedAt},
	)
	if err != nil {
		return OIDCIdentityBinding{}, mapWriteErr(err)
	}
	binding.Username = user.Username
	binding.DisplayName = user.DisplayName
	event.ObjectID = binding.ID
	event.AfterValue = binding
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return OIDCIdentityBinding{}, err
	}
	if err := tx.Commit(); err != nil {
		return OIDCIdentityBinding{}, err
	}
	return binding, nil
}

func (s *PostgresStore) ListOIDCIdentityBindings(ctx context.Context) ([]OIDCIdentityBinding, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT b.id::text, b.issuer, b.subject, b.user_id::text,
		       u.username, COALESCE(u.display_name, ''), b.status, b.created_at, b.revoked_at
		FROM oidc_identity_bindings b
		JOIN users u ON u.id = b.user_id
		ORDER BY b.created_at, b.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	bindings := []OIDCIdentityBinding{}
	for rows.Next() {
		var binding OIDCIdentityBinding
		if err := rows.Scan(
			&binding.ID, &binding.Issuer, &binding.Subject, &binding.UserID,
			&binding.Username, &binding.DisplayName, &binding.Status,
			&sqlTime{target: &binding.CreatedAt}, &sqlTime{target: &binding.RevokedAt},
		); err != nil {
			return nil, err
		}
		bindings = append(bindings, binding)
	}
	return bindings, rows.Err()
}

func (s *PostgresStore) RevokeOIDCIdentityBinding(ctx context.Context, id string, event audit.Event) (OIDCIdentityBinding, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return OIDCIdentityBinding{}, err
	}
	defer rollback(tx)
	before, err := getOIDCIdentityBindingByID(ctx, tx, id)
	if err != nil {
		return OIDCIdentityBinding{}, err
	}
	if before.Status != "active" {
		return OIDCIdentityBinding{}, ErrConflict
	}
	var binding OIDCIdentityBinding
	err = tx.QueryRowContext(ctx, `
		UPDATE oidc_identity_bindings
		SET status = 'revoked', revoked_at = now()
		WHERE id::text = $1 AND status = 'active'
		RETURNING id::text, issuer, subject, user_id::text, status, created_at, revoked_at`, id).Scan(
		&binding.ID, &binding.Issuer, &binding.Subject, &binding.UserID,
		&binding.Status, &sqlTime{target: &binding.CreatedAt}, &sqlTime{target: &binding.RevokedAt},
	)
	if err != nil {
		return OIDCIdentityBinding{}, mapWriteErr(err)
	}
	binding.Username = before.Username
	binding.DisplayName = before.DisplayName
	event.ObjectID = binding.ID
	event.BeforeValue = before
	event.AfterValue = binding
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return OIDCIdentityBinding{}, err
	}
	if err := tx.Commit(); err != nil {
		return OIDCIdentityBinding{}, err
	}
	return binding, nil
}

func getOIDCIdentityBindingByID(ctx context.Context, q queryer, id string) (OIDCIdentityBinding, error) {
	var binding OIDCIdentityBinding
	err := q.QueryRowContext(ctx, `
		SELECT b.id::text, b.issuer, b.subject, b.user_id::text,
		       u.username, COALESCE(u.display_name, ''), b.status, b.created_at, b.revoked_at
		FROM oidc_identity_bindings b
		JOIN users u ON u.id = b.user_id
		WHERE b.id::text = $1
		FOR UPDATE`, id).Scan(
		&binding.ID, &binding.Issuer, &binding.Subject, &binding.UserID,
		&binding.Username, &binding.DisplayName, &binding.Status,
		&sqlTime{target: &binding.CreatedAt}, &sqlTime{target: &binding.RevokedAt},
	)
	if err != nil {
		return OIDCIdentityBinding{}, mapReadErr(err)
	}
	return binding, nil
}

func getAuthUserByTextID(ctx context.Context, q queryer, id string) (AuthUser, error) {
	return scanAuthUser(q.QueryRowContext(ctx, `
		SELECT
			u.id::text, u.username, COALESCE(u.display_name, ''), COALESCE(u.email, ''),
			u.status, COALESCE(u.password_hash, ''), COALESCE(u.password_algorithm, ''),
			u.last_login_at, u.failed_login_attempts, u.locked_until, u.password_changed_at,
			COALESCE(json_agg(r.name ORDER BY r.name) FILTER (WHERE r.name IS NOT NULL), '[]')::text
		FROM users u
		LEFT JOIN user_roles ur ON ur.user_id = u.id
		LEFT JOIN roles r ON r.id = ur.role_id
		WHERE u.id::text = $1
		GROUP BY u.id`, id))
}
