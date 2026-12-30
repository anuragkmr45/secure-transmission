package store

import (
	"context"
	"strings"
	"time"

	"hexdns.local/manager-api/internal/audit"
)

func (s *PostgresStore) CreateTOTPEnrollment(ctx context.Context, input TOTPEnrollmentCreate, event audit.Event) (MFACredential, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return MFACredential{}, err
	}
	defer rollback(tx)
	if _, err := getAuthUserByID(ctx, tx, input.UserID); err != nil {
		return MFACredential{}, err
	}
	var before *MFACredential
	existing, err := scanMFACredential(tx.QueryRowContext(ctx, `
		SELECT id::text, user_id::text, method, display_name, status, secret_ciphertext, secret_key_id, activated_at, last_used_at, created_at
		FROM user_mfa_credentials
		WHERE user_id = $1 AND method = 'totp' AND status = 'pending'
		LIMIT 1`, input.UserID))
	if err == nil {
		safe := safeMFACredential(existing)
		before = &safe
		_, err = tx.ExecContext(ctx, `
			UPDATE user_mfa_credentials
			SET secret_ciphertext = $2,
				secret_key_id = $3,
				display_name = $4,
				updated_at = now()
			WHERE id = $1`, existing.ID, input.SecretCiphertext, input.SecretKeyID, defaultMFADisplayName(input.DisplayName))
		if err != nil {
			return MFACredential{}, mapWriteErr(err)
		}
		after, err := getMFACredentialByID(ctx, tx, existing.ID)
		if err != nil {
			return MFACredential{}, err
		}
		event.ObjectID = after.ID
		event.BeforeValue = before
		event.AfterValue = safeMFACredential(after)
		if err := appendAuditTx(ctx, tx, event); err != nil {
			return MFACredential{}, err
		}
		if err := tx.Commit(); err != nil {
			return MFACredential{}, err
		}
		return safeMFACredential(after), nil
	}
	if err != ErrNotFound {
		return MFACredential{}, err
	}
	credential, err := scanMFACredential(tx.QueryRowContext(ctx, `
		INSERT INTO user_mfa_credentials (user_id, method, display_name, status, secret_ciphertext, secret_key_id)
		VALUES ($1, 'totp', $2, 'pending', $3, $4)
		RETURNING id::text, user_id::text, method, display_name, status, secret_ciphertext, secret_key_id, activated_at, last_used_at, created_at`,
		input.UserID, defaultMFADisplayName(input.DisplayName), input.SecretCiphertext, input.SecretKeyID))
	if err != nil {
		return MFACredential{}, mapWriteErr(err)
	}
	event.ObjectID = credential.ID
	event.AfterValue = safeMFACredential(credential)
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return MFACredential{}, err
	}
	if err := tx.Commit(); err != nil {
		return MFACredential{}, err
	}
	return safeMFACredential(credential), nil
}

func (s *PostgresStore) GetTOTPEnrollment(ctx context.Context, id string) (MFACredential, error) {
	return getMFACredentialByID(ctx, s.db, id)
}

func (s *PostgresStore) ListUserMFACredentials(ctx context.Context, userID string) ([]MFACredential, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id::text, user_id::text, method, display_name, status, secret_ciphertext, secret_key_id, activated_at, last_used_at, created_at
		FROM user_mfa_credentials
		WHERE user_id = $1
		ORDER BY created_at DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []MFACredential{}
	for rows.Next() {
		credential, err := scanMFACredential(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, safeMFACredential(credential))
	}
	return out, rows.Err()
}

func (s *PostgresStore) ActivateTOTPEnrollment(ctx context.Context, id string, event audit.Event) (MFACredential, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return MFACredential{}, err
	}
	defer rollback(tx)
	before, err := getMFACredentialByID(ctx, tx, id)
	if err != nil {
		return MFACredential{}, err
	}
	if before.Status == "active" {
		return safeMFACredential(before), tx.Commit()
	}
	if before.Status != "pending" {
		return MFACredential{}, ErrConflict
	}
	_, err = tx.ExecContext(ctx, `
		UPDATE user_mfa_credentials
		SET status = 'active',
			activated_at = now(),
			last_used_at = now(),
			updated_at = now()
		WHERE id = $1`, id)
	if err != nil {
		return MFACredential{}, mapWriteErr(err)
	}
	after, err := getMFACredentialByID(ctx, tx, id)
	if err != nil {
		return MFACredential{}, err
	}
	event.ObjectID = after.ID
	event.BeforeValue = safeMFACredential(before)
	event.AfterValue = safeMFACredential(after)
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return MFACredential{}, err
	}
	if err := tx.Commit(); err != nil {
		return MFACredential{}, err
	}
	return safeMFACredential(after), nil
}

func (s *PostgresStore) CountActiveTOTPUsers(ctx context.Context) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx, `
		SELECT COUNT(DISTINCT user_id)
		FROM user_mfa_credentials
		WHERE method = 'totp' AND status = 'active'`).Scan(&count)
	if err != nil {
		return 0, mapReadErr(err)
	}
	return count, nil
}

func getMFACredentialByID(ctx context.Context, q queryer, id string) (MFACredential, error) {
	return scanMFACredential(q.QueryRowContext(ctx, `
		SELECT id::text, user_id::text, method, display_name, status, secret_ciphertext, secret_key_id, activated_at, last_used_at, created_at
		FROM user_mfa_credentials
		WHERE id = $1 AND method = 'totp'`, strings.TrimSpace(id)))
}

func scanMFACredential(scanner interface{ Scan(dest ...any) error }) (MFACredential, error) {
	var credential MFACredential
	var activatedAt, lastUsedAt *time.Time
	err := scanner.Scan(
		&credential.ID,
		&credential.UserID,
		&credential.Method,
		&credential.DisplayName,
		&credential.Status,
		&credential.SecretCiphertext,
		&credential.SecretKeyID,
		&nullableTime{target: &activatedAt},
		&nullableTime{target: &lastUsedAt},
		&sqlTime{target: &credential.CreatedAt},
	)
	if err != nil {
		return MFACredential{}, mapReadErr(err)
	}
	if activatedAt != nil {
		credential.ActivatedAt = activatedAt.UTC().Format(time.RFC3339Nano)
	}
	if lastUsedAt != nil {
		credential.LastUsedAt = lastUsedAt.UTC().Format(time.RFC3339Nano)
	}
	return credential, nil
}
