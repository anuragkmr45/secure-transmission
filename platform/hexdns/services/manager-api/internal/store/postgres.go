package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/models"
	"hexdns.local/manager-api/internal/rbac"
	"hexdns.local/manager-api/internal/security"
)

type PostgresStore struct {
	db *sql.DB
}

func OpenPostgres(ctx context.Context, databaseURL string) (*PostgresStore, error) {
	db, err := sql.Open("pgx", databaseURL)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(20)
	db.SetMaxIdleConns(5)
	db.SetConnMaxLifetime(30 * time.Minute)

	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}

	return &PostgresStore{db: db}, nil
}

func NewPostgresStore(db *sql.DB) *PostgresStore {
	return &PostgresStore{db: db}
}

func (s *PostgresStore) DB() *sql.DB {
	return s.db
}

func (s *PostgresStore) Close() error {
	return s.db.Close()
}

func (s *PostgresStore) Ready(ctx context.Context) error {
	return s.db.PingContext(ctx)
}

func (s *PostgresStore) CountUsers(ctx context.Context) (int, error) {
	var count int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&count); err != nil {
		return 0, err
	}
	return count, nil
}

func (s *PostgresStore) CreateUser(ctx context.Context, input UserCreate, event audit.Event) (AuthUser, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return AuthUser{}, err
	}
	defer rollback(tx)

	if err := ensureDefaultRolesTx(ctx, tx); err != nil {
		return AuthUser{}, err
	}

	username := strings.ToLower(strings.TrimSpace(input.Username))
	email := strings.ToLower(strings.TrimSpace(input.Email))
	displayName := strings.TrimSpace(input.DisplayName)
	if displayName == "" {
		displayName = username
	}
	status := strings.TrimSpace(input.Status)
	if status == "" {
		status = "active"
	}

	var id string
	err = tx.QueryRowContext(ctx, `
		INSERT INTO users (username, display_name, email, status, password_hash, password_algorithm, password_changed_at)
		VALUES ($1, $2, NULLIF($3, ''), $4, $5, $6, now())
		RETURNING id::text`,
		username, displayName, email, status, input.PasswordHash, input.PasswordAlgorithm).Scan(&id)
	if err != nil {
		return AuthUser{}, mapWriteErr(err)
	}

	for _, roleName := range input.Roles {
		roleID, err := roleIDByName(ctx, tx, roleName)
		if err != nil {
			return AuthUser{}, err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO user_roles (user_id, role_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, id, roleID); err != nil {
			return AuthUser{}, err
		}
	}

	user, err := getAuthUserByID(ctx, tx, id)
	if err != nil {
		return AuthUser{}, err
	}
	event.ObjectID = user.ID
	event.AfterValue = safeUser(user)
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return AuthUser{}, err
	}
	if err := tx.Commit(); err != nil {
		return AuthUser{}, err
	}
	return user, nil
}

func (s *PostgresStore) ListUsers(ctx context.Context, filter UserListFilter) ([]AuthUser, error) {
	limit := filter.Limit
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}
	args := []any{}
	conditions := []string{}
	if search := strings.ToLower(strings.TrimSpace(filter.Search)); search != "" {
		args = append(args, "%"+search+"%")
		conditions = append(conditions, fmt.Sprintf("(lower(u.username) LIKE $%d OR lower(COALESCE(u.display_name, '')) LIKE $%d OR lower(COALESCE(u.email, '')) LIKE $%d)", len(args), len(args), len(args)))
	}
	if role := strings.TrimSpace(filter.Role); role != "" {
		args = append(args, role)
		conditions = append(conditions, fmt.Sprintf("EXISTS (SELECT 1 FROM user_roles fur JOIN roles fr ON fr.id = fur.role_id WHERE fur.user_id = u.id AND fr.name = $%d)", len(args)))
	}
	if status := strings.TrimSpace(filter.Status); status != "" {
		args = append(args, status)
		conditions = append(conditions, fmt.Sprintf("u.status = $%d", len(args)))
	}
	if filter.Enabled != nil {
		args = append(args, *filter.Enabled)
		conditions = append(conditions, fmt.Sprintf("(u.status = 'active') = $%d", len(args)))
	}
	query := `
		SELECT
			u.id::text,
			u.username,
			COALESCE(u.display_name, ''),
			COALESCE(u.email, ''),
			u.status,
			COALESCE(u.version, 1),
			COALESCE(u.password_hash, ''),
			COALESCE(u.password_algorithm, ''),
			u.last_login_at,
			u.failed_login_attempts,
			u.locked_until,
			u.password_changed_at,
			COALESCE(json_agg(r.name ORDER BY r.name) FILTER (WHERE r.name IS NOT NULL), '[]')::text
		FROM users u
		LEFT JOIN user_roles ur ON ur.user_id = u.id
		LEFT JOIN roles r ON r.id = ur.role_id`
	if len(conditions) > 0 {
		query += "\n\t\tWHERE " + strings.Join(conditions, " AND ")
	}
	args = append(args, limit, offset)
	query += fmt.Sprintf("\n\t\tGROUP BY u.id\n\t\tORDER BY u.username ASC\n\t\tLIMIT $%d OFFSET $%d", len(args)-1, len(args))
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, mapReadErr(err)
	}
	defer rows.Close()
	users := []AuthUser{}
	for rows.Next() {
		user, err := scanAuthUser(rows)
		if err != nil {
			return nil, err
		}
		users = append(users, safeUser(user))
	}
	if err := rows.Err(); err != nil {
		return nil, mapReadErr(err)
	}
	return users, nil
}

func (s *PostgresStore) GetUserByUsername(ctx context.Context, username string) (AuthUser, error) {
	return getAuthUserByUsername(ctx, s.db, username)
}

func (s *PostgresStore) GetUserByID(ctx context.Context, id string) (AuthUser, error) {
	return getAuthUserByID(ctx, s.db, id)
}

func (s *PostgresStore) UpdateUserProfile(ctx context.Context, id string, input UserProfileUpdate, event audit.Event) (AuthUser, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return AuthUser{}, err
	}
	defer rollback(tx)
	before, err := getAuthUserByID(ctx, tx, id)
	if err != nil {
		return AuthUser{}, err
	}
	displayName := before.DisplayName
	if input.DisplayName != nil {
		displayName = strings.TrimSpace(*input.DisplayName)
		if displayName == "" {
			displayName = before.Username
		}
	}
	email := before.Email
	if input.Email != nil {
		email = strings.ToLower(strings.TrimSpace(*input.Email))
	}
	status := before.Status
	if input.Status != nil {
		status = strings.TrimSpace(*input.Status)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE users
		SET display_name = $2,
			email = NULLIF($3, ''),
			status = $4,
			version = COALESCE(version, 1) + 1,
			updated_at = now()
		WHERE id = $1`, id, displayName, email, status); err != nil {
		return AuthUser{}, mapWriteErr(err)
	}
	after, err := getAuthUserByID(ctx, tx, id)
	if err != nil {
		return AuthUser{}, err
	}
	event.ObjectID = after.ID
	event.BeforeValue = safeUser(before)
	event.AfterValue = safeUser(after)
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return AuthUser{}, err
	}
	if err := tx.Commit(); err != nil {
		return AuthUser{}, err
	}
	return safeUser(after), nil
}

func (s *PostgresStore) ReplaceUserRoles(ctx context.Context, id string, roles []string, event audit.Event) (AuthUser, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return AuthUser{}, err
	}
	defer rollback(tx)
	before, err := getAuthUserByID(ctx, tx, id)
	if err != nil {
		return AuthUser{}, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM user_roles WHERE user_id = $1`, id); err != nil {
		return AuthUser{}, mapWriteErr(err)
	}
	for _, roleName := range roles {
		roleID, err := roleIDByName(ctx, tx, roleName)
		if err != nil {
			return AuthUser{}, err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO user_roles (user_id, role_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, id, roleID); err != nil {
			return AuthUser{}, mapWriteErr(err)
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE users SET version = COALESCE(version, 1) + 1, updated_at = now() WHERE id = $1`, id); err != nil {
		return AuthUser{}, mapWriteErr(err)
	}
	after, err := getAuthUserByID(ctx, tx, id)
	if err != nil {
		return AuthUser{}, err
	}
	event.ObjectID = after.ID
	event.BeforeValue = safeUser(before)
	event.AfterValue = safeUser(after)
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return AuthUser{}, err
	}
	if err := tx.Commit(); err != nil {
		return AuthUser{}, err
	}
	return safeUser(after), nil
}

func (s *PostgresStore) SetUserStatus(ctx context.Context, id string, status string, event audit.Event) (AuthUser, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return AuthUser{}, err
	}
	defer rollback(tx)
	before, err := getAuthUserByID(ctx, tx, id)
	if err != nil {
		return AuthUser{}, err
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE users
		SET status = $2,
			disabled_at = CASE WHEN $2 = 'disabled' THEN COALESCE(disabled_at, now()) ELSE NULL END,
			version = COALESCE(version, 1) + 1,
			updated_at = now()
		WHERE id = $1`, id, strings.TrimSpace(status)); err != nil {
		return AuthUser{}, mapWriteErr(err)
	}
	if status != "active" {
		if _, err := tx.ExecContext(ctx, `
			UPDATE auth_sessions
			SET revoked_at = COALESCE(revoked_at, now()),
				revoked_reason = CASE WHEN revoked_at IS NULL THEN 'user_disabled' ELSE revoked_reason END
			WHERE user_id = $1 AND revoked_at IS NULL`, id); err != nil {
			return AuthUser{}, mapWriteErr(err)
		}
	}
	after, err := getAuthUserByID(ctx, tx, id)
	if err != nil {
		return AuthUser{}, err
	}
	event.ObjectID = after.ID
	event.BeforeValue = safeUser(before)
	event.AfterValue = safeUser(after)
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return AuthUser{}, err
	}
	if err := tx.Commit(); err != nil {
		return AuthUser{}, err
	}
	return safeUser(after), nil
}

func (s *PostgresStore) UpdateUserLogin(ctx context.Context, id string, success bool) error {
	if success {
		_, err := s.db.ExecContext(ctx, `
			UPDATE users
			SET last_login_at = now(), failed_login_attempts = 0, locked_until = NULL
			WHERE id = $1`, id)
		return mapWriteErr(err)
	}
	_, err := s.db.ExecContext(ctx, `
		UPDATE users
		SET failed_login_attempts = failed_login_attempts + 1
		WHERE id = $1`, id)
	return mapWriteErr(err)
}

func (s *PostgresStore) ChangeUserPassword(ctx context.Context, id string, passwordHash string, passwordAlgorithm string, event audit.Event) (AuthUser, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return AuthUser{}, err
	}
	defer rollback(tx)

	before, err := getAuthUserByID(ctx, tx, id)
	if err != nil {
		return AuthUser{}, err
	}
	_, err = tx.ExecContext(ctx, `
		UPDATE users
		SET password_hash = $2,
			password_algorithm = $3,
			password_changed_at = now(),
			updated_at = now()
		WHERE id = $1`, id, passwordHash, passwordAlgorithm)
	if err != nil {
		return AuthUser{}, mapWriteErr(err)
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO password_history (user_id, password_hash, password_algorithm)
		VALUES ($1, $2, $3)`, id, passwordHash, passwordAlgorithm); err != nil {
		return AuthUser{}, mapWriteErr(err)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE auth_sessions
		SET revoked_at = COALESCE(revoked_at, now()),
			revoked_reason = CASE WHEN revoked_at IS NULL THEN 'password_changed' ELSE revoked_reason END
		WHERE user_id = $1 AND revoked_at IS NULL`, id); err != nil {
		return AuthUser{}, mapWriteErr(err)
	}
	after, err := getAuthUserByID(ctx, tx, id)
	if err != nil {
		return AuthUser{}, err
	}
	event.ObjectID = after.ID
	event.BeforeValue = safeUser(before)
	event.AfterValue = safeUser(after)
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return AuthUser{}, err
	}
	if err := tx.Commit(); err != nil {
		return AuthUser{}, err
	}
	return safeUser(after), nil
}

func (s *PostgresStore) UnlockUser(ctx context.Context, id string, event audit.Event) (AuthUser, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return AuthUser{}, err
	}
	defer rollback(tx)

	before, err := getAuthUserByID(ctx, tx, id)
	if err != nil {
		return AuthUser{}, err
	}
	_, err = tx.ExecContext(ctx, `
		UPDATE users
		SET failed_login_attempts = 0,
			locked_until = NULL,
			updated_at = now()
		WHERE id = $1`, id)
	if err != nil {
		return AuthUser{}, mapWriteErr(err)
	}
	after, err := getAuthUserByID(ctx, tx, id)
	if err != nil {
		return AuthUser{}, err
	}
	event.ObjectID = after.ID
	event.BeforeValue = safeUser(before)
	event.AfterValue = safeUser(after)
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return AuthUser{}, err
	}
	if err := tx.Commit(); err != nil {
		return AuthUser{}, err
	}
	return safeUser(after), nil
}

func (s *PostgresStore) CreateSession(ctx context.Context, input SessionCreate) (AuthSession, error) {
	var session AuthSession
	err := s.db.QueryRowContext(ctx, `
		INSERT INTO auth_sessions (token_hash, token_prefix, user_id, expires_at)
		VALUES ($1, $2, $3, $4)
		RETURNING id::text, token_hash, token_prefix, expires_at, created_at`,
		input.TokenHash, input.TokenPrefix, input.UserID, input.ExpiresAt).Scan(
		&session.ID,
		&session.TokenHash,
		&session.TokenPrefix,
		&session.ExpiresAt,
		&sqlTime{target: &session.CreatedAt},
	)
	if err != nil {
		return AuthSession{}, mapWriteErr(err)
	}
	session.User, err = s.GetUserByID(ctx, input.UserID)
	if err != nil {
		return AuthSession{}, err
	}
	return session, nil
}

func (s *PostgresStore) GetSessionByTokenHash(ctx context.Context, tokenHash string) (AuthSession, error) {
	var session AuthSession
	var userID string
	err := s.db.QueryRowContext(ctx, `
		SELECT id::text, token_hash, token_prefix, user_id::text, expires_at, revoked_at, mfa_verified_at, created_at
		FROM auth_sessions
		WHERE token_hash = $1
			AND revoked_at IS NULL
			AND expires_at > now()`,
		tokenHash).Scan(
		&session.ID,
		&session.TokenHash,
		&session.TokenPrefix,
		&userID,
		&session.ExpiresAt,
		&nullableTime{target: &session.RevokedAt},
		&nullableStringTime{target: &session.MFAVerifiedAt},
		&sqlTime{target: &session.CreatedAt},
	)
	if err != nil {
		return AuthSession{}, mapReadErr(err)
	}
	user, err := s.GetUserByID(ctx, userID)
	if err != nil {
		return AuthSession{}, err
	}
	if user.Status != "active" {
		return AuthSession{}, ErrNotFound
	}
	session.User = user
	_, _ = s.db.ExecContext(ctx, `UPDATE auth_sessions SET last_used_at = now() WHERE id = $1`, session.ID)
	return session, nil
}

func (s *PostgresStore) RecordSessionMFAVerification(ctx context.Context, tokenHash string, verifiedAt time.Time) (AuthSession, error) {
	var session AuthSession
	var userID string
	err := s.db.QueryRowContext(ctx, `
		UPDATE auth_sessions
		SET mfa_verified_at = $2,
			last_used_at = now()
		WHERE token_hash = $1
			AND revoked_at IS NULL
			AND expires_at > now()
		RETURNING id::text, token_hash, token_prefix, user_id::text, expires_at, revoked_at, mfa_verified_at, created_at`,
		tokenHash, verifiedAt.UTC()).Scan(
		&session.ID,
		&session.TokenHash,
		&session.TokenPrefix,
		&userID,
		&session.ExpiresAt,
		&nullableTime{target: &session.RevokedAt},
		&nullableStringTime{target: &session.MFAVerifiedAt},
		&sqlTime{target: &session.CreatedAt},
	)
	if err != nil {
		return AuthSession{}, mapReadErr(err)
	}
	user, err := s.GetUserByID(ctx, userID)
	if err != nil {
		return AuthSession{}, err
	}
	if user.Status != "active" {
		return AuthSession{}, ErrNotFound
	}
	session.User = user
	return session, nil
}

func (s *PostgresStore) RevokeSessionByTokenHash(ctx context.Context, tokenHash string) error {
	result, err := s.db.ExecContext(ctx, `
		UPDATE auth_sessions
		SET revoked_at = now()
		WHERE token_hash = $1 AND revoked_at IS NULL`, tokenHash)
	if err != nil {
		return mapWriteErr(err)
	}
	affected, _ := result.RowsAffected()
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *PostgresStore) ListSessions(ctx context.Context) ([]AuthSession, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT
			s.id::text,
			'' AS token_hash,
			s.token_prefix,
			s.user_id::text,
			s.expires_at,
			s.revoked_at,
			s.last_used_at,
			s.mfa_verified_at,
			s.created_at,
			COALESCE(s.revoked_reason, '')
		FROM auth_sessions s
		ORDER BY s.created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var sessions []AuthSession
	for rows.Next() {
		var session AuthSession
		var userID string
		var revokedAt, lastUsedAt *time.Time
		if err := rows.Scan(
			&session.ID,
			&session.TokenHash,
			&session.TokenPrefix,
			&userID,
			&session.ExpiresAt,
			&nullableTime{target: &revokedAt},
			&nullableTime{target: &lastUsedAt},
			&nullableStringTime{target: &session.MFAVerifiedAt},
			&sqlTime{target: &session.CreatedAt},
			&session.RevokeReason,
		); err != nil {
			return nil, err
		}
		session.RevokedAt = revokedAt
		if lastUsedAt != nil {
			session.LastUsedAt = lastUsedAt.UTC().Format(time.RFC3339Nano)
		}
		if user, err := getAuthUserByID(ctx, s.db, userID); err == nil {
			session.User = safeUser(user)
		}
		sessions = append(sessions, session)
	}
	return sessions, rows.Err()
}

func (s *PostgresStore) RevokeSession(ctx context.Context, id string, reason string, event audit.Event) (AuthSession, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return AuthSession{}, err
	}
	defer rollback(tx)
	before, err := getSessionByID(ctx, tx, id)
	if err != nil {
		return AuthSession{}, err
	}
	_, err = tx.ExecContext(ctx, `
		UPDATE auth_sessions
		SET revoked_at = COALESCE(revoked_at, now()),
			revoked_reason = NULLIF($2, '')
		WHERE id = $1`, id, strings.TrimSpace(reason))
	if err != nil {
		return AuthSession{}, mapWriteErr(err)
	}
	after, err := getSessionByID(ctx, tx, id)
	if err != nil {
		return AuthSession{}, err
	}
	event.ObjectID = after.ID
	event.BeforeValue = before
	event.AfterValue = after
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return AuthSession{}, err
	}
	if err := tx.Commit(); err != nil {
		return AuthSession{}, err
	}
	return after, nil
}

func (s *PostgresStore) CreateAPIToken(ctx context.Context, input APITokenCreate, event audit.Event) (APIToken, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return APIToken{}, err
	}
	defer rollback(tx)

	var token APIToken
	var expiresAt *time.Time
	err = tx.QueryRowContext(ctx, `
		INSERT INTO api_tokens (token_hash, token_prefix, display_name, owner_user_id, scopes, expires_at)
		VALUES ($1, $2, $3, $4, $5::text[], $6)
		RETURNING id::text, token_prefix, display_name, owner_user_id::text, COALESCE(array_to_json(scopes)::text, '[]'), expires_at, created_at`,
		input.TokenHash,
		input.TokenPrefix,
		strings.TrimSpace(input.DisplayName),
		input.OwnerUserID,
		postgresTextArray(input.Scopes),
		input.ExpiresAt,
	).Scan(
		&token.ID,
		&token.TokenPrefix,
		&token.DisplayName,
		&token.OwnerUserID,
		&stringSliceJSON{target: &token.Scopes},
		&nullableTime{target: &expiresAt},
		&sqlTime{target: &token.CreatedAt},
	)
	if err != nil {
		return APIToken{}, mapWriteErr(err)
	}
	token.TokenHash = input.TokenHash
	if expiresAt != nil {
		token.ExpiresAt = expiresAt.UTC().Format(time.RFC3339Nano)
	}
	user, err := getAuthUserByID(ctx, tx, token.OwnerUserID)
	if err != nil {
		return APIToken{}, err
	}
	token.User = user
	token.OwnerName = user.DisplayName

	event.ObjectID = token.ID
	event.AfterValue = safeAPIToken(token)
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return APIToken{}, err
	}
	if err := tx.Commit(); err != nil {
		return APIToken{}, err
	}
	return token, nil
}

func (s *PostgresStore) GetAPITokenByHash(ctx context.Context, tokenHash string) (APIToken, error) {
	token, err := getAPITokenByHash(ctx, s.db, tokenHash)
	if err != nil {
		return APIToken{}, err
	}
	user, err := s.GetUserByID(ctx, token.OwnerUserID)
	if err != nil {
		return APIToken{}, err
	}
	if user.Status != "active" {
		return APIToken{}, ErrNotFound
	}
	token.User = user
	_, _ = s.db.ExecContext(ctx, `UPDATE api_tokens SET last_used_at = now() WHERE id = $1`, token.ID)
	return token, nil
}

func (s *PostgresStore) ListAPITokens(ctx context.Context) ([]APIToken, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT
			t.id::text,
			'' AS token_hash,
			t.token_prefix,
			t.display_name,
			t.owner_user_id::text,
			COALESCE(u.display_name, u.username, ''),
			COALESCE(array_to_json(t.scopes)::text, '[]'),
			t.expires_at,
			t.revoked_at,
			COALESCE(t.revoked_reason, ''),
			t.last_used_at,
			t.created_at
		FROM api_tokens t
		JOIN users u ON u.id = t.owner_user_id
		ORDER BY t.created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var tokens []APIToken
	for rows.Next() {
		token, err := scanAPIToken(rows)
		if err != nil {
			return nil, err
		}
		tokens = append(tokens, safeAPIToken(token))
	}
	return tokens, rows.Err()
}

func (s *PostgresStore) RevokeAPIToken(ctx context.Context, id string, event audit.Event) (APIToken, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return APIToken{}, err
	}
	defer rollback(tx)

	before, err := getAPITokenByID(ctx, tx, id)
	if err != nil {
		return APIToken{}, err
	}
	_, err = tx.ExecContext(ctx, `
		UPDATE api_tokens
		SET revoked_at = COALESCE(revoked_at, now())
		WHERE id = $1`, id)
	if err != nil {
		return APIToken{}, mapWriteErr(err)
	}
	after, err := getAPITokenByID(ctx, tx, id)
	if err != nil {
		return APIToken{}, err
	}
	event.ObjectID = after.ID
	event.BeforeValue = safeAPIToken(before)
	event.AfterValue = safeAPIToken(after)
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return APIToken{}, err
	}
	if err := tx.Commit(); err != nil {
		return APIToken{}, err
	}
	return safeAPIToken(after), nil
}

func (s *PostgresStore) RotateAPIToken(ctx context.Context, id string, input APITokenRotate, event audit.Event) (APIToken, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return APIToken{}, err
	}
	defer rollback(tx)

	before, err := getAPITokenByID(ctx, tx, id)
	if err != nil {
		return APIToken{}, err
	}
	if before.RevokedAt != "" {
		return APIToken{}, ErrConflict
	}
	_, err = tx.ExecContext(ctx, `
		UPDATE api_tokens
		SET token_hash = $2,
			token_prefix = $3,
			expires_at = $4,
			last_used_at = NULL,
			revoked_reason = NULL,
			updated_at = now()
		WHERE id = $1`,
		id,
		input.TokenHash,
		input.TokenPrefix,
		input.ExpiresAt,
	)
	if err != nil {
		return APIToken{}, mapWriteErr(err)
	}
	after, err := getAPITokenByID(ctx, tx, id)
	if err != nil {
		return APIToken{}, err
	}
	event.ObjectID = after.ID
	event.BeforeValue = safeAPIToken(before)
	event.AfterValue = safeAPIToken(after)
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return APIToken{}, err
	}
	if err := tx.Commit(); err != nil {
		return APIToken{}, err
	}
	return safeAPIToken(after), nil
}

func (s *PostgresStore) ListZones(ctx context.Context) ([]models.Zone, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT
			z.id::text,
			z.name,
			z.kind,
			z.status,
			z.default_ttl,
			COALESCE(z.soa_serial, 0),
			COALESCE(z.owner_team, ''),
			z.updated_at,
			COUNT(rv.id) FILTER (WHERE rv.disabled = false) AS record_count
		FROM zones z
		LEFT JOIN record_sets rs ON rs.zone_id = z.id AND rs.status <> 'disabled'
		LEFT JOIN record_values rv ON rv.record_set_id = rs.id AND rv.disabled = false
		GROUP BY z.id
		ORDER BY z.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var zones []models.Zone
	for rows.Next() {
		zone, err := scanZone(rows)
		if err != nil {
			return nil, err
		}
		zones = append(zones, zone)
	}
	return zones, rows.Err()
}

func (s *PostgresStore) CreateZone(ctx context.Context, input ZoneCreate, event audit.Event) (models.Zone, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return models.Zone{}, err
	}
	defer rollback(tx)

	var zone models.Zone
	err = tx.QueryRowContext(ctx, `
		INSERT INTO zones (
			name, kind, status, default_ttl, soa_mname, soa_rname, soa_serial,
			soa_refresh, soa_retry, soa_expire, soa_minimum, dnssec_enabled, owner_team
		)
		VALUES ($1, $2, $3, $4, NULLIF($5, ''), NULLIF($6, ''), NULLIF($7, 0),
			NULLIF($8, 0), NULLIF($9, 0), NULLIF($10, 0), NULLIF($11, 0), $12, NULLIF($13, ''))
		RETURNING id::text, name, kind, status, default_ttl, COALESCE(soa_serial, 0), COALESCE(owner_team, ''), updated_at, 0`,
		input.Name, input.Type, dbZoneStatus(input.Status), input.DefaultTTL, input.SOAMName, input.SOARName, input.SOASerial,
		input.SOARefresh, input.SOARetry, input.SOAExpire, input.SOAMinimum, input.DNSSECEnabled, input.Owner).Scan(
		&zone.ID,
		&zone.Name,
		&zone.Type,
		&zone.Status,
		&zone.DefaultTTL,
		&zone.Serial,
		&zone.Owner,
		&sqlTime{target: &zone.LastChanged},
		&zone.Records,
	)
	if err != nil {
		return models.Zone{}, mapWriteErr(err)
	}
	zone = normalizeZoneForAPI(zone)
	zone.Warnings = input.Warnings

	event.ObjectID = zone.ID
	event.AfterValue = zone
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return models.Zone{}, err
	}
	if err := tx.Commit(); err != nil {
		return models.Zone{}, err
	}
	return zone, nil
}

func (s *PostgresStore) GetZone(ctx context.Context, id string) (models.Zone, error) {
	zone, err := s.getZone(ctx, s.db, id)
	if err != nil {
		return models.Zone{}, err
	}
	return zone, nil
}

func (s *PostgresStore) UpdateZone(ctx context.Context, id string, input ZoneUpdate, event audit.Event) (models.Zone, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return models.Zone{}, err
	}
	defer rollback(tx)
	if err := ensureZoneLegacyMutationAllowedTx(ctx, tx, id); err != nil {
		return models.Zone{}, err
	}

	before, err := s.getZone(ctx, tx, id)
	if err != nil {
		return models.Zone{}, err
	}

	name := withDefault(input.Name, before.Name+".")
	kind := before.Type
	if input.Type != nil {
		kind = *input.Type
	}
	status := dbZoneStatus(before.Status)
	if input.Status != nil {
		status = dbZoneStatus(*input.Status)
	}
	defaultTTL := before.DefaultTTL
	if input.DefaultTTL != nil {
		defaultTTL = *input.DefaultTTL
	}
	owner := before.Owner
	if input.Owner != nil {
		owner = *input.Owner
	}

	var zone models.Zone
	err = tx.QueryRowContext(ctx, `
		UPDATE zones
		SET name = $2, kind = $3, status = $4, default_ttl = $5, owner_team = NULLIF($6, '')
		WHERE id = $1
		RETURNING id::text, name, kind, status, default_ttl, COALESCE(soa_serial, 0), COALESCE(owner_team, ''), updated_at,
			(SELECT COUNT(rv.id) FROM record_sets rs JOIN record_values rv ON rv.record_set_id = rs.id WHERE rs.zone_id = zones.id AND rs.status <> 'disabled' AND rv.disabled = false)`,
		id, name, kind, status, defaultTTL, owner).Scan(
		&zone.ID,
		&zone.Name,
		&zone.Type,
		&zone.Status,
		&zone.DefaultTTL,
		&zone.Serial,
		&zone.Owner,
		&sqlTime{target: &zone.LastChanged},
		&zone.Records,
	)
	if err != nil {
		return models.Zone{}, mapWriteErr(err)
	}
	zone = normalizeZoneForAPI(zone)
	zone.Warnings = input.Warnings

	event.ObjectID = zone.ID
	event.BeforeValue = before
	event.AfterValue = zone
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return models.Zone{}, err
	}
	if err := tx.Commit(); err != nil {
		return models.Zone{}, err
	}
	return zone, nil
}

func (s *PostgresStore) SoftDeleteZone(ctx context.Context, id string, event audit.Event) (models.Zone, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return models.Zone{}, err
	}
	defer rollback(tx)
	if err := ensureZoneLegacyMutationAllowedTx(ctx, tx, id); err != nil {
		return models.Zone{}, err
	}

	before, err := s.getZone(ctx, tx, id)
	if err != nil {
		return models.Zone{}, err
	}
	if before.Status == models.ZoneStatusLocked {
		return models.Zone{}, ErrConflict
	}

	var zone models.Zone
	err = tx.QueryRowContext(ctx, `
		UPDATE zones
		SET status = 'pending_delete'
		WHERE id = $1
		RETURNING id::text, name, kind, status, default_ttl, COALESCE(soa_serial, 0), COALESCE(owner_team, ''), updated_at,
			(SELECT COUNT(rv.id) FROM record_sets rs JOIN record_values rv ON rv.record_set_id = rs.id WHERE rs.zone_id = zones.id AND rs.status <> 'disabled' AND rv.disabled = false)`,
		id).Scan(
		&zone.ID,
		&zone.Name,
		&zone.Type,
		&zone.Status,
		&zone.DefaultTTL,
		&zone.Serial,
		&zone.Owner,
		&sqlTime{target: &zone.LastChanged},
		&zone.Records,
	)
	if err != nil {
		return models.Zone{}, mapWriteErr(err)
	}
	zone = normalizeZoneForAPI(zone)

	event.ObjectID = zone.ID
	event.BeforeValue = before
	event.AfterValue = zone
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return models.Zone{}, err
	}
	if err := tx.Commit(); err != nil {
		return models.Zone{}, err
	}
	return zone, nil
}

func (s *PostgresStore) ListRecords(ctx context.Context, zoneID string) ([]models.DNSRecord, error) {
	return s.SearchRecords(ctx, RecordSearchFilter{ZoneID: zoneID})
}

func (s *PostgresStore) GetRecord(ctx context.Context, id string) (models.DNSRecord, error) {
	return s.getRecord(ctx, s.db, id)
}

func (s *PostgresStore) CreateRecord(ctx context.Context, zoneID string, input RecordCreate, event audit.Event) (models.DNSRecord, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return models.DNSRecord{}, err
	}
	defer rollback(tx)
	if err := ensureZoneLegacyMutationAllowedTx(ctx, tx, zoneID); err != nil {
		return models.DNSRecord{}, err
	}

	if _, err := s.getZone(ctx, tx, zoneID); err != nil {
		return models.DNSRecord{}, err
	}
	if err := ensureNoCNAMEConflict(ctx, tx, zoneID, input.Name, input.Type, ""); err != nil {
		return models.DNSRecord{}, err
	}
	if err := ensureNoDuplicateValue(ctx, tx, zoneID, input.Name, input.Type, input.Value, ""); err != nil {
		return models.DNSRecord{}, err
	}

	recordSetID, err := upsertRecordSet(ctx, tx, zoneID, input)
	if err != nil {
		return models.DNSRecord{}, mapWriteErr(err)
	}

	metadata := map[string]string{"owner": input.Owner}
	metadataBytes, err := json.Marshal(metadata)
	if err != nil {
		return models.DNSRecord{}, err
	}

	var record models.DNSRecord
	err = tx.QueryRowContext(ctx, `
		INSERT INTO record_values (record_set_id, content, metadata)
		VALUES ($1, $2, $3::jsonb)
		RETURNING id::text`,
		recordSetID, input.Value, string(metadataBytes)).Scan(&record.ID)
	if err != nil {
		return models.DNSRecord{}, mapWriteErr(err)
	}
	record, err = s.getRecord(ctx, tx, record.ID)
	if err != nil {
		return models.DNSRecord{}, err
	}

	event.ObjectID = record.ID
	event.AfterValue = record
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return models.DNSRecord{}, err
	}
	if err := tx.Commit(); err != nil {
		return models.DNSRecord{}, err
	}
	return record, nil
}

func (s *PostgresStore) UpdateRecord(ctx context.Context, id string, input RecordUpdate, event audit.Event) (models.DNSRecord, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return models.DNSRecord{}, err
	}
	defer rollback(tx)

	before, err := s.getRecord(ctx, tx, id)
	if err != nil {
		return models.DNSRecord{}, err
	}
	if err := ensureZoneLegacyMutationAllowedTx(ctx, tx, before.ZoneID); err != nil {
		return models.DNSRecord{}, err
	}

	name := before.Name
	if input.Name != nil {
		name = *input.Name
	}
	recordType := before.Type
	if input.Type != nil {
		recordType = *input.Type
	}
	ttl := before.TTL
	if input.TTL != nil {
		ttl = *input.TTL
	}
	value := before.Value
	if input.Value != nil {
		value = *input.Value
	}
	status := before.Status
	if input.Status != nil {
		status = *input.Status
	}
	owner := before.Owner
	if input.Owner != nil {
		owner = *input.Owner
	}

	if err := ensureNoCNAMEConflict(ctx, tx, before.ZoneID, name, recordType, id); err != nil {
		return models.DNSRecord{}, err
	}
	if err := ensureNoDuplicateValue(ctx, tx, before.ZoneID, name, recordType, value, id); err != nil {
		return models.DNSRecord{}, err
	}
	existingSetID, err := findRecordSet(ctx, tx, before.ZoneID, name, recordType)
	if err != nil {
		return models.DNSRecord{}, err
	}
	if existingSetID != "" {
		var currentSetID string
		if err := tx.QueryRowContext(ctx, `SELECT record_set_id::text FROM record_values WHERE id = $1`, id).Scan(&currentSetID); err != nil {
			return models.DNSRecord{}, mapReadErr(err)
		}
		if existingSetID != currentSetID {
			return models.DNSRecord{}, ErrConflict
		}
	}

	_, err = tx.ExecContext(ctx, `
		UPDATE record_sets
		SET name = $2, record_type = $3, ttl = $4, status = $5
		WHERE id = (SELECT record_set_id FROM record_values WHERE id = $1)`,
		id, name, recordType, ttl, status)
	if err != nil {
		return models.DNSRecord{}, mapWriteErr(err)
	}

	metadata := map[string]string{"owner": owner}
	metadataBytes, err := json.Marshal(metadata)
	if err != nil {
		return models.DNSRecord{}, err
	}
	_, err = tx.ExecContext(ctx, `
		UPDATE record_values
		SET content = $2, disabled = $3, metadata = $4::jsonb
		WHERE id = $1`,
		id, value, status == models.RecordStatusDisabled, string(metadataBytes))
	if err != nil {
		return models.DNSRecord{}, mapWriteErr(err)
	}

	record, err := s.getRecord(ctx, tx, id)
	if err != nil {
		return models.DNSRecord{}, err
	}
	event.ObjectID = record.ID
	event.BeforeValue = before
	event.AfterValue = record
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return models.DNSRecord{}, err
	}
	if err := tx.Commit(); err != nil {
		return models.DNSRecord{}, err
	}
	return record, nil
}

func (s *PostgresStore) SoftDeleteRecord(ctx context.Context, id string, event audit.Event) (models.DNSRecord, error) {
	status := models.RecordStatusDisabled
	return s.UpdateRecord(ctx, id, RecordUpdate{Status: &status}, event)
}

func (s *PostgresStore) CreateACMEDNS01Record(ctx context.Context, zoneID string, input RecordCreate, event audit.Event) (models.DNSRecord, error) {
	if !validACMEDNS01TTL(input.TTL) {
		return models.DNSRecord{}, ErrConflict
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return models.DNSRecord{}, err
	}
	defer rollback(tx)
	if err := ensureZoneLegacyMutationAllowedTx(ctx, tx, zoneID); err != nil {
		return models.DNSRecord{}, err
	}
	if !validACMEDNS01Create(input) {
		return models.DNSRecord{}, ErrConflict
	}

	if _, err := s.getZone(ctx, tx, zoneID); err != nil {
		return models.DNSRecord{}, err
	}
	if err := ensureNoCNAMEConflict(ctx, tx, zoneID, input.Name, input.Type, ""); err != nil {
		return models.DNSRecord{}, err
	}
	if err := ensureNoDuplicateValue(ctx, tx, zoneID, input.Name, input.Type, input.Value, ""); err != nil {
		return models.DNSRecord{}, err
	}

	status := input.Status
	if status == "" {
		status = models.RecordStatusActive
	}
	input.Status = status
	metadata := map[string]string{"owner": input.Owner, "managed_by": "acme_dns01", "status": string(status), "ttl": strconv.Itoa(input.TTL)}
	metadataBytes, err := json.Marshal(metadata)
	if err != nil {
		return models.DNSRecord{}, err
	}

	recordSetID, err := upsertACMEDNS01RecordSet(ctx, tx, zoneID, input)
	if err != nil {
		return models.DNSRecord{}, mapWriteErr(err)
	}

	var record models.DNSRecord
	err = tx.QueryRowContext(ctx, `
		INSERT INTO record_values (record_set_id, content, metadata)
		VALUES ($1, $2, $3::jsonb)
		RETURNING id::text`,
		recordSetID, input.Value, string(metadataBytes)).Scan(&record.ID)
	if err != nil {
		return models.DNSRecord{}, mapWriteErr(err)
	}
	record, err = s.getRecord(ctx, tx, record.ID)
	if err != nil {
		return models.DNSRecord{}, err
	}

	event.ObjectID = record.ID
	event.AfterValue = redactedDNS01Record(record)
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return models.DNSRecord{}, err
	}
	if err := tx.Commit(); err != nil {
		return models.DNSRecord{}, err
	}
	return record, nil
}

// ActivateACMEDNS01Record promotes the staged ACME RRset after the external
// provider has returned an exact read-back match.  The provider call is not
// part of this transaction; this commit only makes the already-verified
// Manager projection truthful and durable.
func (s *PostgresStore) ActivateACMEDNS01Record(ctx context.Context, id string, event audit.Event) (models.DNSRecord, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return models.DNSRecord{}, err
	}
	defer rollback(tx)

	before, err := s.getRecord(ctx, tx, id)
	if err != nil {
		return models.DNSRecord{}, err
	}
	if !isACMEDNS01Record(before) {
		return models.DNSRecord{}, ErrConflict
	}
	if err := ensureZoneLegacyMutationAllowedTx(ctx, tx, before.ZoneID); err != nil {
		return models.DNSRecord{}, err
	}
	if before.Status == models.RecordStatusDisabled {
		return models.DNSRecord{}, ErrConflict
	}
	if before.Status == models.RecordStatusActive {
		return before, nil
	}
	if before.Status != models.RecordStatusPending {
		return models.DNSRecord{}, ErrConflict
	}
	_, err = tx.ExecContext(ctx, `
		UPDATE record_values
		SET metadata = jsonb_set(COALESCE(metadata, '{}'::jsonb), '{status}', to_jsonb($2::text), true)
		WHERE id = $1`, id, string(models.RecordStatusActive))
	if err != nil {
		return models.DNSRecord{}, mapWriteErr(err)
	}

	if _, err := tx.ExecContext(ctx, `
		UPDATE record_sets
		SET status = 'active'
		WHERE id = (SELECT record_set_id FROM record_values WHERE id = $1)
		  AND status = 'pending'`, id); err != nil {
		return models.DNSRecord{}, mapWriteErr(err)
	}
	record, err := s.getRecord(ctx, tx, id)
	if err != nil {
		return models.DNSRecord{}, err
	}
	event.ObjectID = record.ID
	event.BeforeValue = redactedDNS01Record(before)
	event.AfterValue = redactedDNS01Record(record)
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return models.DNSRecord{}, err
	}
	if err := tx.Commit(); err != nil {
		return models.DNSRecord{}, err
	}
	return record, nil
}

func (s *PostgresStore) UpdateACMEDNS01PendingRecordTTL(ctx context.Context, id string, ttl int, event audit.Event) (models.DNSRecord, error) {
	if !validACMEDNS01TTL(ttl) {
		return models.DNSRecord{}, ErrConflict
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return models.DNSRecord{}, err
	}
	defer rollback(tx)

	before, err := s.getRecord(ctx, tx, id)
	if err != nil {
		return models.DNSRecord{}, err
	}
	if !isACMEDNS01Record(before) || before.Status != models.RecordStatusPending {
		return models.DNSRecord{}, ErrConflict
	}
	if err := ensureZoneLegacyMutationAllowedTx(ctx, tx, before.ZoneID); err != nil {
		return models.DNSRecord{}, err
	}

	_, err = tx.ExecContext(ctx, `
		UPDATE record_values
		SET metadata = jsonb_set(COALESCE(metadata, '{}'::jsonb), '{ttl}', to_jsonb($2::text), true)
		WHERE id = $1`, id, strconv.Itoa(ttl))
	if err != nil {
		return models.DNSRecord{}, mapWriteErr(err)
	}

	record, err := s.getRecord(ctx, tx, id)
	if err != nil {
		return models.DNSRecord{}, err
	}
	event.ObjectID = record.ID
	event.BeforeValue = redactedDNS01Record(before)
	event.AfterValue = redactedDNS01Record(record)
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return models.DNSRecord{}, err
	}
	if err := tx.Commit(); err != nil {
		return models.DNSRecord{}, err
	}
	return record, nil
}

func (s *PostgresStore) SoftDeleteACMEDNS01Record(ctx context.Context, id string, event audit.Event) (models.DNSRecord, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return models.DNSRecord{}, err
	}
	defer rollback(tx)

	before, err := s.getRecord(ctx, tx, id)
	if err != nil {
		return models.DNSRecord{}, err
	}
	if !isACMEDNS01Record(before) {
		return models.DNSRecord{}, ErrConflict
	}
	if err := ensureZoneLegacyMutationAllowedTx(ctx, tx, before.ZoneID); err != nil {
		return models.DNSRecord{}, err
	}
	if before.Status == models.RecordStatusDisabled {
		return models.DNSRecord{}, ErrConflict
	}

	_, err = tx.ExecContext(ctx, `
		UPDATE record_values
		SET disabled = true
		WHERE id = $1`, id)
	if err != nil {
		return models.DNSRecord{}, mapWriteErr(err)
	}

	record, err := s.getRecord(ctx, tx, id)
	if err != nil {
		return models.DNSRecord{}, err
	}
	event.ObjectID = record.ID
	event.BeforeValue = redactedDNS01Record(before)
	event.AfterValue = redactedDNS01Record(record)
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return models.DNSRecord{}, err
	}
	if err := tx.Commit(); err != nil {
		return models.DNSRecord{}, err
	}
	return record, nil
}

func (s *PostgresStore) SearchRecords(ctx context.Context, filter RecordSearchFilter) ([]models.DNSRecord, error) {
	query := strings.ToLower(strings.TrimSpace(filter.Query))
	recordType := strings.ToUpper(strings.TrimSpace(string(filter.Type)))

	rows, err := s.db.QueryContext(ctx, `
		SELECT
			rv.id::text,
			rs.zone_id::text,
			rs.name,
			rs.record_type,
			CASE
				WHEN rv.metadata->>'managed_by' = 'acme_dns01' AND rv.metadata->>'ttl' ~ '^[0-9]+$' THEN (rv.metadata->>'ttl')::int
				ELSE rs.ttl
			END AS ttl,
			rv.content,
			CASE
				WHEN rv.disabled THEN 'disabled'
				WHEN rv.metadata->>'managed_by' = 'acme_dns01' AND rv.metadata->>'status' IN ('active', 'pending') THEN rv.metadata->>'status'
				ELSE rs.status
			END AS status,
			GREATEST(rs.updated_at, rv.updated_at) AS last_changed,
			COALESCE(rv.metadata->>'owner', z.owner_team, '') AS owner
		FROM record_values rv
		JOIN record_sets rs ON rs.id = rv.record_set_id
		JOIN zones z ON z.id = rs.zone_id
		WHERE ($1 = '' OR rs.zone_id::text = $1)
			AND ($2 = '' OR rs.record_type = $2)
			AND ($4 OR rv.disabled = false)
			AND ($4 OR rs.status <> 'disabled')
			AND (
				$3 = ''
				OR lower(rs.name) LIKE '%' || $3 || '%'
				OR lower(rv.content) LIKE '%' || $3 || '%'
				OR lower(rs.record_type) LIKE '%' || $3 || '%'
				OR lower(COALESCE(rv.metadata->>'owner', z.owner_team, '')) LIKE '%' || $3 || '%'
			)
		ORDER BY z.name, rs.name, rs.record_type, rv.content`,
		filter.ZoneID, recordType, query, filter.IncludeDisabled)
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

func (s *PostgresStore) AppendAudit(ctx context.Context, event audit.Event) (audit.Event, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return audit.Event{}, err
	}
	defer tx.Rollback()

	if err := appendAuditTx(ctx, tx, event); err != nil {
		return audit.Event{}, err
	}
	if err := tx.Commit(); err != nil {
		return audit.Event{}, err
	}
	return event, nil
}

func (s *PostgresStore) ListAuditEvents(ctx context.Context, limit int) ([]audit.Event, error) {
	if limit <= 0 {
		limit = 1000
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT
			id::text,
			COALESCE(correlation_id::text, ''),
			event_type,
			COALESCE(actor_user_id::text, ''),
			COALESCE(actor_id, ''),
			COALESCE(actor_type, ''),
			COALESCE(actor_display_name, ''),
			COALESCE(source_ip::text, ''),
			COALESCE(user_agent, ''),
			action,
			object_type,
			COALESCE(object_id, ''),
			COALESCE(idempotency_key, ''),
			before_value,
			after_value,
			diff,
			result,
			COALESCE(error_code, ''),
			COALESCE(error_message, ''),
			COALESCE(previous_hash, ''),
			COALESCE(event_hash, ''),
			COALESCE(hash_algorithm, ''),
			created_at
		FROM audit_events
		ORDER BY created_at ASC, id ASC
		LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	events := []audit.Event{}
	for rows.Next() {
		var event audit.Event
		var beforeValue, afterValue, diffValue []byte
		if err := rows.Scan(
			&event.ID,
			&event.CorrelationID,
			&event.EventType,
			&event.ActorUserID,
			&event.ActorID,
			&event.ActorType,
			&event.ActorDisplayName,
			&event.SourceIP,
			&event.UserAgent,
			&event.Action,
			&event.ObjectType,
			&event.ObjectID,
			&event.IdempotencyKey,
			&beforeValue,
			&afterValue,
			&diffValue,
			&event.Result,
			&event.ErrorCode,
			&event.ErrorMessage,
			&event.PreviousHash,
			&event.EventHash,
			&event.HashAlgorithm,
			&event.CreatedAt,
		); err != nil {
			return nil, err
		}
		event.BeforeValue = unmarshalAuditValue(beforeValue)
		event.AfterValue = unmarshalAuditValue(afterValue)
		event.Diff = unmarshalAuditValue(diffValue)
		events = append(events, event)
	}
	return events, rows.Err()
}

func (s *PostgresStore) getZone(ctx context.Context, q queryer, id string) (models.Zone, error) {
	var zone models.Zone
	err := q.QueryRowContext(ctx, `
		SELECT
			z.id::text,
			z.name,
			z.kind,
			z.status,
			z.default_ttl,
			COALESCE(z.soa_serial, 0),
			COALESCE(z.owner_team, ''),
			z.updated_at,
			(SELECT COUNT(rv.id) FROM record_sets rs JOIN record_values rv ON rv.record_set_id = rs.id WHERE rs.zone_id = z.id AND rs.status <> 'disabled' AND rv.disabled = false)
		FROM zones z
		WHERE z.id = $1`, id).Scan(
		&zone.ID,
		&zone.Name,
		&zone.Type,
		&zone.Status,
		&zone.DefaultTTL,
		&zone.Serial,
		&zone.Owner,
		&sqlTime{target: &zone.LastChanged},
		&zone.Records,
	)
	if err != nil {
		return models.Zone{}, mapReadErr(err)
	}
	return normalizeZoneForAPI(zone), nil
}

func (s *PostgresStore) getRecord(ctx context.Context, q queryer, id string) (models.DNSRecord, error) {
	var record models.DNSRecord
	err := q.QueryRowContext(ctx, `
		SELECT
			rv.id::text,
			rs.zone_id::text,
			rs.name,
			rs.record_type,
			CASE
				WHEN rv.metadata->>'managed_by' = 'acme_dns01' AND rv.metadata->>'ttl' ~ '^[0-9]+$' THEN (rv.metadata->>'ttl')::int
				ELSE rs.ttl
			END AS ttl,
			rv.content,
			CASE
				WHEN rv.disabled THEN 'disabled'
				WHEN rv.metadata->>'managed_by' = 'acme_dns01' AND rv.metadata->>'status' IN ('active', 'pending') THEN rv.metadata->>'status'
				ELSE rs.status
			END AS status,
			GREATEST(rs.updated_at, rv.updated_at) AS last_changed,
			COALESCE(rv.metadata->>'owner', z.owner_team, '') AS owner
		FROM record_values rv
		JOIN record_sets rs ON rs.id = rv.record_set_id
		JOIN zones z ON z.id = rs.zone_id
		WHERE rv.id = $1`, id).Scan(
		&record.ID,
		&record.ZoneID,
		&record.Name,
		&record.Type,
		&record.TTL,
		&record.Value,
		&record.Status,
		&sqlTime{target: &record.LastChanged},
		&record.Owner,
	)
	if err != nil {
		return models.DNSRecord{}, mapReadErr(err)
	}
	return record, nil
}

type queryer interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

type authQueryer interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

type auditExecer interface {
	execer
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

type txQueryer interface {
	queryer
	execer
}

type authTxQueryer interface {
	authQueryer
	execer
}

func ensureDefaultRolesTx(ctx context.Context, tx execer) error {
	for _, role := range rbac.DefaultRoles() {
		permissions := make([]string, 0, len(role.Permissions))
		for _, permission := range role.Permissions {
			permissions = append(permissions, string(permission))
		}
		sort.Strings(permissions)
		data, err := json.Marshal(permissions)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO roles (name, description, permissions)
			VALUES ($1, $2, $3::jsonb)
			ON CONFLICT (name)
			DO UPDATE SET description = EXCLUDED.description, permissions = EXCLUDED.permissions`,
			role.Name, role.Description, string(data)); err != nil {
			return err
		}
	}
	return nil
}

func roleIDByName(ctx context.Context, q queryer, name string) (string, error) {
	var id string
	if err := q.QueryRowContext(ctx, `SELECT id::text FROM roles WHERE name = $1`, name).Scan(&id); err != nil {
		return "", mapReadErr(err)
	}
	return id, nil
}

func getAuthUserByUsername(ctx context.Context, q queryer, username string) (AuthUser, error) {
	username = strings.ToLower(strings.TrimSpace(username))
	return scanAuthUser(q.QueryRowContext(ctx, `
		SELECT
			u.id::text,
			u.username,
			COALESCE(u.display_name, ''),
			COALESCE(u.email, ''),
			u.status,
			COALESCE(u.version, 1),
			COALESCE(u.password_hash, ''),
			COALESCE(u.password_algorithm, ''),
			u.last_login_at,
			u.failed_login_attempts,
			u.locked_until,
			u.password_changed_at,
			COALESCE(json_agg(r.name ORDER BY r.name) FILTER (WHERE r.name IS NOT NULL), '[]')::text
		FROM users u
		LEFT JOIN user_roles ur ON ur.user_id = u.id
		LEFT JOIN roles r ON r.id = ur.role_id
		WHERE lower(u.username) = $1 OR lower(COALESCE(u.email, '')) = $1
		GROUP BY u.id`, username))
}

func getAuthUserByID(ctx context.Context, q queryer, id string) (AuthUser, error) {
	return scanAuthUser(q.QueryRowContext(ctx, `
		SELECT
			u.id::text,
			u.username,
			COALESCE(u.display_name, ''),
			COALESCE(u.email, ''),
			u.status,
			COALESCE(u.version, 1),
			COALESCE(u.password_hash, ''),
			COALESCE(u.password_algorithm, ''),
			u.last_login_at,
			u.failed_login_attempts,
			u.locked_until,
			u.password_changed_at,
			COALESCE(json_agg(r.name ORDER BY r.name) FILTER (WHERE r.name IS NOT NULL), '[]')::text
		FROM users u
		LEFT JOIN user_roles ur ON ur.user_id = u.id
		LEFT JOIN roles r ON r.id = ur.role_id
		WHERE u.id = $1
		GROUP BY u.id`, id))
}

func scanAuthUser(scanner interface {
	Scan(dest ...any) error
}) (AuthUser, error) {
	var user AuthUser
	var lastLogin, lockedUntil, passwordChangedAt sql.NullTime
	err := scanner.Scan(
		&user.ID,
		&user.Username,
		&user.DisplayName,
		&user.Email,
		&user.Status,
		&user.Version,
		&user.PasswordHash,
		&user.PasswordAlgorithm,
		&lastLogin,
		&user.FailedAttempts,
		&lockedUntil,
		&passwordChangedAt,
		&stringSliceJSON{target: &user.Roles},
	)
	if err != nil {
		return AuthUser{}, mapReadErr(err)
	}
	if lastLogin.Valid {
		user.LastLoginAt = lastLogin.Time.UTC().Format(time.RFC3339Nano)
	}
	if lockedUntil.Valid {
		user.LockedUntil = lockedUntil.Time.UTC().Format(time.RFC3339Nano)
	}
	if passwordChangedAt.Valid {
		user.PasswordChangedAt = passwordChangedAt.Time.UTC().Format(time.RFC3339Nano)
	}
	return user, nil
}

func getAPITokenByHash(ctx context.Context, q queryer, tokenHash string) (APIToken, error) {
	return scanAPIToken(q.QueryRowContext(ctx, `
		SELECT
			t.id::text,
			t.token_hash,
			t.token_prefix,
			t.display_name,
			t.owner_user_id::text,
			COALESCE(u.display_name, u.username, ''),
			COALESCE(array_to_json(t.scopes)::text, '[]'),
			t.expires_at,
			t.revoked_at,
			COALESCE(t.revoked_reason, ''),
			t.last_used_at,
			t.created_at
		FROM api_tokens t
		JOIN users u ON u.id = t.owner_user_id
		WHERE t.token_hash = $1
			AND t.revoked_at IS NULL
			AND (t.expires_at IS NULL OR t.expires_at > now())`, tokenHash))
}

func getAPITokenByID(ctx context.Context, q queryer, id string) (APIToken, error) {
	return scanAPIToken(q.QueryRowContext(ctx, `
		SELECT
			t.id::text,
			t.token_hash,
			t.token_prefix,
			t.display_name,
			t.owner_user_id::text,
			COALESCE(u.display_name, u.username, ''),
			COALESCE(array_to_json(t.scopes)::text, '[]'),
			t.expires_at,
			t.revoked_at,
			COALESCE(t.revoked_reason, ''),
			t.last_used_at,
			t.created_at
		FROM api_tokens t
		JOIN users u ON u.id = t.owner_user_id
		WHERE t.id = $1`, id))
}

func getSessionByID(ctx context.Context, q queryer, id string) (AuthSession, error) {
	var session AuthSession
	var userID string
	var revokedAt, lastUsedAt *time.Time
	err := q.QueryRowContext(ctx, `
		SELECT
			id::text,
			'' AS token_hash,
			token_prefix,
			user_id::text,
			expires_at,
			revoked_at,
			last_used_at,
			mfa_verified_at,
			created_at,
			COALESCE(revoked_reason, '')
		FROM auth_sessions
		WHERE id = $1`, id).Scan(
		&session.ID,
		&session.TokenHash,
		&session.TokenPrefix,
		&userID,
		&session.ExpiresAt,
		&nullableTime{target: &revokedAt},
		&nullableTime{target: &lastUsedAt},
		&nullableStringTime{target: &session.MFAVerifiedAt},
		&sqlTime{target: &session.CreatedAt},
		&session.RevokeReason,
	)
	if err != nil {
		return AuthSession{}, mapReadErr(err)
	}
	session.RevokedAt = revokedAt
	if lastUsedAt != nil {
		session.LastUsedAt = lastUsedAt.UTC().Format(time.RFC3339Nano)
	}
	user, err := getAuthUserByID(ctx, q, userID)
	if err == nil {
		session.User = safeUser(user)
	}
	return session, nil
}

func scanAPIToken(scanner interface {
	Scan(dest ...any) error
}) (APIToken, error) {
	var token APIToken
	var expiresAt, revokedAt, lastUsedAt *time.Time
	err := scanner.Scan(
		&token.ID,
		&token.TokenHash,
		&token.TokenPrefix,
		&token.DisplayName,
		&token.OwnerUserID,
		&token.OwnerName,
		&stringSliceJSON{target: &token.Scopes},
		&nullableTime{target: &expiresAt},
		&nullableTime{target: &revokedAt},
		&token.RevokeReason,
		&nullableTime{target: &lastUsedAt},
		&sqlTime{target: &token.CreatedAt},
	)
	if err != nil {
		return APIToken{}, mapReadErr(err)
	}
	if expiresAt != nil {
		token.ExpiresAt = expiresAt.UTC().Format(time.RFC3339Nano)
	}
	if revokedAt != nil {
		token.RevokedAt = revokedAt.UTC().Format(time.RFC3339Nano)
	}
	if lastUsedAt != nil {
		token.LastUsedAt = lastUsedAt.UTC().Format(time.RFC3339Nano)
	}
	return token, nil
}

func appendAuditTx(ctx context.Context, q auditExecer, event audit.Event) error {
	if _, err := q.ExecContext(ctx, `SELECT pg_advisory_xact_lock(26062026)`); err != nil {
		return err
	}

	beforeValue, err := marshalNullableJSON(event.BeforeValue)
	if err != nil {
		return err
	}
	afterValue, err := marshalNullableJSON(event.AfterValue)
	if err != nil {
		return err
	}
	diffValue, err := marshalNullableJSON(event.Diff)
	if err != nil {
		return err
	}
	sourceIP := nullableIP(event.SourceIP)
	result := event.Result
	if result == "" {
		result = "success"
	}
	if event.CreatedAt.IsZero() {
		event.CreatedAt = time.Now().UTC()
	}
	event.CreatedAt = event.CreatedAt.UTC().Truncate(time.Microsecond)
	event.Result = result
	if event.HashAlgorithm == "" {
		event.HashAlgorithm = security.AuditHashAlgorithm
	}
	var previousHash sql.NullString
	_ = q.QueryRowContext(ctx, `
		SELECT event_hash
		FROM audit_events
		WHERE event_hash IS NOT NULL AND event_hash <> ''
		ORDER BY created_at DESC, id DESC
		LIMIT 1`).Scan(&previousHash)
	if previousHash.Valid {
		event.PreviousHash = previousHash.String
	}
	if event.EventHash == "" {
		hash, err := security.EventHash(event.PreviousHash, event)
		if err != nil {
			return err
		}
		event.EventHash = hash
	}

	_, err = q.ExecContext(ctx, `
		INSERT INTO audit_events (
			correlation_id, event_type, actor_user_id, source_ip, action, object_type,
			object_id, idempotency_key, before_value, after_value, result,
			actor_id, actor_type, actor_display_name, user_agent, error_code, error_message, diff,
			previous_hash, event_hash, hash_algorithm, created_at
		)
		VALUES (
			NULLIF($1, '')::uuid, $2, NULLIF($3, '')::uuid, $4, $5, $6,
			NULLIF($7, ''), NULLIF($8, ''), $9::jsonb, $10::jsonb, $11,
			NULLIF($12, ''), NULLIF($13, ''), NULLIF($14, ''), NULLIF($15, ''),
			NULLIF($16, ''), NULLIF($17, ''), $18::jsonb,
			NULLIF($19, ''), NULLIF($20, ''), NULLIF($21, ''), $22
		)`,
		nullableUUID(event.CorrelationID),
		event.EventType,
		event.ActorUserID,
		sourceIP,
		event.Action,
		event.ObjectType,
		event.ObjectID,
		event.IdempotencyKey,
		beforeValue,
		afterValue,
		result,
		event.ActorID,
		event.ActorType,
		event.ActorDisplayName,
		event.UserAgent,
		event.ErrorCode,
		event.ErrorMessage,
		diffValue,
		event.PreviousHash,
		event.EventHash,
		event.HashAlgorithm,
		event.CreatedAt,
	)
	return err
}

func upsertRecordSet(ctx context.Context, tx txQueryer, zoneID string, input RecordCreate) (string, error) {
	var id string
	err := tx.QueryRowContext(ctx, `
		INSERT INTO record_sets (zone_id, name, record_type, ttl, status)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (zone_id, name, record_type)
		DO UPDATE SET ttl = EXCLUDED.ttl, status = EXCLUDED.status
		RETURNING id::text`,
		zoneID, input.Name, input.Type, input.TTL, input.Status).Scan(&id)
	return id, err
}

func upsertACMEDNS01RecordSet(ctx context.Context, tx txQueryer, zoneID string, input RecordCreate) (string, error) {
	var id string
	err := tx.QueryRowContext(ctx, `
		INSERT INTO record_sets (zone_id, name, record_type, ttl, status)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (zone_id, name, record_type)
		DO UPDATE SET
			ttl = CASE
				WHEN record_sets.status = 'active' AND EXCLUDED.status = 'pending' THEN record_sets.ttl
				ELSE EXCLUDED.ttl
			END,
			status = CASE
				WHEN record_sets.status = 'active' AND EXCLUDED.status = 'pending' THEN record_sets.status
				ELSE EXCLUDED.status
			END
		RETURNING id::text`,
		zoneID, input.Name, input.Type, input.TTL, input.Status).Scan(&id)
	return id, err
}

func findRecordSet(ctx context.Context, q queryer, zoneID string, name string, recordType models.RecordType) (string, error) {
	var id string
	err := q.QueryRowContext(ctx, `
		SELECT id::text
		FROM record_sets
		WHERE zone_id = $1 AND name = $2 AND record_type = $3`,
		zoneID, name, recordType).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return id, nil
}

func ensureNoCNAMEConflict(ctx context.Context, q queryer, zoneID string, name string, proposed models.RecordType, ignoreRecordValueID string) error {
	var count int
	err := q.QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM record_sets rs
		JOIN record_values rv ON rv.record_set_id = rs.id
		WHERE rs.zone_id = $1
			AND rs.name = $2
			AND rs.status <> 'disabled'
			AND rv.disabled = false
			AND ($3 = '' OR rv.id::text <> $3)
			AND ($4 = 'CNAME' OR rs.record_type = 'CNAME')`,
		zoneID, name, ignoreRecordValueID, proposed).Scan(&count)
	if err != nil {
		return err
	}
	if count > 0 {
		return ErrConflict
	}
	return nil
}

func ensureNoDuplicateValue(ctx context.Context, q queryer, zoneID string, name string, recordType models.RecordType, value string, ignoreRecordValueID string) error {
	var count int
	err := q.QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM record_sets rs
		JOIN record_values rv ON rv.record_set_id = rs.id
		WHERE rs.zone_id = $1
			AND rs.name = $2
			AND rs.record_type = $3
			AND rv.content = $4
			AND rs.status <> 'disabled'
			AND rv.disabled = false
			AND ($5 = '' OR rv.id::text <> $5)`,
		zoneID, name, recordType, value, ignoreRecordValueID).Scan(&count)
	if err != nil {
		return err
	}
	if count > 0 {
		return ErrDuplicate
	}
	return nil
}

func scanZone(scanner interface {
	Scan(dest ...any) error
}) (models.Zone, error) {
	var zone models.Zone
	if err := scanner.Scan(
		&zone.ID,
		&zone.Name,
		&zone.Type,
		&zone.Status,
		&zone.DefaultTTL,
		&zone.Serial,
		&zone.Owner,
		&sqlTime{target: &zone.LastChanged},
		&zone.Records,
	); err != nil {
		return models.Zone{}, err
	}
	return normalizeZoneForAPI(zone), nil
}

func scanRecord(scanner interface {
	Scan(dest ...any) error
}) (models.DNSRecord, error) {
	var record models.DNSRecord
	if err := scanner.Scan(
		&record.ID,
		&record.ZoneID,
		&record.Name,
		&record.Type,
		&record.TTL,
		&record.Value,
		&record.Status,
		&sqlTime{target: &record.LastChanged},
		&record.Owner,
	); err != nil {
		return models.DNSRecord{}, err
	}
	return record, nil
}

func normalizeZoneForAPI(zone models.Zone) models.Zone {
	zone.Name = strings.TrimSuffix(zone.Name, ".")
	zone.Status = apiZoneStatus(zone.Status)
	zone.Replication = "not-applied"
	zone.Site = "unassigned"
	return zone
}

func dbZoneStatus(status models.ZoneStatus) models.ZoneStatus {
	switch status {
	case "", models.ZoneStatusActive:
		return models.ZoneStatusActive
	case models.ZoneStatusPaused, models.ZoneStatusDisabled:
		return models.ZoneStatusDisabled
	case models.ZoneStatusLocked:
		return models.ZoneStatusLocked
	case models.ZoneStatusPendingDelete:
		return models.ZoneStatusPendingDelete
	default:
		return status
	}
}

func mapReadErr(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

func mapWriteErr(err error) error {
	if err == nil {
		return nil
	}
	message := err.Error()
	if strings.Contains(message, "duplicate key value") || strings.Contains(message, "unique constraint") {
		return ErrDuplicate
	}
	return err
}

func rollback(tx *sql.Tx) {
	_ = tx.Rollback()
}

func withDefault(value *string, fallback string) string {
	if value == nil {
		return fallback
	}
	return *value
}

func marshalNullableJSON(value any) (any, error) {
	if value == nil {
		return nil, nil
	}
	data, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	return string(data), nil
}

func unmarshalAuditValue(data []byte) any {
	if len(data) == 0 || string(data) == "null" {
		return nil
	}
	var value any
	if err := json.Unmarshal(data, &value); err != nil {
		return nil
	}
	return value
}

func nullableIP(value string) any {
	if value == "" {
		return nil
	}
	host, _, err := net.SplitHostPort(value)
	if err == nil {
		value = host
	}
	if net.ParseIP(value) == nil {
		return nil
	}
	return value
}

func nullableUUID(value string) string {
	value = strings.TrimSpace(value)
	if len(value) != 36 {
		return ""
	}
	for i, r := range value {
		switch i {
		case 8, 13, 18, 23:
			if r != '-' {
				return ""
			}
		default:
			if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')) {
				return ""
			}
		}
	}
	return value
}

type sqlTime struct {
	target *string
}

func (s *sqlTime) Scan(value any) error {
	switch v := value.(type) {
	case time.Time:
		*s.target = v.UTC().Format(time.RFC3339Nano)
		return nil
	case nil:
		*s.target = ""
		return nil
	default:
		return fmt.Errorf("cannot scan %T into sqlTime", value)
	}
}

type nullableTime struct {
	target **time.Time
}

func (n *nullableTime) Scan(value any) error {
	switch v := value.(type) {
	case time.Time:
		t := v.UTC()
		*n.target = &t
		return nil
	case nil:
		*n.target = nil
		return nil
	default:
		return fmt.Errorf("cannot scan %T into nullableTime", value)
	}
}

type stringSliceJSON struct {
	target *[]string
}

func (s *stringSliceJSON) Scan(value any) error {
	var raw []byte
	switch v := value.(type) {
	case string:
		raw = []byte(v)
	case []byte:
		raw = v
	case nil:
		*s.target = nil
		return nil
	default:
		return fmt.Errorf("cannot scan %T into stringSliceJSON", value)
	}
	var values []string
	if err := json.Unmarshal(raw, &values); err != nil {
		return err
	}
	*s.target = values
	return nil
}

func postgresTextArray(values []string) string {
	if len(values) == 0 {
		return "{}"
	}
	escaped := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.ReplaceAll(value, `\`, `\\`)
		value = strings.ReplaceAll(value, `"`, `\"`)
		escaped = append(escaped, `"`+value+`"`)
	}
	return "{" + strings.Join(escaped, ",") + "}"
}
