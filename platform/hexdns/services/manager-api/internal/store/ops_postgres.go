package store

import (
	"context"
	"encoding/json"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/models"
)

func (s *PostgresStore) CreateAcceptanceRun(ctx context.Context, input AcceptanceRunCreate, event audit.Event) (models.OpsAcceptanceRun, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return models.OpsAcceptanceRun{}, err
	}
	defer rollback(tx)
	summaryJSON, _ := json.Marshal(input.Summary)
	checksJSON, _ := json.Marshal(input.Checks)
	run, err := scanAcceptanceRun(tx.QueryRowContext(ctx, `
		INSERT INTO ops_acceptance_runs (
			run_number, status, started_by, started_at, completed_at, summary, checks, artifact_path
		)
		VALUES ($1, $2, NULLIF($3, ''), NULLIF($4, '')::timestamptz, NULLIF($5, '')::timestamptz,
		        $6::jsonb, $7::jsonb, NULLIF($8, ''))
		RETURNING id::text, run_number, status, COALESCE(started_by, ''),
		          started_at, completed_at, summary::text, checks::text, COALESCE(artifact_path, ''),
		          created_at, updated_at`,
		input.RunNumber, input.Status, input.StartedBy, input.StartedAt, input.CompletedAt,
		string(summaryJSON), string(checksJSON), input.ArtifactPath))
	if err != nil {
		return models.OpsAcceptanceRun{}, mapWriteErr(err)
	}
	for _, check := range input.Checks {
		metadataJSON, _ := json.Marshal(check.Metadata)
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO ops_acceptance_checks (run_id, name, status, message, metadata, started_at, ended_at)
			VALUES ($1, $2, $3, NULLIF($4, ''), $5::jsonb, NULLIF($6, '')::timestamptz, NULLIF($7, '')::timestamptz)`,
			run.ID, check.Name, check.Status, check.Message, string(metadataJSON), check.StartedAt, check.EndedAt); err != nil {
			return models.OpsAcceptanceRun{}, mapWriteErr(err)
		}
	}
	event.ObjectID = run.ID
	event.AfterValue = run
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return models.OpsAcceptanceRun{}, err
	}
	if err := tx.Commit(); err != nil {
		return models.OpsAcceptanceRun{}, err
	}
	return run, nil
}

func (s *PostgresStore) ListAcceptanceRuns(ctx context.Context) ([]models.OpsAcceptanceRun, error) {
	rows, err := s.db.QueryContext(ctx, acceptanceRunSelectSQL()+` ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.OpsAcceptanceRun{}
	for rows.Next() {
		run, err := scanAcceptanceRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, run)
	}
	return out, rows.Err()
}

func (s *PostgresStore) GetAcceptanceRun(ctx context.Context, id string) (models.OpsAcceptanceRun, error) {
	run, err := scanAcceptanceRun(s.db.QueryRowContext(ctx, acceptanceRunSelectSQL()+` WHERE id::text = $1 OR run_number = $1`, id))
	if err != nil {
		return models.OpsAcceptanceRun{}, mapReadErr(err)
	}
	return run, nil
}

func acceptanceRunSelectSQL() string {
	return `SELECT id::text, run_number, status, COALESCE(started_by, ''),
	          started_at, completed_at, summary::text, checks::text, COALESCE(artifact_path, ''),
	          created_at, updated_at
	        FROM ops_acceptance_runs`
}

func scanAcceptanceRun(scanner interface{ Scan(dest ...any) error }) (models.OpsAcceptanceRun, error) {
	var run models.OpsAcceptanceRun
	err := scanner.Scan(
		&run.ID,
		&run.RunNumber,
		&run.Status,
		&run.StartedBy,
		&nullableStringTime{target: &run.StartedAt},
		&nullableStringTime{target: &run.CompletedAt},
		&jsonMapScanner{target: &run.Summary},
		&acceptanceChecksScanner{target: &run.Checks},
		&run.ArtifactPath,
		&sqlTime{target: &run.CreatedAt},
		&sqlTime{target: &run.UpdatedAt},
	)
	return run, err
}

type jsonMapScanner struct{ target *map[string]any }

func (s *jsonMapScanner) Scan(value any) error {
	if value == nil {
		*s.target = nil
		return nil
	}
	var raw []byte
	switch v := value.(type) {
	case []byte:
		raw = v
	case string:
		raw = []byte(v)
	default:
		raw, _ = json.Marshal(v)
	}
	if len(raw) == 0 || string(raw) == "null" {
		*s.target = nil
		return nil
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return err
	}
	*s.target = out
	return nil
}

type acceptanceChecksScanner struct{ target *[]models.AcceptanceCheck }

func (s *acceptanceChecksScanner) Scan(value any) error {
	if value == nil {
		*s.target = nil
		return nil
	}
	var raw []byte
	switch v := value.(type) {
	case []byte:
		raw = v
	case string:
		raw = []byte(v)
	default:
		raw, _ = json.Marshal(v)
	}
	if len(raw) == 0 || string(raw) == "null" {
		*s.target = nil
		return nil
	}
	var out []models.AcceptanceCheck
	if err := json.Unmarshal(raw, &out); err != nil {
		return err
	}
	*s.target = out
	return nil
}
