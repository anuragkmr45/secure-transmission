package store

import (
	"context"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/models"
)

func (s *SeedStore) CreateAcceptanceRun(ctx context.Context, input AcceptanceRunCreate, event audit.Event) (models.OpsAcceptanceRun, error) {
	if err := ctx.Err(); err != nil {
		return models.OpsAcceptanceRun{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	run := models.OpsAcceptanceRun{
		ID:           nextID("acc", len(s.acceptanceRuns)+1),
		RunNumber:    input.RunNumber,
		Status:       input.Status,
		StartedBy:    input.StartedBy,
		StartedAt:    input.StartedAt,
		CompletedAt:  input.CompletedAt,
		Summary:      cloneMap(input.Summary),
		Checks:       cloneAcceptanceChecks(input.Checks),
		ArtifactPath: input.ArtifactPath,
		CreatedAt:    nowString(),
		UpdatedAt:    nowString(),
	}
	s.acceptanceRuns = append(s.acceptanceRuns, run)
	event.ObjectID = run.ID
	event.AfterValue = run
	s.appendAuditLocked(event)
	return cloneAcceptanceRun(run), nil
}

func (s *SeedStore) ListAcceptanceRuns(ctx context.Context) ([]models.OpsAcceptanceRun, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]models.OpsAcceptanceRun, len(s.acceptanceRuns))
	for i, run := range s.acceptanceRuns {
		out[i] = cloneAcceptanceRun(run)
	}
	return out, nil
}

func (s *SeedStore) GetAcceptanceRun(ctx context.Context, id string) (models.OpsAcceptanceRun, error) {
	if err := ctx.Err(); err != nil {
		return models.OpsAcceptanceRun{}, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, run := range s.acceptanceRuns {
		if run.ID == id || run.RunNumber == id {
			return cloneAcceptanceRun(run), nil
		}
	}
	return models.OpsAcceptanceRun{}, ErrNotFound
}

func cloneAcceptanceRun(run models.OpsAcceptanceRun) models.OpsAcceptanceRun {
	run.Summary = cloneMap(run.Summary)
	run.Checks = cloneAcceptanceChecks(run.Checks)
	return run
}

func cloneAcceptanceChecks(checks []models.AcceptanceCheck) []models.AcceptanceCheck {
	out := make([]models.AcceptanceCheck, len(checks))
	for i, check := range checks {
		out[i] = check
		out[i].Metadata = cloneMap(check.Metadata)
	}
	return out
}

func cloneMap(in map[string]any) map[string]any {
	if in == nil {
		return nil
	}
	out := make(map[string]any, len(in))
	for key, value := range in {
		out[key] = value
	}
	return out
}
