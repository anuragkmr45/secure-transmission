package store

import (
	"context"
	"strings"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/models"
)

func (s *SeedStore) CreateDeploymentProfile(ctx context.Context, input DeploymentProfileCreate, event audit.Event) (models.DeploymentProfile, error) {
	if err := ctx.Err(); err != nil {
		return models.DeploymentProfile{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	profile := models.DeploymentProfile{
		ID:               nextID("deployprof", len(s.deploymentProfiles)+1),
		Name:             strings.TrimSpace(input.Name),
		Environment:      input.Environment,
		Inventory:        input.Inventory,
		ValidationResult: input.ValidationResult,
		CreatedBy:        input.CreatedBy,
		CreatedAt:        nowString(),
		UpdatedAt:        nowString(),
	}
	if profile.Environment == "" {
		profile.Environment = input.Inventory.Environment
	}
	s.deploymentProfiles = append(s.deploymentProfiles, profile)
	event.ObjectID = profile.ID
	event.AfterValue = profile
	s.appendAuditLocked(event)
	return cloneDeploymentProfile(profile), nil
}

func (s *SeedStore) ListDeploymentProfiles(ctx context.Context) ([]models.DeploymentProfile, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]models.DeploymentProfile, len(s.deploymentProfiles))
	for i, profile := range s.deploymentProfiles {
		out[i] = cloneDeploymentProfile(profile)
	}
	return out, nil
}

func (s *SeedStore) GetDeploymentProfile(ctx context.Context, id string) (models.DeploymentProfile, error) {
	if err := ctx.Err(); err != nil {
		return models.DeploymentProfile{}, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, profile := range s.deploymentProfiles {
		if profile.ID == id || profile.Name == id {
			return cloneDeploymentProfile(profile), nil
		}
	}
	return models.DeploymentProfile{}, ErrNotFound
}

func (s *SeedStore) CreateDeploymentPlan(ctx context.Context, input DeploymentPlanCreate, event audit.Event) (models.DeploymentPlan, error) {
	if err := ctx.Err(); err != nil {
		return models.DeploymentPlan{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	plan := input.Plan
	if plan.ID == "" {
		plan.ID = nextID("deployplan", len(s.deploymentPlans)+1)
	}
	if plan.PlanNumber == "" {
		plan.PlanNumber = "DEP-" + nowString()
	}
	if plan.CreatedAt == "" {
		plan.CreatedAt = nowString()
	}
	plan.UpdatedAt = nowString()
	s.deploymentPlans = append(s.deploymentPlans, plan)
	event.ObjectID = plan.ID
	event.AfterValue = plan
	s.appendAuditLocked(event)
	return cloneDeploymentPlan(plan), nil
}

func (s *SeedStore) ListDeploymentPlans(ctx context.Context) ([]models.DeploymentPlan, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]models.DeploymentPlan, len(s.deploymentPlans))
	for i, plan := range s.deploymentPlans {
		out[i] = cloneDeploymentPlan(plan)
	}
	return out, nil
}

func (s *SeedStore) GetDeploymentPlan(ctx context.Context, id string) (models.DeploymentPlan, error) {
	if err := ctx.Err(); err != nil {
		return models.DeploymentPlan{}, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, plan := range s.deploymentPlans {
		if plan.ID == id || plan.PlanNumber == id {
			return cloneDeploymentPlan(plan), nil
		}
	}
	return models.DeploymentPlan{}, ErrNotFound
}

func (s *SeedStore) UpdateDeploymentPlan(ctx context.Context, id string, input DeploymentPlanUpdate, event audit.Event) (models.DeploymentPlan, error) {
	if err := ctx.Err(); err != nil {
		return models.DeploymentPlan{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.deploymentPlans {
		if s.deploymentPlans[i].ID != id && s.deploymentPlans[i].PlanNumber != id {
			continue
		}
		before := cloneDeploymentPlan(s.deploymentPlans[i])
		if input.Status != nil {
			s.deploymentPlans[i].Status = *input.Status
		}
		if input.SimulationResult != nil {
			s.deploymentPlans[i].SimulationResult = input.SimulationResult
		}
		if input.AcceptanceGates != nil {
			s.deploymentPlans[i].AcceptanceGates = append([]models.DeploymentAcceptanceGate(nil), (*input.AcceptanceGates)...)
		}
		s.deploymentPlans[i].UpdatedAt = nowString()
		event.ObjectID = s.deploymentPlans[i].ID
		event.BeforeValue = before
		event.AfterValue = s.deploymentPlans[i]
		s.appendAuditLocked(event)
		return cloneDeploymentPlan(s.deploymentPlans[i]), nil
	}
	return models.DeploymentPlan{}, ErrNotFound
}

func cloneDeploymentProfile(in models.DeploymentProfile) models.DeploymentProfile {
	out := in
	out.Inventory.Sites = append([]models.DeploymentInventorySite(nil), in.Inventory.Sites...)
	out.Inventory.Nodes = append([]models.DeploymentInventoryNode(nil), in.Inventory.Nodes...)
	out.ValidationResult.Findings = append([]models.DeploymentValidationFinding(nil), in.ValidationResult.Findings...)
	return out
}

func cloneDeploymentPlan(in models.DeploymentPlan) models.DeploymentPlan {
	out := in
	out.Waves = append([]models.DeploymentWave(nil), in.Waves...)
	out.RollbackPlan.Steps = append([]models.DeploymentPlanStep(nil), in.RollbackPlan.Steps...)
	out.AcceptanceGates = append([]models.DeploymentAcceptanceGate(nil), in.AcceptanceGates...)
	if in.SimulationResult != nil {
		sim := *in.SimulationResult
		sim.StepResults = append([]models.AcceptanceCheck(nil), in.SimulationResult.StepResults...)
		out.SimulationResult = &sim
	}
	return out
}
