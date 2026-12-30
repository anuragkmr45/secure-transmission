package store

import (
	"context"
	"encoding/json"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/models"
)

func (s *PostgresStore) CreateDeploymentProfile(ctx context.Context, input DeploymentProfileCreate, event audit.Event) (models.DeploymentProfile, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return models.DeploymentProfile{}, err
	}
	defer rollback(tx)
	inventoryJSON, _ := json.Marshal(input.Inventory)
	validationJSON, _ := json.Marshal(input.ValidationResult)
	profile, err := scanDeploymentProfile(tx.QueryRowContext(ctx, `
		INSERT INTO deployment_profiles (name, environment, inventory, validation_result, created_by)
		VALUES ($1, $2, $3::jsonb, $4::jsonb, NULLIF($5, ''))
		RETURNING id::text, name, environment, inventory::text, validation_result::text, COALESCE(created_by, ''), created_at, updated_at`,
		input.Name, input.Environment, string(inventoryJSON), string(validationJSON), input.CreatedBy))
	if err != nil {
		return models.DeploymentProfile{}, mapWriteErr(err)
	}
	event.ObjectID = profile.ID
	event.AfterValue = profile
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return models.DeploymentProfile{}, err
	}
	if err := tx.Commit(); err != nil {
		return models.DeploymentProfile{}, err
	}
	return profile, nil
}

func (s *PostgresStore) ListDeploymentProfiles(ctx context.Context) ([]models.DeploymentProfile, error) {
	rows, err := s.db.QueryContext(ctx, deploymentProfileSelectSQL()+` ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.DeploymentProfile{}
	for rows.Next() {
		profile, err := scanDeploymentProfile(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, profile)
	}
	return out, rows.Err()
}

func (s *PostgresStore) GetDeploymentProfile(ctx context.Context, id string) (models.DeploymentProfile, error) {
	profile, err := scanDeploymentProfile(s.db.QueryRowContext(ctx, deploymentProfileSelectSQL()+` WHERE id::text = $1 OR name = $1`, id))
	if err != nil {
		return models.DeploymentProfile{}, mapReadErr(err)
	}
	return profile, nil
}

func (s *PostgresStore) CreateDeploymentPlan(ctx context.Context, input DeploymentPlanCreate, event audit.Event) (models.DeploymentPlan, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return models.DeploymentPlan{}, err
	}
	defer rollback(tx)
	validationJSON, _ := json.Marshal(input.Plan.ValidationResult)
	wavesJSON, _ := json.Marshal(input.Plan.Waves)
	rollbackJSON, _ := json.Marshal(input.Plan.RollbackPlan)
	gatesJSON, _ := json.Marshal(input.Plan.AcceptanceGates)
	simulationJSON, _ := json.Marshal(input.Plan.SimulationResult)
	plan, err := scanDeploymentPlan(tx.QueryRowContext(ctx, `
		INSERT INTO deployment_plans (
			plan_number, name, environment, topology_version_id, inventory_hash, bundle_version,
			status, risk, validation_result, waves, rollback_plan, acceptance_gates, simulation_result, created_by
		)
		VALUES ($1, $2, $3, NULLIF($4, ''), $5, NULLIF($6, ''), $7, $8, $9::jsonb, $10::jsonb,
		        $11::jsonb, $12::jsonb, CASE WHEN $13 = 'null' THEN NULL ELSE $13::jsonb END, NULLIF($14, ''))
		RETURNING `+deploymentPlanReturnSQL(),
		input.Plan.PlanNumber, input.Plan.Name, input.Plan.Environment, input.Plan.TopologyVersionID, input.Plan.InventoryHash,
		input.Plan.BundleVersion, input.Plan.Status, input.Plan.Risk, string(validationJSON), string(wavesJSON), string(rollbackJSON),
		string(gatesJSON), string(simulationJSON), input.Plan.CreatedBy))
	if err != nil {
		return models.DeploymentPlan{}, mapWriteErr(err)
	}
	event.ObjectID = plan.ID
	event.AfterValue = plan
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return models.DeploymentPlan{}, err
	}
	if err := tx.Commit(); err != nil {
		return models.DeploymentPlan{}, err
	}
	return plan, nil
}

func (s *PostgresStore) ListDeploymentPlans(ctx context.Context) ([]models.DeploymentPlan, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+deploymentPlanReturnSQL()+` FROM deployment_plans ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.DeploymentPlan{}
	for rows.Next() {
		plan, err := scanDeploymentPlan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, plan)
	}
	return out, rows.Err()
}

func (s *PostgresStore) GetDeploymentPlan(ctx context.Context, id string) (models.DeploymentPlan, error) {
	plan, err := scanDeploymentPlan(s.db.QueryRowContext(ctx, `SELECT `+deploymentPlanReturnSQL()+` FROM deployment_plans WHERE id::text = $1 OR plan_number = $1`, id))
	if err != nil {
		return models.DeploymentPlan{}, mapReadErr(err)
	}
	return plan, nil
}

func (s *PostgresStore) UpdateDeploymentPlan(ctx context.Context, id string, input DeploymentPlanUpdate, event audit.Event) (models.DeploymentPlan, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return models.DeploymentPlan{}, err
	}
	defer rollback(tx)
	before, err := scanDeploymentPlan(tx.QueryRowContext(ctx, `SELECT `+deploymentPlanReturnSQL()+` FROM deployment_plans WHERE id::text = $1 OR plan_number = $1`, id))
	if err != nil {
		return models.DeploymentPlan{}, mapReadErr(err)
	}
	status := string(before.Status)
	if input.Status != nil {
		status = string(*input.Status)
	}
	gates := before.AcceptanceGates
	if input.AcceptanceGates != nil {
		gates = *input.AcceptanceGates
	}
	simulation := before.SimulationResult
	if input.SimulationResult != nil {
		simulation = input.SimulationResult
	}
	gatesJSON, _ := json.Marshal(gates)
	simulationJSON, _ := json.Marshal(simulation)
	plan, err := scanDeploymentPlan(tx.QueryRowContext(ctx, `
		UPDATE deployment_plans
		SET status = $2,
		    acceptance_gates = $3::jsonb,
		    simulation_result = CASE WHEN $4 = 'null' THEN NULL ELSE $4::jsonb END
		WHERE id::text = $1 OR plan_number = $1
		RETURNING `+deploymentPlanReturnSQL(),
		before.ID, status, string(gatesJSON), string(simulationJSON)))
	if err != nil {
		return models.DeploymentPlan{}, mapWriteErr(err)
	}
	event.ObjectID = plan.ID
	event.BeforeValue = before
	event.AfterValue = plan
	if err := appendAuditTx(ctx, tx, event); err != nil {
		return models.DeploymentPlan{}, err
	}
	if err := tx.Commit(); err != nil {
		return models.DeploymentPlan{}, err
	}
	return plan, nil
}

func deploymentProfileSelectSQL() string {
	return `SELECT id::text, name, environment, inventory::text, validation_result::text, COALESCE(created_by, ''), created_at, updated_at FROM deployment_profiles`
}

func scanDeploymentProfile(scanner interface{ Scan(dest ...any) error }) (models.DeploymentProfile, error) {
	var profile models.DeploymentProfile
	err := scanner.Scan(
		&profile.ID,
		&profile.Name,
		&profile.Environment,
		&deploymentInventoryScanner{target: &profile.Inventory},
		&deploymentValidationScanner{target: &profile.ValidationResult},
		&profile.CreatedBy,
		&sqlTime{target: &profile.CreatedAt},
		&sqlTime{target: &profile.UpdatedAt},
	)
	return profile, err
}

func deploymentPlanReturnSQL() string {
	return `id::text, plan_number, name, environment, COALESCE(topology_version_id, ''), inventory_hash,
	        COALESCE(bundle_version, ''), status, risk, validation_result::text, waves::text, rollback_plan::text,
	        acceptance_gates::text, COALESCE(simulation_result::text, ''), COALESCE(created_by, ''), created_at, updated_at`
}

func scanDeploymentPlan(scanner interface{ Scan(dest ...any) error }) (models.DeploymentPlan, error) {
	var plan models.DeploymentPlan
	err := scanner.Scan(
		&plan.ID,
		&plan.PlanNumber,
		&plan.Name,
		&plan.Environment,
		&plan.TopologyVersionID,
		&plan.InventoryHash,
		&plan.BundleVersion,
		&plan.Status,
		&plan.Risk,
		&deploymentValidationScanner{target: &plan.ValidationResult},
		&deploymentWavesScanner{target: &plan.Waves},
		&deploymentRollbackScanner{target: &plan.RollbackPlan},
		&deploymentGatesScanner{target: &plan.AcceptanceGates},
		&deploymentSimulationScanner{target: &plan.SimulationResult},
		&plan.CreatedBy,
		&sqlTime{target: &plan.CreatedAt},
		&sqlTime{target: &plan.UpdatedAt},
	)
	return plan, err
}

type deploymentInventoryScanner struct{ target *models.DeploymentInventory }
type deploymentValidationScanner struct {
	target *models.DeploymentValidationResult
}
type deploymentWavesScanner struct{ target *[]models.DeploymentWave }
type deploymentRollbackScanner struct {
	target *models.DeploymentRollbackPlan
}
type deploymentGatesScanner struct {
	target *[]models.DeploymentAcceptanceGate
}
type deploymentSimulationScanner struct {
	target **models.DeploymentSimulationResult
}

func (s *deploymentInventoryScanner) Scan(value any) error {
	return scanJSON(value, s.target)
}
func (s *deploymentValidationScanner) Scan(value any) error {
	return scanJSON(value, s.target)
}
func (s *deploymentWavesScanner) Scan(value any) error {
	return scanJSON(value, s.target)
}
func (s *deploymentRollbackScanner) Scan(value any) error {
	return scanJSON(value, s.target)
}
func (s *deploymentGatesScanner) Scan(value any) error {
	return scanJSON(value, s.target)
}
func (s *deploymentSimulationScanner) Scan(value any) error {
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
	var out models.DeploymentSimulationResult
	if err := json.Unmarshal(raw, &out); err != nil {
		return err
	}
	*s.target = &out
	return nil
}
