package deployment

import (
	"encoding/json"
	"strings"
	"testing"

	"hexdns.local/manager-api/internal/models"
)

func TestValidateInventoryTwoSiteProductionPasses(t *testing.T) {
	result := ValidateInventory(validInventory())
	if result.Status != models.TopologyValidationPass {
		t.Fatalf("expected pass, got %s: %+v", result.Status, result.Findings)
	}
	if result.Risk != models.RiskMedium {
		t.Fatalf("expected medium risk, got %s", result.Risk)
	}
}

func TestValidateInventoryMissingHiddenPrimaryFails(t *testing.T) {
	inv := validInventory()
	for i := range inv.Nodes {
		inv.Nodes[i].HiddenPrimary = false
	}
	result := ValidateInventory(inv)
	assertFinding(t, result, "deployment.hidden_primary.required")
}

func TestValidateInventoryOpenResolverFails(t *testing.T) {
	inv := validInventory()
	inv.TrustedCIDRs = append(inv.TrustedCIDRs, "0.0.0.0/0")
	result := ValidateInventory(inv)
	assertFinding(t, result, "deployment.open_resolver.blocked")
}

func TestValidateInventoryPort53RequiresExplicitAllow(t *testing.T) {
	inv := validInventory()
	inv.Ports["siteAEdge"] = 53
	result := ValidateInventory(inv)
	assertFinding(t, result, "deployment.host_port_53.blocked")
	inv.AllowHostPort53 = true
	result = ValidateInventory(inv)
	for _, finding := range result.Findings {
		if finding.RuleID == "deployment.host_port_53.blocked" {
			t.Fatalf("did not expect port 53 finding with allow flag")
		}
	}
}

func TestValidateInventoryUnencryptedTSIGFailsProduction(t *testing.T) {
	inv := validInventory()
	inv.TSIGPolicy.EncryptionEnabled = false
	result := ValidateInventory(inv)
	assertFinding(t, result, "deployment.tsig.encryption.required")
}

func TestPlanDeploymentWaveOrderAndRedaction(t *testing.T) {
	inv := validInventory()
	plan := PlanDeployment(inv, "actor-1")
	if len(plan.Waves) < 8 {
		t.Fatalf("expected rollout waves, got %d", len(plan.Waves))
	}
	if plan.Waves[3].Name != "authoritative-secondaries" {
		t.Fatalf("secondary wave should precede resolver/edge/primary waves, got %s", plan.Waves[3].Name)
	}
	raw := strings.ToLower(mustJSON(plan))
	forbidden := []string{"tsig-secret", "private_key", "authorization"}
	for _, marker := range forbidden {
		if strings.Contains(raw, marker) {
			t.Fatalf("plan leaked forbidden marker %q: %s", marker, raw)
		}
	}
	if len(plan.RollbackPlan.Steps) == 0 {
		t.Fatalf("rollback steps were not generated")
	}
}

func TestSimulateDoesNotExecute(t *testing.T) {
	plan := PlanDeployment(validInventory(), "actor-1")
	result := Simulate(plan)
	if result.Status != models.DeploymentStatusSimulated {
		t.Fatalf("expected simulated, got %s", result.Status)
	}
	if len(result.StepResults) == 0 {
		t.Fatalf("expected step results")
	}
	for _, check := range result.StepResults {
		if !strings.Contains(check.Message, "simulated only") {
			t.Fatalf("simulation message must be explicit, got %q", check.Message)
		}
	}
}

func validInventory() models.DeploymentInventory {
	return models.DeploymentInventory{
		Name:          "prod-two-site",
		Environment:   models.DeploymentEnvironmentProduction,
		TrustedCIDRs:  []string{"10.20.0.0/16", "10.30.0.0/16"},
		StrictAirgap:  true,
		BundleVersion: "dev",
		InstallMode:   "compose",
		Sites: []models.DeploymentInventorySite{
			{Code: "DC1", Production: true},
			{Code: "DC2", Production: true},
		},
		Nodes: []models.DeploymentInventoryNode{
			{Hostname: "manager-dc1", Site: "DC1", Roles: []models.NodeRole{models.NodeRoleManager}},
			{Hostname: "pdns-primary-dc1", Site: "DC1", Roles: []models.NodeRole{models.NodeRoleAuthPrimary}, HiddenPrimary: true},
			{Hostname: "pdns-secondary-dc1", Site: "DC1", Roles: []models.NodeRole{models.NodeRoleAuthSecondary}, ClientFacing: true},
			{Hostname: "pdns-secondary-dc2", Site: "DC2", Roles: []models.NodeRole{models.NodeRoleAuthSecondary}, ClientFacing: true},
			{Hostname: "resolver-dc1-a", Site: "DC1", Roles: []models.NodeRole{models.NodeRoleResolver}},
			{Hostname: "resolver-dc1-b", Site: "DC1", Roles: []models.NodeRole{models.NodeRoleResolver}},
			{Hostname: "resolver-dc2-a", Site: "DC2", Roles: []models.NodeRole{models.NodeRoleResolver}},
			{Hostname: "resolver-dc2-b", Site: "DC2", Roles: []models.NodeRole{models.NodeRoleResolver}},
			{Hostname: "edge-dc1-a", Site: "DC1", Roles: []models.NodeRole{models.NodeRoleEdge}},
			{Hostname: "edge-dc2-a", Site: "DC2", Roles: []models.NodeRole{models.NodeRoleEdge}},
		},
		TSIGPolicy: models.DeploymentTSIGPolicy{
			Required:          true,
			Algorithm:         "hmac-sha256",
			CustodyMode:       "file-key",
			EncryptionEnabled: true,
			RotationDays:      90,
		},
		BackupRequirement:        models.DeploymentRequirement{Required: true, Mode: "pre-deployment"},
		SupportBundleRequirement: models.DeploymentRequirement{Required: true, Mode: "pre-and-post"},
		AcceptanceRequirements: models.DeploymentRequirementSet{
			Required: true,
			Checks:   []string{"manager-ready", "dns-probes", "replication-slo", "external-recursion-blocked"},
		},
		RollbackPolicy: models.DeploymentRollbackPolicy{Required: true, Mode: "last-known-good", LastKnownGood: true, OperatorApproval: true},
		ReplicationSLO: models.DeploymentReplicationSLO{
			Enabled:         true,
			WarningSeconds:  300,
			CriticalSeconds: 900,
		},
		MaintenanceWindow:            "2026-06-10T22:00:00Z/PT2H",
		DesiredStateSigningEnabled:   true,
		AgentPKIMode:                 "external-ca",
		ImageMirrorRequired:          true,
		PackageMirrorRequired:        true,
		ObservabilityAssetsAvailable: true,
		Ports:                        map[string]int{"siteAEdge": 1153, "siteBEdge": 1253},
	}
}

func assertFinding(t *testing.T, result models.DeploymentValidationResult, ruleID string) {
	t.Helper()
	for _, finding := range result.Findings {
		if finding.RuleID == ruleID {
			return
		}
	}
	t.Fatalf("expected finding %s in %+v", ruleID, result.Findings)
}

func mustJSON(value any) string {
	raw, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}
	return string(raw)
}
