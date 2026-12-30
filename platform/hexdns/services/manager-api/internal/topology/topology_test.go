package topology

import (
	"testing"

	"hexdns.local/manager-api/internal/models"
)

func TestValidateMissingPrimaryFails(t *testing.T) {
	result := Validate(models.TopologySnapshot{
		Nodes: []models.TopologyNode{{NodeID: "manager-1", Hostname: "manager", Roles: []models.NodeRole{models.NodeRoleManager}}},
	}, ModeProduction)
	if result.Status != models.TopologyValidationFail {
		t.Fatalf("expected fail, got %s", result.Status)
	}
}

func TestValidateOpenResolverFails(t *testing.T) {
	result := Validate(models.TopologySnapshot{
		Nodes: []models.TopologyNode{
			{NodeID: "manager-1", Hostname: "manager", Roles: []models.NodeRole{models.NodeRoleManager}},
			{NodeID: "auth-1", Hostname: "auth", Roles: []models.NodeRole{models.NodeRoleAuthPrimary}},
			{NodeID: "resolver-1", Hostname: "resolver", Roles: []models.NodeRole{models.NodeRoleResolver}},
		},
		ResolverPools: []models.ResolverPool{{
			ID:           "pool-1",
			Members:      []models.ResolverPoolMember{{NodeID: "resolver-1"}},
			AuthServers:  []string{"10.20.0.11:53"},
			TrustedCIDRs: []string{"0.0.0.0/0"},
			StrictAirgap: true,
		}},
	}, ModeLab)
	if result.Status != models.TopologyValidationFail {
		t.Fatalf("expected fail, got %s", result.Status)
	}
}

func TestValidateProductionMissingTSIGFails(t *testing.T) {
	result := Validate(models.TopologySnapshot{
		Nodes: []models.TopologyNode{
			{NodeID: "manager-1", Hostname: "manager", Roles: []models.NodeRole{models.NodeRoleManager}},
			{NodeID: "auth-1", Hostname: "auth1", Roles: []models.NodeRole{models.NodeRoleAuthPrimary}},
			{NodeID: "auth-2", Hostname: "auth2", Roles: []models.NodeRole{models.NodeRoleAuthSecondary}},
		},
		AuthoritativeClusters: []models.AuthoritativeCluster{{
			ID:            "cluster-1",
			PrimaryNodeID: "auth-1",
			HiddenPrimary: true,
			Members: []models.AuthoritativeClusterMember{
				{NodeID: "auth-1", Role: "primary"},
				{NodeID: "auth-2", Role: "secondary"},
			},
		}},
	}, ModeProduction)
	if result.Status != models.TopologyValidationFail {
		t.Fatalf("expected fail, got %s findings=%#v", result.Status, result.Findings)
	}
}

func TestGenerateTSIGSecretIsRandomAndRedacted(t *testing.T) {
	first, err := GenerateTSIGSecret()
	if err != nil {
		t.Fatalf("GenerateTSIGSecret returned error: %v", err)
	}
	second, err := GenerateTSIGSecret()
	if err != nil {
		t.Fatalf("GenerateTSIGSecret returned error: %v", err)
	}
	if first == second {
		t.Fatalf("expected distinct TSIG secrets")
	}
	key := RedactTSIGKey(models.TSIGKey{Secret: first})
	if key.Secret != "" || !key.SecretRedacted || key.SecretPreview == "" {
		t.Fatalf("expected redacted key, got %#v", key)
	}
}
