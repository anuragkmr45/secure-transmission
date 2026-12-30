package models

type DeploymentEnvironment string

const (
	DeploymentEnvironmentLab        DeploymentEnvironment = "lab"
	DeploymentEnvironmentStaging    DeploymentEnvironment = "staging"
	DeploymentEnvironmentProduction DeploymentEnvironment = "production"
)

type DeploymentStatus string

const (
	DeploymentStatusDraft     DeploymentStatus = "draft"
	DeploymentStatusValidated DeploymentStatus = "validated"
	DeploymentStatusPlanned   DeploymentStatus = "planned"
	DeploymentStatusBlocked   DeploymentStatus = "blocked"
	DeploymentStatusReady     DeploymentStatus = "ready"
	DeploymentStatusSimulated DeploymentStatus = "simulated"
	DeploymentStatusAccepted  DeploymentStatus = "accepted"
	DeploymentStatusFailed    DeploymentStatus = "failed"
	DeploymentStatusCancelled DeploymentStatus = "cancelled"
)

type DeploymentInventory struct {
	Name                         string                    `json:"name"`
	Environment                  DeploymentEnvironment     `json:"environment"`
	Sites                        []DeploymentInventorySite `json:"sites"`
	Nodes                        []DeploymentInventoryNode `json:"nodes"`
	TrustedCIDRs                 []string                  `json:"trustedCidrs,omitempty"`
	StrictAirgap                 bool                      `json:"strictAirgap"`
	TSIGPolicy                   DeploymentTSIGPolicy      `json:"tsigPolicy"`
	SecretCustodyMode            string                    `json:"secretCustodyMode,omitempty"`
	BundleVersion                string                    `json:"bundleVersion,omitempty"`
	InstallMode                  string                    `json:"installMode,omitempty"`
	ServiceControllerMode        string                    `json:"serviceControllerMode,omitempty"`
	ServiceReloadEnabled         bool                      `json:"serviceReloadEnabled"`
	ServiceControllerCommands    map[string]string         `json:"serviceControllerCommands,omitempty"`
	RollbackPolicy               DeploymentRollbackPolicy  `json:"rollbackPolicy"`
	AcceptanceRequirements       DeploymentRequirementSet  `json:"acceptanceRequirements"`
	BackupRequirement            DeploymentRequirement     `json:"backupRequirement"`
	SupportBundleRequirement     DeploymentRequirement     `json:"supportBundleRequirement"`
	ReplicationSLO               DeploymentReplicationSLO  `json:"replicationSlo"`
	MaintenanceWindow            string                    `json:"maintenanceWindow,omitempty"`
	AllowHostPort53              bool                      `json:"allowHostPort53"`
	Ports                        map[string]int            `json:"ports,omitempty"`
	DirectDNSApplyEnabled        bool                      `json:"directDnsApplyEnabled"`
	RestoreExecutionEnabled      bool                      `json:"restoreExecutionEnabled"`
	WorkflowExecutionEnabled     bool                      `json:"workflowExecutionEnabled"`
	WorkflowRollbackEnabled      bool                      `json:"workflowRollbackEnabled"`
	TopologyApplyEnabled         bool                      `json:"topologyApplyEnabled"`
	DesiredStateSigningEnabled   bool                      `json:"desiredStateSigningEnabled"`
	AgentPKIMode                 string                    `json:"agentPkiMode,omitempty"`
	ImageMirrorRequired          bool                      `json:"imageMirrorRequired"`
	PackageMirrorRequired        bool                      `json:"packageMirrorRequired"`
	ObservabilityAssetsAvailable bool                      `json:"observabilityAssetsAvailable"`
}

type DeploymentInventorySite struct {
	Code       string `json:"code"`
	Name       string `json:"name,omitempty"`
	Production bool   `json:"production"`
}

type DeploymentInventoryNode struct {
	ID             string     `json:"id,omitempty"`
	Hostname       string     `json:"hostname"`
	Site           string     `json:"site"`
	Roles          []NodeRole `json:"roles"`
	ManagementIP   string     `json:"managementIp,omitempty"`
	DNSServiceIP   string     `json:"dnsServiceIp,omitempty"`
	ClientFacing   bool       `json:"clientFacing"`
	HiddenPrimary  bool       `json:"hiddenPrimary"`
	ControllerMode string     `json:"controllerMode,omitempty"`
}

type DeploymentTSIGPolicy struct {
	Required          bool   `json:"required"`
	Algorithm         string `json:"algorithm,omitempty"`
	CustodyMode       string `json:"custodyMode,omitempty"`
	EncryptionEnabled bool   `json:"encryptionEnabled"`
	RotationDays      int    `json:"rotationDays,omitempty"`
}

type DeploymentRequirement struct {
	Required bool   `json:"required"`
	Mode     string `json:"mode,omitempty"`
}

type DeploymentRequirementSet struct {
	Required bool     `json:"required"`
	Checks   []string `json:"checks,omitempty"`
}

type DeploymentRollbackPolicy struct {
	Required         bool   `json:"required"`
	Mode             string `json:"mode,omitempty"`
	LastKnownGood    bool   `json:"lastKnownGood"`
	OperatorApproval bool   `json:"operatorApproval"`
}

type DeploymentReplicationSLO struct {
	Enabled         bool `json:"enabled"`
	WarningSeconds  int  `json:"warningSeconds,omitempty"`
	CriticalSeconds int  `json:"criticalSeconds,omitempty"`
}

type DeploymentValidationFinding struct {
	RuleID           string `json:"ruleId"`
	Severity         string `json:"severity"`
	Message          string `json:"message"`
	Remediation      string `json:"remediation,omitempty"`
	AffectedResource string `json:"affectedResource,omitempty"`
	RiskImpact       Risk   `json:"riskImpact,omitempty"`
}

type DeploymentValidationResult struct {
	Status        TopologyValidationStatus      `json:"status"`
	Environment   DeploymentEnvironment         `json:"environment"`
	Risk          Risk                          `json:"risk"`
	Findings      []DeploymentValidationFinding `json:"findings"`
	InventoryHash string                        `json:"inventoryHash,omitempty"`
}

type DeploymentProfile struct {
	ID               string                     `json:"id"`
	Name             string                     `json:"name"`
	Environment      DeploymentEnvironment      `json:"environment"`
	Inventory        DeploymentInventory        `json:"inventory"`
	ValidationResult DeploymentValidationResult `json:"validationResult"`
	CreatedBy        string                     `json:"createdBy,omitempty"`
	CreatedAt        string                     `json:"createdAt"`
	UpdatedAt        string                     `json:"updatedAt"`
}

type DeploymentPlan struct {
	ID                string                      `json:"id"`
	PlanNumber        string                      `json:"planNumber"`
	Name              string                      `json:"name"`
	Environment       DeploymentEnvironment       `json:"environment"`
	TopologyVersionID string                      `json:"topologyVersionId,omitempty"`
	InventoryHash     string                      `json:"inventoryHash"`
	BundleVersion     string                      `json:"bundleVersion,omitempty"`
	Status            DeploymentStatus            `json:"status"`
	Risk              Risk                        `json:"risk"`
	ValidationResult  DeploymentValidationResult  `json:"validationResult"`
	Waves             []DeploymentWave            `json:"waves"`
	RollbackPlan      DeploymentRollbackPlan      `json:"rollbackPlan"`
	AcceptanceGates   []DeploymentAcceptanceGate  `json:"acceptanceGates"`
	SimulationResult  *DeploymentSimulationResult `json:"simulationResult,omitempty"`
	CreatedBy         string                      `json:"createdBy,omitempty"`
	CreatedAt         string                      `json:"createdAt"`
	UpdatedAt         string                      `json:"updatedAt"`
}

type DeploymentWave struct {
	ID          string               `json:"id"`
	Order       int                  `json:"order"`
	Name        string               `json:"name"`
	Description string               `json:"description,omitempty"`
	Steps       []DeploymentPlanStep `json:"steps"`
}

type DeploymentPlanStep struct {
	ID               string   `json:"id"`
	Name             string   `json:"name"`
	TargetNodes      []string `json:"targetNodes,omitempty"`
	TargetRoles      []string `json:"targetRoles,omitempty"`
	Preconditions    []string `json:"preconditions,omitempty"`
	ActionType       string   `json:"actionType"`
	Destructive      bool     `json:"destructive"`
	RequiresApproval bool     `json:"requiresApproval"`
	RollbackStep     string   `json:"rollbackStep,omitempty"`
	ExpectedResult   string   `json:"expectedResult"`
	TimeoutSeconds   int      `json:"timeoutSeconds"`
	Status           string   `json:"status"`
}

type DeploymentAcceptanceGate struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Required bool     `json:"required"`
	Checks   []string `json:"checks"`
	Status   string   `json:"status"`
}

type DeploymentRollbackPlan struct {
	ID        string               `json:"id"`
	Strategy  string               `json:"strategy"`
	Steps     []DeploymentPlanStep `json:"steps"`
	Warnings  []string             `json:"warnings,omitempty"`
	CreatedAt string               `json:"createdAt"`
}

type DeploymentSimulationResult struct {
	ID          string            `json:"id"`
	Status      DeploymentStatus  `json:"status"`
	StepResults []AcceptanceCheck `json:"stepResults"`
	Summary     map[string]any    `json:"summary,omitempty"`
	SimulatedAt string            `json:"simulatedAt"`
}
