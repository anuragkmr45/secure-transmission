package deployment

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"hexdns.local/manager-api/internal/models"
)

func ValidateInventory(inv models.DeploymentInventory) models.DeploymentValidationResult {
	normalizeInventory(&inv)
	hash := InventoryHash(inv)
	result := models.DeploymentValidationResult{
		Status:        models.TopologyValidationPass,
		Environment:   inv.Environment,
		Risk:          deploymentRisk(inv),
		Findings:      []models.DeploymentValidationFinding{},
		InventoryHash: hash,
	}
	add := func(ruleID, severity, message, remediation, resource string, risk models.Risk) {
		result.Findings = append(result.Findings, models.DeploymentValidationFinding{
			RuleID:           ruleID,
			Severity:         severity,
			Message:          message,
			Remediation:      remediation,
			AffectedResource: resource,
			RiskImpact:       risk,
		})
		if severity == "fail" {
			result.Status = models.TopologyValidationFail
			result.Risk = maxRisk(result.Risk, models.RiskCritical)
		} else if severity == "warning" && result.Status != models.TopologyValidationFail {
			result.Status = models.TopologyValidationWarning
			result.Risk = maxRisk(result.Risk, risk)
		}
	}

	production := inv.Environment == models.DeploymentEnvironmentProduction || hasProductionSite(inv)
	if strings.TrimSpace(inv.Name) == "" {
		add("deployment.name.required", "fail", "deployment name is required", "set a deployment name", "inventory", models.RiskHigh)
	}
	if inv.Environment == "" {
		add("deployment.environment.required", "fail", "deployment environment is required", "set environment to lab, staging, or production", "inventory", models.RiskHigh)
	}
	if len(inv.Sites) == 0 {
		add("deployment.sites.required", "fail", "at least one site is required", "add one or more sites", "sites", models.RiskHigh)
	}
	if len(inv.Nodes) == 0 {
		add("deployment.nodes.required", "fail", "at least one node is required", "add node inventory", "nodes", models.RiskHigh)
	}

	hiddenPrimary := []models.DeploymentInventoryNode{}
	authCount := 0
	authSecondaryCount := 0
	resolversBySite := map[string]int{}
	edgesBySite := map[string]int{}
	for _, node := range inv.Nodes {
		if hasRole(node.Roles, models.NodeRoleAuthPrimary) || node.HiddenPrimary || hasStringRole(node.Roles, "hidden-primary") {
			if node.HiddenPrimary || hasStringRole(node.Roles, "hidden-primary") {
				hiddenPrimary = append(hiddenPrimary, node)
				if node.ClientFacing {
					add("deployment.hidden_primary.not_client_facing", "fail", "hidden primary must not be client-facing", "set clientFacing=false for hidden primary nodes", node.Hostname, models.RiskCritical)
				}
			}
			authCount++
		}
		if hasRole(node.Roles, models.NodeRoleAuthSecondary) {
			authCount++
			authSecondaryCount++
		}
		if hasRole(node.Roles, models.NodeRoleResolver) {
			resolversBySite[strings.ToUpper(node.Site)]++
		}
		if hasRole(node.Roles, models.NodeRoleEdge) || hasStringRole(node.Roles, "dnsdist") {
			edgesBySite[strings.ToUpper(node.Site)]++
		}
	}
	if len(hiddenPrimary) == 0 {
		add("deployment.hidden_primary.required", "fail", "production-style HA inventory requires a hidden primary authoritative node", "add an auth-primary node with hiddenPrimary=true", "nodes", models.RiskCritical)
	}
	if production && authCount < 2 {
		add("deployment.auth.redundancy.required", "fail", "production HA requires at least two authoritative servers", "add one or more auth-secondary nodes", "nodes", models.RiskCritical)
	}
	if production && authSecondaryCount == 0 {
		add("deployment.auth.secondary.required", "fail", "production HA requires an authoritative secondary", "add an auth-secondary node", "nodes", models.RiskCritical)
	}
	for _, site := range inv.Sites {
		if !site.Production && production {
			continue
		}
		code := strings.ToUpper(site.Code)
		if production && resolversBySite[code] < 2 {
			add("deployment.site.resolver.redundancy.required", "fail", "production site requires at least two resolvers", "add a second resolver node to the site", code, models.RiskCritical)
		}
		if production && edgesBySite[code] == 0 {
			add("deployment.site.edge.required", "fail", "production site requires a dnsdist edge pool member", "add an edge node to the site", code, models.RiskHigh)
		}
	}
	if !inv.StrictAirgap {
		add("deployment.strict_airgap.required", "fail", "strict air-gap resolver behavior must be explicit", "set strictAirgap=true", "inventory", models.RiskCritical)
	}
	for _, cidr := range inv.TrustedCIDRs {
		if cidr == "0.0.0.0/0" || cidr == "::/0" {
			add("deployment.open_resolver.blocked", "fail", "trusted CIDR would create an open resolver", "restrict trustedCidrs to internal networks", cidr, models.RiskCritical)
		}
	}
	if production {
		if !inv.TSIGPolicy.Required {
			add("deployment.tsig.required", "fail", "TSIG is required for production zone transfer", "enable tsigPolicy.required", "tsigPolicy", models.RiskCritical)
		}
		if !inv.TSIGPolicy.EncryptionEnabled || !strings.EqualFold(firstNonEmpty(inv.TSIGPolicy.CustodyMode, inv.SecretCustodyMode), "file-key") {
			add("deployment.tsig.encryption.required", "fail", "TSIG encryption-at-rest or approved custody is required for production", "use file-key custody or an approved external custody mode", "tsigPolicy", models.RiskCritical)
		}
		if !inv.BackupRequirement.Required {
			add("deployment.backup.required", "fail", "production deployment requires a backup gate", "set backupRequirement.required=true", "backupRequirement", models.RiskHigh)
		}
		if !inv.SupportBundleRequirement.Required {
			add("deployment.support_bundle.required", "fail", "production deployment requires a support bundle gate", "set supportBundleRequirement.required=true", "supportBundleRequirement", models.RiskHigh)
		}
		if !inv.AcceptanceRequirements.Required || len(inv.AcceptanceRequirements.Checks) == 0 {
			add("deployment.acceptance.required", "fail", "production deployment requires explicit acceptance checks", "define acceptanceRequirements checks", "acceptanceRequirements", models.RiskHigh)
		}
		if !inv.ReplicationSLO.Enabled || inv.ReplicationSLO.WarningSeconds <= 0 || inv.ReplicationSLO.CriticalSeconds <= 0 {
			add("deployment.replication_slo.required", "fail", "production deployment requires replication SLO thresholds", "define replicationSlo warning and critical thresholds", "replicationSlo", models.RiskHigh)
		}
		if !inv.RollbackPolicy.Required || !inv.RollbackPolicy.LastKnownGood {
			add("deployment.rollback.required", "fail", "production deployment requires a rollback policy based on last-known-good config", "set rollbackPolicy.required=true and lastKnownGood=true", "rollbackPolicy", models.RiskCritical)
		}
		if strings.TrimSpace(inv.MaintenanceWindow) == "" {
			add("deployment.maintenance_window.required", "fail", "production deployment requires a maintenance window", "set maintenanceWindow", "maintenanceWindow", models.RiskMedium)
		}
	}
	if inv.ServiceReloadEnabled && inv.ServiceControllerMode != "noop" && len(inv.ServiceControllerCommands) == 0 {
		add("deployment.reload.commands.required", "fail", "service reload is enabled but no controller commands are configured", "define serviceControllerCommands or disable reload", "serviceController", models.RiskCritical)
	}
	if inv.DirectDNSApplyEnabled {
		add("deployment.direct_dns_apply.disabled", "fail", "direct DNS apply must not be enabled in production deployment inventory", "disable directDnsApplyEnabled", "features", models.RiskCritical)
	}
	if inv.RestoreExecutionEnabled {
		add("deployment.restore.execution.disabled", "fail", "restore execution must not be enabled in production inventory without a dedicated restore runbook", "disable restoreExecutionEnabled", "features", models.RiskCritical)
	}
	for name, port := range inv.Ports {
		if port == 53 && !inv.AllowHostPort53 {
			add("deployment.host_port_53.blocked", "fail", "host port 53 requires an explicit allow flag", "avoid host port 53 in dry-run plans or set allowHostPort53 after approval", name, models.RiskHigh)
		}
	}
	sort.Slice(result.Findings, func(i, j int) bool {
		if result.Findings[i].Severity == result.Findings[j].Severity {
			return result.Findings[i].RuleID < result.Findings[j].RuleID
		}
		return severityRank(result.Findings[i].Severity) > severityRank(result.Findings[j].Severity)
	})
	return result
}

func PlanDeployment(inv models.DeploymentInventory, createdBy string) models.DeploymentPlan {
	normalizeInventory(&inv)
	validation := ValidateInventory(inv)
	now := time.Now().UTC().Format(time.RFC3339Nano)
	status := models.DeploymentStatusPlanned
	if validation.Status == models.TopologyValidationFail {
		status = models.DeploymentStatusBlocked
	}
	waves := rolloutWaves(inv)
	return models.DeploymentPlan{
		PlanNumber:       fmt.Sprintf("DEP-%d", time.Now().UTC().UnixNano()),
		Name:             inv.Name,
		Environment:      inv.Environment,
		InventoryHash:    validation.InventoryHash,
		BundleVersion:    inv.BundleVersion,
		Status:           status,
		Risk:             validation.Risk,
		ValidationResult: validation,
		Waves:            waves,
		RollbackPlan:     rollbackPlan(waves, now),
		AcceptanceGates:  acceptanceGates(inv),
		CreatedBy:        createdBy,
		CreatedAt:        now,
		UpdatedAt:        now,
	}
}

func Simulate(plan models.DeploymentPlan) models.DeploymentSimulationResult {
	results := []models.AcceptanceCheck{}
	for _, wave := range plan.Waves {
		for _, step := range wave.Steps {
			results = append(results, models.AcceptanceCheck{
				Name:    wave.Name + ": " + step.Name,
				Status:  "pass",
				Message: "simulated only; no remote orchestration or service reload was performed",
				Metadata: map[string]any{
					"stepId":      step.ID,
					"wave":        wave.ID,
					"actionType":  step.ActionType,
					"destructive": step.Destructive,
				},
			})
		}
	}
	status := models.DeploymentStatusSimulated
	if plan.Status == models.DeploymentStatusBlocked {
		status = models.DeploymentStatusBlocked
	}
	return models.DeploymentSimulationResult{
		ID:          fmt.Sprintf("simulation-%d", time.Now().UTC().UnixNano()),
		Status:      status,
		StepResults: results,
		Summary: map[string]any{
			"waves": len(plan.Waves),
			"steps": len(results),
			"mode":  "dry-run",
		},
		SimulatedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}
}

func InventoryHash(inv models.DeploymentInventory) string {
	normalizeInventory(&inv)
	raw, _ := json.Marshal(inv)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func normalizeInventory(inv *models.DeploymentInventory) {
	if inv.Environment == "" {
		inv.Environment = models.DeploymentEnvironmentLab
	}
	for i := range inv.Sites {
		inv.Sites[i].Code = strings.ToUpper(strings.TrimSpace(inv.Sites[i].Code))
	}
	for i := range inv.Nodes {
		inv.Nodes[i].Site = strings.ToUpper(strings.TrimSpace(inv.Nodes[i].Site))
		if inv.Nodes[i].ID == "" {
			inv.Nodes[i].ID = inv.Nodes[i].Hostname
		}
	}
	if inv.ServiceControllerMode == "" {
		inv.ServiceControllerMode = "noop"
	}
	if inv.InstallMode == "" {
		inv.InstallMode = "manual"
	}
}

func rolloutWaves(inv models.DeploymentInventory) []models.DeploymentWave {
	secondary := nodesByRole(inv.Nodes, models.NodeRoleAuthSecondary)
	resolvers := nodesByRole(inv.Nodes, models.NodeRoleResolver)
	edges := edgeNodes(inv.Nodes)
	primary := hiddenPrimaryNodes(inv.Nodes)
	return []models.DeploymentWave{
		wave(1, "preflight", "Preflight and bundle verification", step("preflight.bundle.verify", "Verify offline bundle, images, packages, and tools", nil, nil, "validate", false, "bundle and prerequisites verified")),
		wave(2, "evidence-baseline", "Backup and support bundle", step("backup.create", "Create pre-deployment backup and support bundle", nil, nil, "backup", false, "backup and support bundle available")),
		wave(3, "topology-validation", "Topology, TSIG custody, and replication baseline", step("topology.validate", "Validate topology, TSIG custody, and replication SLO", nil, nil, "validate", false, "validation gates pass")),
		wave(4, "authoritative-secondaries", "Authoritative secondary nodes first", stepsForNodes("auth-secondary", secondary, "render/apply secondary desired state and verify transfer")...),
		wave(5, "resolver-pools", "Resolver pool nodes one at a time", stepsForNodes("resolver", resolvers, "render/apply resolver desired state and run DNS probes")...),
		wave(6, "edge-pools", "dnsdist edge nodes one at a time", stepsForNodes("edge", edges, "render/apply edge desired state and run site DNS probes")...),
		wave(7, "hidden-primary", "Hidden primary last", stepsForNodes("hidden-primary", primary, "render/apply hidden primary desired state and verify transfer notify")...),
		wave(8, "post-verification", "Replication, failover, and acceptance checks",
			step("verify.replication", "Verify SOA serial match and replication SLO", nil, nil, "verify", false, "replication healthy"),
			step("simulate.failover", "Simulate site and backend failover", nil, nil, "simulate", false, "failover path verified"),
			step("acceptance.run", "Run install-time HA acceptance", nil, nil, "verify", false, "acceptance passed"),
			step("support.post", "Create post-deployment support bundle", nil, nil, "backup", false, "post-deployment evidence captured")),
	}
}

func rollbackPlan(waves []models.DeploymentWave, now string) models.DeploymentRollbackPlan {
	steps := []models.DeploymentPlanStep{}
	for i := len(waves) - 1; i >= 0; i-- {
		w := waves[i]
		for j := len(w.Steps) - 1; j >= 0; j-- {
			st := w.Steps[j]
			steps = append(steps, models.DeploymentPlanStep{
				ID:               "rollback." + st.ID,
				Name:             "Rollback " + st.Name,
				TargetNodes:      append([]string(nil), st.TargetNodes...),
				TargetRoles:      append([]string(nil), st.TargetRoles...),
				ActionType:       "rollback",
				Destructive:      false,
				RequiresApproval: true,
				ExpectedResult:   "last-known-good restored and probes pass",
				TimeoutSeconds:   st.TimeoutSeconds,
				Status:           "planned",
			})
		}
	}
	return models.DeploymentRollbackPlan{
		ID:        "rollback-" + time.Now().UTC().Format("20060102150405"),
		Strategy:  "reverse-waves-last-known-good",
		Steps:     steps,
		CreatedAt: now,
	}
}

func acceptanceGates(inv models.DeploymentInventory) []models.DeploymentAcceptanceGate {
	checks := inv.AcceptanceRequirements.Checks
	if len(checks) == 0 {
		checks = []string{"manager-ready", "metrics", "replication-slo", "dns-probes", "external-recursion-blocked", "support-bundle"}
	}
	return []models.DeploymentAcceptanceGate{{
		ID:       "ha-acceptance",
		Name:     "Production HA acceptance",
		Required: inv.AcceptanceRequirements.Required,
		Checks:   append([]string(nil), checks...),
		Status:   "pending",
	}}
}

func wave(order int, name, description string, steps ...models.DeploymentPlanStep) models.DeploymentWave {
	return models.DeploymentWave{ID: fmt.Sprintf("wave-%02d-%s", order, name), Order: order, Name: name, Description: description, Steps: steps}
}

func step(id, name string, nodes []string, roles []string, action string, destructive bool, expected string) models.DeploymentPlanStep {
	return models.DeploymentPlanStep{
		ID:               id,
		Name:             name,
		TargetNodes:      nodes,
		TargetRoles:      roles,
		ActionType:       action,
		Destructive:      destructive,
		RequiresApproval: destructive || action == "apply" || action == "rollback",
		RollbackStep:     "restore last-known-good where applicable",
		ExpectedResult:   expected,
		TimeoutSeconds:   900,
		Status:           "planned",
	}
}

func stepsForNodes(role string, nodes []models.DeploymentInventoryNode, expected string) []models.DeploymentPlanStep {
	steps := []models.DeploymentPlanStep{}
	for i, node := range nodes {
		name := firstNonEmpty(node.Hostname, node.ID)
		steps = append(steps, step(
			fmt.Sprintf("apply.%s.%02d.%s", role, i+1, safeID(name)),
			"Apply "+role+" node "+name,
			[]string{name},
			[]string{role},
			"apply",
			false,
			expected,
		))
	}
	if len(steps) == 0 {
		steps = append(steps, step("apply."+role+".none", "No "+role+" nodes selected", nil, []string{role}, "validate", false, "no matching nodes in inventory"))
	}
	return steps
}

func nodesByRole(nodes []models.DeploymentInventoryNode, role models.NodeRole) []models.DeploymentInventoryNode {
	out := []models.DeploymentInventoryNode{}
	for _, node := range nodes {
		if hasRole(node.Roles, role) {
			out = append(out, node)
		}
	}
	return out
}

func edgeNodes(nodes []models.DeploymentInventoryNode) []models.DeploymentInventoryNode {
	out := []models.DeploymentInventoryNode{}
	for _, node := range nodes {
		if hasRole(node.Roles, models.NodeRoleEdge) || hasStringRole(node.Roles, "dnsdist") {
			out = append(out, node)
		}
	}
	return out
}

func hiddenPrimaryNodes(nodes []models.DeploymentInventoryNode) []models.DeploymentInventoryNode {
	out := []models.DeploymentInventoryNode{}
	for _, node := range nodes {
		if node.HiddenPrimary || hasStringRole(node.Roles, "hidden-primary") {
			out = append(out, node)
		}
	}
	return out
}

func deploymentRisk(inv models.DeploymentInventory) models.Risk {
	if inv.Environment != models.DeploymentEnvironmentProduction {
		return models.RiskMedium
	}
	prodSites := 0
	for _, site := range inv.Sites {
		if site.Production {
			prodSites++
		}
	}
	if prodSites <= 1 {
		return models.RiskHigh
	}
	return models.RiskMedium
}

func hasProductionSite(inv models.DeploymentInventory) bool {
	for _, site := range inv.Sites {
		if site.Production {
			return true
		}
	}
	return false
}

func hasRole(roles []models.NodeRole, role models.NodeRole) bool {
	for _, r := range roles {
		if r == role {
			return true
		}
	}
	return false
}

func hasStringRole(roles []models.NodeRole, role string) bool {
	for _, r := range roles {
		if strings.EqualFold(string(r), role) {
			return true
		}
	}
	return false
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

func safeID(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	replacer := strings.NewReplacer(".", "-", "_", "-", " ", "-", ":", "-")
	value = replacer.Replace(value)
	value = strings.Trim(value, "-")
	if value == "" {
		return "node"
	}
	return value
}

func severityRank(severity string) int {
	switch severity {
	case "fail":
		return 3
	case "warning":
		return 2
	default:
		return 1
	}
}

func maxRisk(a, b models.Risk) models.Risk {
	order := map[models.Risk]int{models.RiskLow: 1, models.RiskMedium: 2, models.RiskHigh: 3, models.RiskCritical: 4}
	if order[b] > order[a] {
		return b
	}
	return a
}
