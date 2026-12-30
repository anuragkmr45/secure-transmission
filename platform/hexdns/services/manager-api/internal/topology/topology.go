package topology

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"sort"
	"strings"
	"time"

	"hexdns.local/manager-api/internal/models"
)

type ValidationMode string

const (
	ModeLab        ValidationMode = "lab"
	ModeProduction ValidationMode = "production"
)

func Validate(snapshot models.TopologySnapshot, mode ValidationMode) models.TopologyValidationResult {
	result := models.TopologyValidationResult{
		Status:   models.TopologyValidationPass,
		Findings: []models.TopologyValidationFinding{},
		Metadata: map[string]any{
			"mode": string(mode),
		},
	}
	add := func(ruleID, severity, message, resource, remediation string) {
		result.Findings = append(result.Findings, models.TopologyValidationFinding{
			RuleID:           ruleID,
			Severity:         severity,
			Message:          message,
			AffectedResource: resource,
			Remediation:      remediation,
		})
		switch severity {
		case "fail":
			result.Status = models.TopologyValidationFail
		case "warning":
			if result.Status != models.TopologyValidationFail {
				result.Status = models.TopologyValidationWarning
			}
		}
	}

	nodeByID := map[string]models.TopologyNode{}
	managerCount := 0
	authPrimaryCount := 0
	for _, node := range snapshot.Nodes {
		nodeByID[node.NodeID] = node
		if hasRole(node.Roles, models.NodeRoleManager) {
			managerCount++
		}
		if hasRole(node.Roles, models.NodeRoleAuthPrimary) {
			authPrimaryCount++
		}
	}
	if managerCount == 0 {
		add("topology.manager.required", "fail", "topology must include at least one manager node", "topology", "enroll or model a manager node")
	}
	if len(snapshot.AuthoritativeClusters) == 0 && authPrimaryCount == 0 {
		add("topology.auth.primary.required", "fail", "topology must include an authoritative primary", "authoritative", "add a hidden primary authoritative node or cluster")
	}

	for _, cluster := range snapshot.AuthoritativeClusters {
		if strings.TrimSpace(cluster.PrimaryNodeID) == "" {
			add("auth_cluster.primary.required", "fail", "authoritative cluster is missing a primary node", cluster.ID, "set primaryNodeId")
		} else if node, ok := nodeByID[cluster.PrimaryNodeID]; !ok {
			add("auth_cluster.primary.exists", "fail", "authoritative primary node does not exist", cluster.PrimaryNodeID, "reference an enrolled node")
		} else if !hasRole(node.Roles, models.NodeRoleAuthPrimary) {
			add("auth_cluster.primary.role", "fail", "authoritative primary node lacks auth-primary role", cluster.PrimaryNodeID, "assign auth-primary role")
		}
		if cluster.HiddenPrimary {
			for _, member := range cluster.Members {
				if member.NodeID == cluster.PrimaryNodeID && member.ClientFacing {
					add("auth_cluster.hidden_primary.client_facing", "fail", "hidden primary is marked client-facing", cluster.PrimaryNodeID, "remove client-facing exposure from hidden primary")
				}
			}
		}
		if mode == ModeProduction && len(cluster.Members) < 2 {
			add("auth_cluster.secondary.recommended", "warning", "production topology should include at least two authoritative servers", cluster.ID, "add one or more auth-secondary members")
		}
		hasSecondary := false
		for _, member := range cluster.Members {
			node, ok := nodeByID[member.NodeID]
			if !ok {
				add("auth_cluster.member.exists", "fail", "authoritative cluster member does not exist", member.NodeID, "reference an enrolled node")
				continue
			}
			if member.Role == "secondary" {
				hasSecondary = true
				if !hasRole(node.Roles, models.NodeRoleAuthSecondary) {
					add("auth_cluster.secondary.role", "fail", "authoritative secondary member lacks auth-secondary role", member.NodeID, "assign auth-secondary role")
				}
			}
		}
		if mode == ModeProduction && hasSecondary && strings.TrimSpace(cluster.TSIGKeyID) == "" {
			add("auth_cluster.tsig.required", "fail", "TSIG is required for primary-secondary transfer in production mode", cluster.ID, "create and assign a TSIG key")
		}
	}

	for _, pool := range snapshot.ResolverPools {
		if len(pool.Members) == 0 {
			add("resolver_pool.members.required", "fail", "resolver pool has no members", pool.ID, "add resolver nodes to the pool")
		}
		if len(pool.AuthServers) == 0 {
			add("resolver_pool.auth_servers.required", "fail", "resolver pool has no authoritative backends", pool.ID, "point resolver pool to authoritative servers")
		}
		if !pool.StrictAirgap {
			add("resolver_pool.strict_airgap.required", "fail", "resolver pool is not marked strict air-gap", pool.ID, "enable strictAirgap")
		}
		for _, cidr := range pool.TrustedCIDRs {
			if cidr == "0.0.0.0/0" || cidr == "::/0" {
				add("resolver_pool.open_resolver.blocked", "fail", "resolver trusted CIDR would create an open resolver", pool.ID, "restrict trusted CIDRs to internal networks")
			}
		}
		for _, member := range pool.Members {
			node, ok := nodeByID[member.NodeID]
			if !ok {
				add("resolver_pool.member.exists", "fail", "resolver pool member does not exist", member.NodeID, "reference an enrolled resolver node")
				continue
			}
			if !hasRole(node.Roles, models.NodeRoleResolver) {
				add("resolver_pool.member.role", "fail", "resolver pool member lacks resolver role", member.NodeID, "assign resolver role")
			}
		}
	}

	for _, pool := range snapshot.EdgePools {
		if len(pool.Members) == 0 {
			add("edge_pool.members.required", "warning", "edge pool has no members", pool.ID, "add dnsdist edge nodes")
		}
		if strings.TrimSpace(pool.ResolverPoolID) == "" && len(pool.Backends) == 0 {
			add("edge_pool.backends.required", "fail", "edge pool has no resolver backend path", pool.ID, "attach a resolver pool or explicit backends")
		}
		for _, member := range pool.Members {
			node, ok := nodeByID[member.NodeID]
			if !ok {
				add("edge_pool.member.exists", "fail", "edge pool member does not exist", member.NodeID, "reference an enrolled edge node")
				continue
			}
			if !hasRole(node.Roles, models.NodeRoleEdge) {
				add("edge_pool.member.role", "fail", "edge pool member lacks edge role", member.NodeID, "assign edge role")
			}
		}
	}

	for _, site := range snapshot.Sites {
		resolvers := 0
		edges := 0
		for _, pool := range snapshot.ResolverPools {
			if strings.EqualFold(pool.Site, site.Code) || strings.EqualFold(pool.Site, site.ID) {
				resolvers += len(pool.Members)
			}
		}
		for _, pool := range snapshot.EdgePools {
			if strings.EqualFold(pool.Site, site.Code) || strings.EqualFold(pool.Site, site.ID) {
				edges += len(pool.Members)
			}
		}
		if site.Production && resolvers < 2 {
			add("site.resolvers.redundancy", "warning", "production site should have at least two resolver nodes", site.ID, "add a second resolver node")
		}
		if site.Production && edges == 0 {
			add("site.edge.required", "warning", "production site should have an edge dnsdist pool", site.ID, "add an edge pool for the site")
		}
		if site.Production && (resolvers == 0 || edges == 0) {
			add("site.failover.path.missing", "warning", "production site lacks a complete preferred/failover DNS path", site.ID, "define resolver and edge pools with fallback backends")
		}
	}

	for _, policy := range snapshot.ZoneReplicationPolicies {
		if strings.TrimSpace(policy.SourceNodeID) == "" || len(policy.TargetNodeIDs) == 0 {
			add("zone_replication.endpoints.required", "fail", "zone replication policy needs source and target nodes", policy.ID, "set sourceNodeId and targetNodeIds")
		}
		if mode == ModeProduction && strings.TrimSpace(policy.TSIGKeyID) == "" {
			add("zone_replication.tsig.required", "fail", "zone transfer policy requires TSIG in production mode", policy.ID, "attach a TSIG key")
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

func Plan(snapshot models.TopologySnapshot, mode ValidationMode) models.TopologyPlan {
	validation := Validate(snapshot, mode)
	risk := models.RiskLow
	if validation.Status == models.TopologyValidationFail {
		risk = models.RiskHigh
	} else if validation.Status == models.TopologyValidationWarning {
		risk = models.RiskMedium
	}
	if len(snapshot.Sites) > 1 {
		risk = maxRisk(risk, models.RiskHigh)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	plan := models.TopologyPlan{
		ID:         "topology-plan-" + strings.ReplaceAll(now, ":", ""),
		Version:    "topology-" + time.Now().UTC().Format("20060102150405"),
		Risk:       risk,
		Validation: validation,
		Impacts:    []models.TopologyImpact{},
		Diff:       []string{},
		CreatedAt:  now,
	}
	for _, node := range snapshot.Nodes {
		services := impactedServices(node.Roles)
		if len(services) == 0 {
			continue
		}
		desired := desiredStateForNode(snapshot, node, plan.Version)
		plan.Impacts = append(plan.Impacts, models.TopologyImpact{
			NodeID:           node.NodeID,
			Hostname:         node.Hostname,
			Site:             node.Site,
			Roles:            append([]models.NodeRole(nil), node.Roles...),
			ImpactedServices: services,
			DesiredState:     &desired,
		})
		plan.Diff = append(plan.Diff, fmt.Sprintf("node %s desired topology config %s for %s", node.Hostname, plan.Version, strings.Join(services, ",")))
	}
	return plan
}

func GenerateTSIGSecret() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(buf), nil
}

func RedactTSIGKey(key models.TSIGKey) models.TSIGKey {
	if key.Secret != "" && key.SecretPreview == "" {
		key.SecretPreview = preview(key.Secret)
	}
	key.Secret = ""
	key.SecretRedacted = true
	if key.EncryptionStatus == "" {
		key.EncryptionStatus = "unencrypted"
	}
	return key
}

func RedactTSIGKeys(keys []models.TSIGKey) []models.TSIGKey {
	out := make([]models.TSIGKey, len(keys))
	for i, key := range keys {
		out[i] = RedactTSIGKey(key)
	}
	return out
}

func PlanTSIGRotation(key models.TSIGKey, rotationDays int, overlapHours int, autoRotation bool) models.TSIGRotationPlan {
	if rotationDays <= 0 {
		rotationDays = 90
	}
	if overlapHours <= 0 {
		overlapHours = 24
	}
	created := parseTime(key.CreatedAt)
	recommended := created.Add(time.Duration(rotationDays) * 24 * time.Hour)
	now := time.Now().UTC()
	return models.TSIGRotationPlan{
		KeyID:               key.ID,
		KeyName:             key.Name,
		CurrentStatus:       key.Status,
		RecommendedAfter:    recommended.Format(time.RFC3339Nano),
		RotationDue:         !recommended.After(now) && key.Status == "active",
		OverlapHours:        overlapHours,
		AutoRotationEnabled: autoRotation,
		CreatedAt:           now.Format(time.RFC3339Nano),
		Steps: []string{
			"generate a new TSIG key version",
			"store the new key using the configured secrets custody mode",
			"render both old and new keys on primary and secondary during overlap",
			"switch zone transfer policy to the new key",
			"verify AXFR/IXFR succeeds and unauthorized transfer remains blocked",
			"revoke the deprecated key after the overlap window",
		},
	}
}

func RotationDue(keys []models.TSIGKey, rotationDays int, overlapHours int, autoRotation bool) []models.TSIGRotationPlan {
	out := []models.TSIGRotationPlan{}
	for _, key := range keys {
		plan := PlanTSIGRotation(key, rotationDays, overlapHours, autoRotation)
		if plan.RotationDue {
			out = append(out, plan)
		}
	}
	return out
}

func desiredStateForNode(snapshot models.TopologySnapshot, node models.TopologyNode, version string) models.NodeDesiredState {
	authServers := authServersForNode(snapshot, node)
	resolvers := resolversForNode(snapshot, node)
	return models.NodeDesiredState{
		NodeID:        node.NodeID,
		ConfigVersion: version,
		Roles:         append([]models.NodeRole(nil), node.Roles...),
		Site:          node.Site,
		InternalZones: zoneNames(snapshot),
		TrustedCIDRs:  trustedCIDRs(snapshot, node.Site),
		AuthServers:   authServers,
		ResolverPool:  resolvers,
		ServicePorts: map[string]int{
			"powerdns": 5300,
			"unbound":  5301,
			"dnsdist":  5302,
		},
		StrictAirgap: true,
		IssuedAt:     time.Now().UTC().Format(time.RFC3339Nano),
	}
}

func authServersForNode(snapshot models.TopologySnapshot, node models.TopologyNode) []string {
	out := []string{}
	for _, cluster := range snapshot.AuthoritativeClusters {
		for _, member := range cluster.Members {
			if member.Address != "" {
				out = append(out, member.Address)
			}
		}
	}
	if len(out) == 0 {
		for _, candidate := range snapshot.Nodes {
			if hasRole(candidate.Roles, models.NodeRoleAuthPrimary) || hasRole(candidate.Roles, models.NodeRoleAuthSecondary) {
				if candidate.ManagementIP != "" {
					out = append(out, candidate.ManagementIP+":53")
				}
			}
		}
	}
	return sortedUnique(out)
}

func resolversForNode(snapshot models.TopologySnapshot, node models.TopologyNode) []string {
	out := []string{}
	for _, pool := range snapshot.ResolverPools {
		if strings.EqualFold(pool.Site, node.Site) {
			for _, member := range pool.Members {
				if member.Address != "" {
					out = append(out, member.Address)
				}
			}
		}
	}
	if len(out) == 0 {
		for _, pool := range snapshot.ResolverPools {
			for _, member := range pool.Members {
				if member.Address != "" {
					out = append(out, member.Address)
				}
			}
		}
	}
	return sortedUnique(out)
}

func trustedCIDRs(snapshot models.TopologySnapshot, site string) []string {
	out := []string{"127.0.0.0/8"}
	for _, pool := range snapshot.ResolverPools {
		if strings.EqualFold(pool.Site, site) {
			out = append(out, pool.TrustedCIDRs...)
		}
	}
	return sortedUnique(out)
}

func zoneNames(snapshot models.TopologySnapshot) []string {
	out := []string{}
	for _, cluster := range snapshot.AuthoritativeClusters {
		out = append(out, cluster.ZoneNames...)
	}
	for _, policy := range snapshot.ZoneReplicationPolicies {
		if policy.ZoneName != "" {
			out = append(out, policy.ZoneName)
		}
	}
	if len(out) == 0 {
		out = append(out, "corp.internal.")
	}
	return sortedUnique(out)
}

func impactedServices(roles []models.NodeRole) []string {
	services := []string{}
	if hasRole(roles, models.NodeRoleAuthPrimary) || hasRole(roles, models.NodeRoleAuthSecondary) {
		services = append(services, "powerdns-auth")
	}
	if hasRole(roles, models.NodeRoleResolver) {
		services = append(services, "unbound")
	}
	if hasRole(roles, models.NodeRoleEdge) {
		services = append(services, "dnsdist")
	}
	return services
}

func hasRole(roles []models.NodeRole, role models.NodeRole) bool {
	for _, candidate := range roles {
		if candidate == role {
			return true
		}
	}
	return false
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
	rank := map[models.Risk]int{
		models.RiskLow:      1,
		models.RiskMedium:   2,
		models.RiskHigh:     3,
		models.RiskCritical: 4,
	}
	if rank[b] > rank[a] {
		return b
	}
	return a
}

func preview(secret string) string {
	if len(secret) <= 8 {
		return "redacted"
	}
	return secret[:4] + "..." + secret[len(secret)-4:]
}

func parseTime(value string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, value)
	if err == nil {
		return t
	}
	t, err = time.Parse(time.RFC3339, value)
	if err == nil {
		return t
	}
	return time.Now().UTC()
}

func sortedUnique(values []string) []string {
	set := map[string]struct{}{}
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value != "" {
			set[value] = struct{}{}
		}
	}
	out := make([]string, 0, len(set))
	for value := range set {
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}
