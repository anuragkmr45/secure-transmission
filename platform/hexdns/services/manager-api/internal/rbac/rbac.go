package rbac

import "sort"

type Permission string

const (
	PermissionWildcard Permission = "*"

	PermissionZonesRead  Permission = "zones:read"
	PermissionZonesWrite Permission = "zones:write"

	PermissionRecordsRead  Permission = "records:read"
	PermissionRecordsWrite Permission = "records:write"

	PermissionDNS01Read    Permission = "dns01:read"
	PermissionDNS01Present Permission = "dns01:present"
	PermissionDNS01Cleanup Permission = "dns01:cleanup"
	PermissionDNS01Check   Permission = "dns01:check"

	PermissionHexShieldRead                    Permission = "hexshield:read"
	PermissionHexShieldApplicationRecordsWrite Permission = "hexshield:application_records:write"
	PermissionSecureTransmissionSnapshotRead   Permission = "secure_transmission:snapshot:read"

	PermissionDNSPlan   Permission = "dns:plan"
	PermissionDNSApply  Permission = "dns:apply"
	PermissionDNSExport Permission = "dns:export"

	PermissionRequestsRead     Permission = "requests:read"
	PermissionRequestsWrite    Permission = "requests:write"
	PermissionApprovalsApprove Permission = "approvals:approve"

	PermissionNodesRead         Permission = "nodes:read"
	PermissionNodesWrite        Permission = "nodes:write"
	PermissionNodesEnroll       Permission = "nodes:enroll"
	PermissionNodesDisable      Permission = "nodes:disable"
	PermissionNodesDesiredState Permission = "nodes:desired_state"
	PermissionNodesHealthRead   Permission = "nodes:health_read"

	PermissionSecurityRead  Permission = "security:read"
	PermissionSecurityWrite Permission = "security:write"

	PermissionAuditRead Permission = "audit:read"

	PermissionBackupsRead  Permission = "backups:read"
	PermissionBackupsWrite Permission = "backups:write"

	PermissionSupportRead  Permission = "support:read"
	PermissionSupportWrite Permission = "support:write"

	PermissionArtifactsRead  Permission = "artifacts:read"
	PermissionArtifactsWrite Permission = "artifacts:write"

	PermissionOpsRead          Permission = "ops:read"
	PermissionOpsWrite         Permission = "ops:write"
	PermissionDiagnosticsRead  Permission = "diagnostics:read"
	PermissionDiagnosticsWrite Permission = "diagnostics:write"

	PermissionTopologyRead      Permission = "topology:read"
	PermissionTopologyWrite     Permission = "topology:write"
	PermissionTopologyObserve   Permission = "topology:observe"
	PermissionTopologyApply     Permission = "topology:apply"
	PermissionTopologyFailover  Permission = "topology:failover"
	PermissionTopologyTSIGRead  Permission = "topology:tsig_read"
	PermissionTopologyTSIGWrite Permission = "topology:tsig_write"

	PermissionDeploymentsRead       Permission = "deployments:read"
	PermissionDeploymentsWrite      Permission = "deployments:write"
	PermissionDeploymentsPlan       Permission = "deployments:plan"
	PermissionDeploymentsSimulate   Permission = "deployments:simulate"
	PermissionDeploymentsAcceptance Permission = "deployments:acceptance"
	PermissionDeploymentsCancel     Permission = "deployments:cancel"

	PermissionSettingsRead  Permission = "settings:read"
	PermissionSettingsWrite Permission = "settings:write"

	// Backward-compatible aliases for earlier slice tests and call sites.
	PermissionZonesCreate           = PermissionZonesWrite
	PermissionZonesUpdate           = PermissionZonesWrite
	PermissionZonesDelete           = PermissionZonesWrite
	PermissionRecordsCreate         = PermissionRecordsWrite
	PermissionRecordsUpdate         = PermissionRecordsWrite
	PermissionRecordsDelete         = PermissionRecordsWrite
	PermissionChangeRequestsRead    = PermissionRequestsRead
	PermissionChangeRequestsCreate  = PermissionRequestsWrite
	PermissionChangeRequestsApprove = PermissionApprovalsApprove
	PermissionChangeRequestsExecute = PermissionDNSApply
	PermissionNodesManage           = PermissionNodesWrite
	PermissionBackupsCreate         = PermissionBackupsWrite
	PermissionBackupsRestore        = PermissionBackupsWrite
	PermissionRBACManage            = PermissionSecurityWrite
	PermissionConfigManage          = PermissionSettingsWrite
)

type Role struct {
	Name        string       `json:"name"`
	Description string       `json:"description"`
	Permissions []Permission `json:"permissions"`
}

// AllPermissions returns every concrete permission understood by the Manager.
// Wildcard and backward-compatible aliases are intentionally excluded.
func AllPermissions() []Permission {
	return []Permission{
		PermissionZonesRead,
		PermissionZonesWrite,
		PermissionRecordsRead,
		PermissionRecordsWrite,
		PermissionDNS01Read,
		PermissionDNS01Present,
		PermissionDNS01Cleanup,
		PermissionDNS01Check,
		PermissionHexShieldRead,
		PermissionHexShieldApplicationRecordsWrite,
		PermissionSecureTransmissionSnapshotRead,
		PermissionDNSPlan,
		PermissionDNSApply,
		PermissionDNSExport,
		PermissionRequestsRead,
		PermissionRequestsWrite,
		PermissionApprovalsApprove,
		PermissionNodesRead,
		PermissionNodesWrite,
		PermissionNodesEnroll,
		PermissionNodesDisable,
		PermissionNodesDesiredState,
		PermissionNodesHealthRead,
		PermissionSecurityRead,
		PermissionSecurityWrite,
		PermissionAuditRead,
		PermissionBackupsRead,
		PermissionBackupsWrite,
		PermissionSupportRead,
		PermissionSupportWrite,
		PermissionArtifactsRead,
		PermissionArtifactsWrite,
		PermissionOpsRead,
		PermissionOpsWrite,
		PermissionDiagnosticsRead,
		PermissionDiagnosticsWrite,
		PermissionTopologyRead,
		PermissionTopologyWrite,
		PermissionTopologyObserve,
		PermissionTopologyApply,
		PermissionTopologyFailover,
		PermissionTopologyTSIGRead,
		PermissionTopologyTSIGWrite,
		PermissionDeploymentsRead,
		PermissionDeploymentsWrite,
		PermissionDeploymentsPlan,
		PermissionDeploymentsSimulate,
		PermissionDeploymentsAcceptance,
		PermissionDeploymentsCancel,
		PermissionSettingsRead,
		PermissionSettingsWrite,
	}
}

func IsKnownPermission(permission Permission) bool {
	if permission == PermissionWildcard {
		return true
	}
	for _, candidate := range AllPermissions() {
		if candidate == permission {
			return true
		}
	}
	return false
}

const (
	RolePlatformAdmin = "Platform Admin"
	RoleDNSAdmin      = "DNS Admin"
	RoleDNSOperator   = "DNS Operator"
	RoleAuditor       = "Auditor"
	RoleAppOwner      = "App Owner"
)

func DefaultRoles() []Role {
	return []Role{
		{
			Name:        RolePlatformAdmin,
			Description: "Full platform administration including security, settings, DNS workflow, nodes, and backups.",
			Permissions: []Permission{
				PermissionWildcard,
			},
		},
		{
			Name:        RoleDNSAdmin,
			Description: "DNS namespace, record, and DNS provider operations.",
			Permissions: []Permission{
				PermissionZonesRead,
				PermissionZonesWrite,
				PermissionRecordsRead,
				PermissionRecordsWrite,
				PermissionDNS01Read,
				PermissionDNS01Present,
				PermissionDNS01Cleanup,
				PermissionDNS01Check,
				PermissionHexShieldRead,
				PermissionHexShieldApplicationRecordsWrite,
				PermissionSecureTransmissionSnapshotRead,
				PermissionDNSPlan,
				PermissionDNSApply,
				PermissionDNSExport,
				PermissionRequestsRead,
				PermissionRequestsWrite,
				PermissionApprovalsApprove,
				PermissionNodesRead,
				PermissionNodesWrite,
				PermissionNodesEnroll,
				PermissionNodesDisable,
				PermissionNodesDesiredState,
				PermissionNodesHealthRead,
				PermissionAuditRead,
				PermissionBackupsRead,
				PermissionBackupsWrite,
				PermissionSupportRead,
				PermissionSupportWrite,
				PermissionArtifactsRead,
				PermissionOpsRead,
				PermissionOpsWrite,
				PermissionDiagnosticsRead,
				PermissionDiagnosticsWrite,
				PermissionTopologyRead,
				PermissionTopologyWrite,
				PermissionTopologyObserve,
				PermissionTopologyApply,
				PermissionTopologyFailover,
				PermissionTopologyTSIGRead,
				PermissionTopologyTSIGWrite,
				PermissionDeploymentsRead,
				PermissionDeploymentsWrite,
				PermissionDeploymentsPlan,
				PermissionDeploymentsSimulate,
				PermissionDeploymentsAcceptance,
				PermissionDeploymentsCancel,
				PermissionSettingsRead,
			},
		},
		{
			Name:        RoleDNSOperator,
			Description: "Day-to-day DNS record operations and planning without direct DNS apply or security administration.",
			Permissions: []Permission{
				PermissionZonesRead,
				PermissionRecordsRead,
				PermissionRecordsWrite,
				PermissionDNSPlan,
				PermissionDNSExport,
				PermissionRequestsRead,
				PermissionRequestsWrite,
				PermissionNodesRead,
				PermissionNodesHealthRead,
				PermissionOpsRead,
				PermissionTopologyRead,
				PermissionDeploymentsRead,
				PermissionDeploymentsSimulate,
			},
		},
		{
			Name:        RoleAuditor,
			Description: "Read-only access to DNS state, audit evidence, provider export, and backups.",
			Permissions: []Permission{
				PermissionZonesRead,
				PermissionRecordsRead,
				PermissionDNSExport,
				PermissionRequestsRead,
				PermissionNodesRead,
				PermissionNodesHealthRead,
				PermissionSecurityRead,
				PermissionAuditRead,
				PermissionBackupsRead,
				PermissionSupportRead,
				PermissionArtifactsRead,
				PermissionOpsRead,
				PermissionDiagnosticsRead,
				PermissionTopologyRead,
				PermissionTopologyTSIGRead,
				PermissionDeploymentsRead,
				PermissionSettingsRead,
			},
		},
		{
			Name:        RoleAppOwner,
			Description: "Application owner self-service request creation and limited read access.",
			Permissions: []Permission{
				PermissionZonesRead,
				PermissionRecordsRead,
				PermissionRequestsRead,
				PermissionRequestsWrite,
			},
		},
	}
}

func HasPermission(role Role, permission Permission) bool {
	for _, granted := range role.Permissions {
		if granted == PermissionWildcard || granted == permission {
			return true
		}
	}
	return false
}

func HasPermissionByName(roleName string, permission Permission) bool {
	role, ok := RoleByName(roleName)
	if !ok {
		return false
	}
	return HasPermission(role, permission)
}

func HasAnyRolePermission(roleNames []string, scopes []string, permission Permission) bool {
	if !scopesAllow(scopes, permission) {
		return false
	}
	for _, roleName := range roleNames {
		if HasPermissionByName(roleName, permission) {
			return true
		}
	}
	return false
}

// EffectivePermissions computes the deterministic UI/API projection of the
// permissions the Manager would grant from roles after applying credential
// scope restrictions. Authorization still calls HasAnyRolePermission directly;
// callers must never trust this projection as authorization input.
func EffectivePermissions(roleNames []string, scopes []string) []string {
	if len(scopes) == 0 {
		for _, roleName := range roleNames {
			role, ok := RoleByName(roleName)
			if ok && HasPermission(role, PermissionWildcard) {
				return []string{string(PermissionWildcard)}
			}
		}
	}

	effective := make([]string, 0)
	for _, permission := range AllPermissions() {
		if HasAnyRolePermission(roleNames, scopes, permission) {
			effective = append(effective, string(permission))
		}
	}
	sort.Strings(effective)
	return effective
}

func HasAnyPermission(roles []Role, permission Permission) bool {
	for _, role := range roles {
		if HasPermission(role, permission) {
			return true
		}
	}
	return false
}

func RoleByName(name string) (Role, bool) {
	for _, role := range DefaultRoles() {
		if role.Name == name {
			return role, true
		}
	}
	return Role{}, false
}

func scopesAllow(scopes []string, permission Permission) bool {
	if len(scopes) == 0 {
		return true
	}
	for _, scope := range scopes {
		if Permission(scope) == PermissionWildcard || Permission(scope) == permission {
			return true
		}
	}
	return false
}
