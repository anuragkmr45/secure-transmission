package rbac

import (
	"reflect"
	"sort"
	"testing"
)

func TestDefaultRolesIncludeRequiredRoles(t *testing.T) {
	required := []string{
		RolePlatformAdmin,
		RoleDNSAdmin,
		RoleDNSOperator,
		RoleAuditor,
		RoleAppOwner,
	}

	for _, name := range required {
		if _, ok := RoleByName(name); !ok {
			t.Fatalf("expected default role %q", name)
		}
	}
}

func TestPlatformAdminHasWildcardAccess(t *testing.T) {
	role, ok := RoleByName(RolePlatformAdmin)
	if !ok {
		t.Fatal("missing platform admin role")
	}

	for _, permission := range []Permission{PermissionSecurityWrite, PermissionDNSApply, PermissionSettingsWrite, PermissionAuditRead} {
		if !HasPermission(role, permission) {
			t.Fatalf("platform admin should have %s", permission)
		}
	}
}

func TestDNSAdminCanManageDNSAndApply(t *testing.T) {
	role, ok := RoleByName(RoleDNSAdmin)
	if !ok {
		t.Fatal("missing dns admin role")
	}

	for _, permission := range []Permission{PermissionZonesWrite, PermissionRecordsWrite, PermissionDNSPlan, PermissionDNSApply, PermissionDNSExport, PermissionTopologyObserve} {
		if !HasPermission(role, permission) {
			t.Fatalf("dns admin should have %s", permission)
		}
	}
	if HasPermission(role, PermissionSecurityWrite) {
		t.Fatal("dns admin should not manage security settings")
	}
}

func TestDNSOperatorCanEditRecordsButCannotApplyDNS(t *testing.T) {
	role, ok := RoleByName(RoleDNSOperator)
	if !ok {
		t.Fatal("missing dns operator role")
	}

	if !HasPermission(role, PermissionRecordsWrite) {
		t.Fatal("dns operator should edit records")
	}
	if !HasPermission(role, PermissionDNSPlan) {
		t.Fatal("dns operator should plan DNS changes")
	}
	if HasPermission(role, PermissionDNSApply) {
		t.Fatal("dns operator should not directly apply DNS changes")
	}
}

func TestAuditorIsReadOnlyForRecords(t *testing.T) {
	role, ok := RoleByName(RoleAuditor)
	if !ok {
		t.Fatal("missing auditor role")
	}

	if !HasPermission(role, PermissionRecordsRead) {
		t.Fatal("auditor should read records")
	}
	if !HasPermission(role, PermissionAuditRead) {
		t.Fatal("auditor should read audit")
	}
	if HasPermission(role, PermissionRecordsWrite) || HasPermission(role, PermissionDNSApply) {
		t.Fatal("auditor should be read-only")
	}
}

func TestAppOwnerCanCreateChangeRequestsOnly(t *testing.T) {
	role, ok := RoleByName(RoleAppOwner)
	if !ok {
		t.Fatal("missing app owner role")
	}

	if !HasPermission(role, PermissionRequestsWrite) {
		t.Fatal("app owner should create change requests")
	}
	if HasPermission(role, PermissionRecordsWrite) {
		t.Fatal("app owner should not directly edit records")
	}
	if HasPermission(role, PermissionApprovalsApprove) {
		t.Fatal("app owner should not approve change requests")
	}
}

func TestAPITokenScopesRestrictRolePermissions(t *testing.T) {
	if !HasAnyRolePermission([]string{RolePlatformAdmin}, []string{string(PermissionDNSApply)}, PermissionDNSApply) {
		t.Fatal("scope should allow matching platform admin permission")
	}
	if HasAnyRolePermission([]string{RolePlatformAdmin}, []string{string(PermissionZonesRead)}, PermissionDNSApply) {
		t.Fatal("nonmatching scope should block permission")
	}
	if !HasAnyRolePermission([]string{RoleDNSAdmin}, nil, PermissionDNSApply) {
		t.Fatal("empty scopes should use full role permissions")
	}
}

func TestEffectivePermissionsSeparateRoleGrantsFromCredentialScopes(t *testing.T) {
	if got := EffectivePermissions([]string{RolePlatformAdmin}, nil); !reflect.DeepEqual(got, []string{"*"}) {
		t.Fatalf("platform-admin session permissions = %#v, want wildcard", got)
	}

	got := EffectivePermissions(
		[]string{RolePlatformAdmin},
		[]string{string(PermissionRequestsRead), "dns01:zone:corp.internal."},
	)
	if !reflect.DeepEqual(got, []string{string(PermissionRequestsRead)}) {
		t.Fatalf("scoped platform-admin permissions = %#v, want requests:read only", got)
	}

	got = EffectivePermissions([]string{RoleDNSAdmin}, nil)
	if !sort.StringsAreSorted(got) {
		t.Fatalf("effective permissions must be sorted: %#v", got)
	}
	if !containsPermission(got, string(PermissionDNSApply)) {
		t.Fatalf("DNS Admin effective permissions missing %q: %#v", PermissionDNSApply, got)
	}
	if containsPermission(got, string(PermissionSecurityWrite)) {
		t.Fatalf("DNS Admin effective permissions unexpectedly contain %q: %#v", PermissionSecurityWrite, got)
	}

	if got := EffectivePermissions([]string{"Unknown Role"}, nil); len(got) != 0 {
		t.Fatalf("unknown roles must fail closed, got %#v", got)
	}
}

func TestAllPermissionsIncludesPlatformAdminOnlyGrants(t *testing.T) {
	for _, permission := range []Permission{
		PermissionSecurityWrite,
		PermissionArtifactsWrite,
		PermissionSettingsWrite,
		PermissionTopologyObserve,
	} {
		if !IsKnownPermission(permission) {
			t.Fatalf("permission %q must be recognized", permission)
		}
	}
	if IsKnownPermission(Permission("unknown:permission")) {
		t.Fatal("unknown permission must not be recognized")
	}
}

func containsPermission(permissions []string, want string) bool {
	for _, permission := range permissions {
		if permission == want {
			return true
		}
	}
	return false
}
