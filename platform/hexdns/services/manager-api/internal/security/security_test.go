package security

import (
	"strings"
	"testing"
	"time"

	"hexdns.local/manager-api/internal/audit"
)

func TestPasswordPolicyEnforce(t *testing.T) {
	policy := PasswordPolicy{
		MinLength:     14,
		RequireUpper:  true,
		RequireLower:  true,
		RequireDigit:  true,
		RequireSymbol: true,
		BlockUsername: true,
		Mode:          PolicyModeEnforce,
	}
	if result := policy.Validate("alice", "short"); result.Valid || len(result.Errors) == 0 {
		t.Fatalf("expected weak password to fail, got %#v", result)
	}
	if result := policy.Validate("alice", "Correct-Horse-7!"); !result.Valid || len(result.Errors) != 0 {
		t.Fatalf("expected strong password to pass, got %#v", result)
	}
}

func TestPasswordPolicyWarnAllowsWithWarnings(t *testing.T) {
	policy := PasswordPolicy{MinLength: 14, RequireDigit: true, Mode: PolicyModeWarn}
	result := policy.Validate("alice", "short")
	if !result.Valid || len(result.Warnings) == 0 {
		t.Fatalf("warn mode should allow and return warnings, got %#v", result)
	}
}

func TestAuditHashChainVerification(t *testing.T) {
	first := audit.Event{
		ID:            "evt-1",
		EventType:     "audit",
		Action:        "zone.create",
		ObjectType:    "zone",
		ObjectID:      "z1",
		Result:        "success",
		CreatedAt:     time.Date(2026, 6, 10, 1, 0, 0, 0, time.UTC),
		HashAlgorithm: "sha256",
	}
	hash, err := EventHash("", first)
	if err != nil {
		t.Fatalf("EventHash returned error: %v", err)
	}
	first.EventHash = hash
	second := audit.Event{
		ID:            "evt-2",
		EventType:     "audit",
		Action:        "record.create",
		ObjectType:    "record",
		ObjectID:      "r1",
		Result:        "success",
		CreatedAt:     time.Date(2026, 6, 10, 1, 1, 0, 0, time.UTC),
		PreviousHash:  first.EventHash,
		HashAlgorithm: "sha256",
	}
	secondHash, err := EventHash(first.EventHash, second)
	if err != nil {
		t.Fatalf("EventHash returned error: %v", err)
	}
	second.EventHash = secondHash
	result := VerifyAuditChain([]audit.Event{first, second})
	if result.Status != AuditIntegrityVerified || result.VerifiedEvents != 2 {
		t.Fatalf("expected verified chain, got %#v", result)
	}
	second.PreviousHash = "tampered"
	result = VerifyAuditChain([]audit.Event{first, second})
	if result.Status != AuditIntegrityBroken {
		t.Fatalf("expected broken chain, got %#v", result)
	}
}

func TestBackupEncryptionPolicy(t *testing.T) {
	policy := EvaluateBackupEncryption("disabled", true, "")
	if policy.Status != "non_compliant" {
		t.Fatalf("expected non_compliant, got %#v", policy)
	}
	policy = EvaluateBackupEncryption("file-key", false, "/run/hexdns/backup.key")
	if policy.Status != "configured" {
		t.Fatalf("expected configured, got %#v", policy)
	}
}

func TestBackupEncryptionPolicyRejectsUnusableConfiguration(t *testing.T) {
	policy := EvaluateBackupEncryption("file-key", true, "   ")
	if policy.Status != "non_compliant" {
		t.Fatalf("whitespace file-key path status = %q, want non_compliant: %#v", policy.Status, policy)
	}
	if policy.KeyFileConfigured {
		t.Fatalf("whitespace file-key path should not be marked configured: %#v", policy)
	}
	if !strings.Contains(strings.ToLower(policy.Warning), "key file") {
		t.Fatalf("whitespace file-key warning should mention key file, got %q", policy.Warning)
	}

	policy = EvaluateBackupEncryption("kms", true, "/run/hexdns/backup.key")
	if policy.Status != "non_compliant" {
		t.Fatalf("unsupported backup encryption mode status = %q, want non_compliant: %#v", policy.Status, policy)
	}
	if !strings.Contains(strings.ToLower(policy.Warning), "unsupported") {
		t.Fatalf("unsupported mode warning should mention unsupported mode, got %q", policy.Warning)
	}
}

func TestMFAPolicyStatusReportsTOTPEnrollmentState(t *testing.T) {
	policy := MFAPolicyStatus(true, true, 0)
	if !policy.Enabled || !policy.RequiredForAdmins {
		t.Fatalf("expected enabled admin-required policy flags, got %#v", policy)
	}
	if policy.Status != "enrollment_required" {
		t.Fatalf("enabled MFA status without enrolled users = %q, want enrollment_required", policy.Status)
	}
	if policy.Warning == "" {
		t.Fatal("enabled MFA without enrolled users must keep a warning")
	}
	warning := strings.ToLower(policy.Warning)
	for _, fragment := range []string{"enabled", "no active", "totp"} {
		if !strings.Contains(warning, fragment) {
			t.Fatalf("enabled MFA warning missing %q: %q", fragment, policy.Warning)
		}
	}
	if len(policy.SupportedMethods) != 1 || policy.SupportedMethods[0] != "totp" {
		t.Fatalf("enabled MFA methods = %#v, want TOTP", policy.SupportedMethods)
	}
	if len(policy.ExternalMethods) != 1 || policy.ExternalMethods[0] != "webauthn" {
		t.Fatalf("external MFA methods = %#v, want WebAuthn boundary", policy.ExternalMethods)
	}
	externalNote := strings.ToLower(policy.ExternalMethodsNote)
	for _, fragment := range []string{"webauthn", "external", "oidc"} {
		if !strings.Contains(externalNote, fragment) {
			t.Fatalf("external MFA note missing %q: %q", fragment, policy.ExternalMethodsNote)
		}
	}

	configured := MFAPolicyStatus(true, true, 1)
	if configured.Status != "configured" || configured.Warning != "" || configured.EnrolledUsers != 1 {
		t.Fatalf("configured MFA policy = %#v, want configured without warning", configured)
	}

	disabled := MFAPolicyStatus(false, false, 0)
	if disabled.Status != "disabled" || disabled.Warning == "" {
		t.Fatalf("disabled MFA policy should remain disabled with warning, got %#v", disabled)
	}
}

func TestDefaultIdentityProvidersDoesNotOverclaimFoundations(t *testing.T) {
	providers := DefaultIdentityProviders("ldap", true, true)
	byType := map[string]IdentityProvider{}
	for _, provider := range providers {
		byType[provider.Type] = provider
	}

	local := byType["local"]
	if local.Enabled || local.Status != "disabled" {
		t.Fatalf("local provider should be disabled while LDAP is active, got %#v", local)
	}
	if warning := strings.ToLower(local.Warning); !strings.Contains(warning, "unavailable") || !strings.Contains(warning, "non-local") {
		t.Fatalf("local provider warning should preserve non-local login boundary, got %q", local.Warning)
	}

	ldap := byType["ldap"]
	if !ldap.Enabled {
		t.Fatalf("active LDAP foundation should be enabled, got %#v", ldap)
	}
	if ldap.Status != "foundation_configured" {
		t.Fatalf("LDAP foundation status = %q, want foundation_configured", ldap.Status)
	}
	if warning := strings.ToLower(ldap.Warning); !strings.Contains(warning, "foundation") || !strings.Contains(warning, "bind") {
		t.Fatalf("LDAP foundation warning should preserve runtime boundary, got %q", ldap.Warning)
	}

	oidc := byType["oidc"]
	if oidc.Enabled {
		t.Fatalf("OIDC should not be enabled when LDAP is the active provider, got %#v", oidc)
	}
	if oidc.Status != "foundation_configured" {
		t.Fatalf("OIDC foundation status = %q, want foundation_configured", oidc.Status)
	}
	if warning := strings.ToLower(oidc.Warning); !strings.Contains(warning, "foundation") || !strings.Contains(warning, "runtime") {
		t.Fatalf("OIDC foundation warning should preserve runtime boundary, got %q", oidc.Warning)
	}

	disabledProviders := DefaultIdentityProviders("", false, false)
	for _, provider := range disabledProviders {
		if provider.Type == "ldap" || provider.Type == "oidc" {
			if provider.Status != "disabled" {
				t.Fatalf("disabled %s provider status = %q, want disabled", provider.Type, provider.Status)
			}
		}
	}
}

func TestContainsSecretMarker(t *testing.T) {
	if !ContainsSecretMarker("Authorization: Bearer abc") {
		t.Fatal("expected bearer marker")
	}
	if ContainsSecretMarker("ordinary operational status") {
		t.Fatal("unexpected secret marker")
	}
}
