package security

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"
	"unicode"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/rbac"
)

const (
	PolicyModeWarn    = "warn"
	PolicyModeEnforce = "enforce"

	AuditHashAlgorithm = "sha256-v2"
)

type PasswordPolicy struct {
	MinLength        int    `json:"minLength"`
	RequireUpper     bool   `json:"requireUpper"`
	RequireLower     bool   `json:"requireLower"`
	RequireDigit     bool   `json:"requireDigit"`
	RequireSymbol    bool   `json:"requireSymbol"`
	BlockUsername    bool   `json:"blockUsername"`
	MaxAgeDays       int    `json:"maxAgeDays"`
	HistoryCount     int    `json:"historyCount"`
	Mode             string `json:"mode"`
	EffectiveEnforce bool   `json:"effectiveEnforce"`
}

type PasswordValidation struct {
	Valid    bool     `json:"valid"`
	Mode     string   `json:"mode"`
	Errors   []string `json:"errors,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
}

func (p PasswordPolicy) Normalize() PasswordPolicy {
	if p.MinLength <= 0 {
		p.MinLength = 14
	}
	if p.HistoryCount < 0 {
		p.HistoryCount = 0
	}
	if p.Mode != PolicyModeEnforce {
		p.Mode = PolicyModeWarn
	}
	p.EffectiveEnforce = p.Mode == PolicyModeEnforce
	return p
}

func (p PasswordPolicy) Validate(username string, password string) PasswordValidation {
	p = p.Normalize()
	issues := make([]string, 0, 6)
	if len([]rune(password)) < p.MinLength {
		issues = append(issues, "password must meet minimum length")
	}
	var hasUpper, hasLower, hasDigit, hasSymbol bool
	for _, r := range password {
		switch {
		case unicode.IsUpper(r):
			hasUpper = true
		case unicode.IsLower(r):
			hasLower = true
		case unicode.IsDigit(r):
			hasDigit = true
		case unicode.IsPunct(r) || unicode.IsSymbol(r):
			hasSymbol = true
		}
	}
	if p.RequireUpper && !hasUpper {
		issues = append(issues, "password must include an uppercase letter")
	}
	if p.RequireLower && !hasLower {
		issues = append(issues, "password must include a lowercase letter")
	}
	if p.RequireDigit && !hasDigit {
		issues = append(issues, "password must include a digit")
	}
	if p.RequireSymbol && !hasSymbol {
		issues = append(issues, "password must include a symbol")
	}
	username = strings.ToLower(strings.TrimSpace(username))
	if p.BlockUsername && username != "" && strings.Contains(strings.ToLower(password), username) {
		issues = append(issues, "password must not contain the username")
	}
	result := PasswordValidation{Valid: len(issues) == 0 || p.Mode == PolicyModeWarn, Mode: p.Mode}
	if p.Mode == PolicyModeEnforce {
		result.Errors = issues
	} else {
		result.Warnings = issues
	}
	return result
}

type AuditIntegrityStatus string

const (
	AuditIntegrityVerified     AuditIntegrityStatus = "verified"
	AuditIntegrityBroken       AuditIntegrityStatus = "broken"
	AuditIntegrityUnverifiable AuditIntegrityStatus = "unverifiable"
)

type AuditIntegrityResult struct {
	Status             AuditIntegrityStatus `json:"status"`
	VerifiedEvents     int                  `json:"verifiedEvents"`
	LegacyEvents       int                  `json:"legacyEvents"`
	BrokenAtEventID    string               `json:"brokenAtEventId,omitempty"`
	Message            string               `json:"message"`
	GeneratedAt        string               `json:"generatedAt"`
	HashAlgorithm      string               `json:"hashAlgorithm,omitempty"`
	LastVerifiableHash string               `json:"lastVerifiableHash,omitempty"`
}

func EventHash(previousHash string, event audit.Event) (string, error) {
	createdAt := event.CreatedAt.UTC().Truncate(time.Microsecond)
	payload := map[string]any{
		"previousHash":     previousHash,
		"eventType":        event.EventType,
		"actorUserId":      event.ActorUserID,
		"actorId":          event.ActorID,
		"actorType":        event.ActorType,
		"actorDisplayName": event.ActorDisplayName,
		"action":           event.Action,
		"objectType":       event.ObjectType,
		"objectId":         event.ObjectID,
		"idempotencyKey":   event.IdempotencyKey,
		"beforeValue":      canonicalAuditValue(event.BeforeValue),
		"afterValue":       canonicalAuditValue(event.AfterValue),
		"diff":             canonicalAuditValue(event.Diff),
		"result":           firstNonEmpty(event.Result, "success"),
		"errorCode":        event.ErrorCode,
		"errorMessage":     event.ErrorMessage,
		"createdAt":        createdAt.Format(time.RFC3339Nano),
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

func VerifyAuditChain(events []audit.Event) AuditIntegrityResult {
	result := AuditIntegrityResult{
		Status:        AuditIntegrityVerified,
		Message:       "audit hash chain verified",
		GeneratedAt:   time.Now().UTC().Format(time.RFC3339Nano),
		HashAlgorithm: AuditHashAlgorithm,
	}
	var previous string
	for _, event := range events {
		if event.EventHash == "" || event.HashAlgorithm == "" {
			result.LegacyEvents++
			continue
		}
		if event.HashAlgorithm != "sha256" {
			if event.HashAlgorithm != AuditHashAlgorithm {
				result.Status = AuditIntegrityBroken
				result.BrokenAtEventID = event.ID
				result.Message = "unsupported audit hash algorithm"
				return result
			}
		}
		if event.PreviousHash != previous {
			result.Status = AuditIntegrityBroken
			result.BrokenAtEventID = event.ID
			result.Message = "audit previous hash mismatch"
			return result
		}
		expected, err := EventHash(event.PreviousHash, event)
		if err != nil || expected != event.EventHash {
			if event.HashAlgorithm == "sha256" {
				result.LegacyEvents++
				previous = event.EventHash
				continue
			}
			result.Status = AuditIntegrityBroken
			result.BrokenAtEventID = event.ID
			result.Message = "audit event hash mismatch"
			return result
		}
		previous = event.EventHash
		result.VerifiedEvents++
		result.LastVerifiableHash = previous
	}
	if result.VerifiedEvents == 0 && result.LegacyEvents > 0 {
		result.Status = AuditIntegrityUnverifiable
		result.Message = "audit events predate hash-chain enforcement"
	}
	return result
}

func canonicalAuditValue(value any) string {
	if value == nil {
		return ""
	}
	data, err := json.Marshal(value)
	if err != nil {
		return ""
	}
	var decoded any
	if err := json.Unmarshal(data, &decoded); err != nil {
		return string(data)
	}
	data, err = json.Marshal(decoded)
	if err != nil {
		return ""
	}
	return string(data)
}

type SecretScanFinding struct {
	Path    string `json:"path"`
	Line    int    `json:"line,omitempty"`
	Kind    string `json:"kind"`
	Message string `json:"message"`
}

type IdentityProvider struct {
	ID            string         `json:"id"`
	Type          string         `json:"type"`
	Name          string         `json:"name"`
	Enabled       bool           `json:"enabled"`
	Profile       string         `json:"profile,omitempty"`
	IssuerURL     string         `json:"issuerUrl,omitempty"`
	LDAPURL       string         `json:"ldapUrl,omitempty"`
	BaseDN        string         `json:"baseDn,omitempty"`
	BindDN        string         `json:"bindDn,omitempty"`
	GroupMappings []GroupMapping `json:"groupMappings,omitempty"`
	Status        string         `json:"status"`
	Warning       string         `json:"warning,omitempty"`
	CreatedAt     string         `json:"createdAt,omitempty"`
}

const IdentityProviderStatusFoundationConfigured = "foundation_configured"

type GroupMapping struct {
	ExternalGroup string `json:"externalGroup"`
	Role          string `json:"role"`
}

type IdentityProviderTestResult struct {
	ProviderID string   `json:"providerId"`
	Type       string   `json:"type"`
	Status     string   `json:"status"`
	Message    string   `json:"message"`
	Warnings   []string `json:"warnings,omitempty"`
	TestedAt   string   `json:"testedAt"`
}

type GroupMappingValidation struct {
	Valid    bool     `json:"valid"`
	Warnings []string `json:"warnings,omitempty"`
	Errors   []string `json:"errors,omitempty"`
}

type MFAPolicy struct {
	Enabled             bool     `json:"enabled"`
	RequiredForAdmins   bool     `json:"requiredForAdmins"`
	SupportedMethods    []string `json:"supportedMethods"`
	ExternalMethods     []string `json:"externalMethods,omitempty"`
	ExternalMethodsNote string   `json:"externalMethodsNote,omitempty"`
	Status              string   `json:"status"`
	EnrolledUsers       int      `json:"enrolledUsers,omitempty"`
	Warning             string   `json:"warning,omitempty"`
}

type AuditAnchor struct {
	ID             string `json:"id"`
	ExportHash     string `json:"exportHash"`
	Algorithm      string `json:"algorithm"`
	Location       string `json:"location"`
	Mode           string `json:"mode"`
	AnchoredAt     string `json:"anchoredAt"`
	VerifiedEvents int    `json:"verifiedEvents"`
	LegacyEvents   int    `json:"legacyEvents"`
}

func DefaultIdentityProviders(active string, ldapEnabled bool, oidcEnabled bool) []IdentityProvider {
	active = strings.TrimSpace(strings.ToLower(active))
	if active == "" {
		active = "local"
	}
	localStatus := "disabled"
	localWarning := "local password login is unavailable while a non-local identity provider is active"
	if active == "local" {
		localStatus = "active"
		localWarning = "local password auth is active"
	}
	return []IdentityProvider{
		{ID: "local", Type: "local", Name: "Local users", Enabled: active == "local", Status: localStatus, Warning: localWarning},
		{ID: "ldap", Type: "ldap", Name: "LDAP/Active Directory", Enabled: ldapEnabled && active == "ldap", Profile: "ad/freeipa-ready", Status: foundationStatus(ldapEnabled), Warning: "LDAP foundation configuration is present only when explicitly enabled; runtime bind/login remains disabled unless a configured LDAP authenticator is active"},
		{ID: "oidc", Type: "oidc", Name: "OIDC", Enabled: oidcEnabled && active == "oidc", Status: foundationStatus(oidcEnabled), Warning: "OIDC foundation configuration remains runtime-disabled unless a signed-token authenticator is configured"},
	}
}

func MFAPolicyStatus(enabled bool, requiredForAdmins bool, enrolledUsers int) MFAPolicy {
	status := "disabled"
	warning := "MFA is disabled; production deployments should enable an external MFA-capable identity provider"
	methods := []string{"totp"}
	if enabled {
		status = "configured"
		warning = ""
		if enrolledUsers == 0 {
			status = "enrollment_required"
			warning = "MFA is enabled, but no active HexDNS TOTP credentials are enrolled yet"
		}
	}
	return MFAPolicy{
		Enabled:             enabled,
		RequiredForAdmins:   requiredForAdmins,
		SupportedMethods:    methods,
		ExternalMethods:     []string{"webauthn"},
		ExternalMethodsNote: "WebAuthn/passkey enrollment is external to HexDNS Manager; use an OIDC or upstream identity provider for browser-bound WebAuthn assurance.",
		Status:              status,
		EnrolledUsers:       enrolledUsers,
		Warning:             warning,
	}
}

func ValidateGroupMappings(mappings []GroupMapping) GroupMappingValidation {
	result := GroupMappingValidation{Valid: true}
	seen := map[string]bool{}
	for _, mapping := range mappings {
		group := strings.TrimSpace(mapping.ExternalGroup)
		role := strings.TrimSpace(mapping.Role)
		if group == "" {
			result.Valid = false
			result.Errors = append(result.Errors, "external group is required")
		}
		if role == "" {
			result.Valid = false
			result.Errors = append(result.Errors, "role is required")
		} else if _, ok := rbac.RoleByName(role); !ok {
			result.Valid = false
			result.Errors = append(result.Errors, "role is unknown")
		}
		key := strings.ToLower(group)
		if seen[key] {
			result.Warnings = append(result.Warnings, "duplicate external group mapping")
		}
		seen[key] = true
	}
	return result
}

func foundationStatus(enabled bool) string {
	if enabled {
		return IdentityProviderStatusFoundationConfigured
	}
	return "disabled"
}

func ContainsSecretMarker(value string) bool {
	lower := strings.ToLower(value)
	markers := []string{
		"-----begin private key-----",
		"-----begin rsa private key-----",
		"-----begin ec private key-----",
		"bearer ",
		"password=",
		"db_password",
		"api_key",
		"private_key",
		"node_credential",
		"enrollment_token",
		"tsig_secret",
	}
	for _, marker := range markers {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

type BackupEncryptionPolicy struct {
	Mode              string `json:"mode"`
	RequireEncryption bool   `json:"requireEncryption"`
	KeyFileConfigured bool   `json:"keyFileConfigured"`
	Status            string `json:"status"`
	Warning           string `json:"warning,omitempty"`
}

func EvaluateBackupEncryption(mode string, require bool, keyFile string) BackupEncryptionPolicy {
	mode = strings.TrimSpace(mode)
	keyFileConfigured := strings.TrimSpace(keyFile) != ""
	if mode == "" {
		mode = "disabled"
	}
	policy := BackupEncryptionPolicy{Mode: mode, RequireEncryption: require, KeyFileConfigured: keyFileConfigured}
	switch {
	case mode == "disabled" && require:
		policy.Status = "non_compliant"
		policy.Warning = "backup encryption is required but disabled"
	case mode == "disabled":
		policy.Status = "warning"
		policy.Warning = "backup encryption is disabled"
	case mode == "file-key" && !keyFileConfigured:
		policy.Status = "non_compliant"
		policy.Warning = "backup encryption file-key mode requires a key file"
	case mode == "dev-auto" && !keyFileConfigured:
		policy.Status = "non_compliant"
		policy.Warning = "backup encryption dev-auto mode requires a key file"
	case mode == "file-key" || mode == "dev-auto":
		policy.Status = "configured"
	default:
		policy.Status = "non_compliant"
		policy.Warning = "unsupported backup encryption mode"
	}
	return policy
}

type BreakGlassStatus struct {
	Enabled       bool   `json:"enabled"`
	Active        bool   `json:"active"`
	LocalRequired bool   `json:"localRequired"`
	ActivatedBy   string `json:"activatedBy,omitempty"`
	ActivatedAt   string `json:"activatedAt,omitempty"`
	ExpiresAt     string `json:"expiresAt,omitempty"`
	RemainingSecs int64  `json:"remainingSeconds,omitempty"`
	Warning       string `json:"warning,omitempty"`
}

type ComplianceSummary struct {
	GeneratedAt               string                 `json:"generatedAt"`
	PasswordPolicy            PasswordPolicy         `json:"passwordPolicy"`
	LockoutPolicy             map[string]any         `json:"lockoutPolicy"`
	SessionPolicy             map[string]any         `json:"sessionPolicy"`
	APITokenPolicy            map[string]any         `json:"apiTokenPolicy"`
	Identity                  map[string]any         `json:"identity"`
	MFA                       MFAPolicy              `json:"mfa"`
	AuditIntegrity            AuditIntegrityResult   `json:"auditIntegrity"`
	BackupEncryption          BackupEncryptionPolicy `json:"backupEncryption"`
	BreakGlass                BreakGlassStatus       `json:"breakGlass"`
	DesiredStateSigning       map[string]any         `json:"desiredStateSigning"`
	TSIGCustody               map[string]any         `json:"tsigCustody"`
	NodeCertificates          map[string]any         `json:"nodeCertificates"`
	SupportBundleRedaction    map[string]any         `json:"supportBundleRedaction"`
	OfflineBundleVerification map[string]any         `json:"offlineBundleVerification"`
	OpenDecisions             []string               `json:"openDecisions,omitempty"`
	KnownGaps                 []string               `json:"knownGaps,omitempty"`
}

func ValidatePolicyMode(mode string) error {
	if mode == "" || mode == PolicyModeWarn || mode == PolicyModeEnforce {
		return nil
	}
	return errors.New("policy mode must be warn or enforce")
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}
