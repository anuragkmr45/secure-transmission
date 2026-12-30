package config

import (
	"strings"
	"testing"
)

func TestLoadOIDCActiveRequiresFailClosedRuntimeConfiguration(t *testing.T) {
	t.Setenv("HEXDNS_IDENTITY_PROVIDER", "oidc")
	t.Setenv("HEXDNS_OIDC_ENABLED", "true")
	t.Setenv("HEXDNS_OIDC_REQUIRED_ACR_VALUES", "urn:hexdns:assurance:mfa")
	t.Setenv("HEXDNS_OIDC_MAX_AUTH_AGE_SECONDS", "900")
	for _, name := range []string{"HEXDNS_OIDC_ISSUER_URL", "HEXDNS_OIDC_AUDIENCE", "HEXDNS_OIDC_AUTHORIZED_PARTY", "HEXDNS_OIDC_JWKS_URL"} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("HEXDNS_OIDC_ISSUER_URL", "https://keycloak.test/realms/hexdns")
			t.Setenv("HEXDNS_OIDC_AUDIENCE", "hexdns-manager")
			t.Setenv("HEXDNS_OIDC_AUTHORIZED_PARTY", "hexdns-console")
			t.Setenv("HEXDNS_OIDC_JWKS_URL", "https://keycloak.test/realms/hexdns/protocol/openid-connect/certs")
			t.Setenv(name, "")
			_, err := Load("development")
			if err == nil || !strings.Contains(err.Error(), name) {
				t.Fatalf("Load() error = %v, want %s", err, name)
			}
		})
	}
}

func TestLoadLDAPActiveRequiresRuntimeBindLoginConfiguration(t *testing.T) {
	t.Setenv("HEXDNS_IDENTITY_PROVIDER", "ldap")
	t.Setenv("HEXDNS_LDAP_ENABLED", "true")

	_, err := Load("development")
	if err == nil || !strings.Contains(err.Error(), "HEXDNS_LDAP_URL") {
		t.Fatalf("Load() error = %v, want HEXDNS_LDAP_URL", err)
	}

	t.Setenv("HEXDNS_LDAP_URL", "ldaps://ldap.example.test")
	_, err = Load("development")
	if err == nil || !strings.Contains(err.Error(), "HEXDNS_LDAP_USER_DN_TEMPLATE") {
		t.Fatalf("Load() error = %v, want HEXDNS_LDAP_USER_DN_TEMPLATE", err)
	}

	t.Setenv("HEXDNS_LDAP_USER_DN_TEMPLATE", "uid=%s,ou=People,dc=example,dc=test")
	t.Setenv("HEXDNS_LDAP_TIMEOUT_SECONDS", "31")
	_, err = Load("development")
	if err == nil || !strings.Contains(err.Error(), "HEXDNS_LDAP_TIMEOUT_SECONDS") {
		t.Fatalf("Load() error = %v, want HEXDNS_LDAP_TIMEOUT_SECONDS", err)
	}

	t.Setenv("HEXDNS_LDAP_TIMEOUT_SECONDS", "5")
	cfg, err := Load("development")
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.IdentityProvider != "ldap" || !cfg.LDAPEnabled || cfg.LDAPURL != "ldaps://ldap.example.test" || cfg.LDAPUserDNTemplate == "" {
		t.Fatalf("LDAP config = %#v", cfg)
	}
}

func TestLoadOIDCActiveRequiresAuthenticationAssurancePolicy(t *testing.T) {
	setValidOIDCEnvironment(t)

	tests := []struct {
		name        string
		environment map[string]string
		wantError   string
	}{
		{
			name: "missing selector",
			environment: map[string]string{
				"HEXDNS_OIDC_REQUIRED_ACR_VALUES": "",
				"HEXDNS_OIDC_REQUIRED_AMR_VALUES": "",
			},
			wantError: "HEXDNS_OIDC_REQUIRED_ACR_VALUES",
		},
		{
			name: "invalid maximum age",
			environment: map[string]string{
				"HEXDNS_OIDC_MAX_AUTH_AGE_SECONDS": "0",
			},
			wantError: "HEXDNS_OIDC_MAX_AUTH_AGE_SECONDS",
		},
		{
			name: "malformed exact selector list",
			environment: map[string]string{
				"HEXDNS_OIDC_REQUIRED_ACR_VALUES": "urn:hexdns:mfa  urn:hexdns:hardware",
			},
			wantError: "HEXDNS_OIDC_REQUIRED_ACR_VALUES",
		},
		{
			name: "duplicate exact selector",
			environment: map[string]string{
				"HEXDNS_OIDC_REQUIRED_ACR_VALUES": "urn:hexdns:mfa urn:hexdns:mfa",
			},
			wantError: "HEXDNS_OIDC_REQUIRED_ACR_VALUES",
		},
		{
			name: "oversized exact selector",
			environment: map[string]string{
				"HEXDNS_OIDC_REQUIRED_ACR_VALUES": strings.Repeat("x", 257),
			},
			wantError: "HEXDNS_OIDC_REQUIRED_ACR_VALUES",
		},
		{
			name: "too many exact selectors",
			environment: map[string]string{
				"HEXDNS_OIDC_REQUIRED_ACR_VALUES": "a b c d e f g h i j k l m n o p q",
			},
			wantError: "HEXDNS_OIDC_REQUIRED_ACR_VALUES",
		},
		{
			name: "maximum age above bound",
			environment: map[string]string{
				"HEXDNS_OIDC_MAX_AUTH_AGE_SECONDS": "86401",
			},
			wantError: "HEXDNS_OIDC_MAX_AUTH_AGE_SECONDS",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for name, value := range tt.environment {
				t.Setenv(name, value)
			}
			_, err := Load("development")
			if err == nil || !strings.Contains(err.Error(), tt.wantError) {
				t.Fatalf("Load() error = %v, want %s", err, tt.wantError)
			}
		})
	}
}

func TestLoadOIDCActiveParsesExactAuthenticationAssurancePolicy(t *testing.T) {
	setValidOIDCEnvironment(t)
	t.Setenv("HEXDNS_OIDC_REQUIRED_ACR_VALUES", "urn:hexdns:assurance:mfa urn:hexdns:assurance:hardware")
	t.Setenv("HEXDNS_OIDC_REQUIRED_AMR_VALUES", "pwd otp")
	t.Setenv("HEXDNS_OIDC_MAX_AUTH_AGE_SECONDS", "120")

	cfg, err := Load("development")
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if strings.Join(cfg.OIDCRequiredACRValues, "|") != "urn:hexdns:assurance:mfa|urn:hexdns:assurance:hardware" {
		t.Fatalf("OIDCRequiredACRValues = %#v", cfg.OIDCRequiredACRValues)
	}
	if strings.Join(cfg.OIDCRequiredAMRValues, "|") != "pwd|otp" {
		t.Fatalf("OIDCRequiredAMRValues = %#v", cfg.OIDCRequiredAMRValues)
	}
	if cfg.OIDCMaxAuthenticationAgeSeconds != 120 {
		t.Fatalf("OIDCMaxAuthenticationAgeSeconds = %d", cfg.OIDCMaxAuthenticationAgeSeconds)
	}
}

func TestLoadOIDCInactivePreservesSecureDisabledDefault(t *testing.T) {
	t.Setenv("HEXDNS_IDENTITY_PROVIDER", "local")
	t.Setenv("HEXDNS_OIDC_ENABLED", "false")
	cfg, err := Load("development")
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.OIDCEnabled || cfg.IdentityProvider != "local" || cfg.OIDCAllowInsecureHTTP {
		t.Fatalf("OIDC defaults = %#v", cfg)
	}
}

func setValidOIDCEnvironment(t *testing.T) {
	t.Helper()
	t.Setenv("HEXDNS_IDENTITY_PROVIDER", "oidc")
	t.Setenv("HEXDNS_OIDC_ENABLED", "true")
	t.Setenv("HEXDNS_OIDC_ISSUER_URL", "https://keycloak.test/realms/hexdns")
	t.Setenv("HEXDNS_OIDC_AUDIENCE", "hexdns-manager")
	t.Setenv("HEXDNS_OIDC_AUTHORIZED_PARTY", "hexdns-console")
	t.Setenv("HEXDNS_OIDC_JWKS_URL", "https://keycloak.test/realms/hexdns/protocol/openid-connect/certs")
	t.Setenv("HEXDNS_OIDC_REQUIRED_ACR_VALUES", "urn:hexdns:assurance:mfa")
	t.Setenv("HEXDNS_OIDC_MAX_AUTH_AGE_SECONDS", "900")
}
