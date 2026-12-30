package config

import (
	"reflect"
	"strings"
	"testing"
)

func TestLegacyAgentDeliveryCompatibilityCannotBeConfigured(t *testing.T) {
	t.Setenv("HEXDNS_ALLOW_LEGACY_AGENT_DELIVERY", "true")
	cfg, err := Load("development")
	if err != nil {
		t.Fatalf("Load Agent delivery config: %v", err)
	}
	if _, ok := reflect.TypeOf(cfg).FieldByName("AllowLegacyAgentDelivery"); ok {
		t.Fatal("legacy Agent delivery compatibility remains configurable")
	}
}

func TestRequiredAgentZoneDeliveryFencesNeedSignedExpiringState(t *testing.T) {
	t.Setenv("HEXDNS_REQUIRE_AGENT_ZONE_DELIVERY_FENCES", "true")
	t.Setenv("HEXDNS_DESIRED_STATE_SIGNING_ENABLED", "false")
	t.Setenv("HEXDNS_DESIRED_STATE_EXPIRY_ENFORCED", "false")
	if _, err := Load("development"); err == nil {
		t.Fatal("Load accepted required zone fences without signed and expiring desired state")
	}

	t.Setenv("HEXDNS_DESIRED_STATE_SIGNING_ENABLED", "true")
	t.Setenv("HEXDNS_DESIRED_STATE_EXPIRY_ENFORCED", "true")
	cfg, err := Load("development")
	if err != nil {
		t.Fatalf("Load rejected signed, expiring required zone fences: %v", err)
	}
	if !cfg.RequireAgentZoneDeliveryFences {
		t.Fatal("required zone delivery fence setting was not retained")
	}
}

func TestAgentZoneRecordSetsNeedRequiredZoneFences(t *testing.T) {
	t.Setenv("HEXDNS_ENABLE_AGENT_ZONE_RECORD_SETS", "true")
	t.Setenv("HEXDNS_REQUIRE_AGENT_ZONE_DELIVERY_FENCES", "false")
	if _, err := Load("development"); err == nil {
		t.Fatal("Load accepted zone record-set delivery without required zone fences")
	}

	t.Setenv("HEXDNS_REQUIRE_AGENT_ZONE_DELIVERY_FENCES", "true")
	t.Setenv("HEXDNS_DESIRED_STATE_SIGNING_ENABLED", "true")
	t.Setenv("HEXDNS_DESIRED_STATE_EXPIRY_ENFORCED", "true")
	cfg, err := Load("development")
	if err != nil {
		t.Fatalf("Load rejected fenced zone record-set delivery: %v", err)
	}
	if !cfg.EnableAgentZoneRecordSets || !cfg.RequireAgentZoneDeliveryFences {
		t.Fatalf("zone record-set delivery config = %#v", cfg)
	}
}

func TestDesiredStateEnvironmentMustBeExactSupportedValue(t *testing.T) {
	t.Setenv("HEXDNS_DESIRED_STATE_ENVIRONMENT", "staging")
	cfg, err := Load("development")
	if err != nil {
		t.Fatalf("Load rejected supported desired-state environment: %v", err)
	}
	if cfg.DesiredStateEnvironment != "staging" {
		t.Fatalf("DesiredStateEnvironment = %q, want staging", cfg.DesiredStateEnvironment)
	}

	for _, value := range []string{" production", "Production", "prod", "dev"} {
		t.Run(value, func(t *testing.T) {
			t.Setenv("HEXDNS_DESIRED_STATE_ENVIRONMENT", value)
			if _, err := Load("development"); err == nil {
				t.Fatalf("Load accepted malformed desired-state environment %q", value)
			}
		})
	}
}

func TestProductionDesiredStateEnvironmentRequiresSignedExpiringFencedCustody(t *testing.T) {
	base := map[string]string{
		"HEXDNS_DESIRED_STATE_ENVIRONMENT":                             "production",
		"HEXDNS_DESIRED_STATE_SIGNING_ENABLED":                         "true",
		"HEXDNS_DESIRED_STATE_EXPIRY_ENFORCED":                         "true",
		"HEXDNS_REQUIRE_AGENT_ZONE_DELIVERY_FENCES":                    "true",
		"HEXDNS_DESIRED_STATE_SIGNING_DEV_AUTO_CREATE":                 "false",
		"HEXDNS_DESIRED_STATE_SIGNING_PRIVATE_KEY_FILE":                "/etc/hexdns/signing/desired-state.key",
		"HEXDNS_DESIRED_STATE_SIGNING_PUBLIC_KEY_FILE":                 "/etc/hexdns/signing/desired-state.pub",
		"HEXDNS_SECURE_TRANSMISSION_SNAPSHOT_SIGNING_ENABLED":          "true",
		"HEXDNS_SECURE_TRANSMISSION_SNAPSHOT_SIGNING_DEV_AUTO_CREATE":  "false",
		"HEXDNS_SECURE_TRANSMISSION_SNAPSHOT_SIGNING_PRIVATE_KEY_FILE": "/etc/hexdns/signing/secure-transmission-snapshot.key",
		"HEXDNS_SECURE_TRANSMISSION_SNAPSHOT_SIGNING_PUBLIC_KEY_FILE":  "/etc/hexdns/signing/secure-transmission-snapshot.pub",
		"HEXDNS_SECURE_TRANSMISSION_SNAPSHOT_CLIENT_CERT_SHA256":       "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"HEXDNS_PKI_MODE":                          "external-ca",
		"HEXDNS_PKI_CA_CERT_FILE":                  "/etc/hexdns/pki/ca.crt",
		"HEXDNS_PKI_CA_KEY_FILE":                   "/etc/hexdns/pki/ca.key",
		"HEXDNS_PKI_DEV_AUTO_CREATE":               "false",
		"HEXDNS_TLS_ENABLED":                       "true",
		"HEXDNS_TLS_CERT_FILE":                     "/etc/hexdns/tls/manager.crt",
		"HEXDNS_TLS_KEY_FILE":                      "/etc/hexdns/tls/manager.key",
		"HEXDNS_TLS_CLIENT_CA_FILE":                "/etc/hexdns/tls/client-ca.crt",
		"HEXDNS_TLS_REQUIRE_CLIENT_CERT_FOR_AGENT": "true",
		"HEXDNS_ACME_DNS01_REQUIRE_AUTHORITATIVE":  "true",
		"HEXDNS_ACME_DNS01_AUTHORITATIVE_SERVER":   "auth.corp.internal.",
	}
	tests := []struct {
		name    string
		replace map[string]string
		wantErr bool
	}{
		{name: "valid production desired state"},
		{name: "signing disabled", replace: map[string]string{"HEXDNS_DESIRED_STATE_SIGNING_ENABLED": "false"}, wantErr: true},
		{name: "expiry disabled", replace: map[string]string{"HEXDNS_DESIRED_STATE_EXPIRY_ENFORCED": "false"}, wantErr: true},
		{name: "fences disabled", replace: map[string]string{"HEXDNS_REQUIRE_AGENT_ZONE_DELIVERY_FENCES": "false"}, wantErr: true},
		{name: "dev auto create enabled", replace: map[string]string{"HEXDNS_DESIRED_STATE_SIGNING_DEV_AUTO_CREATE": "true"}, wantErr: true},
		{name: "signing private key missing", replace: map[string]string{"HEXDNS_DESIRED_STATE_SIGNING_PRIVATE_KEY_FILE": ""}, wantErr: true},
		{name: "signing public key missing", replace: map[string]string{"HEXDNS_DESIRED_STATE_SIGNING_PUBLIC_KEY_FILE": ""}, wantErr: true},
		{name: "snapshot signing disabled", replace: map[string]string{"HEXDNS_SECURE_TRANSMISSION_SNAPSHOT_SIGNING_ENABLED": "false"}, wantErr: true},
		{name: "snapshot signing dev auto create enabled", replace: map[string]string{"HEXDNS_SECURE_TRANSMISSION_SNAPSHOT_SIGNING_DEV_AUTO_CREATE": "true"}, wantErr: true},
		{name: "snapshot signing private key missing", replace: map[string]string{"HEXDNS_SECURE_TRANSMISSION_SNAPSHOT_SIGNING_PRIVATE_KEY_FILE": ""}, wantErr: true},
		{name: "snapshot signing public key missing", replace: map[string]string{"HEXDNS_SECURE_TRANSMISSION_SNAPSHOT_SIGNING_PUBLIC_KEY_FILE": ""}, wantErr: true},
		{name: "snapshot signing key reused", replace: map[string]string{"HEXDNS_SECURE_TRANSMISSION_SNAPSHOT_SIGNING_PRIVATE_KEY_FILE": "/etc/hexdns/signing/desired-state.key"}, wantErr: true},
		{name: "snapshot reader client certificate missing", replace: map[string]string{"HEXDNS_SECURE_TRANSMISSION_SNAPSHOT_CLIENT_CERT_SHA256": ""}, wantErr: true},
		{name: "snapshot reader client certificate malformed", replace: map[string]string{"HEXDNS_SECURE_TRANSMISSION_SNAPSHOT_CLIENT_CERT_SHA256": "AAAA"}, wantErr: true},
		{name: "pki disabled", replace: map[string]string{"HEXDNS_PKI_MODE": "disabled"}, wantErr: true},
		{name: "pki dev local ca", replace: map[string]string{"HEXDNS_PKI_MODE": "dev-local-ca"}, wantErr: true},
		{name: "pki dev auto create enabled", replace: map[string]string{"HEXDNS_PKI_DEV_AUTO_CREATE": "true"}, wantErr: true},
		{name: "pki ca certificate missing", replace: map[string]string{"HEXDNS_PKI_CA_CERT_FILE": ""}, wantErr: true},
		{name: "pki ca key missing", replace: map[string]string{"HEXDNS_PKI_CA_KEY_FILE": ""}, wantErr: true},
		{name: "tls disabled", replace: map[string]string{"HEXDNS_TLS_ENABLED": "false"}, wantErr: true},
		{name: "agent client certificate disabled", replace: map[string]string{"HEXDNS_TLS_REQUIRE_CLIENT_CERT_FOR_AGENT": "false"}, wantErr: true},
		{name: "server certificate missing", replace: map[string]string{"HEXDNS_TLS_CERT_FILE": ""}, wantErr: true},
		{name: "server key missing", replace: map[string]string{"HEXDNS_TLS_KEY_FILE": ""}, wantErr: true},
		{name: "agent client ca missing", replace: map[string]string{"HEXDNS_TLS_CLIENT_CA_FILE": ""}, wantErr: true},
		{name: "acme authoritative observation disabled", replace: map[string]string{"HEXDNS_ACME_DNS01_REQUIRE_AUTHORITATIVE": "false"}, wantErr: true},
		{name: "acme authoritative server missing", replace: map[string]string{"HEXDNS_ACME_DNS01_AUTHORITATIVE_SERVER": ""}, wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			for key, value := range base {
				t.Setenv(key, value)
			}
			for key, value := range test.replace {
				t.Setenv(key, value)
			}
			cfg, err := Load("development")
			if test.wantErr {
				if err == nil {
					t.Fatal("Load accepted unsafe production desired-state environment")
				}
				return
			}
			if err != nil {
				t.Fatalf("Load rejected production desired-state environment: %v", err)
			}
			if cfg.DesiredStateEnvironment != "production" || !cfg.DesiredStateSigningEnabled || !cfg.DesiredStateExpiryEnforced || !cfg.RequireAgentZoneDeliveryFences || cfg.DesiredStateSigningDevAutoCreate || cfg.DesiredStateSigningPrivateKeyFile == "" || cfg.DesiredStateSigningPublicKeyFile == "" || cfg.PKIMode != "external-ca" || cfg.PKIDevAutoCreate || cfg.PKICACertFile == "" || cfg.PKICAKeyFile == "" || !cfg.TLSEnabled || !cfg.TLSRequireClientCertForAgent || cfg.TLSCertFile == "" || cfg.TLSKeyFile == "" || cfg.TLSClientCAFile == "" || !cfg.ACMEDNS01RequireAuthoritative || cfg.ACMEDNS01AuthoritativeServer == "" {
				t.Fatalf("unexpected production desired-state config: %#v", cfg)
			}
		})
	}
}

func TestAgentDeliverySecurityBooleansRequireExactLowercaseValues(t *testing.T) {
	tests := []struct {
		name  string
		key   string
		value string
	}{
		{name: "tls-enabled-uppercase", key: "HEXDNS_TLS_ENABLED", value: "TRUE"},
		{name: "tls-enabled-padded", key: "HEXDNS_TLS_ENABLED", value: " true "},
		{name: "tls-client-cert-uppercase", key: "HEXDNS_TLS_REQUIRE_CLIENT_CERT_FOR_AGENT", value: "FALSE"},
		{name: "tls-client-cert-whitespace", key: "HEXDNS_TLS_REQUIRE_CLIENT_CERT_FOR_AGENT", value: "\t"},
		{name: "desired-signing-uppercase", key: "HEXDNS_DESIRED_STATE_SIGNING_ENABLED", value: "TRUE"},
		{name: "desired-signing-padded", key: "HEXDNS_DESIRED_STATE_SIGNING_ENABLED", value: " true"},
		{name: "desired-signing-dev-auto-create-uppercase", key: "HEXDNS_DESIRED_STATE_SIGNING_DEV_AUTO_CREATE", value: "FALSE"},
		{name: "desired-expiry-uppercase", key: "HEXDNS_DESIRED_STATE_EXPIRY_ENFORCED", value: "TRUE"},
		{name: "required-zone-fences-uppercase", key: "HEXDNS_REQUIRE_AGENT_ZONE_DELIVERY_FENCES", value: "TRUE"},
		{name: "zone-record-sets-padded", key: "HEXDNS_ENABLE_AGENT_ZONE_RECORD_SETS", value: "true "},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv(test.key, test.value)
			if _, err := Load("development"); err == nil {
				t.Fatalf("Load accepted malformed %s=%q", test.key, test.value)
			} else if !strings.Contains(err.Error(), test.key) {
				t.Fatalf("Load error = %v, want %s", err, test.key)
			}
		})
	}
}

func TestAgentClientCertificateRequirementNeedsTLSListener(t *testing.T) {
	t.Setenv("HEXDNS_TLS_ENABLED", "false")
	t.Setenv("HEXDNS_TLS_REQUIRE_CLIENT_CERT_FOR_AGENT", "true")
	if _, err := Load("development"); err == nil {
		t.Fatal("Load accepted Agent client certificate enforcement without TLS")
	} else if !strings.Contains(err.Error(), "HEXDNS_TLS_ENABLED=true") {
		t.Fatalf("Load error = %v, want TLS listener requirement", err)
	}

	t.Setenv("HEXDNS_TLS_ENABLED", "true")
	if _, err := Load("development"); err == nil {
		t.Fatal("Load accepted Agent client certificate enforcement without a client CA")
	} else if !strings.Contains(err.Error(), "HEXDNS_TLS_CLIENT_CA_FILE") {
		t.Fatalf("Load error = %v, want client CA requirement", err)
	}

	t.Setenv("HEXDNS_TLS_CLIENT_CA_FILE", "/etc/hexdns/tls/client-ca.crt")
	cfg, err := Load("development")
	if err != nil {
		t.Fatalf("Load rejected Agent client certificate enforcement with TLS and client CA: %v", err)
	}
	if !cfg.TLSEnabled || !cfg.TLSRequireClientCertForAgent || cfg.TLSClientCAFile == "" {
		t.Fatalf("TLS Agent client certificate config = %#v", cfg)
	}
}

func TestACMEDNS01AuthoritativeObservationCanBeRequired(t *testing.T) {
	t.Setenv("HEXDNS_ACME_DNS01_REQUIRE_AUTHORITATIVE", "true")
	t.Setenv("HEXDNS_ACME_DNS01_AUTHORITATIVE_SERVER", "")
	if _, err := Load("development"); err == nil {
		t.Fatal("Load accepted required ACME authoritative observation without a server")
	}

	t.Setenv("HEXDNS_ACME_DNS01_AUTHORITATIVE_SERVER", "auth.corp.internal.")
	cfg, err := Load("development")
	if err != nil {
		t.Fatalf("Load rejected required ACME authoritative observation: %v", err)
	}
	if !cfg.ACMEDNS01RequireAuthoritative || cfg.ACMEDNS01AuthoritativeServer != "auth.corp.internal." {
		t.Fatalf("ACME authoritative observation config = %#v", cfg)
	}

	t.Setenv("HEXDNS_ACME_DNS01_AUTHORITATIVE_SERVER", "2001:db8::53")
	cfg, err = Load("development")
	if err != nil {
		t.Fatalf("Load rejected raw IP authoritative observation server: %v", err)
	}
	if cfg.ACMEDNS01AuthoritativeServer != "2001:db8::53" {
		t.Fatalf("ACME authoritative IP server = %#v", cfg)
	}

	t.Setenv("HEXDNS_ACME_DNS01_AUTHORITATIVE_PROTOCOL", "tcp")
	t.Setenv("HEXDNS_ACME_DNS01_AUTHORITATIVE_PORT", "5353")
	t.Setenv("HEXDNS_ACME_DNS01_AUTHORITATIVE_TIMEOUT_MS", "750")
	cfg, err = Load("development")
	if err != nil {
		t.Fatalf("Load rejected bounded ACME authoritative transport: %v", err)
	}
	if cfg.ACMEDNS01AuthoritativeProtocol != "tcp" || cfg.ACMEDNS01AuthoritativePort != 5353 || cfg.ACMEDNS01AuthoritativeTimeoutMS != 750 {
		t.Fatalf("ACME authoritative transport config = %#v", cfg)
	}

	t.Setenv("HEXDNS_ACME_DNS01_REQUIRE_AUTHORITATIVE", "not-a-boolean")
	if _, err := Load("development"); err == nil {
		t.Fatal("Load accepted invalid ACME authoritative observation flag")
	}
}

func TestACMEDNS01AuthoritativeObservationRejectsUnsafeTransport(t *testing.T) {
	tests := []struct {
		name      string
		env       map[string]string
		wantError string
	}{
		{name: "padded-server", env: map[string]string{"HEXDNS_ACME_DNS01_AUTHORITATIVE_SERVER": " auth.corp.internal."}},
		{name: "control-server", env: map[string]string{"HEXDNS_ACME_DNS01_AUTHORITATIVE_SERVER": "auth.corp.internal.\n"}},
		{name: "invalid-utf8-server", env: map[string]string{"HEXDNS_ACME_DNS01_AUTHORITATIVE_SERVER": "auth-" + string([]byte{0xff}) + ".corp.internal."}},
		{name: "replacement-rune-server", env: map[string]string{"HEXDNS_ACME_DNS01_AUTHORITATIVE_SERVER": "auth-\ufffd.corp.internal."}},
		{name: "uri-server", env: map[string]string{"HEXDNS_ACME_DNS01_AUTHORITATIVE_SERVER": "udp://auth.corp.internal."}},
		{name: "host-port-server", env: map[string]string{"HEXDNS_ACME_DNS01_AUTHORITATIVE_SERVER": "auth.corp.internal.:53"}},
		{name: "underscore-server", env: map[string]string{"HEXDNS_ACME_DNS01_AUTHORITATIVE_SERVER": "auth_dns.corp.internal."}},
		{name: "bad-label-server", env: map[string]string{"HEXDNS_ACME_DNS01_AUTHORITATIVE_SERVER": "-auth.corp.internal."}},
		{name: "overlong-server", env: map[string]string{"HEXDNS_ACME_DNS01_AUTHORITATIVE_SERVER": strings.Repeat("a", 64) + ".corp.internal."}},
		{name: "unspecified-ipv4-server", env: map[string]string{"HEXDNS_ACME_DNS01_AUTHORITATIVE_SERVER": "0.0.0.0"}},
		{name: "unspecified-ipv6-server", env: map[string]string{"HEXDNS_ACME_DNS01_AUTHORITATIVE_SERVER": "::"}},
		{name: "mapped-unspecified-ipv4-server", env: map[string]string{"HEXDNS_ACME_DNS01_AUTHORITATIVE_SERVER": "::ffff:0.0.0.0"}},
		{name: "multicast-ipv4-server", env: map[string]string{"HEXDNS_ACME_DNS01_AUTHORITATIVE_SERVER": "224.0.0.1"}},
		{name: "multicast-ipv6-server", env: map[string]string{"HEXDNS_ACME_DNS01_AUTHORITATIVE_SERVER": "ff02::1"}},
		{name: "mapped-multicast-ipv4-server", env: map[string]string{"HEXDNS_ACME_DNS01_AUTHORITATIVE_SERVER": "::ffff:224.0.0.1"}},
		{name: "padded-require-authoritative", env: map[string]string{"HEXDNS_ACME_DNS01_REQUIRE_AUTHORITATIVE": " true ", "HEXDNS_ACME_DNS01_AUTHORITATIVE_SERVER": "auth.corp.internal."}, wantError: "HEXDNS_ACME_DNS01_REQUIRE_AUTHORITATIVE"},
		{name: "whitespace-require-authoritative", env: map[string]string{"HEXDNS_ACME_DNS01_REQUIRE_AUTHORITATIVE": "\t", "HEXDNS_ACME_DNS01_AUTHORITATIVE_SERVER": "auth.corp.internal."}, wantError: "HEXDNS_ACME_DNS01_REQUIRE_AUTHORITATIVE"},
		{name: "uppercase-true-require-authoritative", env: map[string]string{"HEXDNS_ACME_DNS01_REQUIRE_AUTHORITATIVE": "TRUE", "HEXDNS_ACME_DNS01_AUTHORITATIVE_SERVER": "auth.corp.internal."}, wantError: "HEXDNS_ACME_DNS01_REQUIRE_AUTHORITATIVE"},
		{name: "uppercase-false-require-authoritative", env: map[string]string{"HEXDNS_ACME_DNS01_REQUIRE_AUTHORITATIVE": "FALSE"}, wantError: "HEXDNS_ACME_DNS01_REQUIRE_AUTHORITATIVE"},
		{name: "signed-port", env: map[string]string{"HEXDNS_ACME_DNS01_AUTHORITATIVE_PORT": "+53"}, wantError: "HEXDNS_ACME_DNS01_AUTHORITATIVE_PORT"},
		{name: "zero-port", env: map[string]string{"HEXDNS_ACME_DNS01_AUTHORITATIVE_PORT": "0"}},
		{name: "large-port", env: map[string]string{"HEXDNS_ACME_DNS01_AUTHORITATIVE_PORT": "65536"}},
		{name: "invalid-port", env: map[string]string{"HEXDNS_ACME_DNS01_AUTHORITATIVE_PORT": "dns"}},
		{name: "case-variant-protocol", env: map[string]string{"HEXDNS_ACME_DNS01_AUTHORITATIVE_PROTOCOL": "TCP"}},
		{name: "padded-protocol", env: map[string]string{"HEXDNS_ACME_DNS01_AUTHORITATIVE_PROTOCOL": " tcp"}},
		{name: "whitespace-protocol", env: map[string]string{"HEXDNS_ACME_DNS01_AUTHORITATIVE_PROTOCOL": "\t"}},
		{name: "invalid-protocol", env: map[string]string{"HEXDNS_ACME_DNS01_AUTHORITATIVE_PROTOCOL": "https"}},
		{name: "signed-timeout", env: map[string]string{"HEXDNS_ACME_DNS01_AUTHORITATIVE_TIMEOUT_MS": "+750"}, wantError: "HEXDNS_ACME_DNS01_AUTHORITATIVE_TIMEOUT_MS"},
		{name: "zero-timeout", env: map[string]string{"HEXDNS_ACME_DNS01_AUTHORITATIVE_TIMEOUT_MS": "0"}},
		{name: "large-timeout", env: map[string]string{"HEXDNS_ACME_DNS01_AUTHORITATIVE_TIMEOUT_MS": "60001"}},
		{name: "invalid-timeout", env: map[string]string{"HEXDNS_ACME_DNS01_AUTHORITATIVE_TIMEOUT_MS": "soon"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			for key, value := range test.env {
				t.Setenv(key, value)
			}
			if _, err := Load("development"); err == nil {
				t.Fatal("Load accepted unsafe ACME authoritative transport")
			} else if test.wantError != "" && !strings.Contains(err.Error(), test.wantError) {
				t.Fatalf("Load error = %v, want %s", err, test.wantError)
			}
		})
	}
}
