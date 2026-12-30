package config

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeTestDesiredStateSigningPublicKey(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "manager-signing.pub")
	writeTestDesiredStateSigningPublicKeyAt(t, path)
	return path
}

func writeTestDesiredStateSigningPublicKeyAt(t *testing.T, path string) {
	t.Helper()
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate test signing key: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		t.Fatalf("marshal test signing key: %v", err)
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o644); err != nil {
		t.Fatalf("write test signing key: %v", err)
	}
}

func TestDefaultPollingConfigurationIsBounded(t *testing.T) {
	cfg := Default()
	if cfg.RuntimeProfile != runtimeProfileLab {
		t.Fatalf("unexpected runtime profile default: %q", cfg.RuntimeProfile)
	}
	if cfg.ExpectedEnvironment != "lab" {
		t.Fatalf("unexpected expected environment default: %q", cfg.ExpectedEnvironment)
	}
	if cfg.PollIntervalSeconds != 30 || cfg.PollJitterPercent != 20 || cfg.PollRetryMinSeconds != 2 || cfg.PollRetryMaxSeconds != 60 {
		t.Fatalf("unexpected polling defaults: %#v", cfg)
	}
	if !cfg.RequireDNSProbeSuccess {
		t.Fatal("real apply must require a successful required DNS probe by default")
	}
	if cfg.CertificateRenewalEnabled {
		t.Fatal("certificate renewal must remain opt-in")
	}
	if !cfg.NodeCredentialRotationEnabled {
		t.Fatal("node credential rotation should be enabled by default when Manager records an expiry")
	}
	if cfg.NodeCredentialRotationIntervalSeconds != 3600 || cfg.NodeCredentialRotationWindowSeconds != 7*24*60*60 {
		t.Fatalf("unexpected node credential rotation defaults: %#v", cfg)
	}
	if cfg.CertificateKeyRotationEnabled {
		t.Fatal("certificate key rotation must remain opt-in")
	}
	if cfg.CertificateRenewalIntervalSeconds != 3600 || cfg.CertificateRenewalWindowSeconds != 30*24*60*60 {
		t.Fatalf("unexpected certificate renewal defaults: %#v", cfg)
	}
	if cfg.RequireMTLS {
		t.Fatal("RequireMTLS must remain opt-in for lab and developer compatibility")
	}
	if cfg.RequireZoneDeliveryFences {
		t.Fatal("RequireZoneDeliveryFences must remain opt-in for lab and developer compatibility")
	}
	if cfg.ZoneWriterEnabled {
		t.Fatal("ZoneWriterEnabled must remain opt-in for lab and developer compatibility")
	}
	if cfg.ZoneWriterSocketPath != "" {
		t.Fatalf("unexpected default zone writer socket path: %q", cfg.ZoneWriterSocketPath)
	}
	if cfg.AllowInsecureHTTP {
		t.Fatal("AllowInsecureHTTP must remain opt-in")
	}
	if cfg.MetricsHTTPEndpointEnabled {
		t.Fatal("HTTP metrics endpoint must remain opt-in")
	}
}

func TestLoadBoundsNodeCredentialRotationConfiguration(t *testing.T) {
	for _, test := range []struct {
		name  string
		env   string
		value string
	}{
		{name: "interval too low", env: "HEXDNS_AGENT_NODE_CREDENTIAL_ROTATION_INTERVAL_SECONDS", value: "59"},
		{name: "interval non-numeric", env: "HEXDNS_AGENT_NODE_CREDENTIAL_ROTATION_INTERVAL_SECONDS", value: "not-a-number"},
		{name: "window too low", env: "HEXDNS_AGENT_NODE_CREDENTIAL_ROTATION_WINDOW_SECONDS", value: "59"},
		{name: "window less than interval", env: "HEXDNS_AGENT_NODE_CREDENTIAL_ROTATION_WINDOW_SECONDS", value: "3599"},
		{name: "enabled bool", env: "HEXDNS_AGENT_NODE_CREDENTIAL_ROTATION_ENABLED", value: "TRUE"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv(test.env, test.value)
			if _, err := Load(""); err == nil {
				t.Fatal("Load accepted unsafe node credential rotation configuration")
			}
		})
	}

	t.Setenv("HEXDNS_AGENT_NODE_CREDENTIAL_ROTATION_INTERVAL_SECONDS", "120")
	t.Setenv("HEXDNS_AGENT_NODE_CREDENTIAL_ROTATION_WINDOW_SECONDS", "600")
	t.Setenv("HEXDNS_AGENT_NODE_CREDENTIAL_ROTATION_ENABLED", "false")
	cfg, err := Load("")
	if err != nil {
		t.Fatalf("Load rejected bounded node credential rotation configuration: %v", err)
	}
	if cfg.NodeCredentialRotationEnabled || cfg.NodeCredentialRotationIntervalSeconds != 120 || cfg.NodeCredentialRotationWindowSeconds != 600 {
		t.Fatalf("unexpected node credential rotation configuration: %#v", cfg)
	}
}

func TestLoadAcceptsNodeCredentialFileAndRejectsAmbiguousCredentialCustody(t *testing.T) {
	credentialPath := filepath.Join(t.TempDir(), "node-credential")
	path := filepath.Join(t.TempDir(), "agent.json")
	if err := os.WriteFile(path, []byte(fmt.Sprintf(`{"nodeCredentialFile":%q}`, credentialPath)), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load rejected node credential file config: %v", err)
	}
	if cfg.NodeCredentialFile != credentialPath {
		t.Fatalf("nodeCredentialFile = %q, want %q", cfg.NodeCredentialFile, credentialPath)
	}

	path = filepath.Join(t.TempDir(), "agent.json")
	if err := os.WriteFile(path, []byte(fmt.Sprintf(`{"nodeCredential":"node-secret","nodeCredentialFile":%q}`, credentialPath)), 0o600); err != nil {
		t.Fatalf("write ambiguous config: %v", err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("Load accepted both nodeCredential and nodeCredentialFile")
	}

	t.Setenv("HEXDNS_AGENT_NODE_CREDENTIAL_FILE", credentialPath)
	t.Setenv("HEXDNS_AGENT_NODE_CREDENTIAL", "node-secret")
	if _, err := Load(""); err == nil {
		t.Fatal("Load accepted ambiguous env credential custody")
	}
}

func TestLoadProductionRuntimeProfileRequiresSecurityControls(t *testing.T) {
	publicKeyPath := writeTestDesiredStateSigningPublicKey(t)
	tests := []struct {
		name    string
		body    string
		wantErr bool
	}{
		{name: "defaults are not production", body: `{"runtimeProfile":"production"}`, wantErr: true},
		{name: "staging environment is rejected", body: fmt.Sprintf(`{"runtimeProfile":"production","expectedEnvironment":"staging","managerUrl":"https://manager.internal:8443","authMode":"mtls","requireMTLS":true,"certificateRenewalEnabled":true,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"requireZoneDeliveryFences":true,"desiredStateSigningPublicKeyFile":%q}`, publicKeyPath), wantErr: true},
		{name: "insecure compatibility flag is rejected", body: `{"runtimeProfile":"production","expectedEnvironment":"production","managerUrl":"https://manager.internal:8443","authMode":"mtls","requireMTLS":true,"allowInsecureHTTP":true,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true}`, wantErr: true},
		{name: "wildcard diagnostics listener is rejected", body: fmt.Sprintf(`{"runtimeProfile":"production","expectedEnvironment":"production","listenAddr":"0.0.0.0:18080","managerUrl":"https://manager.internal:8443","authMode":"mtls","requireMTLS":true,"certificateRenewalEnabled":true,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"requireZoneDeliveryFences":true,"desiredStateSigningPublicKeyFile":%q}`, publicKeyPath), wantErr: true},
		{name: "ipv6 wildcard diagnostics listener is rejected", body: fmt.Sprintf(`{"runtimeProfile":"production","expectedEnvironment":"production","listenAddr":"[::]:18080","managerUrl":"https://manager.internal:8443","authMode":"mtls","requireMTLS":true,"certificateRenewalEnabled":true,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"requireZoneDeliveryFences":true,"desiredStateSigningPublicKeyFile":%q}`, publicKeyPath), wantErr: true},
		{name: "lan diagnostics listener is rejected", body: fmt.Sprintf(`{"runtimeProfile":"production","expectedEnvironment":"production","listenAddr":"10.0.0.12:18080","managerUrl":"https://manager.internal:8443","authMode":"mtls","requireMTLS":true,"certificateRenewalEnabled":true,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"requireZoneDeliveryFences":true,"desiredStateSigningPublicKeyFile":%q}`, publicKeyPath), wantErr: true},
		{name: "literal node credential custody is rejected", body: fmt.Sprintf(`{"runtimeProfile":"production","expectedEnvironment":"production","managerUrl":"https://manager.internal:8443","authMode":"mtls","requireMTLS":true,"nodeCredential":"static-node-secret","certificateRenewalEnabled":true,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"requireZoneDeliveryFences":true,"desiredStateSigningPublicKeyFile":%q}`, publicKeyPath), wantErr: true},
		{name: "node credential rotation disabled is rejected", body: fmt.Sprintf(`{"runtimeProfile":"production","expectedEnvironment":"production","managerUrl":"https://manager.internal:8443","authMode":"mtls","requireMTLS":true,"nodeCredentialRotationEnabled":false,"certificateRenewalEnabled":true,"certificateKeyRotationEnabled":true,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"requireZoneDeliveryFences":true,"desiredStateSigningPublicKeyFile":%q}`, publicKeyPath), wantErr: true},
		{name: "certificate renewal disabled is rejected", body: fmt.Sprintf(`{"runtimeProfile":"production","expectedEnvironment":"production","managerUrl":"https://manager.internal:8443","authMode":"mtls","requireMTLS":true,"certificateRenewalEnabled":false,"certificateKeyRotationEnabled":true,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"requireZoneDeliveryFences":true,"desiredStateSigningPublicKeyFile":%q}`, publicKeyPath), wantErr: true},
		{name: "certificate key rotation disabled is rejected", body: fmt.Sprintf(`{"runtimeProfile":"production","expectedEnvironment":"production","managerUrl":"https://manager.internal:8443","authMode":"mtls","requireMTLS":true,"certificateRenewalEnabled":true,"certificateKeyRotationEnabled":false,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"requireZoneDeliveryFences":true,"desiredStateSigningPublicKeyFile":%q}`, publicKeyPath), wantErr: true},
		{name: "command service controller is rejected", body: fmt.Sprintf(`{"runtimeProfile":"production","expectedEnvironment":"production","managerUrl":"https://manager.internal:8443","authMode":"mtls","requireMTLS":true,"certificateRenewalEnabled":true,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"requireZoneDeliveryFences":true,"desiredStateSigningPublicKeyFile":%q,"serviceController":"command"}`, publicKeyPath), wantErr: true},
		{name: "container service controller is rejected", body: fmt.Sprintf(`{"runtimeProfile":"production","expectedEnvironment":"production","managerUrl":"https://manager.internal:8443","authMode":"mtls","requireMTLS":true,"certificateRenewalEnabled":true,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"requireZoneDeliveryFences":true,"desiredStateSigningPublicKeyFile":%q,"serviceController":"container"}`, publicKeyPath), wantErr: true},
		{name: "noop service reload is rejected", body: fmt.Sprintf(`{"runtimeProfile":"production","expectedEnvironment":"production","managerUrl":"https://manager.internal:8443","authMode":"mtls","requireMTLS":true,"certificateRenewalEnabled":true,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"requireZoneDeliveryFences":true,"desiredStateSigningPublicKeyFile":%q,"allowServiceReload":true}`, publicKeyPath), wantErr: true},
		{name: "service restart is rejected", body: fmt.Sprintf(`{"runtimeProfile":"production","expectedEnvironment":"production","managerUrl":"https://manager.internal:8443","authMode":"mtls","requireMTLS":true,"certificateRenewalEnabled":true,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"requireZoneDeliveryFences":true,"desiredStateSigningPublicKeyFile":%q,"allowServiceRestart":true}`, publicKeyPath), wantErr: true},
		{name: "configurable service command is rejected", body: fmt.Sprintf(`{"runtimeProfile":"production","expectedEnvironment":"production","managerUrl":"https://manager.internal:8443","authMode":"mtls","requireMTLS":true,"certificateRenewalEnabled":true,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"requireZoneDeliveryFences":true,"desiredStateSigningPublicKeyFile":%q,"reloadPowerDNSCmd":"systemctl reload pdns"}`, publicKeyPath), wantErr: true},
		{name: "systemd service reload without apply is rejected", body: fmt.Sprintf(`{"runtimeProfile":"production","expectedEnvironment":"production","managerUrl":"https://manager.internal:8443","authMode":"mtls","requireMTLS":true,"certificateRenewalEnabled":true,"certificateKeyRotationEnabled":true,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"requireZoneDeliveryFences":true,"desiredStateSigningPublicKeyFile":%q,"serviceController":"systemd","allowServiceReload":true}`, publicKeyPath), wantErr: true},
		{name: "automatic rollback without apply is rejected", body: fmt.Sprintf(`{"runtimeProfile":"production","expectedEnvironment":"production","managerUrl":"https://manager.internal:8443","authMode":"mtls","requireMTLS":true,"certificateRenewalEnabled":true,"certificateKeyRotationEnabled":true,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"requireZoneDeliveryFences":true,"desiredStateSigningPublicKeyFile":%q,"autoRollbackOnHealthFailure":true}`, publicKeyPath), wantErr: true},
		{name: "automatic rollback with rollback disabled is rejected", body: fmt.Sprintf(`{"runtimeProfile":"production","expectedEnvironment":"production","managerUrl":"https://manager.internal:8443","authMode":"mtls","requireMTLS":true,"certificateRenewalEnabled":true,"certificateKeyRotationEnabled":true,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"requireZoneDeliveryFences":true,"desiredStateSigningPublicKeyFile":%q,"allowApply":true,"zoneWriterEnabled":true,"zoneWriterSocketPath":"/run/hexdns/writer.sock","autoRollbackOnHealthFailure":true,"allowRollback":false}`, publicKeyPath), wantErr: true},
		{name: "valid production profile", body: fmt.Sprintf(`{"runtimeProfile":"production","expectedEnvironment":"production","managerUrl":"https://manager.internal:8443","authMode":"mtls","requireMTLS":true,"certificateRenewalEnabled":true,"certificateKeyRotationEnabled":true,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"requireZoneDeliveryFences":true,"desiredStateSigningPublicKeyFile":%q}`, publicKeyPath)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "agent.json")
			if err := os.WriteFile(path, []byte(test.body), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}
			cfg, err := Load(path)
			if test.wantErr {
				if err == nil {
					t.Fatal("Load unexpectedly accepted an unsafe production runtime profile")
				}
				return
			}
			if err != nil {
				t.Fatalf("Load rejected secure production runtime profile: %v", err)
			}
			if cfg.RuntimeProfile != runtimeProfileProduction || cfg.ExpectedEnvironment != "production" || cfg.AuthMode != "mtls" || !cfg.RequireMTLS || !cfg.CertificateRenewalEnabled || !cfg.CertificateKeyRotationEnabled || !cfg.VerifyDesiredStateSignature || !cfg.DesiredStateExpiryEnforced || !cfg.RequireZoneDeliveryFences {
				t.Fatalf("unexpected production runtime profile: %#v", cfg)
			}
		})
	}
}

func TestLoadProductionRuntimeProfileRejectsDisabledNodeCredentialRotationEnv(t *testing.T) {
	publicKeyPath := writeTestDesiredStateSigningPublicKey(t)
	path := filepath.Join(t.TempDir(), "agent.json")
	body := fmt.Sprintf(`{"runtimeProfile":"production","expectedEnvironment":"production","managerUrl":"https://manager.internal:8443","authMode":"mtls","requireMTLS":true,"certificateRenewalEnabled":true,"certificateKeyRotationEnabled":true,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"requireZoneDeliveryFences":true,"desiredStateSigningPublicKeyFile":%q}`, publicKeyPath)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	t.Setenv("HEXDNS_AGENT_NODE_CREDENTIAL_ROTATION_ENABLED", "false")
	if _, err := Load(path); err == nil {
		t.Fatal("Load accepted production runtime profile with disabled node credential rotation")
	}
}

func TestLoadProductionRuntimeProfileRejectsEnvNodeCredential(t *testing.T) {
	publicKeyPath := writeTestDesiredStateSigningPublicKey(t)
	path := filepath.Join(t.TempDir(), "agent.json")
	body := fmt.Sprintf(`{"runtimeProfile":"production","expectedEnvironment":"production","managerUrl":"https://manager.internal:8443","authMode":"mtls","requireMTLS":true,"certificateRenewalEnabled":true,"certificateKeyRotationEnabled":true,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"requireZoneDeliveryFences":true,"desiredStateSigningPublicKeyFile":%q}`, publicKeyPath)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	t.Setenv("HEXDNS_AGENT_NODE_CREDENTIAL", "static-node-secret")
	if _, err := Load(path); err == nil {
		t.Fatal("Load accepted production runtime profile with env literal node credential")
	}
}

func TestLoadProductionRuntimeProfileRejectsConfigurableServiceActivationOverrides(t *testing.T) {
	publicKeyPath := writeTestDesiredStateSigningPublicKey(t)
	body := fmt.Sprintf(`{"runtimeProfile":"production","expectedEnvironment":"production","managerUrl":"https://manager.internal:8443","authMode":"mtls","requireMTLS":true,"certificateRenewalEnabled":true,"certificateKeyRotationEnabled":true,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"requireZoneDeliveryFences":true,"desiredStateSigningPublicKeyFile":%q}`, publicKeyPath)
	tests := []struct {
		name string
		env  map[string]string
	}{
		{
			name: "command controller override",
			env:  map[string]string{"HEXDNS_AGENT_SERVICE_CONTROLLER": "command"},
		},
		{
			name: "container controller override",
			env:  map[string]string{"HEXDNS_AGENT_SERVICE_CONTROLLER": "container"},
		},
		{
			name: "service command override",
			env:  map[string]string{"HEXDNS_AGENT_RELOAD_POWERDNS_CMD": "systemctl reload pdns"},
		},
		{
			name: "reload without systemd override",
			env:  map[string]string{"HEXDNS_AGENT_ALLOW_SERVICE_RELOAD": "true"},
		},
		{
			name: "restart override",
			env:  map[string]string{"HEXDNS_AGENT_ALLOW_SERVICE_RESTART": "true"},
		},
		{
			name: "automatic rollback without apply override",
			env:  map[string]string{"HEXDNS_AGENT_AUTO_ROLLBACK_ON_HEALTH_FAILURE": "true"},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "agent.json")
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}
			for key, value := range test.env {
				t.Setenv(key, value)
			}
			if _, err := Load(path); err == nil {
				t.Fatal("Load accepted production runtime profile with configurable service activation override")
			}
		})
	}
}

func TestLoadProductionRuntimeProfileRequiresApplyObservationGate(t *testing.T) {
	publicKeyPath := writeTestDesiredStateSigningPublicKey(t)
	secureProductionApply := fmt.Sprintf(`{"runtimeProfile":"production","expectedEnvironment":"production","managerUrl":"https://manager.internal:8443","authMode":"mtls","requireMTLS":true,"certificateRenewalEnabled":true,"certificateKeyRotationEnabled":true,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"requireZoneDeliveryFences":true,"desiredStateSigningPublicKeyFile":%q,"allowApply":true,"zoneWriterEnabled":true,"zoneWriterSocketPath":"/run/hexdns/writer.sock"}`, publicKeyPath)
	tests := []struct {
		name    string
		body    string
		wantErr bool
	}{
		{name: "valid production apply", body: secureProductionApply},
		{name: "valid production apply with systemd reload", body: strings.TrimSuffix(secureProductionApply, "}") + `,"serviceController":"systemd","allowServiceReload":true}`},
		{name: "valid production apply with automatic rollback", body: strings.TrimSuffix(secureProductionApply, "}") + `,"autoRollbackOnHealthFailure":true}`},
		{name: "writer disabled", body: fmt.Sprintf(`{"runtimeProfile":"production","expectedEnvironment":"production","managerUrl":"https://manager.internal:8443","authMode":"mtls","requireMTLS":true,"certificateRenewalEnabled":true,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"requireZoneDeliveryFences":true,"desiredStateSigningPublicKeyFile":%q,"allowApply":true}`, publicKeyPath), wantErr: true},
		{name: "health gate disabled", body: strings.TrimSuffix(secureProductionApply, "}") + `,"healthGateEnabled":false}`, wantErr: true},
		{name: "dns probes disabled", body: strings.TrimSuffix(secureProductionApply, "}") + `,"enableDNSProbes":false}`, wantErr: true},
		{name: "required probe success disabled", body: strings.TrimSuffix(secureProductionApply, "}") + `,"requireDNSProbeSuccess":false}`, wantErr: true},
		{name: "probe errors ignored", body: strings.TrimSuffix(secureProductionApply, "}") + `,"healthGateFailOnProbeError":false}`, wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "agent.json")
			if err := os.WriteFile(path, []byte(test.body), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}
			cfg, err := Load(path)
			if test.wantErr {
				if err == nil {
					t.Fatal("Load unexpectedly accepted production apply without a complete observation gate")
				}
				return
			}
			if err != nil {
				t.Fatalf("Load rejected guarded production apply: %v", err)
			}
			if !cfg.AllowApply || !cfg.HealthGateEnabled || !cfg.EnableDNSProbes || !cfg.RequireDNSProbeSuccess || !cfg.HealthGateFailOnProbeError {
				t.Fatalf("production apply observation gate was not retained: %#v", cfg)
			}
		})
	}
}

func TestLoadRejectsDuplicateConfigFields(t *testing.T) {
	publicKeyPath := writeTestDesiredStateSigningPublicKey(t)
	tests := []struct {
		name string
		body string
	}{
		{
			name: "runtime profile",
			body: `{"runtimeProfile":"lab","runtimeProfile":"production"}`,
		},
		{
			name: "mTLS requirement",
			body: fmt.Sprintf(`{"managerUrl":"https://manager.internal:8443","authMode":"mtls","requireMTLS":true,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"desiredStateSigningPublicKeyFile":%q,"requireMTLS":false}`, publicKeyPath),
		},
		{
			name: "case-variant mTLS requirement",
			body: fmt.Sprintf(`{"managerUrl":"https://manager.internal:8443","authMode":"mtls","RequireMTLS":true,"requireMTLS":false,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"desiredStateSigningPublicKeyFile":%q}`, publicKeyPath),
		},
		{
			name: "signature verification",
			body: fmt.Sprintf(`{"managerUrl":"https://manager.internal:8443","authMode":"mtls","requireMTLS":true,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"desiredStateSigningPublicKeyFile":%q,"verifyDesiredStateSignature":false}`, publicKeyPath),
		},
		{
			name: "case-variant signature verification",
			body: fmt.Sprintf(`{"managerUrl":"https://manager.internal:8443","authMode":"mtls","requireMTLS":true,"VerifyDesiredStateSignature":true,"verifyDesiredStateSignature":false,"desiredStateExpiryEnforced":true,"desiredStateSigningPublicKeyFile":%q}`, publicKeyPath),
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "agent.json")
			if err := os.WriteFile(path, []byte(test.body), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}
			if _, err := Load(path); err == nil {
				t.Fatal("Load unexpectedly accepted duplicate config fields")
			}
		})
	}
}

func TestLoadRejectsUnknownRuntimeProfile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.json")
	if err := os.WriteFile(path, []byte(`{"runtimeProfile":"experimental"}`), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("Load unexpectedly accepted unknown runtime profile")
	}
}

func TestLoadValidatesExpectedEnvironment(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.json")
	if err := os.WriteFile(path, []byte(`{"expectedEnvironment":"staging"}`), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load rejected supported expected environment: %v", err)
	}
	if cfg.ExpectedEnvironment != "staging" {
		t.Fatalf("ExpectedEnvironment = %q, want staging", cfg.ExpectedEnvironment)
	}

	if err := os.WriteFile(path, []byte(`{"expectedEnvironment":"dev"}`), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("Load unexpectedly accepted unknown expected environment")
	}
}

func TestLoadRejectsMalformedConfiguredNodeID(t *testing.T) {
	for _, test := range []struct {
		name   string
		nodeID string
	}{
		{name: "padded", nodeID: " node-1"},
		{name: "slash", nodeID: "node/1"},
		{name: "control", nodeID: "node\n1"},
		{name: "overlong", nodeID: strings.Repeat("n", 129)},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "agent.json")
			body := fmt.Sprintf(`{"nodeId":%q}`, test.nodeID)
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}
			if _, err := Load(path); err == nil {
				t.Fatalf("Load accepted malformed configured nodeId %q", test.nodeID)
			}
		})
	}
}

func TestLoadRejectsMalformedConfiguredHostname(t *testing.T) {
	for _, test := range []struct {
		name     string
		hostname string
	}{
		{name: "padded", hostname: " node-1.example"},
		{name: "uppercase", hostname: "Node-1.Example"},
		{name: "trailing root dot", hostname: "node-1.example."},
		{name: "underscore", hostname: "node_1.example"},
		{name: "wildcard", hostname: "*.example"},
		{name: "empty label", hostname: "node..example"},
		{name: "control", hostname: "node\nexample"},
		{name: "overlong label", hostname: strings.Repeat("n", 64) + ".example"},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "agent.json")
			body := fmt.Sprintf(`{"hostname":%q}`, test.hostname)
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}
			if _, err := Load(path); err == nil {
				t.Fatalf("Load accepted malformed configured hostname %q", test.hostname)
			}
		})
	}
}

func TestLoadRejectsMalformedConfiguredRoles(t *testing.T) {
	for _, test := range []struct {
		name string
		body string
	}{
		{name: "empty", body: `{"roles":[""]}`},
		{name: "padded", body: `{"roles":[" resolver"]}`},
		{name: "control", body: `{"roles":["resolver\n"]}`},
		{name: "unsupported", body: `{"roles":["admin"]}`},
		{name: "case variant", body: `{"roles":["Resolver"]}`},
		{name: "duplicate", body: `{"roles":["resolver","resolver"]}`},
		{name: "overlong", body: fmt.Sprintf(`{"roles":[%q]}`, strings.Repeat("r", 129))},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "agent.json")
			if err := os.WriteFile(path, []byte(test.body), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}
			if _, err := Load(path); err == nil {
				t.Fatalf("Load accepted malformed configured roles from %s", test.body)
			}
		})
	}
}

func TestLoadRejectsMalformedConfiguredSite(t *testing.T) {
	for _, test := range []struct {
		name string
		site string
	}{
		{name: "empty", site: ""},
		{name: "padded", site: " DC1"},
		{name: "slash", site: "DC/1"},
		{name: "wildcard", site: "DC*"},
		{name: "control", site: "DC\n1"},
		{name: "overlong", site: strings.Repeat("s", 129)},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "agent.json")
			body := fmt.Sprintf(`{"site":%q}`, test.site)
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}
			if _, err := Load(path); err == nil {
				t.Fatalf("Load accepted malformed configured site %q", test.site)
			}
		})
	}
}

func TestLoadAcceptsExactConfiguredSite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.json")
	if err := os.WriteFile(path, []byte(`{"site":"DC1.edge_01"}`), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load rejected exact configured site: %v", err)
	}
	if cfg.Site != "DC1.edge_01" {
		t.Fatalf("site = %q", cfg.Site)
	}
}

func TestLoadAcceptsExactConfiguredRoles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.json")
	if err := os.WriteFile(path, []byte(`{"roles":["auth-primary","auth-secondary","resolver","edge"]}`), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load rejected exact configured roles: %v", err)
	}
	if strings.Join(cfg.Roles, ",") != "auth-primary,auth-secondary,resolver,edge" {
		t.Fatalf("roles = %#v", cfg.Roles)
	}
}

func TestLoadReadsProductionRuntimeProfileFromEnvironment(t *testing.T) {
	publicKeyPath := writeTestDesiredStateSigningPublicKey(t)
	t.Setenv("HEXDNS_AGENT_RUNTIME_PROFILE", "production")
	t.Setenv("HEXDNS_AGENT_EXPECTED_ENVIRONMENT", "production")
	t.Setenv("HEXDNS_AGENT_MANAGER_URL", "https://manager.internal:8443")
	t.Setenv("HEXDNS_AGENT_AUTH_MODE", "mtls")
	t.Setenv("HEXDNS_AGENT_REQUIRE_MTLS", "true")
	t.Setenv("HEXDNS_AGENT_CERTIFICATE_RENEWAL_ENABLED", "true")
	t.Setenv("HEXDNS_AGENT_CERTIFICATE_KEY_ROTATION_ENABLED", "true")
	t.Setenv("HEXDNS_AGENT_VERIFY_DESIRED_STATE_SIGNATURE", "true")
	t.Setenv("HEXDNS_AGENT_DESIRED_STATE_EXPIRY_ENFORCED", "true")
	t.Setenv("HEXDNS_AGENT_REQUIRE_ZONE_DELIVERY_FENCES", "true")
	t.Setenv("HEXDNS_AGENT_DESIRED_STATE_SIGNING_PUBLIC_KEY_FILE", publicKeyPath)
	cfg, err := Load("")
	if err != nil {
		t.Fatalf("Load rejected secure production runtime profile from environment: %v", err)
	}
	if cfg.RuntimeProfile != runtimeProfileProduction {
		t.Fatalf("RuntimeProfile = %q, want %q", cfg.RuntimeProfile, runtimeProfileProduction)
	}
}

func TestLoadRejectsWhitespaceMutatedModeEnvironment(t *testing.T) {
	publicKeyPath := writeTestDesiredStateSigningPublicKey(t)
	for _, test := range []struct {
		name  string
		env   string
		value string
	}{
		{name: "runtime profile", env: "HEXDNS_AGENT_RUNTIME_PROFILE", value: " production "},
		{name: "runtime profile uppercase", env: "HEXDNS_AGENT_RUNTIME_PROFILE", value: "PRODUCTION"},
		{name: "expected environment", env: "HEXDNS_AGENT_EXPECTED_ENVIRONMENT", value: " staging "},
		{name: "expected environment uppercase", env: "HEXDNS_AGENT_EXPECTED_ENVIRONMENT", value: "STAGING"},
		{name: "auth mode", env: "HEXDNS_AGENT_AUTH_MODE", value: "\tmtls"},
		{name: "auth mode uppercase", env: "HEXDNS_AGENT_AUTH_MODE", value: "MTLS"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("HEXDNS_AGENT_RUNTIME_PROFILE", "production")
			t.Setenv("HEXDNS_AGENT_EXPECTED_ENVIRONMENT", "production")
			t.Setenv("HEXDNS_AGENT_MANAGER_URL", "https://manager.internal:8443")
			t.Setenv("HEXDNS_AGENT_AUTH_MODE", "mtls")
			t.Setenv("HEXDNS_AGENT_REQUIRE_MTLS", "true")
			t.Setenv("HEXDNS_AGENT_CERTIFICATE_RENEWAL_ENABLED", "true")
			t.Setenv("HEXDNS_AGENT_CERTIFICATE_KEY_ROTATION_ENABLED", "true")
			t.Setenv("HEXDNS_AGENT_VERIFY_DESIRED_STATE_SIGNATURE", "true")
			t.Setenv("HEXDNS_AGENT_DESIRED_STATE_EXPIRY_ENFORCED", "true")
			t.Setenv("HEXDNS_AGENT_REQUIRE_ZONE_DELIVERY_FENCES", "true")
			t.Setenv("HEXDNS_AGENT_DESIRED_STATE_SIGNING_PUBLIC_KEY_FILE", publicKeyPath)
			t.Setenv(test.env, test.value)
			if _, err := Load(""); err == nil {
				t.Fatalf("Load accepted whitespace-mutated mode environment override %s=%q", test.env, test.value)
			}
		})
	}
}

func TestLoadRejectsWhitespaceMutatedModeConfiguration(t *testing.T) {
	publicKeyPath := writeTestDesiredStateSigningPublicKey(t)
	for _, test := range []struct {
		name string
		body string
	}{
		{name: "runtime profile padded", body: `{"runtimeProfile":" production "}`},
		{name: "runtime profile whitespace only", body: `{"runtimeProfile":" \t"}`},
		{name: "runtime profile form feed", body: "{\"runtimeProfile\":\"lab\\f\"}"},
		{name: "runtime profile uppercase lab", body: `{"runtimeProfile":"Lab"}`},
		{name: "runtime profile uppercase production", body: fmt.Sprintf(`{"runtimeProfile":"Production","managerUrl":"https://manager.internal:8443","authMode":"mtls","requireMTLS":true,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"requireZoneDeliveryFences":true,"desiredStateSigningPublicKeyFile":%q}`, publicKeyPath)},
		{name: "auth mode padded", body: `{"authMode":" mtls ","managerUrl":"https://manager.internal:8443"}`},
		{name: "auth mode whitespace only", body: `{"authMode":" \t","managerUrl":"https://manager.internal:8443"}`},
		{name: "auth mode form feed", body: "{\"authMode\":\"mtls\\f\",\"managerUrl\":\"https://manager.internal:8443\"}"},
		{name: "auth mode uppercase auto", body: `{"authMode":"Auto","managerUrl":"https://manager.internal:8443"}`},
		{name: "auth mode uppercase mtls", body: fmt.Sprintf(`{"authMode":"MTLS","managerUrl":"https://manager.internal:8443","requireMTLS":true,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"desiredStateSigningPublicKeyFile":%q}`, publicKeyPath)},
		{name: "production padded auth", body: fmt.Sprintf(`{"runtimeProfile":"production","expectedEnvironment":"production","managerUrl":"https://manager.internal:8443","authMode":" mtls","requireMTLS":true,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"requireZoneDeliveryFences":true,"desiredStateSigningPublicKeyFile":%q}`, publicKeyPath)},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "agent.json")
			if err := os.WriteFile(path, []byte(test.body), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}
			if _, err := Load(path); err == nil {
				t.Fatal("Load accepted a whitespace-mutated mode configuration")
			}
		})
	}
}

func TestLoadReadsRequiredZoneDeliveryFencePolicy(t *testing.T) {
	publicKeyPath := writeTestDesiredStateSigningPublicKey(t)
	t.Setenv("HEXDNS_AGENT_VERIFY_DESIRED_STATE_SIGNATURE", "true")
	t.Setenv("HEXDNS_AGENT_DESIRED_STATE_EXPIRY_ENFORCED", "true")
	t.Setenv("HEXDNS_AGENT_DESIRED_STATE_SIGNING_PUBLIC_KEY_FILE", publicKeyPath)
	t.Setenv("HEXDNS_AGENT_REQUIRE_ZONE_DELIVERY_FENCES", "true")
	cfg, err := Load("")
	if err != nil {
		t.Fatalf("Load rejected required zone-fence policy: %v", err)
	}
	if !cfg.RequireZoneDeliveryFences || !cfg.VerifyDesiredStateSignature || !cfg.DesiredStateExpiryEnforced {
		t.Fatalf("required zone-fence policy was not retained: %#v", cfg)
	}
}

func TestLoadRejectsPartiallyConfiguredZoneWriter(t *testing.T) {
	publicKeyPath := writeTestDesiredStateSigningPublicKey(t)
	tests := []string{
		`{"zoneWriterSocketPath":"/run/hexdns/writer.sock"}`,
		`{"zoneWriterEnabled":true,"allowApply":false,"zoneWriterSocketPath":"/run/hexdns/writer.sock"}`,
		fmt.Sprintf(`{"zoneWriterEnabled":true,"allowApply":true,"authMode":"mtls","requireMTLS":true,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"requireZoneDeliveryFences":true,"desiredStateSigningPublicKeyFile":%q}`, publicKeyPath),
		fmt.Sprintf(`{"zoneWriterEnabled":true,"allowApply":true,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"requireZoneDeliveryFences":true,"desiredStateSigningPublicKeyFile":%q,"zoneWriterSocketPath":"/run/hexdns/writer.sock"}`, publicKeyPath),
		fmt.Sprintf(`{"zoneWriterEnabled":true,"allowApply":true,"authMode":"mtls","requireMTLS":true,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"requireZoneDeliveryFences":true,"desiredStateSigningPublicKeyFile":%q,"zoneWriterSocketPath":"relative/writer.sock"}`, publicKeyPath),
		fmt.Sprintf(`{"zoneWriterEnabled":true,"allowApply":true,"authMode":"mtls","requireMTLS":true,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"requireZoneDeliveryFences":true,"desiredStateSigningPublicKeyFile":%q,"zoneWriterSocketPath":"/run/%s.sock"}`, publicKeyPath, strings.Repeat("a", maxZoneWriterSocketPathBytes)),
		fmt.Sprintf(`{"zoneWriterEnabled":true,"allowApply":true,"authMode":"mtls","requireMTLS":true,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"requireZoneDeliveryFences":true,"desiredStateSigningPublicKeyFile":%q,"zoneWriterSocketPath":"/run/hexdns/../hexdns/writer.sock"}`, publicKeyPath),
		fmt.Sprintf(`{"zoneWriterEnabled":true,"allowApply":true,"authMode":"mtls","requireMTLS":true,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"requireZoneDeliveryFences":true,"desiredStateSigningPublicKeyFile":%q,"zoneWriterSocketPath":"/writer.sock"}`, publicKeyPath),
		fmt.Sprintf(`{"zoneWriterEnabled":true,"allowApply":true,"authMode":"mtls","requireMTLS":true,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"requireZoneDeliveryFences":true,"desiredStateSigningPublicKeyFile":%q,"zoneWriterSocketPath":"/run/hexdns/."}`, publicKeyPath),
		fmt.Sprintf("{\"zoneWriterEnabled\":true,\"allowApply\":true,\"authMode\":\"mtls\",\"requireMTLS\":true,\"verifyDesiredStateSignature\":true,\"desiredStateExpiryEnforced\":true,\"requireZoneDeliveryFences\":true,\"desiredStateSigningPublicKeyFile\":%q,\"zoneWriterSocketPath\":\"/run/hexdns\\u000c/writer.sock\"}", publicKeyPath),
	}
	for index, body := range tests {
		t.Run(fmt.Sprintf("invalid-%d", index), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "agent.json")
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}
			if _, err := Load(path); err == nil {
				t.Fatal("Load unexpectedly accepted partial zone-writer configuration")
			}
		})
	}
}

func TestLoadRejectsZoneWriterWithoutSignedExpiringFences(t *testing.T) {
	publicKeyPath := writeTestDesiredStateSigningPublicKey(t)
	tests := []struct {
		name string
		body string
	}{
		{
			name: "signature disabled",
			body: `{"zoneWriterEnabled":true,"allowApply":true,"authMode":"mtls","requireMTLS":true,"desiredStateExpiryEnforced":true,"requireZoneDeliveryFences":true,"zoneWriterSocketPath":"/run/hexdns/writer.sock"}`,
		},
		{
			name: "expiry disabled",
			body: fmt.Sprintf(`{"zoneWriterEnabled":true,"allowApply":true,"authMode":"mtls","requireMTLS":true,"verifyDesiredStateSignature":true,"requireZoneDeliveryFences":true,"desiredStateSigningPublicKeyFile":%q,"zoneWriterSocketPath":"/run/hexdns/writer.sock"}`, publicKeyPath),
		},
		{
			name: "fences disabled",
			body: fmt.Sprintf(`{"zoneWriterEnabled":true,"allowApply":true,"authMode":"mtls","requireMTLS":true,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"desiredStateSigningPublicKeyFile":%q,"zoneWriterSocketPath":"/run/hexdns/writer.sock"}`, publicKeyPath),
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "agent.json")
			if err := os.WriteFile(path, []byte(test.body), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}
			if _, err := Load(path); err == nil {
				t.Fatal("Load unexpectedly accepted zone writer without signed, expiring delivery fences")
			}
		})
	}
}

func TestLoadAcceptsExplicitDisabledZoneWriterAndEnvironmentOptIn(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.json")
	if err := os.WriteFile(path, []byte(`{"zoneWriterEnabled":false}`), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if _, err := Load(path); err != nil {
		t.Fatalf("Load rejected explicit disabled writer: %v", err)
	}
	t.Setenv("HEXDNS_AGENT_ALLOW_APPLY", "true")
	t.Setenv("HEXDNS_AGENT_AUTH_MODE", "mtls")
	t.Setenv("HEXDNS_AGENT_REQUIRE_MTLS", "true")
	t.Setenv("HEXDNS_AGENT_ZONE_WRITER_ENABLED", "true")
	t.Setenv("HEXDNS_AGENT_ZONE_WRITER_SOCKET_PATH", "/run/hexdns/writer.sock")
	t.Setenv("HEXDNS_AGENT_VERIFY_DESIRED_STATE_SIGNATURE", "true")
	t.Setenv("HEXDNS_AGENT_DESIRED_STATE_EXPIRY_ENFORCED", "true")
	t.Setenv("HEXDNS_AGENT_REQUIRE_ZONE_DELIVERY_FENCES", "true")
	t.Setenv("HEXDNS_AGENT_DESIRED_STATE_SIGNING_PUBLIC_KEY_FILE", writeTestDesiredStateSigningPublicKey(t))
	cfg, err := Load("")
	if err != nil {
		t.Fatalf("Load rejected explicit zone-writer opt-in: %v", err)
	}
	if !cfg.ZoneWriterEnabled || cfg.ZoneWriterSocketPath != "/run/hexdns/writer.sock" || cfg.AuthMode != "mtls" || !cfg.RequireMTLS || !cfg.VerifyDesiredStateSignature || !cfg.DesiredStateExpiryEnforced || !cfg.RequireZoneDeliveryFences {
		t.Fatalf("zone-writer environment overrides were not retained: %#v", cfg)
	}
}

func TestLoadRejectsWhitespaceMutatedZoneWriterSocketEnvironment(t *testing.T) {
	t.Setenv("HEXDNS_AGENT_ALLOW_APPLY", "true")
	t.Setenv("HEXDNS_AGENT_AUTH_MODE", "mtls")
	t.Setenv("HEXDNS_AGENT_REQUIRE_MTLS", "true")
	t.Setenv("HEXDNS_AGENT_ZONE_WRITER_ENABLED", "true")
	t.Setenv("HEXDNS_AGENT_ZONE_WRITER_SOCKET_PATH", " /run/hexdns/writer.sock")
	t.Setenv("HEXDNS_AGENT_VERIFY_DESIRED_STATE_SIGNATURE", "true")
	t.Setenv("HEXDNS_AGENT_DESIRED_STATE_EXPIRY_ENFORCED", "true")
	t.Setenv("HEXDNS_AGENT_REQUIRE_ZONE_DELIVERY_FENCES", "true")
	t.Setenv("HEXDNS_AGENT_DESIRED_STATE_SIGNING_PUBLIC_KEY_FILE", writeTestDesiredStateSigningPublicKey(t))
	if _, err := Load(""); err == nil {
		t.Fatal("Load accepted a whitespace-mutated zone-writer socket environment override")
	}
}

func TestLoadRejectsWhitespaceOnlyZoneWriterSocketEnvironmentOverride(t *testing.T) {
	t.Setenv("HEXDNS_AGENT_ZONE_WRITER_SOCKET_PATH", " \t")
	if _, err := Load(""); err == nil {
		t.Fatal("Load accepted a whitespace-only disabled zone-writer socket environment override")
	}

	publicKeyPath := writeTestDesiredStateSigningPublicKey(t)
	path := filepath.Join(t.TempDir(), "agent.json")
	body := fmt.Sprintf(`{"zoneWriterEnabled":true,"allowApply":true,"authMode":"mtls","requireMTLS":true,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"requireZoneDeliveryFences":true,"desiredStateSigningPublicKeyFile":%q,"zoneWriterSocketPath":"/run/hexdns/writer.sock"}`, publicKeyPath)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("Load accepted a whitespace-only zone-writer socket environment override")
	}
}

func TestLoadAppliesEnvironmentOverridesWithoutConfigFile(t *testing.T) {
	t.Setenv("HEXDNS_AGENT_MANAGER_URL", "http://127.0.0.1:18080")
	t.Setenv("HEXDNS_AGENT_ALLOW_INSECURE_HTTP", "true")
	t.Setenv("HEXDNS_AGENT_LISTEN_ADDR", "0.0.0.0:18080")
	t.Setenv("HEXDNS_AGENT_ALLOW_APPLY", "true")
	t.Setenv("HEXDNS_AGENT_METRICS_HTTP_ENDPOINT_ENABLED", "true")
	t.Setenv("HEXDNS_AGENT_SERVICE_CONTROLLER", "command")
	t.Setenv("HEXDNS_AGENT_ALLOW_SERVICE_RELOAD", "true")
	t.Setenv("HEXDNS_AGENT_RELOAD_UNBOUND_CMD", "echo reload-unbound")
	t.Setenv("HEXDNS_AGENT_SERVICE_ACTION_TIMEOUT_SECONDS", "20")
	t.Setenv("HEXDNS_AGENT_ENABLE_DNS_PROBES", "false")
	t.Setenv("HEXDNS_AGENT_REQUIRE_DNS_PROBE_SUCCESS", "false")
	t.Setenv("HEXDNS_AGENT_DNS_PROBE_TIMEOUT_MS", "3000")
	t.Setenv("HEXDNS_AGENT_POLL_INTERVAL_SECONDS", "45")
	t.Setenv("HEXDNS_AGENT_POLL_JITTER_PERCENT", "25")
	t.Setenv("HEXDNS_AGENT_POLL_RETRY_MIN_SECONDS", "3")
	t.Setenv("HEXDNS_AGENT_POLL_RETRY_MAX_SECONDS", "30")
	t.Setenv("HEXDNS_AGENT_CERTIFICATE_RENEWAL_ENABLED", "true")
	t.Setenv("HEXDNS_AGENT_CERTIFICATE_KEY_ROTATION_ENABLED", "true")
	t.Setenv("HEXDNS_AGENT_CERTIFICATE_RENEWAL_INTERVAL_SECONDS", "600")
	t.Setenv("HEXDNS_AGENT_CERTIFICATE_RENEWAL_WINDOW_SECONDS", "86400")
	cfg, err := Load("")
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if cfg.ManagerURL != "http://127.0.0.1:18080" {
		t.Fatalf("unexpected manager URL: %#v", cfg)
	}
	if !cfg.AllowInsecureHTTP {
		t.Fatal("expected explicit HTTP compatibility opt-in")
	}
	if cfg.ListenAddr != "0.0.0.0:18080" {
		t.Fatalf("unexpected listen address: %#v", cfg)
	}
	if !cfg.AllowApply {
		t.Fatalf("expected AllowApply env override")
	}
	if !cfg.MetricsHTTPEndpointEnabled {
		t.Fatalf("expected metrics HTTP endpoint env override")
	}
	if !cfg.AllowServiceReload || cfg.ServiceController != "command" || cfg.ReloadUnboundCmd == "" {
		t.Fatalf("expected service controller env overrides: %#v", cfg)
	}
	if cfg.ServiceActionTimeoutSeconds != 20 {
		t.Fatalf("expected service action timeout env override: %#v", cfg)
	}
	if cfg.EnableDNSProbes {
		t.Fatalf("expected DNS probes disabled by env override")
	}
	if cfg.DNSProbeTimeoutMS != 3000 {
		t.Fatalf("expected DNS probe timeout env override: %#v", cfg)
	}
	if cfg.PollIntervalSeconds != 45 || cfg.PollJitterPercent != 25 || cfg.PollRetryMinSeconds != 3 || cfg.PollRetryMaxSeconds != 30 {
		t.Fatalf("expected polling env overrides: %#v", cfg)
	}
	if !cfg.CertificateRenewalEnabled || cfg.CertificateRenewalIntervalSeconds != 600 || cfg.CertificateRenewalWindowSeconds != 86400 {
		t.Fatalf("expected certificate renewal env overrides: %#v", cfg)
	}
	if !cfg.CertificateKeyRotationEnabled {
		t.Fatalf("expected certificate key rotation env override: %#v", cfg)
	}
}

func TestLoadRejectsMalformedListenAddr(t *testing.T) {
	tests := []struct {
		name string
		env  string
		body string
	}{
		{name: "file padded", body: `{"listenAddr":" 127.0.0.1:18080"}`},
		{name: "file embedded space", body: `{"listenAddr":"127.0.0.1 :18080"}`},
		{name: "file missing port", body: `{"listenAddr":"127.0.0.1"}`},
		{name: "file missing host", body: `{"listenAddr":":18080"}`},
		{name: "file nonnumeric port", body: `{"listenAddr":"127.0.0.1:http"}`},
		{name: "file zero port", body: `{"listenAddr":"127.0.0.1:0"}`},
		{name: "file overlong port", body: `{"listenAddr":"127.0.0.1:65536"}`},
		{name: "file control", body: `{"listenAddr":"127.0.0.1:18080\n"}`},
		{name: "env padded", env: " 0.0.0.0:18080"},
		{name: "env missing port", env: "0.0.0.0"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if test.env != "" {
				t.Setenv("HEXDNS_AGENT_LISTEN_ADDR", test.env)
			}
			path := ""
			if test.body != "" {
				path = filepath.Join(t.TempDir(), "agent.json")
				if err := os.WriteFile(path, []byte(test.body), 0o600); err != nil {
					t.Fatalf("write config: %v", err)
				}
			}
			if _, err := Load(path); err == nil {
				t.Fatal("Load unexpectedly accepted a malformed listenAddr")
			}
		})
	}
}

func TestLoadAcceptsExactListenAddr(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.json")
	if err := os.WriteFile(path, []byte(`{"listenAddr":"127.0.0.1:18080"}`), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load rejected exact listenAddr: %v", err)
	}
	if cfg.ListenAddr != "127.0.0.1:18080" {
		t.Fatalf("listenAddr = %q", cfg.ListenAddr)
	}
}

func TestLoadRejectsMalformedStateDir(t *testing.T) {
	for _, test := range []struct {
		name string
		body string
	}{
		{name: "empty", body: `{"stateDir":""}`},
		{name: "padded", body: `{"stateDir":" /var/lib/hexdns-agent"}`},
		{name: "relative", body: `{"stateDir":"var/lib/hexdns-agent"}`},
		{name: "unclean", body: `{"stateDir":"/var/lib/../lib/hexdns-agent"}`},
		{name: "directory marker", body: `{"stateDir":"/var/lib/hexdns-agent/."}`},
		{name: "root", body: `{"stateDir":"/"}`},
		{name: "control", body: `{"stateDir":"/var/lib/hexdns-agent\n"}`},
		{name: "form feed", body: "{\"stateDir\":\"/var/lib/hexdns\\u000c-agent\"}"},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "agent.json")
			if err := os.WriteFile(path, []byte(test.body), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}
			if _, err := Load(path); err == nil {
				t.Fatal("Load unexpectedly accepted a malformed stateDir")
			}
		})
	}
}

func TestLoadAcceptsExactStateDir(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.json")
	stateDir := filepath.Join(t.TempDir(), "agent-state")
	body := fmt.Sprintf(`{"stateDir":%q}`, stateDir)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load rejected exact stateDir: %v", err)
	}
	if cfg.StateDir != stateDir {
		t.Fatalf("stateDir = %q, want %q", cfg.StateDir, stateDir)
	}
}

func TestLoadRejectsPlainHTTPWithoutExplicitCompatibilityOptIn(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.json")
	if err := os.WriteFile(path, []byte(`{"managerUrl":"http://manager.internal:8080"}`), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("Load unexpectedly accepted plain HTTP without explicit compatibility opt-in")
	}

	if err := os.WriteFile(path, []byte(`{"managerUrl":"http://manager.internal:8080","allowInsecureHTTP":true}`), 0o600); err != nil {
		t.Fatalf("write opted-in config: %v", err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load rejected explicit HTTP compatibility opt-in: %v", err)
	}
	if !cfg.AllowInsecureHTTP {
		t.Fatal("explicit HTTP compatibility opt-in was not retained")
	}
}

func TestLoadEnforcesExplicitMTLSWhenRequired(t *testing.T) {
	publicKeyPath := writeTestDesiredStateSigningPublicKey(t)
	t.Setenv("HEXDNS_AGENT_MANAGER_URL", "https://manager.internal:8443")
	t.Setenv("HEXDNS_AGENT_AUTH_MODE", "mtls")
	t.Setenv("HEXDNS_AGENT_REQUIRE_MTLS", "true")
	t.Setenv("HEXDNS_AGENT_VERIFY_DESIRED_STATE_SIGNATURE", "true")
	t.Setenv("HEXDNS_AGENT_DESIRED_STATE_EXPIRY_ENFORCED", "true")
	t.Setenv("HEXDNS_AGENT_DESIRED_STATE_SIGNING_PUBLIC_KEY_FILE", publicKeyPath)
	cfg, err := Load("")
	if err != nil {
		t.Fatalf("Load rejected explicit required mTLS configuration: %v", err)
	}
	if !cfg.RequireMTLS || cfg.AuthMode != "mtls" {
		t.Fatalf("unexpected required mTLS configuration: %#v", cfg)
	}
	if !cfg.VerifyDesiredStateSignature || !cfg.DesiredStateExpiryEnforced {
		t.Fatalf("required mTLS did not retain signed/expiring desired-state policy: %#v", cfg)
	}
}

func TestLoadRejectsWhitespaceMutatedSecurityBooleanEnvironment(t *testing.T) {
	publicKeyPath := writeTestDesiredStateSigningPublicKey(t)
	tests := []struct {
		name  string
		env   string
		value string
	}{
		{name: "require mtls", env: "HEXDNS_AGENT_REQUIRE_MTLS", value: " true "},
		{name: "require mtls uppercase", env: "HEXDNS_AGENT_REQUIRE_MTLS", value: "TRUE"},
		{name: "verify desired-state signature", env: "HEXDNS_AGENT_VERIFY_DESIRED_STATE_SIGNATURE", value: "\ttrue"},
		{name: "verify desired-state signature titlecase", env: "HEXDNS_AGENT_VERIFY_DESIRED_STATE_SIGNATURE", value: "True"},
		{name: "desired-state expiry", env: "HEXDNS_AGENT_DESIRED_STATE_EXPIRY_ENFORCED", value: "true\n"},
		{name: "zone delivery fences", env: "HEXDNS_AGENT_REQUIRE_ZONE_DELIVERY_FENCES", value: " false "},
		{name: "zone delivery fences uppercase", env: "HEXDNS_AGENT_REQUIRE_ZONE_DELIVERY_FENCES", value: "FALSE"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("HEXDNS_AGENT_MANAGER_URL", "https://manager.internal:8443")
			t.Setenv("HEXDNS_AGENT_AUTH_MODE", "mtls")
			t.Setenv("HEXDNS_AGENT_REQUIRE_MTLS", "true")
			t.Setenv("HEXDNS_AGENT_VERIFY_DESIRED_STATE_SIGNATURE", "true")
			t.Setenv("HEXDNS_AGENT_DESIRED_STATE_EXPIRY_ENFORCED", "true")
			t.Setenv("HEXDNS_AGENT_REQUIRE_ZONE_DELIVERY_FENCES", "true")
			t.Setenv("HEXDNS_AGENT_DESIRED_STATE_SIGNING_PUBLIC_KEY_FILE", publicKeyPath)
			t.Setenv(test.env, test.value)
			if _, err := Load(""); err == nil {
				t.Fatalf("Load accepted whitespace-mutated %s=%q", test.env, test.value)
			}
		})
	}
}

func TestLoadRejectsRequiredMTLSWithoutSignedExpiringDesiredState(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{name: "signature verification disabled", body: `{"requireMTLS":true,"authMode":"mtls","desiredStateExpiryEnforced":true,"desiredStateSigningPublicKeyFile":"/etc/hexdns-agent/keys/manager-signing.pub"}`},
		{name: "expiry enforcement disabled", body: `{"requireMTLS":true,"authMode":"mtls","verifyDesiredStateSignature":true,"desiredStateSigningPublicKeyFile":"/etc/hexdns-agent/keys/manager-signing.pub"}`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "agent.json")
			if err := os.WriteFile(path, []byte(test.body), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}
			if _, err := Load(path); err == nil {
				t.Fatal("Load unexpectedly accepted required mTLS without signed and expiring desired state")
			}
		})
	}
}

func TestLoadRequiresObservationControlsButDefersDesiredProbeValidationToDelivery(t *testing.T) {
	tests := []struct {
		name    string
		body    string
		wantErr bool
	}{
		{name: "desired probes arrive in signed delivery", body: `{"allowApply":true}`},
		{name: "disabled probes", body: `{"allowApply":true,"enableDNSProbes":false,"dnsProbesFile":"/etc/hexdns/probes.json"}`, wantErr: true},
		{name: "disabled health gate", body: `{"allowApply":true,"healthGateEnabled":false,"dnsProbesFile":"/etc/hexdns/probes.json"}`, wantErr: true},
		{name: "manual probe file remains supported", body: `{"allowApply":true,"dnsProbesFile":"/etc/hexdns/probes.json"}`},
		{name: "explicit transport-only opt out", body: `{"allowApply":true,"requireDNSProbeSuccess":false}`},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "agent.json")
			if err := os.WriteFile(path, []byte(test.body), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}
			_, err := Load(path)
			if test.wantErr && err == nil {
				t.Fatal("Load unexpectedly accepted unsafe real-apply observation configuration")
			}
			if !test.wantErr && err != nil {
				t.Fatalf("Load rejected supported configuration: %v", err)
			}
		})
	}
}

func TestLoadRejectsMalformedDNSProbesFile(t *testing.T) {
	tests := []struct {
		name string
		env  string
		body string
	}{
		{name: "file padded", body: `{"dnsProbesFile":" /etc/hexdns/probes.json"}`},
		{name: "file relative", body: `{"dnsProbesFile":"probes.json"}`},
		{name: "file noncanonical", body: `{"dnsProbesFile":"/etc/hexdns/../probes.json"}`},
		{name: "file root", body: `{"dnsProbesFile":"/"}`},
		{name: "file control", body: `{"dnsProbesFile":"/etc/hexdns/probes.json\n"}`},
		{name: "file form feed", body: "{\"dnsProbesFile\":\"/etc/hexdns\\f/probes.json\"}"},
		{name: "env padded", env: " /etc/hexdns/probes.json"},
		{name: "env form feed", env: "/etc/hexdns\f/probes.json"},
		{name: "env whitespace only", env: " \t"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if test.env != "" {
				t.Setenv("HEXDNS_AGENT_DNS_PROBES_FILE", test.env)
			}
			path := ""
			if test.body != "" {
				path = filepath.Join(t.TempDir(), "agent.json")
				if err := os.WriteFile(path, []byte(test.body), 0o600); err != nil {
					t.Fatalf("write config: %v", err)
				}
			}
			if _, err := Load(path); err == nil {
				t.Fatal("Load unexpectedly accepted a malformed dnsProbesFile")
			}
		})
	}
}

func TestLoadAcceptsExactDNSProbesFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.json")
	if err := os.WriteFile(path, []byte(`{"dnsProbesFile":"/etc/hexdns/probes.json"}`), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load rejected exact dnsProbesFile: %v", err)
	}
	if cfg.DNSProbesFile != "/etc/hexdns/probes.json" {
		t.Fatalf("dnsProbesFile = %q", cfg.DNSProbesFile)
	}
}

func TestLoadRejectsUnsafePollingConfiguration(t *testing.T) {
	tests := []struct {
		name string
		envs map[string]string
	}{
		{name: "zero interval", envs: map[string]string{"HEXDNS_AGENT_POLL_INTERVAL_SECONDS": "0"}},
		{name: "interval above bound", envs: map[string]string{"HEXDNS_AGENT_POLL_INTERVAL_SECONDS": "86401"}},
		{name: "jitter above bound", envs: map[string]string{"HEXDNS_AGENT_POLL_JITTER_PERCENT": "51"}},
		{name: "retry max below min", envs: map[string]string{
			"HEXDNS_AGENT_POLL_RETRY_MIN_SECONDS": "10",
			"HEXDNS_AGENT_POLL_RETRY_MAX_SECONDS": "5",
		}},
		{name: "nonnumeric interval", envs: map[string]string{"HEXDNS_AGENT_POLL_INTERVAL_SECONDS": "often"}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			for name, value := range test.envs {
				t.Setenv(name, value)
			}
			if _, err := Load(""); err == nil {
				t.Fatal("Load unexpectedly accepted unsafe polling configuration")
			}
		})
	}
}

func TestLoadRejectsUnsafeTimeoutConfiguration(t *testing.T) {
	tests := []struct {
		name string
		envs map[string]string
		body string
	}{
		{name: "nonnumeric service action env", envs: map[string]string{"HEXDNS_AGENT_SERVICE_ACTION_TIMEOUT_SECONDS": "soon"}},
		{name: "zero service action env", envs: map[string]string{"HEXDNS_AGENT_SERVICE_ACTION_TIMEOUT_SECONDS": "0"}},
		{name: "overlong service action env", envs: map[string]string{"HEXDNS_AGENT_SERVICE_ACTION_TIMEOUT_SECONDS": "3601"}},
		{name: "nonnumeric DNS probe env", envs: map[string]string{"HEXDNS_AGENT_DNS_PROBE_TIMEOUT_MS": "soon"}},
		{name: "zero DNS probe env", envs: map[string]string{"HEXDNS_AGENT_DNS_PROBE_TIMEOUT_MS": "0"}},
		{name: "overlong DNS probe env", envs: map[string]string{"HEXDNS_AGENT_DNS_PROBE_TIMEOUT_MS": "10001"}},
		{name: "zero service action file", body: `{"serviceActionTimeoutSeconds":0}`},
		{name: "overlong DNS probe file", body: `{"dnsProbeTimeoutMs":10001}`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			for name, value := range test.envs {
				t.Setenv(name, value)
			}
			path := ""
			if test.body != "" {
				path = filepath.Join(t.TempDir(), "agent.json")
				if err := os.WriteFile(path, []byte(test.body), 0o600); err != nil {
					t.Fatalf("write config: %v", err)
				}
			}
			if _, err := Load(path); err == nil {
				t.Fatal("Load unexpectedly accepted unsafe timeout configuration")
			}
		})
	}
}

func TestLoadRejectsMalformedServiceCommands(t *testing.T) {
	tests := []struct {
		name string
		envs map[string]string
		body string
	}{
		{
			name: "env reload command newline",
			envs: map[string]string{"HEXDNS_AGENT_RELOAD_UNBOUND_CMD": "echo reload\nprintf ambiguous"},
		},
		{
			name: "file status command carriage return",
			body: `{"statusUnboundCmd":"printf active\rprintf ambiguous"}`,
		},
		{
			name: "file validate command nul",
			body: "{\"validateUnboundCmd\":\"printf loaded\\u0000printf ambiguous\"}",
		},
		{
			name: "env reload command tab",
			envs: map[string]string{"HEXDNS_AGENT_RELOAD_POWERDNS_CMD": "echo reload\tprintf ambiguous"},
		},
		{
			name: "env reload command invalid utf8",
			envs: map[string]string{"HEXDNS_AGENT_RELOAD_POWERDNS_CMD": "echo " + string([]byte{0xff})},
		},
		{
			name: "file status command replacement rune",
			body: "{\"statusPowerDNSCmd\":\"echo \\ufffd\"}",
		},
		{
			name: "file validate command padded",
			body: `{"validateUnboundCmd":" /usr/bin/hexdns-validate"}`,
		},
		{
			name: "env status command padded",
			envs: map[string]string{"HEXDNS_AGENT_STATUS_UNBOUND_CMD": " /bin/systemctl status unbound"},
		},
		{
			name: "env reload command whitespace only",
			envs: map[string]string{"HEXDNS_AGENT_RELOAD_DNSDIST_CMD": " \t"},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			for name, value := range test.envs {
				t.Setenv(name, value)
			}
			path := ""
			if test.body != "" {
				path = filepath.Join(t.TempDir(), "agent.json")
				if err := os.WriteFile(path, []byte(test.body), 0o600); err != nil {
					t.Fatalf("write config: %v", err)
				}
			}
			if _, err := Load(path); err == nil {
				t.Fatal("Load unexpectedly accepted a malformed service command")
			}
		})
	}
}

func TestLoadRejectsMalformedServiceController(t *testing.T) {
	tests := []struct {
		name string
		envs map[string]string
		body string
	}{
		{name: "file unknown", body: `{"serviceController":"shell"}`},
		{name: "file padded", body: `{"serviceController":" command"}`},
		{name: "file control", body: `{"serviceController":"command\n"}`},
		{name: "file form feed", body: "{\"serviceController\":\"command\\f\"}"},
		{name: "file case variant", body: `{"serviceController":"Command"}`},
		{name: "env padded", envs: map[string]string{"HEXDNS_AGENT_SERVICE_CONTROLLER": " command"}},
		{name: "env form feed", envs: map[string]string{"HEXDNS_AGENT_SERVICE_CONTROLLER": "command\f"}},
		{name: "env case variant", envs: map[string]string{"HEXDNS_AGENT_SERVICE_CONTROLLER": "Command"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			for name, value := range test.envs {
				t.Setenv(name, value)
			}
			path := ""
			if test.body != "" {
				path = filepath.Join(t.TempDir(), "agent.json")
				if err := os.WriteFile(path, []byte(test.body), 0o600); err != nil {
					t.Fatalf("write config: %v", err)
				}
			}
			if _, err := Load(path); err == nil {
				t.Fatal("Load unexpectedly accepted a malformed service controller")
			}
		})
	}
}

func TestLoadAcceptsExactServiceControllers(t *testing.T) {
	for _, controller := range []string{"noop", "command", "systemd", "container"} {
		t.Run(controller, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "agent.json")
			body := fmt.Sprintf(`{"serviceController":%q}`, controller)
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}
			cfg, err := Load(path)
			if err != nil {
				t.Fatalf("Load rejected exact service controller %q: %v", controller, err)
			}
			if cfg.ServiceController != controller {
				t.Fatalf("service controller = %q, want %q", cfg.ServiceController, controller)
			}
		})
	}
}

func TestLoadRejectsUnsafeCertificateRenewalConfiguration(t *testing.T) {
	tests := []struct {
		name string
		envs map[string]string
	}{
		{name: "interval too short", envs: map[string]string{"HEXDNS_AGENT_CERTIFICATE_RENEWAL_INTERVAL_SECONDS": "59"}},
		{name: "window too short", envs: map[string]string{"HEXDNS_AGENT_CERTIFICATE_RENEWAL_WINDOW_SECONDS": "59"}},
		{name: "window shorter than interval", envs: map[string]string{
			"HEXDNS_AGENT_CERTIFICATE_RENEWAL_INTERVAL_SECONDS": "3600",
			"HEXDNS_AGENT_CERTIFICATE_RENEWAL_WINDOW_SECONDS":   "600",
		}},
		{name: "invalid enabled flag", envs: map[string]string{"HEXDNS_AGENT_CERTIFICATE_RENEWAL_ENABLED": "sometimes"}},
		{name: "key rotation without renewal", envs: map[string]string{"HEXDNS_AGENT_CERTIFICATE_KEY_ROTATION_ENABLED": "true"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			for name, value := range test.envs {
				t.Setenv(name, value)
			}
			if _, err := Load(""); err == nil {
				t.Fatal("Load unexpectedly accepted unsafe certificate renewal configuration")
			}
		})
	}
}

func TestLoadRejectsHTTPSCertificateRenewalWithoutRequiredMTLS(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.json")
	body := `{"certificateRenewalEnabled":true,"managerUrl":"https://manager.internal:8443","authMode":"bearer"}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("Load unexpectedly accepted HTTPS certificate renewal without required mTLS")
	}
}

func TestLoadAcceptsHTTPSCertificateRenewalWithRequiredMTLS(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.json")
	publicKeyPath := writeTestDesiredStateSigningPublicKey(t)
	body := fmt.Sprintf(`{"certificateRenewalEnabled":true,"managerUrl":"https://manager.internal:8443","authMode":"mtls","requireMTLS":true,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"desiredStateSigningPublicKeyFile":%q}`, publicKeyPath)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load rejected secure HTTPS certificate renewal: %v", err)
	}
	if !cfg.CertificateRenewalEnabled || !cfg.RequireMTLS || cfg.AuthMode != "mtls" {
		t.Fatalf("unexpected certificate renewal configuration: %#v", cfg)
	}
}

func TestLoadRejectsRequiredMTLSWithUnavailableOrInvalidSigningPublicKey(t *testing.T) {
	tests := []struct {
		name string
		path string
		body []byte
	}{
		{name: "missing", path: filepath.Join(t.TempDir(), "missing.pub")},
		{name: "invalid", path: filepath.Join(t.TempDir(), "invalid.pub"), body: []byte("not a public key")},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if len(test.body) > 0 {
				if err := os.WriteFile(test.path, test.body, 0o644); err != nil {
					t.Fatalf("write invalid signing key: %v", err)
				}
			}
			path := filepath.Join(t.TempDir(), "agent.json")
			body := fmt.Sprintf(`{"managerUrl":"https://manager.internal:8443","authMode":"mtls","requireMTLS":true,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"desiredStateSigningPublicKeyFile":%q}`, test.path)
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}
			if _, err := Load(path); err == nil {
				t.Fatal("Load unexpectedly accepted unavailable or invalid desired-state signing public key")
			}
		})
	}
}

func TestLoadRejectsSigningPublicKeyThroughSymlinkedParent(t *testing.T) {
	root := t.TempDir()
	realDir := filepath.Join(root, "real")
	if err := os.Mkdir(realDir, 0o755); err != nil {
		t.Fatalf("create real key directory: %v", err)
	}
	realKeyPath := filepath.Join(realDir, "manager-signing.pub")
	writeTestDesiredStateSigningPublicKeyAt(t, realKeyPath)
	linkDir := filepath.Join(root, "linked")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatalf("create symlinked key directory: %v", err)
	}
	path := filepath.Join(root, "agent.json")
	body := fmt.Sprintf(`{"managerUrl":"https://manager.internal:8443","authMode":"mtls","requireMTLS":true,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"desiredStateSigningPublicKeyFile":%q}`, filepath.Join(linkDir, "manager-signing.pub"))
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("Load unexpectedly accepted a desired-state signing public key through a symlinked parent directory")
	}
}

func TestReadDesiredStateSigningPublicKeyFileNoFollowRejectsSymlink(t *testing.T) {
	root := t.TempDir()
	keyPath := filepath.Join(root, "manager-signing.pub")
	writeTestDesiredStateSigningPublicKeyAt(t, keyPath)
	linkPath := filepath.Join(root, "manager-signing-link.pub")
	if err := os.Symlink(keyPath, linkPath); err != nil {
		t.Fatalf("create signing key symlink: %v", err)
	}
	if _, err := readDesiredStateSigningPublicKeyFileNoFollow(linkPath); err == nil {
		t.Fatal("readDesiredStateSigningPublicKeyFileNoFollow followed a symlinked signing key")
	}
}

func TestLoadRejectsWritableDesiredStateSigningPublicKey(t *testing.T) {
	keyPath := writeTestDesiredStateSigningPublicKey(t)
	if err := os.Chmod(keyPath, 0o622); err != nil {
		t.Fatalf("make signing public key group/world writable: %v", err)
	}
	path := filepath.Join(t.TempDir(), "agent.json")
	body := fmt.Sprintf(`{"managerUrl":"https://manager.internal:8443","authMode":"mtls","requireMTLS":true,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"desiredStateSigningPublicKeyFile":%q}`, keyPath)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("Load unexpectedly accepted a group/world-writable desired-state signing public key")
	}
}

func TestLoadRejectsWrongOwnerDesiredStateSigningPublicKey(t *testing.T) {
	keyPath := writeTestDesiredStateSigningPublicKey(t)
	chownToDifferentUID(t, keyPath)
	path := filepath.Join(t.TempDir(), "agent.json")
	body := fmt.Sprintf(`{"managerUrl":"https://manager.internal:8443","authMode":"mtls","requireMTLS":true,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"desiredStateSigningPublicKeyFile":%q}`, keyPath)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("Load unexpectedly accepted a desired-state signing public key owned by another uid")
	}
}

func TestLoadRejectsDesiredStateSigningPublicKeyWithTrailingMaterial(t *testing.T) {
	keyPath := writeTestDesiredStateSigningPublicKey(t)
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatalf("read signing public key: %v", err)
	}
	if err := os.WriteFile(keyPath, append(keyPEM, []byte("\nnot trusted key material\n")...), 0o600); err != nil {
		t.Fatalf("write signing public key with trailing material: %v", err)
	}
	path := filepath.Join(t.TempDir(), "agent.json")
	body := fmt.Sprintf(`{"managerUrl":"https://manager.internal:8443","authMode":"mtls","requireMTLS":true,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"desiredStateSigningPublicKeyFile":%q}`, keyPath)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("Load accepted trailing material after the desired-state signing trust key")
	}
}

func TestLoadAcceptsDesiredStateSigningPublicKeyBundle(t *testing.T) {
	keyPath := filepath.Join(t.TempDir(), "manager-signing-bundle.pub")
	firstKey := testDesiredStateSigningPublicKeyPEM(t)
	secondKey := testDesiredStateSigningPublicKeyPEM(t)
	if err := os.WriteFile(keyPath, append(firstKey, secondKey...), 0o644); err != nil {
		t.Fatalf("write signing public key bundle: %v", err)
	}
	path := filepath.Join(t.TempDir(), "agent.json")
	body := fmt.Sprintf(`{"managerUrl":"https://manager.internal:8443","authMode":"mtls","requireMTLS":true,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"desiredStateSigningPublicKeyFile":%q}`, keyPath)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if _, err := Load(path); err != nil {
		t.Fatalf("Load rejected a desired-state signing public key bundle: %v", err)
	}
}

func TestLoadRejectsDuplicateDesiredStateSigningPublicKeyBundleEntry(t *testing.T) {
	keyPath := filepath.Join(t.TempDir(), "manager-signing-bundle.pub")
	keyPEM := testDesiredStateSigningPublicKeyPEM(t)
	if err := os.WriteFile(keyPath, append(keyPEM, keyPEM...), 0o644); err != nil {
		t.Fatalf("write duplicated signing public key bundle: %v", err)
	}
	path := filepath.Join(t.TempDir(), "agent.json")
	body := fmt.Sprintf(`{"managerUrl":"https://manager.internal:8443","authMode":"mtls","requireMTLS":true,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"desiredStateSigningPublicKeyFile":%q}`, keyPath)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("Load accepted a duplicated desired-state signing public key bundle entry")
	}
}

func testDesiredStateSigningPublicKeyPEM(t *testing.T) []byte {
	t.Helper()
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate test signing key: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		t.Fatalf("marshal test signing key: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

func chownToDifferentUID(t *testing.T, path string) {
	t.Helper()
	currentUID := os.Geteuid()
	if currentUID != 0 {
		t.Skip("requires root to validate wrong-owner rejection")
	}
	differentUID := 65534
	if currentUID == differentUID {
		differentUID = 65533
	}
	if err := os.Chown(path, differentUID, differentUID); err != nil {
		t.Fatalf("chown %s to uid %d: %v", path, differentUID, err)
	}
}

func TestLoadRejectsWritableDesiredStateSigningPublicKeyParent(t *testing.T) {
	keyDir := filepath.Join(t.TempDir(), "keys")
	if err := os.Mkdir(keyDir, 0o700); err != nil {
		t.Fatalf("create key directory: %v", err)
	}
	keyPath := filepath.Join(keyDir, "manager-signing.pub")
	writeTestDesiredStateSigningPublicKeyAt(t, keyPath)
	if err := os.Chmod(keyDir, 0o777); err != nil {
		t.Fatalf("make signing public key directory group/world writable: %v", err)
	}
	path := filepath.Join(t.TempDir(), "agent.json")
	body := fmt.Sprintf(`{"managerUrl":"https://manager.internal:8443","authMode":"mtls","requireMTLS":true,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"desiredStateSigningPublicKeyFile":%q}`, keyPath)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("Load unexpectedly accepted a desired-state signing public key below a group/world-writable directory")
	}
}

func TestLoadRejectsWritableDesiredStateSigningPublicKeyAncestor(t *testing.T) {
	root := t.TempDir()
	writableAncestor := filepath.Join(root, "replaceable")
	keyDir := filepath.Join(writableAncestor, "keys")
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		t.Fatalf("create protected signing public key directory below writable ancestor: %v", err)
	}
	keyPath := filepath.Join(keyDir, "manager-signing.pub")
	writeTestDesiredStateSigningPublicKeyAt(t, keyPath)
	if err := os.Chmod(writableAncestor, 0o777); err != nil {
		t.Fatalf("make signing public key ancestor group/world writable: %v", err)
	}
	defer func() { _ = os.Chmod(writableAncestor, 0o700) }()

	path := filepath.Join(t.TempDir(), "agent.json")
	body := fmt.Sprintf(`{"managerUrl":"https://manager.internal:8443","authMode":"mtls","requireMTLS":true,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"desiredStateSigningPublicKeyFile":%q}`, keyPath)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("Load unexpectedly accepted a desired-state signing public key below a non-sticky group/world-writable ancestor")
	}
}

func TestLoadRejectsWhitespaceMutatedSigningPublicKeyEnvironment(t *testing.T) {
	keyPath := writeTestDesiredStateSigningPublicKey(t)
	t.Setenv("HEXDNS_AGENT_MANAGER_URL", "https://manager.internal:8443")
	t.Setenv("HEXDNS_AGENT_AUTH_MODE", "mtls")
	t.Setenv("HEXDNS_AGENT_REQUIRE_MTLS", "true")
	t.Setenv("HEXDNS_AGENT_VERIFY_DESIRED_STATE_SIGNATURE", "true")
	t.Setenv("HEXDNS_AGENT_DESIRED_STATE_EXPIRY_ENFORCED", "true")
	t.Setenv("HEXDNS_AGENT_DESIRED_STATE_SIGNING_PUBLIC_KEY_FILE", " "+keyPath)
	if _, err := Load(""); err == nil {
		t.Fatal("Load accepted a whitespace-mutated desired-state signing public key environment override")
	}
}

func TestLoadRejectsWhitespaceMutatedTLSMaterialEnvironment(t *testing.T) {
	publicKeyPath := writeTestDesiredStateSigningPublicKey(t)
	for _, test := range []struct {
		name  string
		env   string
		value string
	}{
		{name: "ca", env: "HEXDNS_AGENT_CA_CERT_PATH", value: " /etc/hexdns-agent/certs/manager-ca.pem"},
		{name: "client certificate", env: "HEXDNS_AGENT_CLIENT_CERT_PATH", value: "/etc/hexdns-agent/certs/node-cert.pem "},
		{name: "client key", env: "HEXDNS_AGENT_CLIENT_KEY_PATH", value: "\t/etc/hexdns-agent/certs/node-key.pem"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("HEXDNS_AGENT_MANAGER_URL", "https://manager.internal:8443")
			t.Setenv("HEXDNS_AGENT_AUTH_MODE", "mtls")
			t.Setenv("HEXDNS_AGENT_REQUIRE_MTLS", "true")
			t.Setenv("HEXDNS_AGENT_VERIFY_DESIRED_STATE_SIGNATURE", "true")
			t.Setenv("HEXDNS_AGENT_DESIRED_STATE_EXPIRY_ENFORCED", "true")
			t.Setenv("HEXDNS_AGENT_DESIRED_STATE_SIGNING_PUBLIC_KEY_FILE", publicKeyPath)
			t.Setenv(test.env, test.value)
			if _, err := Load(""); err == nil {
				t.Fatalf("Load accepted whitespace-mutated TLS material environment override %s=%q", test.env, test.value)
			}
		})
	}
}

func TestLoadRejectsMalformedTLSMaterialPathText(t *testing.T) {
	for _, test := range []struct {
		name string
		envs map[string]string
		body string
	}{
		{
			name: "env ca path form feed",
			envs: map[string]string{"HEXDNS_AGENT_CA_CERT_PATH": "/etc/hexdns-agent/certs\f/manager-ca.pem"},
		},
		{
			name: "file client certificate path form feed",
			body: "{\"clientCertPath\":\"/etc/hexdns-agent/certs\\u000c/node-cert.pem\"}",
		},
		{
			name: "file client key path form feed",
			body: "{\"clientKeyPath\":\"/etc/hexdns-agent/certs\\u000c/node-key.pem\"}",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("HEXDNS_AGENT_MANAGER_URL", "https://manager.internal:8443")
			for name, value := range test.envs {
				t.Setenv(name, value)
			}
			path := ""
			if test.body != "" {
				path = filepath.Join(t.TempDir(), "agent.json")
				if err := os.WriteFile(path, []byte(test.body), 0o600); err != nil {
					t.Fatalf("write config: %v", err)
				}
			}
			if _, err := Load(path); err == nil {
				t.Fatal("Load accepted malformed TLS material path text")
			}
		})
	}
}

func TestLoadRejectsWhitespaceMutatedCredentialEnvironment(t *testing.T) {
	for _, test := range []struct {
		name  string
		env   string
		value string
	}{
		{name: "enrollment token", env: "HEXDNS_AGENT_ENROLLMENT_TOKEN", value: " enroll-token"},
		{name: "node credential", env: "HEXDNS_AGENT_NODE_CREDENTIAL", value: "node-secret "},
		{name: "whitespace-only enrollment token", env: "HEXDNS_AGENT_ENROLLMENT_TOKEN", value: " \t"},
		{name: "whitespace-only node credential", env: "HEXDNS_AGENT_NODE_CREDENTIAL", value: " \t"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("HEXDNS_AGENT_MANAGER_URL", "https://manager.internal:8443")
			t.Setenv(test.env, test.value)
			if _, err := Load(""); err == nil {
				t.Fatalf("Load accepted whitespace-mutated credential environment override %s=%q", test.env, test.value)
			}
		})
	}
}

func TestLoadRejectsMalformedCredentialText(t *testing.T) {
	for _, test := range []struct {
		name string
		envs map[string]string
		body string
	}{
		{
			name: "env node credential form feed",
			envs: map[string]string{"HEXDNS_AGENT_NODE_CREDENTIAL": "node-secret\fnext"},
		},
		{
			name: "file enrollment token form feed",
			body: "{\"enrollmentToken\":\"enroll\\u000cnext\"}",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			for name, value := range test.envs {
				t.Setenv(name, value)
			}
			path := ""
			if test.body != "" {
				path = filepath.Join(t.TempDir(), "agent.json")
				if err := os.WriteFile(path, []byte(test.body), 0o600); err != nil {
					t.Fatalf("write config: %v", err)
				}
			}
			if _, err := Load(path); err == nil {
				t.Fatal("Load accepted malformed credential text")
			}
		})
	}
}

func TestLoadRejectsWhitespaceOnlyPathEnvironmentOverrides(t *testing.T) {
	publicKeyPath := writeTestDesiredStateSigningPublicKey(t)
	for _, test := range []struct {
		name string
		env  string
	}{
		{name: "ca", env: "HEXDNS_AGENT_CA_CERT_PATH"},
		{name: "client certificate", env: "HEXDNS_AGENT_CLIENT_CERT_PATH"},
		{name: "client key", env: "HEXDNS_AGENT_CLIENT_KEY_PATH"},
		{name: "signing key", env: "HEXDNS_AGENT_DESIRED_STATE_SIGNING_PUBLIC_KEY_FILE"},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "agent.json")
			body := fmt.Sprintf(`{"managerUrl":"https://manager.internal:8443","authMode":"mtls","requireMTLS":true,"verifyDesiredStateSignature":true,"desiredStateExpiryEnforced":true,"desiredStateSigningPublicKeyFile":%q}`, publicKeyPath)
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}
			t.Setenv(test.env, " \t")
			if _, err := Load(path); err == nil {
				t.Fatalf("Load accepted whitespace-only path environment override %s", test.env)
			}
		})
	}
}

func TestValidateDesiredStateSigningPublicKeyFileRejectsNonCanonicalPath(t *testing.T) {
	root := t.TempDir()
	keyDir := filepath.Join(root, "keys")
	if err := os.Mkdir(keyDir, 0o700); err != nil {
		t.Fatalf("create key directory: %v", err)
	}
	keyPath := filepath.Join(keyDir, "manager-signing.pub")
	writeTestDesiredStateSigningPublicKeyAt(t, keyPath)
	spacedPath := filepath.Join(keyDir, "manager-signing-spaced.pub ")
	writeTestDesiredStateSigningPublicKeyAt(t, spacedPath)

	previousWorkingDir, err := os.Getwd()
	if err != nil {
		t.Fatalf("get working directory: %v", err)
	}
	if err := os.Chdir(keyDir); err != nil {
		t.Fatalf("chdir to key directory: %v", err)
	}
	defer func() {
		if err := os.Chdir(previousWorkingDir); err != nil {
			t.Fatalf("restore working directory: %v", err)
		}
	}()

	uncleanPath := keyDir + string(filepath.Separator) + ".." + string(filepath.Separator) + "keys" + string(filepath.Separator) + "manager-signing.pub"
	tests := []struct {
		name string
		path string
	}{
		{name: "relative", path: "manager-signing.pub"},
		{name: "spaced", path: spacedPath},
		{name: "unclean", path: uncleanPath},
		{name: "root-parent", path: "/manager-signing.pub"},
		{name: "directory marker", path: keyDir + string(filepath.Separator) + "."},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := validateDesiredStateSigningPublicKeyFile(test.path); err == nil {
				t.Fatalf("accepted %s signing public key path %q", test.name, test.path)
			}
		})
	}
}

func TestValidateDesiredStateSigningPublicKeyFileRejectsMalformedPathText(t *testing.T) {
	root := t.TempDir()
	keyDir := filepath.Join(root, "keys")
	if err := os.Mkdir(keyDir, 0o700); err != nil {
		t.Fatalf("create key directory: %v", err)
	}
	keyPath := filepath.Join(keyDir, "manager\f-signing.pub")
	writeTestDesiredStateSigningPublicKeyAt(t, keyPath)

	if err := validateDesiredStateSigningPublicKeyFile(keyPath); err == nil {
		t.Fatal("accepted malformed desired-state signing public key path text")
	}
}

func TestLoadRejectsUnsafePollingConfigurationFromFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.json")
	if err := os.WriteFile(path, []byte(`{"pollIntervalSeconds":0}`), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("Load unexpectedly accepted zero polling interval from config file")
	}
}

func TestLoadRejectsUntrustedOrInvalidSecurityConfiguration(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{name: "unknown auth mode", body: `{"authMode":"opportunistic"}`},
		{name: "padded manager url", body: `{"managerUrl":" https://manager.internal:8443"}`},
		{name: "mtls over plaintext", body: `{"authMode":"mtls","managerUrl":"http://manager.internal:8080"}`},
		{name: "required mTLS with bearer", body: `{"requireMTLS":true,"authMode":"bearer"}`},
		{name: "required mTLS with auto", body: `{"requireMTLS":true,"authMode":"auto"}`},
		{name: "signature verification without trust key", body: `{"verifyDesiredStateSignature":true}`},
		{name: "zero desired state max age", body: `{"desiredStateMaxAgeSeconds":0}`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "agent.json")
			if err := os.WriteFile(path, []byte(test.body), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}
			if _, err := Load(path); err == nil {
				t.Fatal("Load unexpectedly accepted unsafe security configuration")
			}
		})
	}
}

func TestLoadRejectsWhitespaceMutatedManagerURLEnvironment(t *testing.T) {
	for _, managerURL := range []string{
		" https://manager.internal:8443",
		"https://manager.internal:8443 ",
		" \t",
	} {
		t.Run(strings.ReplaceAll(managerURL, " ", "_"), func(t *testing.T) {
			t.Setenv("HEXDNS_AGENT_MANAGER_URL", managerURL)
			if _, err := Load(""); err == nil {
				t.Fatal("Load accepted a whitespace-mutated Manager URL environment override")
			}
		})
	}
}

func TestLoadRejectsMalformedManagerURLText(t *testing.T) {
	for _, test := range []struct {
		name string
		env  string
		body string
	}{
		{name: "file control", body: `{"managerUrl":"https://manager.internal:8443/\napi"}`},
		{name: "file replacement rune", body: `{"managerUrl":"https://manager.internal:8443/\ufffd"}`},
		{name: "file invalid utf8", body: "{\"managerUrl\":\"https://manager.internal:8443/" + string([]byte{0xff}) + "\"}"},
		{name: "env control", env: "https://manager.internal:8443/\napi"},
		{name: "env replacement rune", env: "https://manager.internal:8443/\ufffd"},
		{name: "env invalid utf8", env: "https://manager.internal:8443/" + string([]byte{0xff})},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := ""
			if test.env != "" {
				t.Setenv("HEXDNS_AGENT_MANAGER_URL", test.env)
			}
			if test.body != "" {
				path = filepath.Join(t.TempDir(), "agent.json")
				if err := os.WriteFile(path, []byte(test.body), 0o600); err != nil {
					t.Fatalf("write config: %v", err)
				}
			}
			if _, err := Load(path); err == nil {
				t.Fatal("Load accepted a malformed Manager URL")
			}
		})
	}
}

func TestLoadRejectsAmbiguousManagerURLComponents(t *testing.T) {
	for _, managerURL := range []string{
		"https://agent:secret@manager.internal:8443",
		"https://manager.internal:8443/hexdns",
		"https://manager.internal:8443/%2fapi",
		"https://manager.internal:8443?profile=production",
		"https://manager.internal:8443?",
		"https://manager.internal:8443/#fragment",
	} {
		t.Run(managerURL, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "agent.json")
			body := fmt.Sprintf(`{"managerUrl":%q}`, managerURL)
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}
			if _, err := Load(path); err == nil {
				t.Fatal("Load accepted an ambiguous Manager URL")
			}
		})
	}
}

func TestLoadRejectsUnsafeManagerURLIPLiteralHosts(t *testing.T) {
	for _, managerURL := range []string{
		"https://0.0.0.0:8443",
		"https://[::]:8443",
		"https://[::ffff:0.0.0.0]:8443",
		"https://224.0.0.1:8443",
		"https://[ff02::1]:8443",
		"https://[::ffff:224.0.0.1]:8443",
	} {
		t.Run(managerURL, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "agent.json")
			body := fmt.Sprintf(`{"managerUrl":%q}`, managerURL)
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}
			if _, err := Load(path); err == nil {
				t.Fatal("Load accepted an unsafe Manager URL IP literal host")
			}
		})
	}
}

func TestLoadAcceptsRootManagerURLPathCompatibility(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.json")
	if err := os.WriteFile(path, []byte(`{"managerUrl":"https://manager.internal:8443/"}`), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load rejected Manager URL with root trailing slash: %v", err)
	}
	if cfg.ManagerURL != "https://manager.internal:8443/" {
		t.Fatalf("manager URL was unexpectedly changed: %q", cfg.ManagerURL)
	}
}

func TestLoadRejectsInvalidDesiredStateAgeEnvironment(t *testing.T) {
	for _, value := range []string{"0", "not-a-number", "86401"} {
		t.Run(value, func(t *testing.T) {
			t.Setenv("HEXDNS_AGENT_DESIRED_STATE_MAX_AGE_SECONDS", value)
			if _, err := Load(""); err == nil {
				t.Fatal("Load unexpectedly accepted invalid desired-state maximum age")
			}
		})
	}
}

func TestLoadRejectsWhitespaceMutatedNumericEnvironment(t *testing.T) {
	for _, test := range []struct {
		name  string
		env   string
		value string
	}{
		{name: "desired-state maximum age", env: "HEXDNS_AGENT_DESIRED_STATE_MAX_AGE_SECONDS", value: " 3600"},
		{name: "certificate renewal interval", env: "HEXDNS_AGENT_CERTIFICATE_RENEWAL_INTERVAL_SECONDS", value: "3600 "},
		{name: "certificate renewal window", env: "HEXDNS_AGENT_CERTIFICATE_RENEWAL_WINDOW_SECONDS", value: "\t86400"},
		{name: "poll retry minimum", env: "HEXDNS_AGENT_POLL_RETRY_MIN_SECONDS", value: " 2 "},
		{name: "service action timeout", env: "HEXDNS_AGENT_SERVICE_ACTION_TIMEOUT_SECONDS", value: "15\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv(test.env, test.value)
			if _, err := Load(""); err == nil {
				t.Fatalf("Load accepted whitespace-mutated numeric environment override %s=%q", test.env, test.value)
			}
		})
	}
}

func TestLoadRejectsSignedNumericEnvironment(t *testing.T) {
	for _, test := range []struct {
		name  string
		env   string
		value string
	}{
		{name: "desired-state maximum age", env: "HEXDNS_AGENT_DESIRED_STATE_MAX_AGE_SECONDS", value: "+3600"},
		{name: "poll interval", env: "HEXDNS_AGENT_POLL_INTERVAL_SECONDS", value: "+30"},
		{name: "poll jitter", env: "HEXDNS_AGENT_POLL_JITTER_PERCENT", value: "+20"},
		{name: "service action timeout", env: "HEXDNS_AGENT_SERVICE_ACTION_TIMEOUT_SECONDS", value: "+15"},
		{name: "dns probe timeout", env: "HEXDNS_AGENT_DNS_PROBE_TIMEOUT_MS", value: "+2000"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv(test.env, test.value)
			if _, err := Load(""); err == nil {
				t.Fatalf("Load accepted signed numeric environment override %s=%q", test.env, test.value)
			}
		})
	}
}

func TestLoadRejectsUnknownSecurityConfigurationAndInvalidBooleanEnvironment(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.json")
	if err := os.WriteFile(path, []byte(`{"verifyDesiredStateSignatures":true}`), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("Load accepted an unknown security configuration field")
	}
	for _, name := range []string{
		"HEXDNS_AGENT_ALLOW_APPLY",
		"HEXDNS_AGENT_ALLOW_SERVICE_RELOAD",
		"HEXDNS_AGENT_ALLOW_SERVICE_RESTART",
		"HEXDNS_AGENT_VERIFY_DESIRED_STATE_SIGNATURE",
		"HEXDNS_AGENT_DESIRED_STATE_EXPIRY_ENFORCED",
		"HEXDNS_AGENT_REQUIRE_DNS_PROBE_SUCCESS",
		"HEXDNS_AGENT_REQUIRE_MTLS",
		"HEXDNS_AGENT_HEALTH_GATE_ENABLED",
		"HEXDNS_AGENT_AUTO_ROLLBACK_ON_HEALTH_FAILURE",
		"HEXDNS_AGENT_ALLOW_ROLLBACK",
		"HEXDNS_AGENT_ENABLE_CONFIG_VALIDATION",
		"HEXDNS_AGENT_ENABLE_DNS_PROBES",
		"HEXDNS_AGENT_HEALTH_GATE_FAIL_ON_PROBE_ERROR",
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, "tru")
			if _, err := Load(""); err == nil {
				t.Fatal("Load accepted an invalid security boolean")
			}
		})
	}
}

func TestLoadRetainsExactSupportedAuthenticationMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.json")
	if err := os.WriteFile(path, []byte(`{"authMode":"mtls","managerUrl":"https://manager.internal:8443"}`), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if cfg.AuthMode != "mtls" {
		t.Fatalf("AuthMode = %q, want mtls", cfg.AuthMode)
	}
}
