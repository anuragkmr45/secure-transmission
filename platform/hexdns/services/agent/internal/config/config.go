package config

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"unicode"
	"unicode/utf8"
)

const (
	maxPollingSeconds                     = 24 * 60 * 60
	maxDesiredStateAgeSeconds             = 24 * 60 * 60
	maxServiceActionTimeoutSeconds        = 60 * 60
	maxDNSProbeTimeoutMS                  = 10_000
	maxNodeCredentialRotationSeconds      = 365 * 24 * 60 * 60
	maxCertificateRenewalIntervalSeconds  = 7 * 24 * 60 * 60
	maxCertificateRenewalWindowSeconds    = 365 * 24 * 60 * 60
	maxSigningPublicKeyFileBytes          = 16 * 1024
	maxZoneWriterSocketPathBytes          = 104
	maxResolverCacheBrokerSocketPathBytes = 104
	runtimeProfileLab                     = "lab"
	runtimeProfileProduction              = "production"
)

type Config struct {
	NodeID                           string   `json:"nodeId"`
	Hostname                         string   `json:"hostname"`
	Site                             string   `json:"site"`
	Roles                            []string `json:"roles"`
	ManagerURL                       string   `json:"managerUrl"`
	RuntimeProfile                   string   `json:"runtimeProfile"`
	ExpectedEnvironment              string   `json:"expectedEnvironment"`
	ListenAddr                       string   `json:"listenAddr"`
	MetricsHTTPEndpointEnabled       bool     `json:"metricsHTTPEndpointEnabled"`
	StateDir                         string   `json:"stateDir"`
	EnrollmentToken                  string   `json:"enrollmentToken"`
	NodeCredential                   string   `json:"nodeCredential"`
	NodeCredentialFile               string   `json:"nodeCredentialFile"`
	AllowApply                       bool     `json:"allowApply"`
	AllowServiceReload               bool     `json:"allowServiceReload"`
	AuthMode                         string   `json:"authMode"`
	AllowInsecureHTTP                bool     `json:"allowInsecureHTTP"`
	RequireMTLS                      bool     `json:"requireMTLS"`
	CACertPath                       string   `json:"caCertPath"`
	ClientCertPath                   string   `json:"clientCertPath"`
	ClientKeyPath                    string   `json:"clientKeyPath"`
	VerifyDesiredStateSignature      bool     `json:"verifyDesiredStateSignature"`
	DesiredStateSigningPublicKeyFile string   `json:"desiredStateSigningPublicKeyFile"`
	DesiredStateExpiryEnforced       bool     `json:"desiredStateExpiryEnforced"`
	RequireZoneDeliveryFences        bool     `json:"requireZoneDeliveryFences"`
	// ZoneWriterEnabled enables the node-local PowerDNS writer gateway. Lab and
	// dry-run profiles may leave it disabled; production profiles that allow real
	// apply must use this fenced writer path rather than a parallel mutation path.
	ZoneWriterEnabled                     bool   `json:"zoneWriterEnabled"`
	ZoneWriterSocketPath                  string `json:"zoneWriterSocketPath"`
	ResolverCacheInvalidationEnabled      bool   `json:"resolverCacheInvalidationEnabled"`
	ResolverCacheBrokerSocketPath         string `json:"resolverCacheBrokerSocketPath"`
	DesiredStateMaxAgeSeconds             int    `json:"desiredStateMaxAgeSeconds"`
	HealthGateEnabled                     bool   `json:"healthGateEnabled"`
	AutoRollbackOnHealthFailure           bool   `json:"autoRollbackOnHealthFailure"`
	AllowRollback                         bool   `json:"allowRollback"`
	ServiceController                     string `json:"serviceController"`
	AllowServiceRestart                   bool   `json:"allowServiceRestart"`
	ServiceActionTimeoutSeconds           int    `json:"serviceActionTimeoutSeconds"`
	ReloadPowerDNSCmd                     string `json:"reloadPowerDNSCmd"`
	ReloadUnboundCmd                      string `json:"reloadUnboundCmd"`
	ReloadDNSDistCmd                      string `json:"reloadDNSDistCmd"`
	StatusPowerDNSCmd                     string `json:"statusPowerDNSCmd"`
	StatusUnboundCmd                      string `json:"statusUnboundCmd"`
	StatusDNSDistCmd                      string `json:"statusDNSDistCmd"`
	ValidatePowerDNSCmd                   string `json:"validatePowerDNSCmd"`
	ValidateUnboundCmd                    string `json:"validateUnboundCmd"`
	ValidateDNSDistCmd                    string `json:"validateDNSDistCmd"`
	EnableConfigValidation                bool   `json:"enableConfigValidation"`
	EnableDNSProbes                       bool   `json:"enableDNSProbes"`
	DNSProbesFile                         string `json:"dnsProbesFile"`
	DNSProbeTimeoutMS                     int    `json:"dnsProbeTimeoutMs"`
	RequireDNSProbeSuccess                bool   `json:"requireDNSProbeSuccess"`
	HealthGateFailOnProbeError            bool   `json:"healthGateFailOnProbeError"`
	PollIntervalSeconds                   int    `json:"pollIntervalSeconds"`
	PollJitterPercent                     int    `json:"pollJitterPercent"`
	PollRetryMinSeconds                   int    `json:"pollRetryMinSeconds"`
	PollRetryMaxSeconds                   int    `json:"pollRetryMaxSeconds"`
	NodeCredentialRotationEnabled         bool   `json:"nodeCredentialRotationEnabled"`
	NodeCredentialRotationIntervalSeconds int    `json:"nodeCredentialRotationIntervalSeconds"`
	NodeCredentialRotationWindowSeconds   int    `json:"nodeCredentialRotationWindowSeconds"`
	CertificateRenewalEnabled             bool   `json:"certificateRenewalEnabled"`
	CertificateKeyRotationEnabled         bool   `json:"certificateKeyRotationEnabled"`
	CertificateRenewalIntervalSeconds     int    `json:"certificateRenewalIntervalSeconds"`
	CertificateRenewalWindowSeconds       int    `json:"certificateRenewalWindowSeconds"`
}

func Default() Config {
	hostname, _ := os.Hostname()
	return Config{
		NodeID:                                "unregistered",
		Hostname:                              hostname,
		Site:                                  "DC1",
		Roles:                                 []string{"auth-primary", "resolver", "edge"},
		ManagerURL:                            "https://manager.corp.internal:8443",
		RuntimeProfile:                        runtimeProfileLab,
		ExpectedEnvironment:                   runtimeProfileLab,
		ListenAddr:                            "127.0.0.1:18080",
		StateDir:                              "/var/lib/hexdns-agent",
		AuthMode:                              "bearer",
		HealthGateEnabled:                     true,
		AllowRollback:                         true,
		ServiceController:                     "noop",
		DesiredStateMaxAgeSeconds:             86400,
		ServiceActionTimeoutSeconds:           15,
		EnableConfigValidation:                true,
		EnableDNSProbes:                       true,
		DNSProbeTimeoutMS:                     2000,
		RequireDNSProbeSuccess:                true,
		HealthGateFailOnProbeError:            true,
		PollIntervalSeconds:                   30,
		PollJitterPercent:                     20,
		PollRetryMinSeconds:                   2,
		PollRetryMaxSeconds:                   60,
		NodeCredentialRotationEnabled:         true,
		NodeCredentialRotationIntervalSeconds: 3600,
		NodeCredentialRotationWindowSeconds:   7 * 24 * 60 * 60,
		CertificateRenewalIntervalSeconds:     3600,
		CertificateRenewalWindowSeconds:       30 * 24 * 60 * 60,
		ResolverCacheBrokerSocketPath:         "/run/hexdns-unbound-broker/broker.sock",
	}
}

func Load(path string) (Config, error) {
	cfg := Default()
	var err error
	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return Config{}, err
		}
		if err := rejectDuplicateConfigFields(data); err != nil {
			return Config{}, err
		}
		decoder := json.NewDecoder(bytes.NewReader(data))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&cfg); err != nil {
			return Config{}, err
		}
		if err := decoder.Decode(&struct{}{}); err != io.EOF {
			if err == nil {
				return Config{}, fmt.Errorf("agent config must contain exactly one JSON object")
			}
			return Config{}, err
		}
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = Default().ListenAddr
	}
	if env, envErr := exactStringEnv("HEXDNS_AGENT_LISTEN_ADDR", cfg.ListenAddr); envErr != nil {
		return Config{}, envErr
	} else if env != cfg.ListenAddr {
		cfg.ListenAddr = env
	}
	if cfg.AllowApply, err = strictBoolEnv("HEXDNS_AGENT_ALLOW_APPLY", cfg.AllowApply); err != nil {
		return Config{}, err
	}
	if cfg.AllowServiceReload, err = strictBoolEnv("HEXDNS_AGENT_ALLOW_SERVICE_RELOAD", cfg.AllowServiceReload); err != nil {
		return Config{}, err
	}
	if cfg.AllowServiceRestart, err = strictBoolEnv("HEXDNS_AGENT_ALLOW_SERVICE_RESTART", cfg.AllowServiceRestart); err != nil {
		return Config{}, err
	}
	if cfg.MetricsHTTPEndpointEnabled, err = strictBoolEnv("HEXDNS_AGENT_METRICS_HTTP_ENDPOINT_ENABLED", cfg.MetricsHTTPEndpointEnabled); err != nil {
		return Config{}, err
	}
	if env, envErr := exactStringEnv("HEXDNS_AGENT_MANAGER_URL", cfg.ManagerURL); envErr != nil {
		return Config{}, envErr
	} else if env != cfg.ManagerURL {
		cfg.ManagerURL = env
	}
	if env, envErr := exactModeEnv("HEXDNS_AGENT_RUNTIME_PROFILE", cfg.RuntimeProfile); envErr != nil {
		return Config{}, envErr
	} else if env != cfg.RuntimeProfile {
		cfg.RuntimeProfile = env
	}
	if env, envErr := exactModeEnv("HEXDNS_AGENT_EXPECTED_ENVIRONMENT", cfg.ExpectedEnvironment); envErr != nil {
		return Config{}, envErr
	} else if env != cfg.ExpectedEnvironment {
		cfg.ExpectedEnvironment = env
	}
	if env, envErr := exactStringEnv("HEXDNS_AGENT_ENROLLMENT_TOKEN", cfg.EnrollmentToken); envErr != nil {
		return Config{}, envErr
	} else if env != cfg.EnrollmentToken {
		cfg.EnrollmentToken = env
	}
	if env, envErr := exactStringEnv("HEXDNS_AGENT_NODE_CREDENTIAL", cfg.NodeCredential); envErr != nil {
		return Config{}, envErr
	} else if env != cfg.NodeCredential {
		cfg.NodeCredential = env
	}
	if env := optionalPathEnv("HEXDNS_AGENT_NODE_CREDENTIAL_FILE", cfg.NodeCredentialFile); env != cfg.NodeCredentialFile {
		cfg.NodeCredentialFile = env
	}
	if env, envErr := exactModeEnv("HEXDNS_AGENT_AUTH_MODE", cfg.AuthMode); envErr != nil {
		return Config{}, envErr
	} else if env != cfg.AuthMode {
		cfg.AuthMode = env
	}
	if cfg.RequireMTLS, err = strictBoolEnv("HEXDNS_AGENT_REQUIRE_MTLS", cfg.RequireMTLS); err != nil {
		return Config{}, err
	}
	if cfg.AllowInsecureHTTP, err = strictBoolEnv("HEXDNS_AGENT_ALLOW_INSECURE_HTTP", cfg.AllowInsecureHTTP); err != nil {
		return Config{}, err
	}
	cfg.CACertPath = optionalPathEnv("HEXDNS_AGENT_CA_CERT_PATH", cfg.CACertPath)
	cfg.ClientCertPath = optionalPathEnv("HEXDNS_AGENT_CLIENT_CERT_PATH", cfg.ClientCertPath)
	cfg.ClientKeyPath = optionalPathEnv("HEXDNS_AGENT_CLIENT_KEY_PATH", cfg.ClientKeyPath)
	if cfg.VerifyDesiredStateSignature, err = strictBoolEnv("HEXDNS_AGENT_VERIFY_DESIRED_STATE_SIGNATURE", cfg.VerifyDesiredStateSignature); err != nil {
		return Config{}, err
	}
	cfg.DesiredStateSigningPublicKeyFile = optionalPathEnv("HEXDNS_AGENT_DESIRED_STATE_SIGNING_PUBLIC_KEY_FILE", cfg.DesiredStateSigningPublicKeyFile)
	if cfg.DesiredStateExpiryEnforced, err = strictBoolEnv("HEXDNS_AGENT_DESIRED_STATE_EXPIRY_ENFORCED", cfg.DesiredStateExpiryEnforced); err != nil {
		return Config{}, err
	}
	if cfg.RequireZoneDeliveryFences, err = strictBoolEnv("HEXDNS_AGENT_REQUIRE_ZONE_DELIVERY_FENCES", cfg.RequireZoneDeliveryFences); err != nil {
		return Config{}, err
	}
	if cfg.ZoneWriterEnabled, err = strictBoolEnv("HEXDNS_AGENT_ZONE_WRITER_ENABLED", cfg.ZoneWriterEnabled); err != nil {
		return Config{}, err
	}
	if env := optionalPathEnv("HEXDNS_AGENT_ZONE_WRITER_SOCKET_PATH", ""); env != "" {
		cfg.ZoneWriterSocketPath = env
	}
	if cfg.ResolverCacheInvalidationEnabled, err = strictBoolEnv("HEXDNS_AGENT_RESOLVER_CACHE_INVALIDATION_ENABLED", cfg.ResolverCacheInvalidationEnabled); err != nil {
		return Config{}, err
	}
	if env := optionalPathEnv("HEXDNS_AGENT_RESOLVER_CACHE_BROKER_SOCKET_PATH", cfg.ResolverCacheBrokerSocketPath); env != cfg.ResolverCacheBrokerSocketPath {
		cfg.ResolverCacheBrokerSocketPath = env
	}
	if cfg.HealthGateEnabled, err = strictBoolEnv("HEXDNS_AGENT_HEALTH_GATE_ENABLED", cfg.HealthGateEnabled); err != nil {
		return Config{}, err
	}
	if cfg.AutoRollbackOnHealthFailure, err = strictBoolEnv("HEXDNS_AGENT_AUTO_ROLLBACK_ON_HEALTH_FAILURE", cfg.AutoRollbackOnHealthFailure); err != nil {
		return Config{}, err
	}
	if cfg.AllowRollback, err = strictBoolEnv("HEXDNS_AGENT_ALLOW_ROLLBACK", cfg.AllowRollback); err != nil {
		return Config{}, err
	}
	if env, envErr := exactStringEnv("HEXDNS_AGENT_SERVICE_CONTROLLER", cfg.ServiceController); envErr != nil {
		return Config{}, envErr
	} else if env != cfg.ServiceController {
		cfg.ServiceController = env
	}
	if cfg.ServiceActionTimeoutSeconds, err = boundedIntEnv("HEXDNS_AGENT_SERVICE_ACTION_TIMEOUT_SECONDS", cfg.ServiceActionTimeoutSeconds, 1, maxServiceActionTimeoutSeconds); err != nil {
		return Config{}, err
	}
	if env, envErr := exactStringEnv("HEXDNS_AGENT_RELOAD_POWERDNS_CMD", cfg.ReloadPowerDNSCmd); envErr != nil {
		return Config{}, envErr
	} else if env != cfg.ReloadPowerDNSCmd {
		cfg.ReloadPowerDNSCmd = env
	}
	if env, envErr := exactStringEnv("HEXDNS_AGENT_RELOAD_UNBOUND_CMD", cfg.ReloadUnboundCmd); envErr != nil {
		return Config{}, envErr
	} else if env != cfg.ReloadUnboundCmd {
		cfg.ReloadUnboundCmd = env
	}
	if env, envErr := exactStringEnv("HEXDNS_AGENT_RELOAD_DNSDIST_CMD", cfg.ReloadDNSDistCmd); envErr != nil {
		return Config{}, envErr
	} else if env != cfg.ReloadDNSDistCmd {
		cfg.ReloadDNSDistCmd = env
	}
	if env, envErr := exactStringEnv("HEXDNS_AGENT_STATUS_POWERDNS_CMD", cfg.StatusPowerDNSCmd); envErr != nil {
		return Config{}, envErr
	} else if env != cfg.StatusPowerDNSCmd {
		cfg.StatusPowerDNSCmd = env
	}
	if env, envErr := exactStringEnv("HEXDNS_AGENT_STATUS_UNBOUND_CMD", cfg.StatusUnboundCmd); envErr != nil {
		return Config{}, envErr
	} else if env != cfg.StatusUnboundCmd {
		cfg.StatusUnboundCmd = env
	}
	if env, envErr := exactStringEnv("HEXDNS_AGENT_STATUS_DNSDIST_CMD", cfg.StatusDNSDistCmd); envErr != nil {
		return Config{}, envErr
	} else if env != cfg.StatusDNSDistCmd {
		cfg.StatusDNSDistCmd = env
	}
	if env, envErr := exactStringEnv("HEXDNS_AGENT_VALIDATE_POWERDNS_CMD", cfg.ValidatePowerDNSCmd); envErr != nil {
		return Config{}, envErr
	} else if env != cfg.ValidatePowerDNSCmd {
		cfg.ValidatePowerDNSCmd = env
	}
	if env, envErr := exactStringEnv("HEXDNS_AGENT_VALIDATE_UNBOUND_CMD", cfg.ValidateUnboundCmd); envErr != nil {
		return Config{}, envErr
	} else if env != cfg.ValidateUnboundCmd {
		cfg.ValidateUnboundCmd = env
	}
	if env, envErr := exactStringEnv("HEXDNS_AGENT_VALIDATE_DNSDIST_CMD", cfg.ValidateDNSDistCmd); envErr != nil {
		return Config{}, envErr
	} else if env != cfg.ValidateDNSDistCmd {
		cfg.ValidateDNSDistCmd = env
	}
	if cfg.EnableConfigValidation, err = strictBoolEnv("HEXDNS_AGENT_ENABLE_CONFIG_VALIDATION", cfg.EnableConfigValidation); err != nil {
		return Config{}, err
	}
	if cfg.EnableDNSProbes, err = strictBoolEnv("HEXDNS_AGENT_ENABLE_DNS_PROBES", cfg.EnableDNSProbes); err != nil {
		return Config{}, err
	}
	if env := optionalPathEnv("HEXDNS_AGENT_DNS_PROBES_FILE", ""); env != "" {
		cfg.DNSProbesFile = env
	}
	if cfg.DNSProbeTimeoutMS, err = boundedIntEnv("HEXDNS_AGENT_DNS_PROBE_TIMEOUT_MS", cfg.DNSProbeTimeoutMS, 1, maxDNSProbeTimeoutMS); err != nil {
		return Config{}, err
	}
	if cfg.RequireDNSProbeSuccess, err = strictBoolEnv("HEXDNS_AGENT_REQUIRE_DNS_PROBE_SUCCESS", cfg.RequireDNSProbeSuccess); err != nil {
		return Config{}, err
	}
	if cfg.HealthGateFailOnProbeError, err = strictBoolEnv("HEXDNS_AGENT_HEALTH_GATE_FAIL_ON_PROBE_ERROR", cfg.HealthGateFailOnProbeError); err != nil {
		return Config{}, err
	}
	if cfg.PollIntervalSeconds, err = boundedIntEnv("HEXDNS_AGENT_POLL_INTERVAL_SECONDS", cfg.PollIntervalSeconds, 1, maxPollingSeconds); err != nil {
		return Config{}, err
	}
	if cfg.PollJitterPercent, err = boundedIntEnv("HEXDNS_AGENT_POLL_JITTER_PERCENT", cfg.PollJitterPercent, 0, 50); err != nil {
		return Config{}, err
	}
	if cfg.PollRetryMinSeconds, err = boundedIntEnv("HEXDNS_AGENT_POLL_RETRY_MIN_SECONDS", cfg.PollRetryMinSeconds, 1, maxPollingSeconds); err != nil {
		return Config{}, err
	}
	if cfg.PollRetryMaxSeconds, err = boundedIntEnv("HEXDNS_AGENT_POLL_RETRY_MAX_SECONDS", cfg.PollRetryMaxSeconds, 1, maxPollingSeconds); err != nil {
		return Config{}, err
	}
	if cfg.NodeCredentialRotationEnabled, err = strictBoolEnv("HEXDNS_AGENT_NODE_CREDENTIAL_ROTATION_ENABLED", cfg.NodeCredentialRotationEnabled); err != nil {
		return Config{}, err
	}
	if cfg.NodeCredentialRotationIntervalSeconds, err = boundedIntEnv("HEXDNS_AGENT_NODE_CREDENTIAL_ROTATION_INTERVAL_SECONDS", cfg.NodeCredentialRotationIntervalSeconds, 60, maxNodeCredentialRotationSeconds); err != nil {
		return Config{}, err
	}
	if cfg.NodeCredentialRotationWindowSeconds, err = boundedIntEnv("HEXDNS_AGENT_NODE_CREDENTIAL_ROTATION_WINDOW_SECONDS", cfg.NodeCredentialRotationWindowSeconds, 60, maxNodeCredentialRotationSeconds); err != nil {
		return Config{}, err
	}
	if cfg.DesiredStateMaxAgeSeconds, err = boundedIntEnv("HEXDNS_AGENT_DESIRED_STATE_MAX_AGE_SECONDS", cfg.DesiredStateMaxAgeSeconds, 1, maxDesiredStateAgeSeconds); err != nil {
		return Config{}, err
	}
	if cfg.CertificateRenewalEnabled, err = strictBoolEnv("HEXDNS_AGENT_CERTIFICATE_RENEWAL_ENABLED", cfg.CertificateRenewalEnabled); err != nil {
		return Config{}, err
	}
	if cfg.CertificateKeyRotationEnabled, err = strictBoolEnv("HEXDNS_AGENT_CERTIFICATE_KEY_ROTATION_ENABLED", cfg.CertificateKeyRotationEnabled); err != nil {
		return Config{}, err
	}
	if cfg.CertificateRenewalIntervalSeconds, err = boundedIntEnv("HEXDNS_AGENT_CERTIFICATE_RENEWAL_INTERVAL_SECONDS", cfg.CertificateRenewalIntervalSeconds, 60, maxCertificateRenewalIntervalSeconds); err != nil {
		return Config{}, err
	}
	if cfg.CertificateRenewalWindowSeconds, err = boundedIntEnv("HEXDNS_AGENT_CERTIFICATE_RENEWAL_WINDOW_SECONDS", cfg.CertificateRenewalWindowSeconds, 60, maxCertificateRenewalWindowSeconds); err != nil {
		return Config{}, err
	}
	if err := Validate(cfg); err != nil {
		return Config{}, err
	}
	cfg.AuthMode = strings.ToLower(cfg.AuthMode)
	cfg.RuntimeProfile = strings.ToLower(cfg.RuntimeProfile)
	cfg.ExpectedEnvironment = strings.ToLower(cfg.ExpectedEnvironment)
	return cfg, nil
}

func Validate(cfg Config) error {
	if err := validateModeText("authMode", cfg.AuthMode); err != nil {
		return err
	}
	if err := validateModeText("runtimeProfile", cfg.RuntimeProfile); err != nil {
		return err
	}
	if err := validateModeText("expectedEnvironment", cfg.ExpectedEnvironment); err != nil {
		return err
	}
	if err := validatePolling(cfg); err != nil {
		return err
	}
	if err := validateNodeCredentialRotation(cfg); err != nil {
		return err
	}
	if err := validateTimeouts(cfg); err != nil {
		return err
	}
	if err := validateListenAddr(cfg.ListenAddr); err != nil {
		return err
	}
	if err := validateConfiguredStateDir(cfg.StateDir); err != nil {
		return err
	}
	if err := validateServiceController(cfg.ServiceController); err != nil {
		return err
	}
	if err := validateServiceCommands(cfg); err != nil {
		return err
	}
	if err := validateProductionServiceActivation(cfg); err != nil {
		return err
	}
	if err := validateOptionalConfigFilePath("dnsProbesFile", cfg.DNSProbesFile); err != nil {
		return err
	}
	if err := validateOptionalConfigFilePath("nodeCredentialFile", cfg.NodeCredentialFile); err != nil {
		return err
	}
	if err := validateApplyObservation(cfg); err != nil {
		return err
	}
	if err := validateSecurity(cfg); err != nil {
		return err
	}
	if err := validateZoneWriter(cfg); err != nil {
		return err
	}
	if err := validateResolverCacheInvalidation(cfg); err != nil {
		return err
	}
	if err := validateCertificateRenewal(cfg); err != nil {
		return err
	}
	return nil
}

func validateResolverCacheInvalidation(cfg Config) error {
	path := strings.TrimSpace(cfg.ResolverCacheBrokerSocketPath)
	if !cfg.ResolverCacheInvalidationEnabled {
		return nil
	}
	hasResolverRole := false
	for _, role := range cfg.Roles {
		if role == "resolver" {
			hasResolverRole = true
			break
		}
	}
	if !hasResolverRole {
		return fmt.Errorf("resolverCacheInvalidationEnabled requires the resolver role")
	}
	if path == "" || path != cfg.ResolverCacheBrokerSocketPath || !utf8.ValidString(path) || strings.ContainsRune(path, utf8.RuneError) || strings.ContainsFunc(path, unicode.IsControl) || !filepath.IsAbs(path) || len(path) > maxResolverCacheBrokerSocketPathBytes {
		return fmt.Errorf("resolverCacheBrokerSocketPath must be a bounded absolute path")
	}
	cleaned := filepath.Clean(path)
	if cleaned != path || filepath.Base(cleaned) == "." || filepath.Dir(cleaned) == string(filepath.Separator) {
		return fmt.Errorf("resolverCacheBrokerSocketPath must be a canonical socket path")
	}
	return nil
}

func rejectDuplicateConfigFields(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, ok := token.(json.Delim)
	if !ok || delimiter != '{' {
		return fmt.Errorf("agent config must contain exactly one JSON object")
	}
	seen := map[string]struct{}{}
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		field, ok := token.(string)
		if !ok {
			return fmt.Errorf("agent config field name is invalid")
		}
		canonicalField := strings.ToLower(field)
		if _, exists := seen[canonicalField]; exists {
			return fmt.Errorf("agent config contains duplicate field %q", field)
		}
		seen[canonicalField] = struct{}{}
		var raw json.RawMessage
		if err := decoder.Decode(&raw); err != nil {
			return err
		}
	}
	token, err = decoder.Token()
	if err != nil {
		return err
	}
	delimiter, ok = token.(json.Delim)
	if !ok || delimiter != '}' {
		return fmt.Errorf("agent config must contain exactly one JSON object")
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		if err == nil {
			return fmt.Errorf("agent config must contain exactly one JSON object")
		}
		return err
	}
	return nil
}

func validateZoneWriter(cfg Config) error {
	path := strings.TrimSpace(cfg.ZoneWriterSocketPath)
	if !cfg.ZoneWriterEnabled {
		if cfg.ZoneWriterSocketPath != "" {
			return fmt.Errorf("zoneWriterSocketPath requires zoneWriterEnabled=true")
		}
		return nil
	}
	if !cfg.AllowApply {
		return fmt.Errorf("zoneWriterEnabled requires allowApply=true")
	}
	if cfg.AuthMode != "mtls" || !cfg.RequireMTLS {
		return fmt.Errorf("zoneWriterEnabled requires requireMTLS=true and authMode=mtls")
	}
	if !cfg.VerifyDesiredStateSignature || !cfg.DesiredStateExpiryEnforced || !cfg.RequireZoneDeliveryFences {
		return fmt.Errorf("zoneWriterEnabled requires signed, expiring desired state and zone delivery fences")
	}
	if path == "" || !utf8.ValidString(path) || strings.ContainsRune(path, utf8.RuneError) || strings.ContainsFunc(path, unicode.IsControl) || !filepath.IsAbs(path) || path != cfg.ZoneWriterSocketPath || len(path) > maxZoneWriterSocketPathBytes {
		return fmt.Errorf("zoneWriterSocketPath must be an absolute trimmed path")
	}
	cleaned := filepath.Clean(path)
	if cleaned != path || filepath.Base(cleaned) == "." || filepath.Dir(cleaned) == string(filepath.Separator) {
		return fmt.Errorf("zoneWriterSocketPath must be a canonical socket path")
	}
	return nil
}

func validateApplyObservation(cfg Config) error {
	if cfg.RuntimeProfile == runtimeProfileProduction && cfg.AllowApply {
		if !cfg.ZoneWriterEnabled {
			return fmt.Errorf("production runtime profile with allowApply requires zoneWriterEnabled=true")
		}
		if !cfg.HealthGateEnabled {
			return fmt.Errorf("production runtime profile with allowApply requires healthGateEnabled=true")
		}
		if !cfg.EnableDNSProbes {
			return fmt.Errorf("production runtime profile with allowApply requires enableDNSProbes=true")
		}
		if !cfg.RequireDNSProbeSuccess {
			return fmt.Errorf("production runtime profile with allowApply requires requireDNSProbeSuccess=true")
		}
		if !cfg.HealthGateFailOnProbeError {
			return fmt.Errorf("production runtime profile with allowApply requires healthGateFailOnProbeError=true")
		}
	}
	if !cfg.AllowApply || !cfg.RequireDNSProbeSuccess {
		return nil
	}
	if !cfg.HealthGateEnabled {
		return fmt.Errorf("healthGateEnabled must be true when real apply requires DNS probe success")
	}
	if !cfg.EnableDNSProbes {
		return fmt.Errorf("enableDNSProbes must be true when real apply requires DNS probe success")
	}
	return nil
}

func boundedIntEnv(name string, current int, minimum int, maximum int) (int, error) {
	value, present := os.LookupEnv(name)
	if !present || value == "" {
		return current, nil
	}
	if value != strings.TrimSpace(value) {
		return 0, fmt.Errorf("%s must be between %d and %d", name, minimum, maximum)
	}
	for _, character := range value {
		if character < '0' || character > '9' {
			return 0, fmt.Errorf("%s must be between %d and %d", name, minimum, maximum)
		}
	}
	parsed, err := strconv.Atoi(value)
	if err != nil || parsed < minimum || parsed > maximum {
		return 0, fmt.Errorf("%s must be between %d and %d", name, minimum, maximum)
	}
	return parsed, nil
}

func strictBoolEnv(name string, current bool) (bool, error) {
	value, present := os.LookupEnv(name)
	if !present || value == "" {
		return current, nil
	}
	if value != strings.TrimSpace(value) {
		return false, fmt.Errorf("%s must be true or false", name)
	}
	switch value {
	case "true":
		return true, nil
	case "false":
		return false, nil
	default:
		return false, fmt.Errorf("%s must be true or false", name)
	}
}

func optionalPathEnv(name string, current string) string {
	value, present := os.LookupEnv(name)
	if !present || value == "" {
		return current
	}
	return value
}

func exactStringEnv(name string, current string) (string, error) {
	value, present := os.LookupEnv(name)
	if !present || value == "" {
		return current, nil
	}
	if value != strings.TrimSpace(value) {
		return "", fmt.Errorf("%s must not include surrounding whitespace", name)
	}
	return value, nil
}

func exactModeEnv(name string, current string) (string, error) {
	if _, present := os.LookupEnv(name); !present {
		return current, nil
	}
	value, err := exactStringEnv(name, current)
	if err != nil {
		return "", err
	}
	if value != strings.ToLower(value) {
		return "", fmt.Errorf("%s must be an exact lowercase mode value", name)
	}
	return value, nil
}

func validatePolling(cfg Config) error {
	if cfg.PollIntervalSeconds <= 0 || cfg.PollIntervalSeconds > maxPollingSeconds {
		return fmt.Errorf("pollIntervalSeconds must be between 1 and %d", maxPollingSeconds)
	}
	if cfg.PollJitterPercent < 0 || cfg.PollJitterPercent > 50 {
		return fmt.Errorf("pollJitterPercent must be between 0 and 50")
	}
	if cfg.PollRetryMinSeconds <= 0 || cfg.PollRetryMinSeconds > maxPollingSeconds {
		return fmt.Errorf("pollRetryMinSeconds must be between 1 and %d", maxPollingSeconds)
	}
	if cfg.PollRetryMaxSeconds <= 0 || cfg.PollRetryMaxSeconds > maxPollingSeconds {
		return fmt.Errorf("pollRetryMaxSeconds must be between 1 and %d", maxPollingSeconds)
	}
	if cfg.PollRetryMaxSeconds < cfg.PollRetryMinSeconds {
		return fmt.Errorf("pollRetryMaxSeconds must be greater than or equal to pollRetryMinSeconds")
	}
	return nil
}

func validateNodeCredentialRotation(cfg Config) error {
	if cfg.NodeCredentialRotationIntervalSeconds <= 0 || cfg.NodeCredentialRotationIntervalSeconds > maxNodeCredentialRotationSeconds {
		return fmt.Errorf("nodeCredentialRotationIntervalSeconds must be between 60 and %d", maxNodeCredentialRotationSeconds)
	}
	if cfg.NodeCredentialRotationWindowSeconds <= 0 || cfg.NodeCredentialRotationWindowSeconds > maxNodeCredentialRotationSeconds {
		return fmt.Errorf("nodeCredentialRotationWindowSeconds must be between 60 and %d", maxNodeCredentialRotationSeconds)
	}
	if !cfg.NodeCredentialRotationEnabled {
		return nil
	}
	if cfg.NodeCredentialRotationWindowSeconds < cfg.NodeCredentialRotationIntervalSeconds {
		return fmt.Errorf("nodeCredentialRotationWindowSeconds must be greater than or equal to nodeCredentialRotationIntervalSeconds")
	}
	return nil
}

func validateTimeouts(cfg Config) error {
	if cfg.ServiceActionTimeoutSeconds <= 0 || cfg.ServiceActionTimeoutSeconds > maxServiceActionTimeoutSeconds {
		return fmt.Errorf("serviceActionTimeoutSeconds must be between 1 and %d", maxServiceActionTimeoutSeconds)
	}
	if cfg.DNSProbeTimeoutMS <= 0 || cfg.DNSProbeTimeoutMS > maxDNSProbeTimeoutMS {
		return fmt.Errorf("dnsProbeTimeoutMs must be between 1 and %d", maxDNSProbeTimeoutMS)
	}
	return nil
}

func validateListenAddr(value string) error {
	if value == "" || value != strings.TrimSpace(value) || strings.ContainsAny(value, " \x00\r\n\t") {
		return fmt.Errorf("listenAddr must be an exact TCP host:port")
	}
	host, portText, err := net.SplitHostPort(value)
	if err != nil || strings.TrimSpace(host) == "" || strings.TrimSpace(portText) == "" {
		return fmt.Errorf("listenAddr must be an exact TCP host:port")
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 || strconv.Itoa(port) != portText {
		return fmt.Errorf("listenAddr must be an exact TCP host:port")
	}
	return nil
}

func validateProductionListenAddr(value string) error {
	host, _, err := net.SplitHostPort(value)
	if err != nil {
		return fmt.Errorf("production runtime profile requires a loopback listenAddr")
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("production runtime profile requires a loopback listenAddr")
	}
	return nil
}

func validateConfiguredStateDir(path string) error {
	rawPath := path
	path = strings.TrimSpace(path)
	if path == "" || rawPath != path || !utf8.ValidString(path) || strings.ContainsRune(path, utf8.RuneError) || strings.ContainsFunc(path, unicode.IsControl) || !filepath.IsAbs(path) {
		return fmt.Errorf("stateDir must be an absolute trimmed path")
	}
	cleaned := filepath.Clean(path)
	if cleaned != path || cleaned == string(filepath.Separator) || filepath.Base(cleaned) == "." {
		return fmt.Errorf("stateDir must be a canonical non-root path")
	}
	return nil
}

func validateServiceCommands(cfg Config) error {
	commands := map[string]string{
		"reloadPowerDNSCmd":   cfg.ReloadPowerDNSCmd,
		"reloadUnboundCmd":    cfg.ReloadUnboundCmd,
		"reloadDNSDistCmd":    cfg.ReloadDNSDistCmd,
		"statusPowerDNSCmd":   cfg.StatusPowerDNSCmd,
		"statusUnboundCmd":    cfg.StatusUnboundCmd,
		"statusDNSDistCmd":    cfg.StatusDNSDistCmd,
		"validatePowerDNSCmd": cfg.ValidatePowerDNSCmd,
		"validateUnboundCmd":  cfg.ValidateUnboundCmd,
		"validateDNSDistCmd":  cfg.ValidateDNSDistCmd,
	}
	for name, value := range commands {
		if value != "" && value != strings.TrimSpace(value) {
			return fmt.Errorf("%s must not include surrounding whitespace", name)
		}
		if !utf8.ValidString(value) || strings.ContainsRune(value, utf8.RuneError) || strings.ContainsFunc(value, unicode.IsControl) {
			return fmt.Errorf("%s must be valid UTF-8 and must not contain control characters", name)
		}
	}
	return nil
}

func validateProductionServiceActivation(cfg Config) error {
	if cfg.RuntimeProfile != runtimeProfileProduction {
		return nil
	}
	if cfg.ServiceController == "command" || cfg.ServiceController == "container" {
		return fmt.Errorf("production runtime profile forbids configurable command service controllers")
	}
	if cfg.AllowServiceReload {
		if !cfg.AllowApply {
			return fmt.Errorf("production runtime profile requires allowApply=true when service reload is enabled")
		}
		if cfg.ServiceController != "systemd" {
			return fmt.Errorf("production runtime profile requires systemd serviceController when service reload is enabled")
		}
	}
	if cfg.AutoRollbackOnHealthFailure && !cfg.AllowApply {
		return fmt.Errorf("production runtime profile requires allowApply=true when automatic rollback is enabled")
	}
	if cfg.AutoRollbackOnHealthFailure && !cfg.AllowRollback {
		return fmt.Errorf("production runtime profile requires allowRollback=true when automatic rollback is enabled")
	}
	if cfg.AllowServiceRestart {
		return fmt.Errorf("production runtime profile forbids service restart")
	}
	commands := map[string]string{
		"reloadPowerDNSCmd":   cfg.ReloadPowerDNSCmd,
		"reloadUnboundCmd":    cfg.ReloadUnboundCmd,
		"reloadDNSDistCmd":    cfg.ReloadDNSDistCmd,
		"statusPowerDNSCmd":   cfg.StatusPowerDNSCmd,
		"statusUnboundCmd":    cfg.StatusUnboundCmd,
		"statusDNSDistCmd":    cfg.StatusDNSDistCmd,
		"validatePowerDNSCmd": cfg.ValidatePowerDNSCmd,
		"validateUnboundCmd":  cfg.ValidateUnboundCmd,
		"validateDNSDistCmd":  cfg.ValidateDNSDistCmd,
	}
	for name, value := range commands {
		if value != "" {
			return fmt.Errorf("production runtime profile forbids configurable service command %s", name)
		}
	}
	return nil
}

func validateServiceController(value string) error {
	if value == "" || value != strings.TrimSpace(value) || strings.ContainsFunc(value, unicode.IsControl) {
		return fmt.Errorf("serviceController must be an exact supported mode")
	}
	switch value {
	case "noop", "command", "systemd", "container":
		return nil
	default:
		return fmt.Errorf("serviceController must be an exact supported mode")
	}
}

func validateModeText(name string, value string) error {
	if value == "" || value != strings.TrimSpace(value) || strings.ContainsFunc(value, unicode.IsControl) {
		return fmt.Errorf("%s must be an exact mode value", name)
	}
	if value != strings.ToLower(value) {
		return fmt.Errorf("%s must be an exact lowercase mode value", name)
	}
	return nil
}

func validateSecurity(cfg Config) error {
	mode := strings.ToLower(cfg.AuthMode)
	if mode != "bearer" && mode != "auto" && mode != "mtls" {
		return fmt.Errorf("authMode must be bearer, auto, or mtls")
	}
	if cfg.RuntimeProfile != runtimeProfileLab && cfg.RuntimeProfile != runtimeProfileProduction {
		return fmt.Errorf("runtimeProfile must be lab or production")
	}
	if cfg.ExpectedEnvironment != "lab" && cfg.ExpectedEnvironment != "staging" && cfg.ExpectedEnvironment != "production" {
		return fmt.Errorf("expectedEnvironment must be lab, staging, or production")
	}
	if err := validateConfiguredHostname(cfg.Hostname); err != nil {
		return err
	}
	if err := validateConfiguredNodeID(cfg.NodeID); err != nil {
		return err
	}
	if err := validateConfiguredSite(cfg.Site); err != nil {
		return err
	}
	if err := validateConfiguredRoles(cfg.Roles); err != nil {
		return err
	}
	if err := validateOptionalCredentialText("enrollmentToken", cfg.EnrollmentToken); err != nil {
		return err
	}
	if err := validateOptionalCredentialText("nodeCredential", cfg.NodeCredential); err != nil {
		return err
	}
	if cfg.NodeCredential != "" && cfg.NodeCredentialFile != "" {
		return fmt.Errorf("nodeCredential and nodeCredentialFile are mutually exclusive")
	}
	if cfg.RequireZoneDeliveryFences && (!cfg.VerifyDesiredStateSignature || !cfg.DesiredStateExpiryEnforced) {
		return fmt.Errorf("requireZoneDeliveryFences requires signed and expiring desired state")
	}
	managerURL := strings.TrimSpace(cfg.ManagerURL)
	if managerURL == "" || managerURL != cfg.ManagerURL {
		return fmt.Errorf("managerUrl must be an absolute trimmed http or https URL")
	}
	if !utf8.ValidString(managerURL) || strings.ContainsRune(managerURL, utf8.RuneError) || strings.ContainsFunc(managerURL, unicode.IsControl) {
		return fmt.Errorf("managerUrl is invalid")
	}
	parsedManagerURL, err := url.Parse(managerURL)
	if err != nil || parsedManagerURL.Host == "" || (parsedManagerURL.Scheme != "http" && parsedManagerURL.Scheme != "https") {
		return fmt.Errorf("managerUrl must be an absolute http or https URL")
	}
	if parsedManagerURL.User != nil || parsedManagerURL.RawQuery != "" || parsedManagerURL.ForceQuery || parsedManagerURL.Fragment != "" {
		return fmt.Errorf("managerUrl must not include userinfo, query, or fragment")
	}
	if escapedPath := parsedManagerURL.EscapedPath(); escapedPath != "" && escapedPath != "/" {
		return fmt.Errorf("managerUrl must not include a path")
	}
	if err := validateManagerURLHost(parsedManagerURL.Hostname()); err != nil {
		return err
	}
	if err := validateOptionalTLSMaterialPath("caCertPath", cfg.CACertPath); err != nil {
		return err
	}
	if err := validateOptionalTLSMaterialPath("clientCertPath", cfg.ClientCertPath); err != nil {
		return err
	}
	if err := validateOptionalTLSMaterialPath("clientKeyPath", cfg.ClientKeyPath); err != nil {
		return err
	}
	customTLS := strings.TrimSpace(cfg.CACertPath) != "" || strings.TrimSpace(cfg.ClientCertPath) != "" || strings.TrimSpace(cfg.ClientKeyPath) != ""
	if (mode == "mtls" || customTLS) && parsedManagerURL.Scheme != "https" {
		return fmt.Errorf("mTLS and custom TLS paths require an https managerUrl")
	}
	if parsedManagerURL.Scheme == "http" && !cfg.AllowInsecureHTTP {
		return fmt.Errorf("plain HTTP managerUrl requires allowInsecureHTTP=true for lab-only compatibility")
	}
	if cfg.RuntimeProfile == runtimeProfileProduction {
		if cfg.ExpectedEnvironment != "production" {
			return fmt.Errorf("production runtime profile requires expectedEnvironment=production")
		}
		if parsedManagerURL.Scheme != "https" {
			return fmt.Errorf("production runtime profile requires an https managerUrl")
		}
		if cfg.AllowInsecureHTTP {
			return fmt.Errorf("production runtime profile forbids allowInsecureHTTP")
		}
		if mode != "mtls" || !cfg.RequireMTLS {
			return fmt.Errorf("production runtime profile requires requireMTLS=true and authMode=mtls")
		}
		if strings.TrimSpace(cfg.NodeCredential) != "" {
			return fmt.Errorf("production runtime profile forbids literal nodeCredential; use enrolled state or nodeCredentialFile custody")
		}
		if !cfg.NodeCredentialRotationEnabled {
			return fmt.Errorf("production runtime profile requires nodeCredentialRotationEnabled=true")
		}
		if !cfg.CertificateRenewalEnabled {
			return fmt.Errorf("production runtime profile requires certificateRenewalEnabled=true")
		}
		if !cfg.CertificateKeyRotationEnabled {
			return fmt.Errorf("production runtime profile requires certificateKeyRotationEnabled=true")
		}
		if !cfg.VerifyDesiredStateSignature || !cfg.DesiredStateExpiryEnforced {
			return fmt.Errorf("production runtime profile requires signed, expiring desired state")
		}
		if !cfg.RequireZoneDeliveryFences {
			return fmt.Errorf("production runtime profile requires zone delivery fences")
		}
		if err := validateProductionListenAddr(cfg.ListenAddr); err != nil {
			return err
		}
	}
	if cfg.RequireMTLS && mode != "mtls" {
		return fmt.Errorf("requireMTLS requires authMode=mtls")
	}
	if cfg.RequireMTLS {
		if !cfg.VerifyDesiredStateSignature {
			return fmt.Errorf("requireMTLS requires desired-state signature verification")
		}
		if !cfg.DesiredStateExpiryEnforced {
			return fmt.Errorf("requireMTLS requires desired-state expiry enforcement")
		}
	}
	if cfg.VerifyDesiredStateSignature {
		if strings.TrimSpace(cfg.DesiredStateSigningPublicKeyFile) == "" {
			return fmt.Errorf("desiredStateSigningPublicKeyFile is required when signature verification is enabled")
		}
		if err := validateDesiredStateSigningPublicKeyFile(cfg.DesiredStateSigningPublicKeyFile); err != nil {
			return err
		}
	}
	if cfg.DesiredStateMaxAgeSeconds <= 0 || cfg.DesiredStateMaxAgeSeconds > maxDesiredStateAgeSeconds {
		return fmt.Errorf("desiredStateMaxAgeSeconds must be between 1 and %d", maxDesiredStateAgeSeconds)
	}
	return nil
}

func validateManagerURLHost(host string) error {
	if host == "" {
		return fmt.Errorf("managerUrl must include a host")
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		if addr.IsUnspecified() || addr.IsMulticast() {
			return fmt.Errorf("managerUrl host is unsafe")
		}
	}
	return nil
}

func validateConfiguredSite(value string) error {
	if value == "" || len(value) > 128 || value != strings.TrimSpace(value) {
		return fmt.Errorf("site must be an exact inventory identity")
	}
	for _, char := range value {
		if (char < 'a' || char > 'z') && (char < 'A' || char > 'Z') && (char < '0' || char > '9') && char != '-' && char != '_' && char != '.' {
			return fmt.Errorf("site must be an exact inventory identity")
		}
	}
	return nil
}

func validateConfiguredRoles(roles []string) error {
	seen := map[string]struct{}{}
	for _, role := range roles {
		if len(role) > 128 || role != strings.TrimSpace(role) || strings.ContainsAny(role, "\x00\r\n\t") {
			return fmt.Errorf("roles must contain exact supported role values")
		}
		switch role {
		case "auth-primary", "auth-secondary", "resolver", "edge":
		default:
			return fmt.Errorf("roles must contain exact supported role values")
		}
		if _, ok := seen[role]; ok {
			return fmt.Errorf("roles must not contain duplicates")
		}
		seen[role] = struct{}{}
	}
	return nil
}

func validateConfiguredHostname(value string) error {
	if value == "" || value != strings.TrimSpace(value) {
		return fmt.Errorf("hostname must be an exact DNS identity")
	}
	canonical := strings.TrimSuffix(strings.ToLower(value), ".")
	if canonical == "" || value != canonical || len(canonical) > 253 || strings.ContainsAny(value, "* \t\r\n") {
		return fmt.Errorf("hostname must be an exact DNS identity")
	}
	for _, label := range strings.Split(canonical, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("hostname must be an exact DNS identity")
		}
		for _, char := range label {
			if (char >= 'a' && char <= 'z') || (char >= '0' && char <= '9') || char == '-' {
				continue
			}
			return fmt.Errorf("hostname must be an exact DNS identity")
		}
	}
	return nil
}

func validateConfiguredNodeID(value string) error {
	if value == "" || value == "unregistered" {
		return nil
	}
	if len(value) > 128 || value != strings.TrimSpace(value) {
		return fmt.Errorf("nodeId must be an exact node identity")
	}
	for _, char := range value {
		if (char < 'a' || char > 'z') && (char < 'A' || char > 'Z') && (char < '0' || char > '9') && char != '-' && char != '_' && char != '.' {
			return fmt.Errorf("nodeId must be an exact node identity")
		}
	}
	return nil
}

func validateOptionalCredentialText(name string, value string) error {
	if value == "" {
		return nil
	}
	if value != strings.TrimSpace(value) || len(value) > 512 || !utf8.ValidString(value) || strings.ContainsRune(value, utf8.RuneError) || strings.ContainsFunc(value, unicode.IsControl) {
		return fmt.Errorf("%s must be an exact credential value", name)
	}
	return nil
}

func validateOptionalConfigFilePath(name string, path string) error {
	if path == "" {
		return nil
	}
	rawPath := path
	path = strings.TrimSpace(path)
	if path == "" || rawPath != path || !utf8.ValidString(path) || strings.ContainsRune(path, utf8.RuneError) || strings.ContainsFunc(path, unicode.IsControl) || !filepath.IsAbs(path) {
		return fmt.Errorf("%s must be an absolute trimmed path", name)
	}
	cleaned := filepath.Clean(path)
	if cleaned != path || filepath.Base(cleaned) == "." || filepath.Dir(cleaned) == string(filepath.Separator) {
		return fmt.Errorf("%s must be a canonical file path", name)
	}
	return nil
}

func validateOptionalTLSMaterialPath(name string, path string) error {
	if path == "" {
		return nil
	}
	rawPath := path
	path = strings.TrimSpace(path)
	if path == "" || rawPath != path || !utf8.ValidString(path) || strings.ContainsRune(path, utf8.RuneError) || strings.ContainsFunc(path, unicode.IsControl) || !filepath.IsAbs(path) {
		return fmt.Errorf("%s must be an absolute trimmed path", name)
	}
	cleaned := filepath.Clean(path)
	if cleaned != path || filepath.Base(cleaned) == "." || filepath.Dir(cleaned) == string(filepath.Separator) {
		return fmt.Errorf("%s must be a canonical path", name)
	}
	return nil
}

// validateDesiredStateSigningPublicKeyFile makes the trust anchor a startup
// invariant. A configured Agent must not report healthy while every desired
// state will fail later because the configured public key is missing,
// malformed, a symlink, or an unexpected key type.
func validateDesiredStateSigningPublicKeyFile(path string) error {
	rawPath := path
	path = strings.TrimSpace(path)
	if path == "" || rawPath != path || !utf8.ValidString(path) || strings.ContainsRune(path, utf8.RuneError) || strings.ContainsFunc(path, unicode.IsControl) || !filepath.IsAbs(path) {
		return fmt.Errorf("desired-state signing public key file path must be absolute")
	}
	cleaned := filepath.Clean(path)
	if cleaned != path || filepath.Base(cleaned) == "." || filepath.Dir(cleaned) == string(filepath.Separator) {
		return fmt.Errorf("desired-state signing public key file path must be canonical")
	}
	parent := filepath.Dir(cleaned)
	if err := validateDirectoryAncestors(parent); err != nil {
		return fmt.Errorf("desired-state signing public key file is unavailable")
	}
	if err := validateDesiredStateSigningPublicKeyFileParent(parent); err != nil {
		return fmt.Errorf("desired-state signing public key file is unavailable")
	}
	info, err := os.Lstat(cleaned)
	if err != nil || !validDesiredStateSigningPublicKeyFileInfo(info) {
		return fmt.Errorf("desired-state signing public key file is unavailable")
	}
	data, err := readDesiredStateSigningPublicKeyFileNoFollow(cleaned)
	if err != nil {
		return fmt.Errorf("desired-state signing public key file is unavailable")
	}
	if err := validateDesiredStateSigningPublicKeyBundle(data); err != nil {
		return fmt.Errorf("desired-state signing public key file is invalid")
	}
	return nil
}

func validateDesiredStateSigningPublicKeyBundle(data []byte) error {
	remaining := bytes.TrimSpace(data)
	if len(remaining) == 0 {
		return fmt.Errorf("desired-state signing public key file is invalid")
	}
	seen := make(map[string]struct{})
	for len(remaining) > 0 {
		block, rest := pem.Decode(remaining)
		if block == nil || block.Type != "PUBLIC KEY" {
			return fmt.Errorf("desired-state signing public key file is invalid")
		}
		key, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return fmt.Errorf("desired-state signing public key file is invalid")
		}
		edKey, ok := key.(ed25519.PublicKey)
		if !ok {
			return fmt.Errorf("desired-state signing public key file is invalid")
		}
		id := desiredStateSigningKeyID(edKey)
		if _, exists := seen[id]; exists {
			return fmt.Errorf("desired-state signing public key file is invalid")
		}
		seen[id] = struct{}{}
		remaining = bytes.TrimSpace(rest)
	}
	return nil
}

func desiredStateSigningKeyID(publicKey ed25519.PublicKey) string {
	sum := sha256.Sum256(publicKey)
	return "ed25519-" + hex.EncodeToString(sum[:8])
}

func readDesiredStateSigningPublicKeyFileNoFollow(path string) ([]byte, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "desired-state-signing-public-key")
	if file == nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("desired-state signing public key file is unavailable")
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !validDesiredStateSigningPublicKeyFileInfo(info) {
		return nil, fmt.Errorf("desired-state signing public key file is unavailable")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxSigningPublicKeyFileBytes+1))
	if err != nil || len(data) == 0 || len(data) > maxSigningPublicKeyFileBytes {
		return nil, fmt.Errorf("desired-state signing public key file is unavailable")
	}
	return data, nil
}

func validDesiredStateSigningPublicKeyFileInfo(info os.FileInfo) bool {
	return info != nil &&
		info.Mode().IsRegular() &&
		info.Size() > 0 &&
		info.Size() <= maxSigningPublicKeyFileBytes &&
		info.Mode().Perm()&0o022 == 0 &&
		ownedByCurrentUser(info)
}

func validateDesiredStateSigningPublicKeyFileParent(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("unsafe desired-state signing public key file parent")
	}
	return nil
}

func validateDirectoryAncestors(path string) error {
	clean := filepath.Clean(path)
	for current := clean; ; current = filepath.Dir(current) {
		info, err := os.Lstat(current)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("path contains an unsafe directory component")
		}
		if info.Mode().Perm()&0o022 != 0 && info.Mode()&os.ModeSticky == 0 {
			return fmt.Errorf("path contains a writable directory component")
		}
		parent := filepath.Dir(current)
		if parent == current {
			break
		}
	}
	return nil
}

func ownedByCurrentUser(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uint32(os.Geteuid())
}

func validateCertificateRenewal(cfg Config) error {
	if cfg.CertificateKeyRotationEnabled && !cfg.CertificateRenewalEnabled {
		return fmt.Errorf("certificateKeyRotationEnabled requires certificateRenewalEnabled")
	}
	if cfg.CertificateRenewalEnabled {
		parsedManagerURL, err := url.Parse(strings.TrimSpace(cfg.ManagerURL))
		if err != nil || parsedManagerURL.Host == "" {
			return fmt.Errorf("certificate renewal requires a valid managerUrl")
		}
		if parsedManagerURL.Scheme == "https" && (cfg.AuthMode != "mtls" || !cfg.RequireMTLS) {
			return fmt.Errorf("https certificate renewal requires requireMTLS=true and authMode=mtls")
		}
		if parsedManagerURL.Scheme == "http" && !cfg.AllowInsecureHTTP {
			return fmt.Errorf("http certificate renewal requires allowInsecureHTTP=true for lab-only compatibility")
		}
	}
	if cfg.CertificateRenewalIntervalSeconds < 60 || cfg.CertificateRenewalIntervalSeconds > maxCertificateRenewalIntervalSeconds {
		return fmt.Errorf("certificateRenewalIntervalSeconds must be between 60 and %d", maxCertificateRenewalIntervalSeconds)
	}
	if cfg.CertificateRenewalWindowSeconds < 60 || cfg.CertificateRenewalWindowSeconds > maxCertificateRenewalWindowSeconds {
		return fmt.Errorf("certificateRenewalWindowSeconds must be between 60 and %d", maxCertificateRenewalWindowSeconds)
	}
	if cfg.CertificateRenewalWindowSeconds < cfg.CertificateRenewalIntervalSeconds {
		return fmt.Errorf("certificateRenewalWindowSeconds must be greater than or equal to certificateRenewalIntervalSeconds")
	}
	return nil
}

func (c Config) ManagerPort() int {
	parsed, err := url.Parse(c.ManagerURL)
	if err != nil {
		return 8080
	}
	if parsed.Port() == "" {
		if parsed.Scheme == "https" {
			return 443
		}
		return 80
	}
	port, err := strconv.Atoi(parsed.Port())
	if err != nil {
		return 8080
	}
	return port
}
