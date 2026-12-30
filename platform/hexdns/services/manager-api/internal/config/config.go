package config

import (
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

var productVersionPattern = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-((0|[1-9][0-9]*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*)(\.(0|[1-9][0-9]*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*))*))?$`)

type Config struct {
	ListenAddr                                        string
	Version                                           string
	DatabaseURL                                       string
	MigrationsDir                                     string
	DNSProvider                                       string
	PowerDNSAPIURL                                    string
	PowerDNSAPIKey                                    string
	PowerDNSServerID                                  string
	PowerDNSHTTPTimeout                               string
	PowerDNSCAFile                                    string
	PowerDNSClientCertFile                            string
	PowerDNSClientKeyFile                             string
	PowerDNSTLSServerName                             string
	AllowDirectDNSApply                               bool
	EnableZoneChangeSets                              bool
	AutoApproveLowRisk                                bool
	EnableWorkflowDNSExecution                        bool
	RequiredApprovalsLow                              int
	RequiredApprovalsMedium                           int
	RequiredApprovalsHigh                             int
	RequiredApprovalsCritical                         int
	MaxChangeItems                                    int
	BlockStaleDiffExecution                           bool
	EnableWorkflowScheduler                           bool
	EnableWorkflowSchedulerWorker                     bool
	WorkflowSchedulerPollIntervalMS                   int
	WorkflowSchedulerClaimTTLSeconds                  int
	WorkflowSchedulerBatchSize                        int
	WorkflowSchedulerRetryBaseSeconds                 int
	EnableObservedStateWorker                         bool
	EnableResolverCacheInvalidation                   bool
	ObservedStatePollIntervalMS                       int
	ObservedStateTimeoutMS                            int
	ObservedStateZoneID                               string
	ObservedStateZoneName                             string
	ObservedStateFQDN                                 string
	ObservedStateRecordType                           string
	ObservedStateExpectedRRSet                        string
	ObservedStateExpectedTTL                          int
	ObservedStateProbeTargets                         string
	ObservedStateWatches                              string
	ObservedStateHexShieldApplicationRecords          bool
	WorkflowDispatchRecoveryAfterSeconds              int
	ProviderMutationRecoveryAfterSeconds              int
	EnableWorkflowRollback                            bool
	PKIMode                                           string
	PKICACertFile                                     string
	PKICAKeyFile                                      string
	PKIDevAutoCreate                                  bool
	NodeCertTTLHours                                  int
	NodeCredentialTTLHours                            int
	NodeCredentialRotationOverlapMinutes              int
	NodeCertRenewBeforeHours                          int
	NodeCertRotationOverlapMinutes                    int
	NodeCertOverlapCleanupIntervalSeconds             int
	BackupCleanupIntervalSeconds                      int
	SupportBundleCleanupIntervalSeconds               int
	TLSEnabled                                        bool
	TLSAddr                                           string
	TLSCertFile                                       string
	TLSKeyFile                                        string
	TLSClientCAFile                                   string
	TLSRequireClientCertForAgent                      bool
	DesiredStateSigningEnabled                        bool
	DesiredStateSigningPrivateKeyFile                 string
	DesiredStateSigningPublicKeyFile                  string
	DesiredStateSigningDevAutoCreate                  bool
	SecureTransmissionSnapshotSigningEnabled          bool
	SecureTransmissionSnapshotSigningPrivateKeyFile   string
	SecureTransmissionSnapshotSigningPublicKeyFile    string
	SecureTransmissionSnapshotSigningDevAutoCreate    bool
	SecureTransmissionSnapshotClientCertificateSHA256 []string
	SecureTransmissionSnapshotV2SecurityApproved      bool
	DesiredStateExpiryEnforced                        bool
	DesiredStateMaxAgeSeconds                         int
	DesiredStateEnvironment                           string
	RequireAgentZoneDeliveryFences                    bool
	EnableAgentZoneRecordSets                         bool
	EnableRestore                                     bool
	RestoreRequireConfirmation                        bool
	BackupDir                                         string
	SupportBundleDir                                  string
	BackupRetentionDays                               int
	SupportBundleRetentionDays                        int
	MetricsEnabled                                    bool
	MetricsPath                                       string
	MetricsRequireAuth                                bool
	MetricsBindLocalOnly                              bool
	MetricsIncludeHighCardinality                     bool
	DNSTelemetryEnabled                               bool
	DNSTelemetryPrometheusURL                         string
	DNSTelemetryTimeoutSeconds                        int
	DNSTelemetryRetentionHours                        int
	DNSTelemetryCacheTTLSeconds                       int
	DNSTelemetryMaxConcurrent                         int
	DNSTelemetryCAFile                                string
	DNSTelemetryClientCertFile                        string
	DNSTelemetryClientKeyFile                         string
	DNSTelemetryTLSServerName                         string
	LogFormat                                         string
	LogLevel                                          string
	LogRedactSecrets                                  bool
	EnableTopologyApply                               bool
	EnableProductionTopologyApply                     bool
	RequireDeploymentPlanForTopologyApply             bool
	RequireBackupBeforeTopologyApply                  bool
	RequireAcceptanceForDeployment                    bool
	ReplicationCheckTimeoutSeconds                    int
	ReplicationLagWarningSeconds                      int
	EnableReplicationChecks                           bool
	TSIGRotationDays                                  int
	TSIGRotationOverlapHours                          int
	EnableTSIGAutoRotation                            bool
	SecretsEncryptionMode                             string
	SecretsKeyFile                                    string
	SecretsKeyID                                      string
	SecretsDevAutoCreate                              bool
	SecretsRequireEncryptionForTSIG                   bool
	ReplicationLagCriticalSeconds                     int
	ReplicationCheckHistoryDays                       int
	ReplicationSLOEnabled                             bool
	PasswordMinLength                                 int
	PasswordRequireUpper                              bool
	PasswordRequireLower                              bool
	PasswordRequireDigit                              bool
	PasswordRequireSymbol                             bool
	PasswordBlockUsername                             bool
	PasswordMaxAgeDays                                int
	PasswordHistoryCount                              int
	PasswordPolicyMode                                string
	LoginMaxFailedAttempts                            int
	LoginLockoutMinutes                               int
	SessionTTLMinutes                                 int
	SessionIdleTimeoutMinutes                         int
	SessionAbsoluteTimeoutHours                       int
	ActionAuthenticationMaxAgeSeconds                 int
	APITokenDefaultTTLDays                            int
	APITokenMaxTTLDays                                int
	APITokenInactivityDays                            int
	APITokenRotationWarningDays                       int
	BreakGlassEnabled                                 bool
	BreakGlassRequireLocal                            bool
	BreakGlassTTLMinutes                              int
	BackupEncryptionMode                              string
	BackupRequireEncryption                           bool
	BackupEncryptionKeyFile                           string
	BackupEncryptionDevAutoCreate                     bool
	IdentityProvider                                  string
	LDAPEnabled                                       bool
	LDAPURL                                           string
	LDAPUserDNTemplate                                string
	LDAPStartTLS                                      bool
	LDAPTimeoutSeconds                                int
	OIDCEnabled                                       bool
	OIDCIssuerURL                                     string
	OIDCAudience                                      string
	OIDCAuthorizedParty                               string
	OIDCJWKSURL                                       string
	OIDCUsernameClaim                                 string
	OIDCCAFile                                        string
	OIDCAllowInsecureHTTP                             bool
	OIDCRequiredACRValues                             []string
	OIDCRequiredAMRValues                             []string
	OIDCMaxAuthenticationAgeSeconds                   int
	MFAEnabled                                        bool
	MFARequiredForAdmins                              bool
	AuditAnchorDir                                    string
	DNSSECEnabled                                     bool
	SecureDNSEnabled                                  bool
	DNSProbeServer                                    string
	DNSProbePort                                      int
	DNSProbeProtocol                                  string
	DNSProbeTimeoutMS                                 int
	ACMEDNS01AuthoritativeServer                      string
	ACMEDNS01AuthoritativePort                        int
	ACMEDNS01AuthoritativeProtocol                    string
	ACMEDNS01AuthoritativeTimeoutMS                   int
	ACMEDNS01RequireAuthoritative                     bool
	CORSEnabled                                       bool
	CORSAllowedOrigins                                string
}

func Load(buildVersion string) (Config, error) {
	var override *string
	if value, present := os.LookupEnv("HEXDNS_MANAGER_VERSION"); present {
		override = &value
	}
	version, err := resolveProductVersion(buildVersion, override)
	if err != nil {
		return Config{}, err
	}
	nodeCertificateOverlapMinutes, err := getenvBoundedInt("HEXDNS_NODE_CERT_ROTATION_OVERLAP_MINUTES", 15, 1, 24*60)
	if err != nil {
		return Config{}, err
	}
	nodeCertificateOverlapCleanupIntervalSeconds, err := getenvBoundedInt("HEXDNS_NODE_CERT_OVERLAP_CLEANUP_INTERVAL_SECONDS", 900, 60, 24*60*60)
	if err != nil {
		return Config{}, err
	}
	backupCleanupIntervalSeconds, err := getenvBoundedInt("HEXDNS_BACKUP_CLEANUP_INTERVAL_SECONDS", 900, 60, 24*60*60)
	if err != nil {
		return Config{}, err
	}
	supportBundleCleanupIntervalSeconds, err := getenvBoundedInt("HEXDNS_SUPPORT_BUNDLE_CLEANUP_INTERVAL_SECONDS", 900, 60, 24*60*60)
	if err != nil {
		return Config{}, err
	}
	nodeCredentialTTLHours, err := getenvBoundedInt("HEXDNS_NODE_CREDENTIAL_TTL_HOURS", 2160, 1, 8760)
	if err != nil {
		return Config{}, err
	}
	nodeCredentialRotationOverlapMinutes, err := getenvBoundedInt("HEXDNS_NODE_CREDENTIAL_ROTATION_OVERLAP_MINUTES", 15, 1, 24*60)
	if err != nil {
		return Config{}, err
	}
	nodeCertTTLHours, err := getenvBoundedInt("HEXDNS_NODE_CERT_TTL_HOURS", 2160, 1, 8760)
	if err != nil {
		return Config{}, err
	}
	nodeCertRenewBeforeHours, err := getenvBoundedInt("HEXDNS_NODE_CERT_RENEW_BEFORE_HOURS", 336, 1, 8760)
	if err != nil {
		return Config{}, err
	}
	if nodeCertRenewBeforeHours >= nodeCertTTLHours {
		return Config{}, fmt.Errorf("HEXDNS_NODE_CERT_RENEW_BEFORE_HOURS must be less than HEXDNS_NODE_CERT_TTL_HOURS")
	}
	desiredStateMaxAgeSeconds, err := getenvBoundedInt("HEXDNS_DESIRED_STATE_MAX_AGE_SECONDS", 86400, 1, 24*60*60)
	if err != nil {
		return Config{}, err
	}
	supportBundleRetentionDays, err := getenvBoundedInt("HEXDNS_SUPPORT_BUNDLE_RETENTION_DAYS", 7, 1, 3650)
	if err != nil {
		return Config{}, err
	}
	acmeDNS01RequireAuthoritative, err := explicitBoolEnv("HEXDNS_ACME_DNS01_REQUIRE_AUTHORITATIVE", false)
	if err != nil {
		return Config{}, err
	}
	tlsEnabled, err := explicitBoolEnv("HEXDNS_TLS_ENABLED", false)
	if err != nil {
		return Config{}, err
	}
	tlsRequireClientCertForAgent, err := explicitBoolEnv("HEXDNS_TLS_REQUIRE_CLIENT_CERT_FOR_AGENT", false)
	if err != nil {
		return Config{}, err
	}
	desiredStateSigningEnabled, err := explicitBoolEnv("HEXDNS_DESIRED_STATE_SIGNING_ENABLED", false)
	if err != nil {
		return Config{}, err
	}
	desiredStateSigningDevAutoCreate, err := explicitBoolEnv("HEXDNS_DESIRED_STATE_SIGNING_DEV_AUTO_CREATE", false)
	if err != nil {
		return Config{}, err
	}
	secureTransmissionSnapshotSigningEnabled, err := explicitBoolEnv("HEXDNS_SECURE_TRANSMISSION_SNAPSHOT_SIGNING_ENABLED", false)
	if err != nil {
		return Config{}, err
	}
	secureTransmissionSnapshotSigningDevAutoCreate, err := explicitBoolEnv("HEXDNS_SECURE_TRANSMISSION_SNAPSHOT_SIGNING_DEV_AUTO_CREATE", false)
	if err != nil {
		return Config{}, err
	}
	secureTransmissionSnapshotClientCertificateSHA256, err := certificateFingerprintsEnv("HEXDNS_SECURE_TRANSMISSION_SNAPSHOT_CLIENT_CERT_SHA256")
	if err != nil {
		return Config{}, err
	}
	secureTransmissionSnapshotV2SecurityApproved, err := explicitBoolEnv("HEXDNS_SECURE_TRANSMISSION_V2_SECURITY_APPROVED", false)
	if err != nil {
		return Config{}, err
	}
	desiredStateExpiryEnforced, err := explicitBoolEnv("HEXDNS_DESIRED_STATE_EXPIRY_ENFORCED", false)
	if err != nil {
		return Config{}, err
	}
	desiredStateEnvironment, err := desiredStateEnvironmentEnv()
	if err != nil {
		return Config{}, err
	}
	requireAgentZoneDeliveryFences, err := explicitBoolEnv("HEXDNS_REQUIRE_AGENT_ZONE_DELIVERY_FENCES", false)
	if err != nil {
		return Config{}, err
	}
	enableAgentZoneRecordSets, err := explicitBoolEnv("HEXDNS_ENABLE_AGENT_ZONE_RECORD_SETS", false)
	if err != nil {
		return Config{}, err
	}
	metricsBindLocalOnly, err := explicitBoolEnv("HEXDNS_METRICS_BIND_LOCAL_ONLY", true)
	if err != nil {
		return Config{}, err
	}
	acmeDNS01AuthoritativePort, err := getenvExactUnsignedBoundedInt("HEXDNS_ACME_DNS01_AUTHORITATIVE_PORT", 53, 1, 65535)
	if err != nil {
		return Config{}, err
	}
	acmeDNS01AuthoritativeProtocol, err := acmeDNS01AuthoritativeProtocolEnv()
	if err != nil {
		return Config{}, err
	}
	acmeDNS01AuthoritativeTimeoutMS, err := getenvExactUnsignedBoundedInt("HEXDNS_ACME_DNS01_AUTHORITATIVE_TIMEOUT_MS", 2000, 1, 60000)
	if err != nil {
		return Config{}, err
	}
	workflowSchedulerPollIntervalMS, err := getenvBoundedInt("HEXDNS_WORKFLOW_SCHEDULER_POLL_INTERVAL_MS", 1000, 100, 60000)
	if err != nil {
		return Config{}, err
	}
	workflowSchedulerClaimTTLSeconds, err := getenvBoundedInt("HEXDNS_WORKFLOW_SCHEDULER_CLAIM_TTL_SECONDS", 30, 5, 900)
	if err != nil {
		return Config{}, err
	}
	workflowSchedulerBatchSize, err := getenvBoundedInt("HEXDNS_WORKFLOW_SCHEDULER_BATCH_SIZE", 1, 1, 50)
	if err != nil {
		return Config{}, err
	}
	workflowSchedulerRetryBaseSeconds, err := getenvBoundedInt("HEXDNS_WORKFLOW_SCHEDULER_RETRY_BASE_SECONDS", 2, 1, 300)
	if err != nil {
		return Config{}, err
	}
	enableObservedStateWorker, err := explicitBoolEnv("HEXDNS_ENABLE_OBSERVED_STATE_WORKER", false)
	if err != nil {
		return Config{}, err
	}
	observedStatePollIntervalMS, err := getenvBoundedInt("HEXDNS_OBSERVED_STATE_POLL_INTERVAL_MS", 60000, 1000, 24*60*60*1000)
	if err != nil {
		return Config{}, err
	}
	observedStateTimeoutMS, err := getenvExactUnsignedBoundedInt("HEXDNS_OBSERVED_STATE_TIMEOUT_MS", 2000, 500, 10000)
	if err != nil {
		return Config{}, err
	}
	observedStateExpectedTTL, err := getenvExactUnsignedBoundedInt("HEXDNS_OBSERVED_STATE_EXPECTED_TTL", 0, 0, 86400)
	if err != nil {
		return Config{}, err
	}
	observedStateHexShieldApplicationRecords, err := explicitBoolEnv("HEXDNS_OBSERVED_STATE_HEXSHIELD_APPLICATION_RECORDS", false)
	if err != nil {
		return Config{}, err
	}
	workflowDispatchRecoveryAfterSeconds, err := getenvBoundedInt("HEXDNS_WORKFLOW_DISPATCH_RECOVERY_AFTER_SECONDS", 60, 10, 3600)
	if err != nil {
		return Config{}, err
	}
	providerMutationRecoveryAfterSeconds, err := getenvBoundedInt("HEXDNS_PROVIDER_MUTATION_RECOVERY_AFTER_SECONDS", 60, 10, 3600)
	if err != nil {
		return Config{}, err
	}
	actionAuthenticationMaxAgeSeconds, err := getenvBoundedInt("HEXDNS_ACTION_AUTH_MAX_AGE_SECONDS", 300, 1, 24*60*60)
	if err != nil {
		return Config{}, err
	}
	dnsTelemetryTimeoutSeconds, err := getenvBoundedInt("HEXDNS_DNS_TELEMETRY_TIMEOUT_SECONDS", 5, 1, 30)
	if err != nil {
		return Config{}, err
	}
	dnsTelemetryRetentionHours, err := getenvBoundedInt("HEXDNS_DNS_TELEMETRY_RETENTION_HOURS", 720, 1, 24*365)
	if err != nil {
		return Config{}, err
	}
	dnsTelemetryCacheTTLSeconds, err := getenvBoundedInt("HEXDNS_DNS_TELEMETRY_CACHE_TTL_SECONDS", 15, 1, 300)
	if err != nil {
		return Config{}, err
	}
	dnsTelemetryMaxConcurrent, err := getenvBoundedInt("HEXDNS_DNS_TELEMETRY_MAX_CONCURRENT", 10, 1, 100)
	if err != nil {
		return Config{}, err
	}
	cfg := Config{
		ListenAddr:                                        getenv("HEXDNS_MANAGER_ADDR", ":8080"),
		Version:                                           version,
		DatabaseURL:                                       getenv("HEXDNS_DATABASE_URL", "postgresql://hexdns:hexdns-lab-only@localhost:15432/hexdns_manager?sslmode=disable"),
		MigrationsDir:                                     getenv("HEXDNS_MIGRATIONS_DIR", "migrations"),
		DNSProvider:                                       getenv("HEXDNS_DNS_PROVIDER", "mock"),
		PowerDNSAPIURL:                                    getenv("HEXDNS_POWERDNS_API_URL", ""),
		PowerDNSAPIKey:                                    getenv("HEXDNS_POWERDNS_API_KEY", ""),
		PowerDNSServerID:                                  getenv("HEXDNS_POWERDNS_SERVER_ID", "localhost"),
		PowerDNSHTTPTimeout:                               getenv("HEXDNS_POWERDNS_HTTP_TIMEOUT", "5s"),
		PowerDNSCAFile:                                    getenv("HEXDNS_POWERDNS_CA_FILE", ""),
		PowerDNSClientCertFile:                            getenv("HEXDNS_POWERDNS_CLIENT_CERT_FILE", ""),
		PowerDNSClientKeyFile:                             getenv("HEXDNS_POWERDNS_CLIENT_KEY_FILE", ""),
		PowerDNSTLSServerName:                             getenv("HEXDNS_POWERDNS_TLS_SERVER_NAME", ""),
		AllowDirectDNSApply:                               getenv("HEXDNS_ALLOW_DIRECT_DNS_APPLY", "false") == "true",
		EnableZoneChangeSets:                              getenv("HEXDNS_ENABLE_ZONE_CHANGE_SETS", "false") == "true",
		AutoApproveLowRisk:                                getenv("HEXDNS_AUTO_APPROVE_LOW_RISK", "false") == "true",
		EnableWorkflowDNSExecution:                        getenv("HEXDNS_ENABLE_WORKFLOW_DNS_EXECUTION", "false") == "true",
		RequiredApprovalsLow:                              getenvInt("HEXDNS_REQUIRED_APPROVALS_LOW", 1),
		RequiredApprovalsMedium:                           getenvInt("HEXDNS_REQUIRED_APPROVALS_MEDIUM", 1),
		RequiredApprovalsHigh:                             getenvInt("HEXDNS_REQUIRED_APPROVALS_HIGH", 1),
		RequiredApprovalsCritical:                         getenvInt("HEXDNS_REQUIRED_APPROVALS_CRITICAL", 2),
		MaxChangeItems:                                    getenvInt("HEXDNS_MAX_CHANGE_ITEMS", 10),
		BlockStaleDiffExecution:                           getenv("HEXDNS_BLOCK_STALE_DIFF_EXECUTION", "true") == "true",
		EnableWorkflowScheduler:                           getenv("HEXDNS_ENABLE_WORKFLOW_SCHEDULER", "false") == "true",
		EnableWorkflowSchedulerWorker:                     getenv("HEXDNS_ENABLE_WORKFLOW_SCHEDULER_WORKER", "false") == "true",
		WorkflowSchedulerPollIntervalMS:                   workflowSchedulerPollIntervalMS,
		WorkflowSchedulerClaimTTLSeconds:                  workflowSchedulerClaimTTLSeconds,
		WorkflowSchedulerBatchSize:                        workflowSchedulerBatchSize,
		WorkflowSchedulerRetryBaseSeconds:                 workflowSchedulerRetryBaseSeconds,
		EnableObservedStateWorker:                         enableObservedStateWorker,
		EnableResolverCacheInvalidation:                   getenv("HEXDNS_ENABLE_RESOLVER_CACHE_INVALIDATION", "false") == "true",
		ObservedStatePollIntervalMS:                       observedStatePollIntervalMS,
		ObservedStateTimeoutMS:                            observedStateTimeoutMS,
		ObservedStateZoneID:                               getenv("HEXDNS_OBSERVED_STATE_ZONE_ID", ""),
		ObservedStateZoneName:                             getenv("HEXDNS_OBSERVED_STATE_ZONE_NAME", ""),
		ObservedStateFQDN:                                 getenv("HEXDNS_OBSERVED_STATE_FQDN", ""),
		ObservedStateRecordType:                           getenv("HEXDNS_OBSERVED_STATE_RECORD_TYPE", "A"),
		ObservedStateExpectedRRSet:                        getenv("HEXDNS_OBSERVED_STATE_EXPECTED_RRSET", ""),
		ObservedStateExpectedTTL:                          observedStateExpectedTTL,
		ObservedStateProbeTargets:                         getenv("HEXDNS_OBSERVED_STATE_PROBE_TARGETS", ""),
		ObservedStateWatches:                              getenv("HEXDNS_OBSERVED_STATE_WATCHES", ""),
		ObservedStateHexShieldApplicationRecords:          observedStateHexShieldApplicationRecords,
		WorkflowDispatchRecoveryAfterSeconds:              workflowDispatchRecoveryAfterSeconds,
		ProviderMutationRecoveryAfterSeconds:              providerMutationRecoveryAfterSeconds,
		EnableWorkflowRollback:                            getenv("HEXDNS_ENABLE_WORKFLOW_ROLLBACK", "false") == "true",
		PKIMode:                                           getenv("HEXDNS_PKI_MODE", "disabled"),
		PKICACertFile:                                     getenv("HEXDNS_PKI_CA_CERT_FILE", ""),
		PKICAKeyFile:                                      getenv("HEXDNS_PKI_CA_KEY_FILE", ""),
		PKIDevAutoCreate:                                  getenv("HEXDNS_PKI_DEV_AUTO_CREATE", "false") == "true",
		NodeCertTTLHours:                                  nodeCertTTLHours,
		NodeCredentialTTLHours:                            nodeCredentialTTLHours,
		NodeCredentialRotationOverlapMinutes:              nodeCredentialRotationOverlapMinutes,
		NodeCertRenewBeforeHours:                          nodeCertRenewBeforeHours,
		NodeCertRotationOverlapMinutes:                    nodeCertificateOverlapMinutes,
		NodeCertOverlapCleanupIntervalSeconds:             nodeCertificateOverlapCleanupIntervalSeconds,
		BackupCleanupIntervalSeconds:                      backupCleanupIntervalSeconds,
		SupportBundleCleanupIntervalSeconds:               supportBundleCleanupIntervalSeconds,
		TLSEnabled:                                        tlsEnabled,
		TLSAddr:                                           getenv("HEXDNS_TLS_ADDR", ":8443"),
		TLSCertFile:                                       getenv("HEXDNS_TLS_CERT_FILE", ""),
		TLSKeyFile:                                        getenv("HEXDNS_TLS_KEY_FILE", ""),
		TLSClientCAFile:                                   getenv("HEXDNS_TLS_CLIENT_CA_FILE", ""),
		TLSRequireClientCertForAgent:                      tlsRequireClientCertForAgent,
		DesiredStateSigningEnabled:                        desiredStateSigningEnabled,
		DesiredStateSigningPrivateKeyFile:                 getenv("HEXDNS_DESIRED_STATE_SIGNING_PRIVATE_KEY_FILE", ""),
		DesiredStateSigningPublicKeyFile:                  getenv("HEXDNS_DESIRED_STATE_SIGNING_PUBLIC_KEY_FILE", ""),
		DesiredStateSigningDevAutoCreate:                  desiredStateSigningDevAutoCreate,
		SecureTransmissionSnapshotSigningEnabled:          secureTransmissionSnapshotSigningEnabled,
		SecureTransmissionSnapshotSigningPrivateKeyFile:   getenv("HEXDNS_SECURE_TRANSMISSION_SNAPSHOT_SIGNING_PRIVATE_KEY_FILE", ""),
		SecureTransmissionSnapshotSigningPublicKeyFile:    getenv("HEXDNS_SECURE_TRANSMISSION_SNAPSHOT_SIGNING_PUBLIC_KEY_FILE", ""),
		SecureTransmissionSnapshotSigningDevAutoCreate:    secureTransmissionSnapshotSigningDevAutoCreate,
		SecureTransmissionSnapshotClientCertificateSHA256: secureTransmissionSnapshotClientCertificateSHA256,
		SecureTransmissionSnapshotV2SecurityApproved:      secureTransmissionSnapshotV2SecurityApproved,
		DesiredStateExpiryEnforced:                        desiredStateExpiryEnforced,
		DesiredStateMaxAgeSeconds:                         desiredStateMaxAgeSeconds,
		DesiredStateEnvironment:                           desiredStateEnvironment,
		RequireAgentZoneDeliveryFences:                    requireAgentZoneDeliveryFences,
		EnableAgentZoneRecordSets:                         enableAgentZoneRecordSets,
		EnableRestore:                                     getenv("HEXDNS_ENABLE_RESTORE", "false") == "true",
		RestoreRequireConfirmation:                        getenv("HEXDNS_RESTORE_REQUIRE_CONFIRMATION", "true") == "true",
		BackupDir:                                         getenv("HEXDNS_BACKUP_DIR", "./.hexdns-backups"),
		SupportBundleDir:                                  getenv("HEXDNS_SUPPORT_BUNDLE_DIR", "./.hexdns-support"),
		BackupRetentionDays:                               getenvInt("HEXDNS_BACKUP_RETENTION_DAYS", 30),
		SupportBundleRetentionDays:                        supportBundleRetentionDays,
		MetricsEnabled:                                    getenv("HEXDNS_METRICS_ENABLED", "true") == "true",
		MetricsPath:                                       getenv("HEXDNS_METRICS_PATH", "/metrics"),
		MetricsRequireAuth:                                getenv("HEXDNS_METRICS_REQUIRE_AUTH", "false") == "true",
		MetricsBindLocalOnly:                              metricsBindLocalOnly,
		MetricsIncludeHighCardinality:                     getenv("HEXDNS_METRICS_INCLUDE_HIGH_CARDINALITY", "false") == "true",
		DNSTelemetryEnabled:                               getenv("HEXDNS_DNS_TELEMETRY_ENABLED", "false") == "true",
		DNSTelemetryPrometheusURL:                         getenv("HEXDNS_DNS_TELEMETRY_PROMETHEUS_URL", "http://prometheus:9090"),
		DNSTelemetryTimeoutSeconds:                        dnsTelemetryTimeoutSeconds,
		DNSTelemetryRetentionHours:                        dnsTelemetryRetentionHours,
		DNSTelemetryCacheTTLSeconds:                       dnsTelemetryCacheTTLSeconds,
		DNSTelemetryMaxConcurrent:                         dnsTelemetryMaxConcurrent,
		DNSTelemetryCAFile:                                getenv("HEXDNS_DNS_TELEMETRY_CA_FILE", ""),
		DNSTelemetryClientCertFile:                        getenv("HEXDNS_DNS_TELEMETRY_CLIENT_CERT_FILE", ""),
		DNSTelemetryClientKeyFile:                         getenv("HEXDNS_DNS_TELEMETRY_CLIENT_KEY_FILE", ""),
		DNSTelemetryTLSServerName:                         getenv("HEXDNS_DNS_TELEMETRY_TLS_SERVER_NAME", ""),
		LogFormat:                                         getenv("HEXDNS_LOG_FORMAT", "json"),
		LogLevel:                                          getenv("HEXDNS_LOG_LEVEL", "info"),
		LogRedactSecrets:                                  getenv("HEXDNS_LOG_REDACT_SECRETS", "true") == "true",
		EnableTopologyApply:                               getenv("HEXDNS_ENABLE_TOPOLOGY_APPLY", "false") == "true",
		EnableProductionTopologyApply:                     getenv("HEXDNS_ENABLE_PRODUCTION_TOPOLOGY_APPLY", "false") == "true",
		RequireDeploymentPlanForTopologyApply:             getenv("HEXDNS_REQUIRE_DEPLOYMENT_PLAN_FOR_TOPOLOGY_APPLY", "true") == "true",
		RequireBackupBeforeTopologyApply:                  getenv("HEXDNS_REQUIRE_BACKUP_BEFORE_TOPOLOGY_APPLY", "true") == "true",
		RequireAcceptanceForDeployment:                    getenv("HEXDNS_REQUIRE_ACCEPTANCE_FOR_DEPLOYMENT", "true") == "true",
		ReplicationCheckTimeoutSeconds:                    getenvInt("HEXDNS_REPLICATION_CHECK_TIMEOUT_SECONDS", 5),
		ReplicationLagWarningSeconds:                      getenvInt("HEXDNS_REPLICATION_LAG_WARNING_SECONDS", 300),
		EnableReplicationChecks:                           getenv("HEXDNS_ENABLE_REPLICATION_CHECKS", "true") == "true",
		TSIGRotationDays:                                  getenvInt("HEXDNS_TSIG_ROTATION_DAYS", 90),
		TSIGRotationOverlapHours:                          getenvInt("HEXDNS_TSIG_ROTATION_OVERLAP_HOURS", 24),
		EnableTSIGAutoRotation:                            getenv("HEXDNS_ENABLE_TSIG_AUTO_ROTATION", "false") == "true",
		SecretsEncryptionMode:                             getenv("HEXDNS_SECRETS_ENCRYPTION_MODE", "disabled"),
		SecretsKeyFile:                                    getenv("HEXDNS_SECRETS_KEY_FILE", ""),
		SecretsKeyID:                                      getenv("HEXDNS_SECRETS_KEY_ID", "default"),
		SecretsDevAutoCreate:                              getenv("HEXDNS_SECRETS_DEV_AUTO_CREATE", "false") == "true",
		SecretsRequireEncryptionForTSIG:                   getenv("HEXDNS_SECRETS_REQUIRE_ENCRYPTION_FOR_TSIG", "false") == "true",
		ReplicationLagCriticalSeconds:                     getenvInt("HEXDNS_REPLICATION_LAG_CRITICAL_SECONDS", 900),
		ReplicationCheckHistoryDays:                       getenvInt("HEXDNS_REPLICATION_CHECK_HISTORY_RETENTION_DAYS", 30),
		ReplicationSLOEnabled:                             getenv("HEXDNS_REPLICATION_SLO_ENABLED", "true") == "true",
		PasswordMinLength:                                 getenvInt("HEXDNS_PASSWORD_MIN_LENGTH", 14),
		PasswordRequireUpper:                              getenv("HEXDNS_PASSWORD_REQUIRE_UPPER", "true") == "true",
		PasswordRequireLower:                              getenv("HEXDNS_PASSWORD_REQUIRE_LOWER", "true") == "true",
		PasswordRequireDigit:                              getenv("HEXDNS_PASSWORD_REQUIRE_DIGIT", "true") == "true",
		PasswordRequireSymbol:                             getenv("HEXDNS_PASSWORD_REQUIRE_SYMBOL", "true") == "true",
		PasswordBlockUsername:                             getenv("HEXDNS_PASSWORD_BLOCK_USERNAME", "true") == "true",
		PasswordMaxAgeDays:                                getenvInt("HEXDNS_PASSWORD_MAX_AGE_DAYS", 0),
		PasswordHistoryCount:                              getenvInt("HEXDNS_PASSWORD_HISTORY_COUNT", 5),
		PasswordPolicyMode:                                getenv("HEXDNS_PASSWORD_POLICY_MODE", "warn"),
		LoginMaxFailedAttempts:                            getenvInt("HEXDNS_LOGIN_MAX_FAILED_ATTEMPTS", 5),
		LoginLockoutMinutes:                               getenvInt("HEXDNS_LOGIN_LOCKOUT_MINUTES", 15),
		SessionTTLMinutes:                                 getenvInt("HEXDNS_SESSION_TTL_MINUTES", 480),
		SessionIdleTimeoutMinutes:                         getenvInt("HEXDNS_SESSION_IDLE_TIMEOUT_MINUTES", 60),
		SessionAbsoluteTimeoutHours:                       getenvInt("HEXDNS_SESSION_ABSOLUTE_TIMEOUT_HOURS", 12),
		ActionAuthenticationMaxAgeSeconds:                 actionAuthenticationMaxAgeSeconds,
		APITokenDefaultTTLDays:                            getenvInt("HEXDNS_API_TOKEN_DEFAULT_TTL_DAYS", 90),
		APITokenMaxTTLDays:                                getenvInt("HEXDNS_API_TOKEN_MAX_TTL_DAYS", 365),
		APITokenInactivityDays:                            getenvInt("HEXDNS_API_TOKEN_INACTIVITY_DAYS", 90),
		APITokenRotationWarningDays:                       getenvInt("HEXDNS_API_TOKEN_ROTATION_WARNING_DAYS", 14),
		BreakGlassEnabled:                                 getenv("HEXDNS_BREAK_GLASS_ENABLED", "false") == "true",
		BreakGlassRequireLocal:                            getenv("HEXDNS_BREAK_GLASS_REQUIRE_LOCAL", "true") == "true",
		BreakGlassTTLMinutes:                              getenvInt("HEXDNS_BREAK_GLASS_TTL_MINUTES", 30),
		BackupEncryptionMode:                              getenv("HEXDNS_BACKUP_ENCRYPTION_MODE", "disabled"),
		BackupRequireEncryption:                           getenv("HEXDNS_BACKUP_REQUIRE_ENCRYPTION", "false") == "true",
		BackupEncryptionKeyFile:                           getenv("HEXDNS_BACKUP_ENCRYPTION_KEY_FILE", ""),
		BackupEncryptionDevAutoCreate:                     getenv("HEXDNS_BACKUP_ENCRYPTION_DEV_AUTO_CREATE", "false") == "true",
		IdentityProvider:                                  getenv("HEXDNS_IDENTITY_PROVIDER", "local"),
		LDAPEnabled:                                       getenv("HEXDNS_LDAP_ENABLED", "false") == "true",
		LDAPURL:                                           getenv("HEXDNS_LDAP_URL", ""),
		LDAPUserDNTemplate:                                getenv("HEXDNS_LDAP_USER_DN_TEMPLATE", ""),
		LDAPStartTLS:                                      getenv("HEXDNS_LDAP_STARTTLS", "false") == "true",
		LDAPTimeoutSeconds:                                getenvInt("HEXDNS_LDAP_TIMEOUT_SECONDS", 5),
		OIDCEnabled:                                       getenv("HEXDNS_OIDC_ENABLED", "false") == "true",
		OIDCIssuerURL:                                     getenv("HEXDNS_OIDC_ISSUER_URL", ""),
		OIDCAudience:                                      getenv("HEXDNS_OIDC_AUDIENCE", ""),
		OIDCAuthorizedParty:                               getenv("HEXDNS_OIDC_AUTHORIZED_PARTY", ""),
		OIDCJWKSURL:                                       getenv("HEXDNS_OIDC_JWKS_URL", ""),
		OIDCUsernameClaim:                                 getenv("HEXDNS_OIDC_USERNAME_CLAIM", "preferred_username"),
		OIDCCAFile:                                        getenv("HEXDNS_OIDC_CA_FILE", ""),
		OIDCAllowInsecureHTTP:                             getenv("HEXDNS_OIDC_ALLOW_INSECURE_HTTP", "false") == "true",
		MFAEnabled:                                        getenv("HEXDNS_MFA_ENABLED", "false") == "true",
		MFARequiredForAdmins:                              getenv("HEXDNS_MFA_REQUIRED_FOR_ADMINS", "false") == "true",
		AuditAnchorDir:                                    getenv("HEXDNS_AUDIT_ANCHOR_DIR", "./.hexdns-audit-anchors"),
		DNSSECEnabled:                                     getenv("HEXDNS_DNSSEC_ENABLED", "false") == "true",
		SecureDNSEnabled:                                  getenv("HEXDNS_SECURE_DNS_ENABLED", "false") == "true",
		DNSProbeServer:                                    getenv("HEXDNS_DNS_PROBE_SERVER", "dnsdist"),
		DNSProbePort:                                      getenvInt("HEXDNS_DNS_PROBE_PORT", 53),
		DNSProbeProtocol:                                  getenv("HEXDNS_DNS_PROBE_PROTOCOL", "udp"),
		DNSProbeTimeoutMS:                                 getenvInt("HEXDNS_DNS_PROBE_TIMEOUT_MS", 2000),
		ACMEDNS01AuthoritativeServer:                      getenv("HEXDNS_ACME_DNS01_AUTHORITATIVE_SERVER", ""),
		ACMEDNS01AuthoritativePort:                        acmeDNS01AuthoritativePort,
		ACMEDNS01AuthoritativeProtocol:                    acmeDNS01AuthoritativeProtocol,
		ACMEDNS01AuthoritativeTimeoutMS:                   acmeDNS01AuthoritativeTimeoutMS,
		ACMEDNS01RequireAuthoritative:                     acmeDNS01RequireAuthoritative,
		CORSEnabled:                                       getenv("HEXDNS_CORS_ENABLED", "false") == "true",
		CORSAllowedOrigins:                                getenv("HEXDNS_CORS_ALLOWED_ORIGINS", ""),
	}
	if cfg.EnableWorkflowSchedulerWorker && (!cfg.EnableWorkflowScheduler || !cfg.EnableWorkflowDNSExecution) {
		return Config{}, fmt.Errorf("HEXDNS_ENABLE_WORKFLOW_SCHEDULER_WORKER requires workflow scheduler and DNS execution to be enabled")
	}
	if cfg.EnableObservedStateWorker {
		if strings.TrimSpace(cfg.ObservedStateProbeTargets) == "" {
			return Config{}, fmt.Errorf("HEXDNS_ENABLE_OBSERVED_STATE_WORKER requires probe targets")
		}
		if !cfg.ObservedStateHexShieldApplicationRecords && strings.TrimSpace(cfg.ObservedStateWatches) == "" && (strings.TrimSpace(cfg.ObservedStateZoneID) == "" || strings.TrimSpace(cfg.ObservedStateFQDN) == "") {
			return Config{}, fmt.Errorf("HEXDNS_ENABLE_OBSERVED_STATE_WORKER requires zone ID and FQDN, HEXDNS_OBSERVED_STATE_WATCHES, or HEXDNS_OBSERVED_STATE_HEXSHIELD_APPLICATION_RECORDS=true")
		}
	}
	if cfg.TLSRequireClientCertForAgent && !cfg.TLSEnabled {
		return Config{}, fmt.Errorf("HEXDNS_TLS_REQUIRE_CLIENT_CERT_FOR_AGENT requires HEXDNS_TLS_ENABLED=true")
	}
	if cfg.TLSRequireClientCertForAgent && strings.TrimSpace(cfg.TLSClientCAFile) == "" {
		return Config{}, fmt.Errorf("HEXDNS_TLS_REQUIRE_CLIENT_CERT_FOR_AGENT requires HEXDNS_TLS_CLIENT_CA_FILE")
	}
	if cfg.RequireAgentZoneDeliveryFences && (!cfg.DesiredStateSigningEnabled || !cfg.DesiredStateExpiryEnforced) {
		return Config{}, fmt.Errorf("HEXDNS_REQUIRE_AGENT_ZONE_DELIVERY_FENCES requires signed and expiring desired state")
	}
	if cfg.DesiredStateEnvironment == "production" {
		if !cfg.DesiredStateSigningEnabled || !cfg.DesiredStateExpiryEnforced || !cfg.RequireAgentZoneDeliveryFences {
			return Config{}, fmt.Errorf("HEXDNS_DESIRED_STATE_ENVIRONMENT=production requires signed, expiring desired state and zone delivery fences")
		}
		if cfg.DesiredStateSigningDevAutoCreate {
			return Config{}, fmt.Errorf("HEXDNS_DESIRED_STATE_ENVIRONMENT=production forbids HEXDNS_DESIRED_STATE_SIGNING_DEV_AUTO_CREATE")
		}
		if strings.TrimSpace(cfg.DesiredStateSigningPrivateKeyFile) == "" || strings.TrimSpace(cfg.DesiredStateSigningPublicKeyFile) == "" {
			return Config{}, fmt.Errorf("HEXDNS_DESIRED_STATE_ENVIRONMENT=production requires desired-state signing private and public key files")
		}
		if !cfg.SecureTransmissionSnapshotSigningEnabled || cfg.SecureTransmissionSnapshotSigningDevAutoCreate {
			return Config{}, fmt.Errorf("HEXDNS_DESIRED_STATE_ENVIRONMENT=production requires purpose-separated Secure Transmission snapshot signing without dev auto-create")
		}
		if strings.TrimSpace(cfg.SecureTransmissionSnapshotSigningPrivateKeyFile) == "" || strings.TrimSpace(cfg.SecureTransmissionSnapshotSigningPublicKeyFile) == "" {
			return Config{}, fmt.Errorf("HEXDNS_DESIRED_STATE_ENVIRONMENT=production requires Secure Transmission snapshot signing private and public key files")
		}
		if cfg.SecureTransmissionSnapshotSigningPrivateKeyFile == cfg.DesiredStateSigningPrivateKeyFile || cfg.SecureTransmissionSnapshotSigningPublicKeyFile == cfg.DesiredStateSigningPublicKeyFile {
			return Config{}, fmt.Errorf("Secure Transmission snapshot signing keys must be purpose-separated from desired-state signing keys")
		}
		if len(cfg.SecureTransmissionSnapshotClientCertificateSHA256) == 0 {
			return Config{}, fmt.Errorf("HEXDNS_DESIRED_STATE_ENVIRONMENT=production requires pinned Secure Transmission snapshot reader client certificate fingerprints")
		}
		if strings.TrimSpace(cfg.PKIMode) != "external-ca" || cfg.PKIDevAutoCreate {
			return Config{}, fmt.Errorf("HEXDNS_DESIRED_STATE_ENVIRONMENT=production requires external CA PKI without dev auto-create")
		}
		if strings.TrimSpace(cfg.PKICACertFile) == "" || strings.TrimSpace(cfg.PKICAKeyFile) == "" {
			return Config{}, fmt.Errorf("HEXDNS_DESIRED_STATE_ENVIRONMENT=production requires PKI CA certificate and key files")
		}
		if !cfg.TLSEnabled || !cfg.TLSRequireClientCertForAgent {
			return Config{}, fmt.Errorf("HEXDNS_DESIRED_STATE_ENVIRONMENT=production requires Manager TLS with Agent client certificates")
		}
		if strings.TrimSpace(cfg.TLSCertFile) == "" || strings.TrimSpace(cfg.TLSKeyFile) == "" || strings.TrimSpace(cfg.TLSClientCAFile) == "" {
			return Config{}, fmt.Errorf("HEXDNS_DESIRED_STATE_ENVIRONMENT=production requires Manager TLS certificate, key, and Agent client CA files")
		}
		if !cfg.ACMEDNS01RequireAuthoritative {
			return Config{}, fmt.Errorf("HEXDNS_DESIRED_STATE_ENVIRONMENT=production requires HEXDNS_ACME_DNS01_REQUIRE_AUTHORITATIVE=true")
		}
	}
	if cfg.EnableAgentZoneRecordSets && !cfg.RequireAgentZoneDeliveryFences {
		return Config{}, fmt.Errorf("HEXDNS_ENABLE_AGENT_ZONE_RECORD_SETS requires HEXDNS_REQUIRE_AGENT_ZONE_DELIVERY_FENCES")
	}
	if cfg.ACMEDNS01AuthoritativeServer != "" && !validACMEDNS01AuthoritativeServer(cfg.ACMEDNS01AuthoritativeServer) {
		return Config{}, fmt.Errorf("HEXDNS_ACME_DNS01_AUTHORITATIVE_SERVER must be a raw IP address or DNS hostname without surrounding whitespace, URI components, port, or control characters")
	}
	if cfg.ACMEDNS01RequireAuthoritative && cfg.ACMEDNS01AuthoritativeServer == "" {
		return Config{}, fmt.Errorf("HEXDNS_ACME_DNS01_REQUIRE_AUTHORITATIVE requires HEXDNS_ACME_DNS01_AUTHORITATIVE_SERVER")
	}
	if strings.EqualFold(strings.TrimSpace(cfg.DNSProvider), "powerdns") {
		providerTimeout, err := time.ParseDuration(cfg.PowerDNSHTTPTimeout)
		if err != nil || providerTimeout <= 0 {
			return Config{}, fmt.Errorf("HEXDNS_POWERDNS_HTTP_TIMEOUT must be a positive duration when PowerDNS is configured")
		}
		providerRecoveryAfter := time.Duration(cfg.ProviderMutationRecoveryAfterSeconds) * time.Second
		if providerRecoveryAfter <= providerTimeout+5*time.Second {
			return Config{}, fmt.Errorf("HEXDNS_PROVIDER_MUTATION_RECOVERY_AFTER_SECONDS must exceed the PowerDNS timeout by more than 5 seconds")
		}
		if cfg.EnableWorkflowDNSExecution {
			workflowRecoveryAfter := time.Duration(cfg.WorkflowDispatchRecoveryAfterSeconds) * time.Second
			if workflowRecoveryAfter <= providerTimeout+5*time.Second {
				return Config{}, fmt.Errorf("HEXDNS_WORKFLOW_DISPATCH_RECOVERY_AFTER_SECONDS must exceed the PowerDNS timeout by more than 5 seconds")
			}
		}
	}
	identityProvider := strings.ToLower(strings.TrimSpace(cfg.IdentityProvider))
	switch identityProvider {
	case "", "local":
		cfg.IdentityProvider = "local"
	case "ldap":
		if !cfg.LDAPEnabled {
			return Config{}, fmt.Errorf("HEXDNS_IDENTITY_PROVIDER=ldap requires HEXDNS_LDAP_ENABLED=true")
		}
		if strings.TrimSpace(cfg.LDAPURL) == "" {
			return Config{}, fmt.Errorf("HEXDNS_LDAP_URL is required when LDAP is active")
		}
		if strings.TrimSpace(cfg.LDAPUserDNTemplate) == "" {
			return Config{}, fmt.Errorf("HEXDNS_LDAP_USER_DN_TEMPLATE is required when LDAP is active")
		}
		if cfg.LDAPTimeoutSeconds < 1 || cfg.LDAPTimeoutSeconds > 30 {
			return Config{}, fmt.Errorf("HEXDNS_LDAP_TIMEOUT_SECONDS must be between 1 and 30")
		}
		cfg.IdentityProvider = "ldap"
	case "oidc":
		if !cfg.OIDCEnabled {
			return Config{}, fmt.Errorf("HEXDNS_IDENTITY_PROVIDER=oidc requires HEXDNS_OIDC_ENABLED=true")
		}
		for name, value := range map[string]string{
			"HEXDNS_OIDC_ISSUER_URL":       cfg.OIDCIssuerURL,
			"HEXDNS_OIDC_AUDIENCE":         cfg.OIDCAudience,
			"HEXDNS_OIDC_AUTHORIZED_PARTY": cfg.OIDCAuthorizedParty,
			"HEXDNS_OIDC_JWKS_URL":         cfg.OIDCJWKSURL,
		} {
			if strings.TrimSpace(value) == "" {
				return Config{}, fmt.Errorf("%s is required when OIDC is active", name)
			}
		}
		requiredACRValues, err := getenvExactAssuranceValues("HEXDNS_OIDC_REQUIRED_ACR_VALUES")
		if err != nil {
			return Config{}, err
		}
		requiredAMRValues, err := getenvExactAssuranceValues("HEXDNS_OIDC_REQUIRED_AMR_VALUES")
		if err != nil {
			return Config{}, err
		}
		if len(requiredACRValues) == 0 && len(requiredAMRValues) == 0 {
			return Config{}, fmt.Errorf("HEXDNS_OIDC_REQUIRED_ACR_VALUES or HEXDNS_OIDC_REQUIRED_AMR_VALUES is required when OIDC is active")
		}
		maxAuthenticationAgeSeconds, err := getenvBoundedInt("HEXDNS_OIDC_MAX_AUTH_AGE_SECONDS", 900, 1, 24*60*60)
		if err != nil {
			return Config{}, err
		}
		cfg.OIDCRequiredACRValues = requiredACRValues
		cfg.OIDCRequiredAMRValues = requiredAMRValues
		cfg.OIDCMaxAuthenticationAgeSeconds = maxAuthenticationAgeSeconds
		cfg.IdentityProvider = "oidc"
	default:
		return Config{}, fmt.Errorf("HEXDNS_IDENTITY_PROVIDER must be local, ldap, or oidc")
	}
	return cfg, nil
}

func certificateFingerprintsEnv(name string) ([]string, error) {
	raw := os.Getenv(name)
	if raw == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	seen := map[string]struct{}{}
	result := make([]string, 0, len(parts))
	for _, part := range parts {
		if len(part) != 64 || part != strings.ToLower(part) || strings.TrimSpace(part) != part {
			return nil, fmt.Errorf("%s must contain comma-separated lowercase SHA-256 fingerprints", name)
		}
		if _, err := hex.DecodeString(part); err != nil {
			return nil, fmt.Errorf("%s must contain comma-separated lowercase SHA-256 fingerprints", name)
		}
		if _, exists := seen[part]; exists {
			return nil, fmt.Errorf("%s contains a duplicate fingerprint", name)
		}
		seen[part] = struct{}{}
		result = append(result, part)
	}
	return result, nil
}

func explicitBoolEnv(key string, fallback bool) (bool, error) {
	value, present := os.LookupEnv(key)
	if !present || value == "" {
		return fallback, nil
	}
	if value != strings.TrimSpace(value) {
		return false, fmt.Errorf("%s must be true or false", key)
	}
	switch value {
	case "true":
		return true, nil
	case "false":
		return false, nil
	default:
		return false, fmt.Errorf("%s must be true or false", key)
	}
}

func acmeDNS01AuthoritativeProtocolEnv() (string, error) {
	raw, present := os.LookupEnv("HEXDNS_ACME_DNS01_AUTHORITATIVE_PROTOCOL")
	if !present || raw == "" {
		return "udp", nil
	}
	if raw != strings.TrimSpace(raw) {
		return "", fmt.Errorf("HEXDNS_ACME_DNS01_AUTHORITATIVE_PROTOCOL must be udp or tcp")
	}
	if raw != "udp" && raw != "tcp" {
		return "", fmt.Errorf("HEXDNS_ACME_DNS01_AUTHORITATIVE_PROTOCOL must be udp or tcp")
	}
	return raw, nil
}

func desiredStateEnvironmentEnv() (string, error) {
	raw, present := os.LookupEnv("HEXDNS_DESIRED_STATE_ENVIRONMENT")
	if !present || raw == "" {
		return "lab", nil
	}
	if raw != strings.TrimSpace(raw) {
		return "", fmt.Errorf("HEXDNS_DESIRED_STATE_ENVIRONMENT must be lab, staging, or production")
	}
	switch raw {
	case "lab", "staging", "production":
		return raw, nil
	default:
		return "", fmt.Errorf("HEXDNS_DESIRED_STATE_ENVIRONMENT must be lab, staging, or production")
	}
}

func validACMEDNS01AuthoritativeServer(value string) bool {
	if value == "" || len(value) > 253 || value != strings.TrimSpace(value) || !utf8.ValidString(value) || strings.ContainsRune(value, utf8.RuneError) || strings.ContainsFunc(value, unicode.IsControl) {
		return false
	}
	if addr, err := netip.ParseAddr(value); err == nil {
		addr = addr.Unmap()
		return !addr.IsUnspecified() && !addr.IsMulticast()
	}
	if strings.ContainsAny(value, ":/@?#[]") {
		return false
	}
	hostname := strings.TrimSuffix(value, ".")
	if hostname == "" {
		return false
	}
	for _, label := range strings.Split(hostname, ".") {
		if len(label) == 0 || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for _, char := range label {
			if (char < 'a' || char > 'z') && (char < 'A' || char > 'Z') && (char < '0' || char > '9') && char != '-' {
				return false
			}
		}
	}
	return true
}

func getenv(key string, fallback string) string {
	value := os.Getenv(key)
	if value == "" {
		return fallback
	}
	return value
}

func resolveProductVersion(embedded string, override *string) (string, error) {
	if embedded != "development" && !productVersionPattern.MatchString(embedded) {
		return "", fmt.Errorf("embedded product version is invalid")
	}
	if override == nil {
		return embedded, nil
	}
	if !productVersionPattern.MatchString(*override) {
		return "", fmt.Errorf("HEXDNS_MANAGER_VERSION is present but invalid")
	}
	if embedded == "development" {
		return *override, nil
	}
	if *override != embedded {
		return "", fmt.Errorf("HEXDNS_MANAGER_VERSION conflicts with embedded product version")
	}
	return embedded, nil
}

func getenvInt(key string, fallback int) int {
	value := os.Getenv(key)
	if value == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(value)
	if err != nil || parsed < 0 {
		return fallback
	}
	return parsed
}

func getenvBoundedInt(key string, fallback int, minimum int, maximum int) (int, error) {
	value := os.Getenv(key)
	if value == "" {
		return fallback, nil
	}
	parsed, err := strconv.Atoi(value)
	if err != nil || parsed < minimum || parsed > maximum {
		return 0, fmt.Errorf("%s must be between %d and %d", key, minimum, maximum)
	}
	return parsed, nil
}

func getenvExactUnsignedBoundedInt(key string, fallback int, minimum int, maximum int) (int, error) {
	value := os.Getenv(key)
	if value == "" {
		return fallback, nil
	}
	for _, character := range value {
		if character < '0' || character > '9' {
			return 0, fmt.Errorf("%s must be between %d and %d", key, minimum, maximum)
		}
	}
	parsed, err := strconv.Atoi(value)
	if err != nil || parsed < minimum || parsed > maximum {
		return 0, fmt.Errorf("%s must be between %d and %d", key, minimum, maximum)
	}
	return parsed, nil
}

func getenvExactAssuranceValues(key string) ([]string, error) {
	value := os.Getenv(key)
	if value == "" {
		return nil, nil
	}
	if value != strings.TrimSpace(value) || len(value) > 4096 {
		return nil, fmt.Errorf("%s must be a bounded single-space-separated visible-ASCII list", key)
	}
	values := strings.Split(value, " ")
	if len(values) > 16 {
		return nil, fmt.Errorf("%s must contain at most 16 values", key)
	}
	seen := make(map[string]struct{}, len(values))
	for _, item := range values {
		if len(item) == 0 || len(item) > 256 {
			return nil, fmt.Errorf("%s contains an invalid value", key)
		}
		for _, character := range []byte(item) {
			if character < 0x21 || character > 0x7e {
				return nil, fmt.Errorf("%s contains an invalid value", key)
			}
		}
		if _, duplicate := seen[item]; duplicate {
			return nil, fmt.Errorf("%s contains a duplicate value", key)
		}
		seen[item] = struct{}{}
	}
	return values, nil
}
