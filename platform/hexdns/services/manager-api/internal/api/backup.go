package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/auth"
	backupops "hexdns.local/manager-api/internal/backup"
	"hexdns.local/manager-api/internal/models"
	"hexdns.local/manager-api/internal/security"
	"hexdns.local/manager-api/internal/store"
)

type backupCreateRequest struct {
	Kind models.BackupKind `json:"kind"`
}

const maxBackupRestoreRequestBodyBytes int64 = 16 * 1024

const maxReadManifestArtifacts = 512

const maxReadManifestTextListValues = 128

const maxReadManifestMetadataDepth = 16

const maxReadManifestMetadataEntries = 128

const maxReadManifestMetadataTextBytes = 1024

const maxReadManifestArtifactPathBytes = 512

const maxReadManifestArtifactSizeBytes = backupops.MaxManifestArtifactSizeBytes

const supportBundleRedactionPolicy = "redact secret-like keys and known token/password/private-key markers"

type restorePlanRequest struct {
	BackupID string `json:"backupId"`
	DryRun   *bool  `json:"dryRun"`
}

type restoreCreateRequest struct {
	BackupID     string `json:"backupId"`
	Confirmation string `json:"confirmation"`
	DryRun       *bool  `json:"dryRun"`
}

type restoreJobSupportSummary struct {
	ID            string                      `json:"id"`
	RestoreNumber string                      `json:"restoreNumber"`
	BackupID      string                      `json:"backupId,omitempty"`
	Status        models.RestoreStatus        `json:"status"`
	DryRun        bool                        `json:"dryRun"`
	RequestedBy   string                      `json:"requestedBy"`
	Plan          restorePlanSupportSummary   `json:"plan"`
	Result        restoreResultSupportSummary `json:"result"`
	StartedAt     string                      `json:"startedAt,omitempty"`
	CompletedAt   string                      `json:"completedAt,omitempty"`
	CreatedAt     string                      `json:"createdAt"`
	UpdatedAt     string                      `json:"updatedAt"`
}

type restorePlanSupportSummary struct {
	DryRun                            bool     `json:"dryRun"`
	CanExecute                        bool     `json:"canExecute"`
	ExecutionEnabled                  bool     `json:"executionEnabled"`
	DestructiveExecutionAvailable     bool     `json:"destructiveExecutionAvailable"`
	SatisfiedDestructiveRestoreProofs []string `json:"satisfiedDestructiveRestoreProofs"`
	MissingDestructiveRestoreProofs   []string `json:"missingDestructiveRestoreProofs"`
	RequiredPostRestoreControls       []string `json:"requiredPostRestoreControls,omitempty"`
	PhysicalRestoreRequired           bool     `json:"physicalRestoreRequired"`
	PostgreSQLPITRRequired            bool     `json:"postgresqlPitrRequired"`
	IsolatedRestoreTargetRequired     bool     `json:"isolatedRestoreTargetRequired"`
	PreRestoreBackupRequired          bool     `json:"preRestoreBackupRequired"`
	RecoveryEpochAssignmentRequired   bool     `json:"recoveryEpochAssignmentRequired"`
	PostRestoreReconciliationRequired bool     `json:"postRestoreReconciliationRequired"`
	StaleWriterRejectionRequired      bool     `json:"staleWriterRejectionRequired"`
	ForwardRecoveryGenerationRequired bool     `json:"forwardRecoveryGenerationRequired"`
	RestoreRehearsalRequired          bool     `json:"restoreRehearsalRequired"`
	LatestRehearsalStatus             string   `json:"latestRehearsalStatus,omitempty"`
	StepStatuses                      []string `json:"stepStatuses,omitempty"`
}

type restoreResultSupportSummary struct {
	Status                string `json:"status,omitempty"`
	Rehearsal             bool   `json:"rehearsal,omitempty"`
	ArchiveChecksumValid  bool   `json:"archiveChecksumValid,omitempty"`
	DecryptedArchiveValid bool   `json:"decryptedArchiveValid,omitempty"`
	ArtifactCount         int    `json:"artifactCount,omitempty"`
	VerifiedArtifacts     int    `json:"verifiedArtifacts,omitempty"`
	CompletedAt           string `json:"completedAt,omitempty"`
}

type secureDNSSupportSummary struct {
	Enabled      bool                                 `json:"enabled"`
	Policies     []secureDNSPolicySupportSummary      `json:"policies"`
	Listeners    []secureDNSListenerSupportSummary    `json:"listeners"`
	Certificates []secureDNSCertificateSupportSummary `json:"certificates"`
	Probes       []secureDNSProbeResultSupportSummary `json:"probes"`
}

type secureDNSPolicySupportSummary struct {
	ID                string   `json:"id"`
	Name              string   `json:"name"`
	Enabled           bool     `json:"enabled"`
	Mode              string   `json:"mode"`
	Site              string   `json:"site,omitempty"`
	Protocols         []string `json:"protocols"`
	CAMode            string   `json:"caMode"`
	MinTLSVersion     string   `json:"minTlsVersion"`
	RequireClientAuth bool     `json:"requireClientAuth"`
	Status            string   `json:"status"`
	CreatedAt         string   `json:"createdAt"`
	UpdatedAt         string   `json:"updatedAt"`
}

type secureDNSListenerSupportSummary struct {
	ID        string `json:"id"`
	PolicyID  string `json:"policyId,omitempty"`
	Name      string `json:"name"`
	NodeID    string `json:"nodeId,omitempty"`
	Site      string `json:"site,omitempty"`
	Service   string `json:"service"`
	Protocol  string `json:"protocol"`
	Address   string `json:"address"`
	Port      int    `json:"port"`
	CertID    string `json:"certId,omitempty"`
	Enabled   bool   `json:"enabled"`
	Supported bool   `json:"supported"`
	Status    string `json:"status"`
	CreatedAt string `json:"createdAt"`
	UpdatedAt string `json:"updatedAt"`
}

type secureDNSCertificateSupportSummary struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	CommonName  string   `json:"commonName"`
	SANs        []string `json:"sans,omitempty"`
	Issuer      string   `json:"issuer,omitempty"`
	CAMode      string   `json:"caMode"`
	Fingerprint string   `json:"fingerprint,omitempty"`
	NotAfter    string   `json:"notAfter,omitempty"`
	Status      string   `json:"status"`
	CreatedAt   string   `json:"createdAt"`
	UpdatedAt   string   `json:"updatedAt"`
}

type secureDNSProbeResultSupportSummary struct {
	ID         string `json:"id"`
	ListenerID string `json:"listenerId"`
	Protocol   string `json:"protocol"`
	Status     string `json:"status"`
	Supported  bool   `json:"supported"`
	LatencyMs  int    `json:"latencyMs,omitempty"`
	CheckedAt  string `json:"checkedAt"`
}

type changeRequestSupportSummary struct {
	ID                   string                           `json:"id"`
	RequestNumber        string                           `json:"requestNumber"`
	Status               models.ChangeRequestStatus       `json:"status"`
	Risk                 models.Risk                      `json:"risk"`
	RequesterActorID     string                           `json:"requesterActorId"`
	RequesterPrincipalID string                           `json:"requesterPrincipalId,omitempty"`
	ApproverActorID      string                           `json:"approverActorId,omitempty"`
	ZoneID               string                           `json:"zoneId,omitempty"`
	ZoneName             string                           `json:"zoneName,omitempty"`
	ItemCount            int                              `json:"itemCount"`
	OperationCounts      map[string]int                   `json:"operationCounts,omitempty"`
	Approval             *workflowApprovalSupportSummary  `json:"approval,omitempty"`
	Execution            *workflowExecutionSupportSummary `json:"execution,omitempty"`
	Rollback             *workflowExecutionSupportSummary `json:"rollback,omitempty"`
	ScheduledFor         string                           `json:"scheduledFor,omitempty"`
	RolledBackAt         string                           `json:"rolledBackAt,omitempty"`
	RollbackEligible     bool                             `json:"rollbackEligible"`
	StaleDiffDetected    bool                             `json:"staleDiffDetected"`
	CreatedAt            string                           `json:"createdAt"`
	UpdatedAt            string                           `json:"updatedAt"`
	SubmittedAt          string                           `json:"submittedAt,omitempty"`
	ApprovedAt           string                           `json:"approvedAt,omitempty"`
	RejectedAt           string                           `json:"rejectedAt,omitempty"`
	ExecutedAt           string                           `json:"executedAt,omitempty"`
}

type workflowApprovalSupportSummary struct {
	RequiredApprovals int  `json:"requiredApprovals"`
	ReceivedApprovals int  `json:"receivedApprovals"`
	QuorumSatisfied   bool `json:"quorumSatisfied"`
	DecisionCount     int  `json:"decisionCount"`
}

type workflowExecutionSupportSummary struct {
	Type            string `json:"type,omitempty"`
	Status          string `json:"status"`
	Provider        string `json:"provider,omitempty"`
	StartedAt       string `json:"startedAt,omitempty"`
	FinishedAt      string `json:"finishedAt,omitempty"`
	ItemResultCount int    `json:"itemResultCount"`
	AppliedCount    int    `json:"appliedCount"`
}

type deploymentPlanSupportSummary struct {
	ID                        string                              `json:"id"`
	PlanNumber                string                              `json:"planNumber"`
	Environment               models.DeploymentEnvironment        `json:"environment"`
	TopologyVersionID         string                              `json:"topologyVersionId,omitempty"`
	InventoryHash             string                              `json:"inventoryHash,omitempty"`
	BundleVersion             string                              `json:"bundleVersion,omitempty"`
	Status                    models.DeploymentStatus             `json:"status"`
	Risk                      models.Risk                         `json:"risk"`
	Validation                deploymentValidationSupportSummary  `json:"validation"`
	WaveCount                 int                                 `json:"waveCount"`
	StepCount                 int                                 `json:"stepCount"`
	DestructiveStepCount      int                                 `json:"destructiveStepCount"`
	ApprovalRequiredStepCount int                                 `json:"approvalRequiredStepCount"`
	ActionTypeCounts          map[string]int                      `json:"actionTypeCounts,omitempty"`
	StepStatusCounts          map[string]int                      `json:"stepStatusCounts,omitempty"`
	Rollback                  deploymentRollbackSupportSummary    `json:"rollback"`
	Acceptance                deploymentAcceptanceSupportSummary  `json:"acceptance"`
	Simulation                *deploymentSimulationSupportSummary `json:"simulation,omitempty"`
	CreatedBy                 string                              `json:"createdBy,omitempty"`
	CreatedAt                 string                              `json:"createdAt"`
	UpdatedAt                 string                              `json:"updatedAt"`
}

type deploymentValidationSupportSummary struct {
	Status                models.TopologyValidationStatus `json:"status"`
	Risk                  models.Risk                     `json:"risk"`
	InventoryHash         string                          `json:"inventoryHash,omitempty"`
	FindingCount          int                             `json:"findingCount"`
	FindingSeverityCounts map[string]int                  `json:"findingSeverityCounts,omitempty"`
}

type deploymentRollbackSupportSummary struct {
	StepCount                 int            `json:"stepCount"`
	DestructiveStepCount      int            `json:"destructiveStepCount"`
	ApprovalRequiredStepCount int            `json:"approvalRequiredStepCount"`
	ActionTypeCounts          map[string]int `json:"actionTypeCounts,omitempty"`
	StepStatusCounts          map[string]int `json:"stepStatusCounts,omitempty"`
	WarningCount              int            `json:"warningCount"`
	CreatedAt                 string         `json:"createdAt,omitempty"`
}

type deploymentAcceptanceSupportSummary struct {
	GateCount         int            `json:"gateCount"`
	RequiredGateCount int            `json:"requiredGateCount"`
	CheckCount        int            `json:"checkCount"`
	GateStatusCounts  map[string]int `json:"gateStatusCounts,omitempty"`
}

type deploymentSimulationSupportSummary struct {
	ID                 string                  `json:"id"`
	Status             models.DeploymentStatus `json:"status"`
	StepResultCount    int                     `json:"stepResultCount"`
	StepStatusCounts   map[string]int          `json:"stepStatusCounts,omitempty"`
	SimulatedAt        string                  `json:"simulatedAt,omitempty"`
	SummaryMetricCount int                     `json:"summaryMetricCount"`
}

type nodeSupportSummary struct {
	ID                   string            `json:"id"`
	Roles                []models.NodeRole `json:"roles,omitempty"`
	Status               models.NodeStatus `json:"status"`
	AgentVersion         string            `json:"agentVersion,omitempty"`
	ConfigVersion        string            `json:"configVersion,omitempty"`
	LastKnownGoodVersion string            `json:"lastKnownGoodVersion,omitempty"`
	LastHeartbeatAt      string            `json:"lastHeartbeatAt,omitempty"`
	CredentialExpiresAt  string            `json:"credentialExpiresAt,omitempty"`
	CertFingerprint      string            `json:"certFingerprint,omitempty"`
	CertExpiresAt        string            `json:"certExpiresAt,omitempty"`
	CreatedAt            string            `json:"createdAt"`
	UpdatedAt            string            `json:"updatedAt"`
}

type nodeHealthSupportSummary struct {
	NodeID                    string                       `json:"nodeId"`
	Roles                     []models.NodeRole            `json:"roles,omitempty"`
	Status                    models.NodeStatus            `json:"status"`
	AgentVersion              string                       `json:"agentVersion,omitempty"`
	ConfigVersion             string                       `json:"configVersion,omitempty"`
	LastKnownGoodVersion      string                       `json:"lastKnownGoodVersion,omitempty"`
	LastHeartbeatAt           string                       `json:"lastHeartbeatAt,omitempty"`
	CertFingerprint           string                       `json:"certFingerprint,omitempty"`
	CertExpiresAt             string                       `json:"certExpiresAt,omitempty"`
	DirectServiceCount        int                          `json:"directServiceCount"`
	DirectServiceStatusCounts map[string]int               `json:"directServiceStatusCounts,omitempty"`
	Heartbeat                 *nodeHeartbeatSupportSummary `json:"heartbeatSummary,omitempty"`
	Preflight                 *nodePreflightSupportSummary `json:"preflightSummary,omitempty"`
	ConfigApplyCount          int                          `json:"configApplyCount"`
	ConfigApplyStatusCounts   map[string]int               `json:"configApplyStatusCounts,omitempty"`
}

type nodeHeartbeatSupportSummary struct {
	ID                   string         `json:"id"`
	AgentVersion         string         `json:"agentVersion,omitempty"`
	ActiveConfigVersion  string         `json:"activeConfigVersion,omitempty"`
	LastKnownGoodVersion string         `json:"lastKnownGoodVersion,omitempty"`
	DiskFreeBytes        int64          `json:"diskFreeBytes,omitempty"`
	CurrentTime          string         `json:"currentTime,omitempty"`
	CertFingerprint      string         `json:"certFingerprint,omitempty"`
	CertExpiresAt        string         `json:"certExpiresAt,omitempty"`
	SignatureStatus      string         `json:"signatureStatus,omitempty"`
	HealthGateStatus     string         `json:"healthGateStatus,omitempty"`
	ServiceReloadStatus  string         `json:"serviceReloadStatus,omitempty"`
	RollbackStatus       string         `json:"rollbackStatus,omitempty"`
	WarningCount         int            `json:"warningCount"`
	ErrorCount           int            `json:"errorCount"`
	ServiceCount         int            `json:"serviceCount"`
	ServiceStatusCounts  map[string]int `json:"serviceStatusCounts,omitempty"`
	MetadataKeyCount     int            `json:"metadataKeyCount"`
	CreatedAt            string         `json:"createdAt,omitempty"`
}

type nodePreflightSupportSummary struct {
	ID             string         `json:"id,omitempty"`
	CheckCount     int            `json:"checkCount"`
	SeverityCounts map[string]int `json:"severityCounts,omitempty"`
	StatusCounts   map[string]int `json:"statusCounts,omitempty"`
	CreatedAt      string         `json:"createdAt,omitempty"`
}

type dnssecStatusSupportSummary struct {
	ZoneID               string `json:"zoneId"`
	Enabled              bool   `json:"enabled"`
	Signed               bool   `json:"signed"`
	ProviderSupported    bool   `json:"providerSupported"`
	ProviderStatus       string `json:"providerStatus"`
	TrustAnchorPublished bool   `json:"trustAnchorPublished"`
	KeyCount             int    `json:"keyCount"`
	ValidationStatus     string `json:"validationStatus"`
	LastValidatedAt      string `json:"lastValidatedAt,omitempty"`
	WarningCount         int    `json:"warningCount"`
	UpdatedAt            string `json:"updatedAt"`
}

type acceptanceRunSupportSummary struct {
	ID                string                  `json:"id"`
	RunNumber         string                  `json:"runNumber"`
	Status            models.AcceptanceStatus `json:"status"`
	StartedBy         string                  `json:"startedBy,omitempty"`
	StartedAt         string                  `json:"startedAt"`
	CompletedAt       string                  `json:"completedAt,omitempty"`
	SummaryKeyCount   int                     `json:"summaryKeyCount"`
	CheckCount        int                     `json:"checkCount"`
	CheckStatusCounts map[string]int          `json:"checkStatusCounts,omitempty"`
	CreatedAt         string                  `json:"createdAt"`
	UpdatedAt         string                  `json:"updatedAt"`
}

type topologySupportSummary struct {
	SiteCount                         int            `json:"siteCount"`
	SiteStatusCounts                  map[string]int `json:"siteStatusCounts,omitempty"`
	ProductionSiteCount               int            `json:"productionSiteCount"`
	NetworkCIDRCount                  int            `json:"networkCidrCount"`
	NodeCount                         int            `json:"nodeCount"`
	NodeStatusCounts                  map[string]int `json:"nodeStatusCounts,omitempty"`
	NodeRoleCounts                    map[string]int `json:"nodeRoleCounts,omitempty"`
	ClientFacingNodeCount             int            `json:"clientFacingNodeCount"`
	HiddenPrimaryNodeCount            int            `json:"hiddenPrimaryNodeCount"`
	AuthoritativeClusterCount         int            `json:"authoritativeClusterCount"`
	AuthoritativeClusterStatusCounts  map[string]int `json:"authoritativeClusterStatusCounts,omitempty"`
	AuthoritativeClusterMemberCount   int            `json:"authoritativeClusterMemberCount"`
	ResolverPoolCount                 int            `json:"resolverPoolCount"`
	ResolverPoolStatusCounts          map[string]int `json:"resolverPoolStatusCounts,omitempty"`
	ResolverPoolMemberCount           int            `json:"resolverPoolMemberCount"`
	ResolverPoolAuthServerCount       int            `json:"resolverPoolAuthServerCount"`
	ResolverPoolTrustedCIDRCount      int            `json:"resolverPoolTrustedCidrCount"`
	EdgePoolCount                     int            `json:"edgePoolCount"`
	EdgePoolStatusCounts              map[string]int `json:"edgePoolStatusCounts,omitempty"`
	EdgePoolMemberCount               int            `json:"edgePoolMemberCount"`
	EdgePoolBackendCount              int            `json:"edgePoolBackendCount"`
	ZoneReplicationPolicyCount        int            `json:"zoneReplicationPolicyCount"`
	ZoneReplicationPolicyStatusCounts map[string]int `json:"zoneReplicationPolicyStatusCounts,omitempty"`
	ZoneReplicationTargetCount        int            `json:"zoneReplicationTargetCount"`
	ZoneReplicationStatusCount        int            `json:"zoneReplicationStatusCount"`
	ZoneReplicationStatusCounts       map[string]int `json:"zoneReplicationStatusCounts,omitempty"`
	TSIGKeyCount                      int            `json:"tsigKeyCount"`
	TSIGKeyStatusCounts               map[string]int `json:"tsigKeyStatusCounts,omitempty"`
	FailoverEventCount                int            `json:"failoverEventCount"`
	FailoverEventResultCounts         map[string]int `json:"failoverEventResultCounts,omitempty"`
	HealthSiteCount                   int            `json:"healthSiteCount"`
	HealthStatusCounts                map[string]int `json:"healthStatusCounts,omitempty"`
}

type opsStatusSupportSummary struct {
	ManagerStatus              string                   `json:"managerStatus,omitempty"`
	DatabaseReady              bool                     `json:"databaseReady"`
	DNSProviderSeriesCount     int                      `json:"dnsProviderSeriesCount"`
	DNSProviderUnhealthyCount  int                      `json:"dnsProviderUnhealthyCount"`
	WorkflowCount              int                      `json:"workflowCount"`
	NodeCount                  int                      `json:"nodeCount"`
	AgentDeliveryTaskCount     int64                    `json:"agentDeliveryTaskCount"`
	ObservedStateArtifactCount int64                    `json:"observedStateArtifactCount"`
	ObservedStateFailedTargets int64                    `json:"observedStateFailedTargets"`
	BackupJobCount             int64                    `json:"backupJobCount"`
	RestoreReplaySafetyBlocked int64                    `json:"restoreReplaySafetyBlocked"`
	RestoreRecoveryBlocked     int64                    `json:"restoreRecoveryMetadataBlocked"`
	RestoreVerificationStatus  string                   `json:"restoreVerificationStatus,omitempty"`
	FeatureFlags               map[string]bool          `json:"featureFlags,omitempty"`
	AlertSummary               opsAlertAggregateSummary `json:"alertSummary"`
	WarningCount               int                      `json:"warningCount"`
	Metrics                    opsMetricsSupportSummary `json:"metrics"`
	GeneratedAt                string                   `json:"generatedAt,omitempty"`
}

type opsDiagnosticsSupportSummary struct {
	Version      map[string]any           `json:"version,omitempty"`
	ConfigFlags  map[string]any           `json:"configFlags,omitempty"`
	Enabled      map[string]bool          `json:"enabled,omitempty"`
	SummaryKeys  []string                 `json:"summaryKeys,omitempty"`
	AlertSummary opsAlertAggregateSummary `json:"alertSummary"`
	WarningCount int                      `json:"warningCount"`
	Redaction    map[string]any           `json:"redaction,omitempty"`
	GeneratedAt  string                   `json:"generatedAt,omitempty"`
}

type opsAlertSupportSummary struct {
	Name     string `json:"name"`
	Severity string `json:"severity"`
	ActiveAt string `json:"activeAt,omitempty"`
}

type opsAlertAggregateSummary struct {
	Count          int            `json:"count"`
	SeverityCounts map[string]int `json:"severityCounts,omitempty"`
	NameCounts     map[string]int `json:"nameCounts,omitempty"`
}

type opsMetricsSupportSummary struct {
	HTTPRequests       int64 `json:"httpRequests"`
	AuthFailures       int64 `json:"authFailures"`
	RBACDenials        int64 `json:"rbacDenials"`
	DNSOperations      int64 `json:"dnsOperations"`
	WorkflowExecutions int64 `json:"workflowExecutions"`
	NodeApplyFailures  int64 `json:"nodeApplyFailures"`
	BackupFailures     int64 `json:"backupFailures"`
	LabelSeriesCount   int   `json:"labelSeriesCount"`
}

type supportBundleRedactionReport struct {
	Enabled           bool           `json:"enabled"`
	Sanitized         bool           `json:"sanitized"`
	RedactionPolicy   string         `json:"redactionPolicy"`
	CoveredEntryCount int            `json:"coveredEntryCount"`
	CoveredEntryNames []string       `json:"coveredEntryNames"`
	CoveredKindCounts map[string]int `json:"coveredKindCounts"`
}

type securityComplianceSupportSummary struct {
	GeneratedAt               string                         `json:"generatedAt"`
	PasswordPolicy            securityPasswordPolicySummary  `json:"passwordPolicy"`
	LockoutPolicy             map[string]any                 `json:"lockoutPolicy,omitempty"`
	SessionPolicy             map[string]any                 `json:"sessionPolicy,omitempty"`
	APITokenPolicy            map[string]any                 `json:"apiTokenPolicy,omitempty"`
	Identity                  securityIdentitySupportSummary `json:"identity"`
	MFA                       securityMFASupportSummary      `json:"mfa"`
	AuditIntegrity            auditIntegritySupportSummary   `json:"auditIntegrity"`
	BackupEncryption          backupEncryptionSupportSummary `json:"backupEncryption"`
	BreakGlass                breakGlassSupportSummary       `json:"breakGlass"`
	DesiredStateSigning       map[string]any                 `json:"desiredStateSigning,omitempty"`
	TSIGCustody               map[string]any                 `json:"tsigCustody,omitempty"`
	NodeCertificates          map[string]any                 `json:"nodeCertificates,omitempty"`
	SupportBundleRedaction    map[string]any                 `json:"supportBundleRedaction,omitempty"`
	OfflineBundleVerification map[string]any                 `json:"offlineBundleVerification,omitempty"`
	OpenDecisionCount         int                            `json:"openDecisionCount"`
	KnownGapCount             int                            `json:"knownGapCount"`
}

type securityPasswordPolicySummary struct {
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

type securityIdentitySupportSummary struct {
	ActiveProvider       string         `json:"activeProvider,omitempty"`
	LDAPEnabled          bool           `json:"ldapEnabled"`
	OIDCEnabled          bool           `json:"oidcEnabled"`
	LocalFallback        bool           `json:"localFallback"`
	ProviderCount        int            `json:"providerCount"`
	EnabledProviderCount int            `json:"enabledProviderCount"`
	ProviderTypeCounts   map[string]int `json:"providerTypeCounts,omitempty"`
	ProviderStatusCounts map[string]int `json:"providerStatusCounts,omitempty"`
	GroupMappingCount    int            `json:"groupMappingCount"`
	WarningCount         int            `json:"warningCount"`
}

type securityMFASupportSummary struct {
	Enabled              bool   `json:"enabled"`
	RequiredForAdmins    bool   `json:"requiredForAdmins"`
	SupportedMethodCount int    `json:"supportedMethodCount"`
	Status               string `json:"status"`
	WarningPresent       bool   `json:"warningPresent"`
}

type auditIntegritySupportSummary struct {
	Status             security.AuditIntegrityStatus `json:"status"`
	VerifiedEvents     int                           `json:"verifiedEvents"`
	LegacyEvents       int                           `json:"legacyEvents"`
	MessagePresent     bool                          `json:"messagePresent"`
	GeneratedAt        string                        `json:"generatedAt"`
	HashAlgorithm      string                        `json:"hashAlgorithm,omitempty"`
	LastHashPresent    bool                          `json:"lastHashPresent"`
	BrokenEventPresent bool                          `json:"brokenEventPresent"`
}

type backupEncryptionSupportSummary struct {
	Mode              string `json:"mode"`
	RequireEncryption bool   `json:"requireEncryption"`
	KeyFileConfigured bool   `json:"keyFileConfigured"`
	Status            string `json:"status"`
	WarningPresent    bool   `json:"warningPresent"`
}

type breakGlassSupportSummary struct {
	Enabled        bool   `json:"enabled"`
	Active         bool   `json:"active"`
	LocalRequired  bool   `json:"localRequired"`
	Activated      bool   `json:"activated"`
	ActivatedAt    string `json:"activatedAt,omitempty"`
	ExpiresAt      string `json:"expiresAt,omitempty"`
	RemainingSecs  int64  `json:"remainingSeconds,omitempty"`
	WarningPresent bool   `json:"warningPresent"`
}

func (s *Server) createBackup(w http.ResponseWriter, r *http.Request) {
	if rejectBackupRestoreSupportPostQuery(w, r, "backup creation") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	var payload backupCreateRequest
	if !decodeRequiredJSON(w, r, &payload, maxBackupRestoreRequestBodyBytes) {
		return
	}
	if payload.Kind == "" {
		payload.Kind = models.BackupKindFull
	}
	actor, _ := auth.ActorFromContext(r.Context())
	number := numbered("BKP")
	started := time.Now().UTC()
	entries, sections, warnings, err := s.backupEntries(r, payload.Kind)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "BACKUP_BUILD_FAILED", "could not build backup content")
		return
	}
	backupEncryption := security.EvaluateBackupEncryption(s.backupEncryptionMode, s.backupRequireEncryption, s.backupEncryptionKeyFile)
	if backupEncryption.Warning != "" {
		warnings = append(warnings, backupEncryption.Warning)
	}
	encryptionStatus := "not_encrypted"
	if s.backupEncryptionManager != nil && s.backupEncryptionManager.Enabled() {
		encryptionStatus = "encrypted"
	} else if s.backupRequireEncryption {
		writeError(w, r, http.StatusConflict, "BACKUP_ENCRYPTION_REQUIRED", "backup encryption is required but no backup encryption key is configured")
		return
	}
	restoreExecutionDefault := "disabled"
	if s.enableRestore {
		restoreExecutionDefault = "rehearsal-only"
	}
	manifest := models.BackupManifest{
		ManifestVersion:  backupops.ManifestVersion,
		Product:          "HexDNS Airgap",
		ProductVersion:   s.version,
		BackupNumber:     number,
		Kind:             payload.Kind,
		CreatedAt:        started.Format(time.RFC3339Nano),
		EncryptionStatus: encryptionStatus,
		Sections:         sections,
		Warnings:         warnings,
		Metadata: map[string]any{
			"format":                  "portable-json-plus-docs",
			"restoreExecutionDefault": restoreExecutionDefault,
			"backupEncryptionMode":    backupEncryption.Mode,
			"backupEncryptionKeyId":   backupEncryptionKeyID(s.backupEncryptionManager),
		},
	}
	result, err := backupops.WriteArchive(s.backupDir, number, entries, manifest)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "BACKUP_ARCHIVE_FAILED", "could not write backup archive")
		return
	}
	if encryptionStatus == "encrypted" {
		encryptedPath, checksum, size, err := backupops.EncryptArchive(result.ArchivePath, s.backupEncryptionManager)
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "BACKUP_ENCRYPTION_FAILED", "could not encrypt backup archive")
			return
		}
		result.ArchivePath = encryptedPath
		result.ChecksumSHA256 = checksum
		result.SizeBytes = size
	}
	manifest.ArchiveChecksumSHA256 = result.ChecksumSHA256
	manifest.Artifacts = result.Artifacts
	if err := writeJSONFile(result.ManifestPath, manifest); err != nil {
		writeError(w, r, http.StatusInternalServerError, "BACKUP_MANIFEST_FAILED", "could not write backup manifest")
		return
	}
	completed := time.Now().UTC()
	expiresAt := completed.Add(time.Duration(s.backupRetentionDays) * 24 * time.Hour)
	job, err := s.store.CreateBackupJob(r.Context(), store.BackupJobCreate{
		BackupNumber:     number,
		Kind:             payload.Kind,
		Status:           models.BackupStatusSucceeded,
		RequestedBy:      actor.ID,
		StoragePath:      result.ArchivePath,
		ManifestPath:     result.ManifestPath,
		SizeBytes:        result.SizeBytes,
		ChecksumSHA256:   result.ChecksumSHA256,
		EncryptionStatus: encryptionStatus,
		Manifest:         manifest,
		Artifacts:        result.Artifacts,
		StartedAt:        started.Format(time.RFC3339Nano),
		CompletedAt:      completed.Format(time.RFC3339Nano),
		ExpiresAt:        expiresAt.Format(time.RFC3339Nano),
	}, s.backupAuditEvent(r, actor, idempotencyKey, "backup.created", "", "success", "", ""))
	if err != nil {
		s.writeStoreError(w, r, err, "BACKUP_CREATE_FAILED", "could not store backup metadata")
		return
	}
	writeJSON(w, r, http.StatusCreated, job)
}

func (s *Server) listBackups(w http.ResponseWriter, r *http.Request) {
	if rejectBackupRestoreSupportReadQuery(w, r, "backup inventory") {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	jobs, err := s.store.ListBackupJobs(r.Context())
	if err != nil {
		s.writeStoreError(w, r, err, "BACKUP_LIST_FAILED", "could not list backups")
		return
	}
	writeJSON(w, r, http.StatusOK, backupJobMetadataResponses(jobs, time.Now().UTC()))
}

func (s *Server) getBackup(w http.ResponseWriter, r *http.Request) {
	if rejectBackupRestoreSupportReadQuery(w, r, "backup read") {
		return
	}
	id, ok := backupRestoreSupportPathID(w, r)
	if !ok {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	job, err := s.store.GetBackupJob(r.Context(), id)
	if err != nil {
		s.writeStoreError(w, r, err, "BACKUP_GET_FAILED", "could not get backup")
		return
	}
	writeJSON(w, r, http.StatusOK, backupJobMetadataResponse(job, time.Now().UTC()))
}

func (s *Server) verifyBackup(w http.ResponseWriter, r *http.Request) {
	if rejectBackupRestoreSupportPostQuery(w, r, "backup verification") {
		return
	}
	id, ok := backupRestoreSupportPathID(w, r)
	if !ok {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	job, err := s.store.GetBackupJob(r.Context(), id)
	if err != nil {
		s.writeStoreError(w, r, err, "BACKUP_GET_FAILED", "could not get backup")
		return
	}
	if !backupJobVerifiable(job, time.Now().UTC()) {
		_, _ = s.store.AppendAudit(r.Context(), s.backupAuditEvent(r, actor, idempotencyKey, "backup.verify_denied", job.ID, "denied", "BACKUP_NOT_VERIFIABLE", backupJobNotVerifiableReason(job)))
		writeError(w, r, http.StatusConflict, "BACKUP_NOT_VERIFIABLE", "backup must be succeeded or verified and unexpired before verification")
		return
	}
	verification := backupops.VerifyArchive(job.StoragePath, job.ChecksumSHA256)
	auditResult := "success"
	if verification.Status != "verified" {
		auditResult = "failure"
	}
	updated, err := s.store.UpdateBackupVerification(r.Context(), job.ID, verification, s.backupAuditEvent(r, actor, idempotencyKey, "backup.verified", job.ID, auditResult, "", ""))
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			_, _ = s.store.AppendAudit(r.Context(), s.backupAuditEvent(r, actor, idempotencyKey, "backup.verify_denied", job.ID, "denied", "BACKUP_NOT_VERIFIABLE", "backup became non-verifiable before verification update"))
			writeError(w, r, http.StatusConflict, "BACKUP_NOT_VERIFIABLE", "backup must be succeeded or verified and unexpired before verification")
			return
		}
		s.writeStoreError(w, r, err, "BACKUP_VERIFY_FAILED", "could not store backup verification")
		return
	}
	writeJSON(w, r, http.StatusOK, updated)
}

func (s *Server) getBackupManifest(w http.ResponseWriter, r *http.Request) {
	if rejectBackupRestoreSupportReadQuery(w, r, "backup manifest read") {
		return
	}
	id, ok := backupRestoreSupportPathID(w, r)
	if !ok {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	job, err := s.store.GetBackupJob(r.Context(), id)
	if err != nil {
		s.writeStoreError(w, r, err, "BACKUP_GET_FAILED", "could not get backup")
		return
	}
	if !backupJobArtifactReadable(job, time.Now().UTC()) {
		writeError(w, r, http.StatusConflict, "BACKUP_ARTIFACT_UNAVAILABLE", "backup artifact is not available for manifest or download reads")
		return
	}
	if !backupJobManifestAvailable(job) {
		writeError(w, r, http.StatusConflict, "BACKUP_MANIFEST_UNAVAILABLE", "backup manifest is not available")
		return
	}
	writeJSON(w, r, http.StatusOK, job.Manifest)
}

func (s *Server) getBackupDownload(w http.ResponseWriter, r *http.Request) {
	if rejectBackupRestoreSupportReadQuery(w, r, "backup download read") {
		return
	}
	id, ok := backupRestoreSupportPathID(w, r)
	if !ok {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	job, err := s.store.GetBackupJob(r.Context(), id)
	if err != nil {
		s.writeStoreError(w, r, err, "BACKUP_GET_FAILED", "could not get backup")
		return
	}
	if !backupJobArtifactMetadataReadable(job, time.Now().UTC()) {
		writeError(w, r, http.StatusConflict, "BACKUP_ARTIFACT_UNAVAILABLE", "backup artifact is not available for manifest or download reads")
		return
	}
	if !streamArchiveFile(w, r, job.StoragePath, job.ChecksumSHA256, job.SizeBytes, job.BackupNumber, "backup") {
		writeError(w, r, http.StatusConflict, "BACKUP_ARTIFACT_UNAVAILABLE", "backup artifact is not available for manifest or download reads")
	}
}

func (s *Server) planRestore(w http.ResponseWriter, r *http.Request) {
	if rejectBackupRestoreSupportPostQuery(w, r, "restore planning") {
		return
	}
	var payload restorePlanRequest
	if !decodeRequiredJSON(w, r, &payload, maxBackupRestoreRequestBodyBytes) {
		return
	}
	if strings.TrimSpace(payload.BackupID) == "" {
		writeFieldError(w, r, http.StatusBadRequest, "BACKUP_ID_REQUIRED", "backupId is required", "backupId")
		return
	}
	if payload.DryRun != nil && !*payload.DryRun {
		writeError(w, r, http.StatusConflict, "RESTORE_EXECUTION_NOT_AVAILABLE", "restore planning is dry-run only; restore execution is not yet available")
		return
	}
	job, err := s.store.GetBackupJob(r.Context(), payload.BackupID)
	if err != nil {
		s.writeStoreError(w, r, err, "BACKUP_GET_FAILED", "could not get backup")
		return
	}
	if !backupJobRestorable(job, time.Now().UTC()) {
		writeError(w, r, http.StatusConflict, "BACKUP_NOT_RESTORABLE", "backup must be succeeded or verified and unexpired before restore planning")
		return
	}
	if job.Manifest == nil {
		writeError(w, r, http.StatusBadRequest, "BACKUP_MANIFEST_MISSING", "backup manifest is missing")
		return
	}
	plan := backupops.PlanRestore(*job.Manifest, s.enableRestore, job.ChecksumSHA256)
	plan = s.enrichRestorePlanRehearsalStatus(r.Context(), job.ID, plan)
	writeJSON(w, r, http.StatusOK, plan)
}

func (s *Server) createRestore(w http.ResponseWriter, r *http.Request) {
	if rejectBackupRestoreSupportPostQuery(w, r, "restore creation") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	var payload restoreCreateRequest
	if !decodeRequiredJSON(w, r, &payload, maxBackupRestoreRequestBodyBytes) {
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	if strings.TrimSpace(payload.BackupID) == "" {
		writeFieldError(w, r, http.StatusBadRequest, "BACKUP_ID_REQUIRED", "backupId is required", "backupId")
		return
	}
	job, err := s.store.GetBackupJob(r.Context(), payload.BackupID)
	if err != nil {
		s.writeStoreError(w, r, err, "BACKUP_GET_FAILED", "could not get backup")
		return
	}
	if !backupJobRestorable(job, time.Now().UTC()) {
		_, _ = s.store.AppendAudit(r.Context(), s.backupAuditEvent(r, actor, idempotencyKey, "restore.denied", job.ID, "denied", "BACKUP_NOT_RESTORABLE", backupJobNotRestorableReason(job)))
		writeError(w, r, http.StatusConflict, "BACKUP_NOT_RESTORABLE", "backup must be succeeded or verified and unexpired before restore creation")
		return
	}
	if job.Manifest == nil {
		writeError(w, r, http.StatusBadRequest, "BACKUP_MANIFEST_MISSING", "backup manifest is missing")
		return
	}
	plan := backupops.PlanRestore(*job.Manifest, s.enableRestore, job.ChecksumSHA256)
	plan = s.enrichRestorePlanRehearsalStatus(r.Context(), job.ID, plan)
	requestedDryRun := true
	if payload.DryRun != nil {
		requestedDryRun = *payload.DryRun
	}
	if !s.enableRestore {
		_, _ = s.store.AppendAudit(r.Context(), s.backupAuditEvent(r, actor, idempotencyKey, "restore.denied", job.ID, "denied", "RESTORE_DISABLED", "restore execution is disabled"))
		writeError(w, r, http.StatusConflict, "RESTORE_DISABLED", "restore execution is disabled; use restore plan for dry-run validation")
		return
	}
	if !requestedDryRun {
		_, _ = s.store.AppendAudit(r.Context(), s.backupAuditEvent(r, actor, idempotencyKey, "restore.denied", job.ID, "denied", "RESTORE_EXECUTION_NOT_AVAILABLE", "restore execution is not yet available"))
		writeError(w, r, http.StatusConflict, "RESTORE_EXECUTION_NOT_AVAILABLE", "restore execution is not yet available")
		return
	}
	if s.restoreRequireConfirmation && payload.Confirmation != "RESTORE" {
		writeFieldError(w, r, http.StatusBadRequest, "RESTORE_CONFIRMATION_REQUIRED", "confirmation must be RESTORE", "confirmation")
		return
	}
	if blockedGate, blocked := restorePlanBlockedMetadataGate(plan); blocked {
		message := restorePlanBlockedMessage(blockedGate)
		_, _ = s.store.AppendAudit(r.Context(), s.backupAuditEvent(r, actor, idempotencyKey, "restore.denied", job.ID, "denied", "RESTORE_PLAN_BLOCKED", "restore plan blocked at "+blockedGate))
		writeError(w, r, http.StatusConflict, "RESTORE_PLAN_BLOCKED", message)
		return
	}
	startedAt := time.Now().UTC().Format(time.RFC3339Nano)
	result := backupops.RehearseRestoreArchive(job.StoragePath, job.ChecksumSHA256, *job.Manifest, s.backupEncryptionManager)
	result = s.applyCurrentRestoreReplaySafetyPreflight(r.Context(), result)
	status := models.RestoreStatusSucceeded
	auditResult := "success"
	auditErrorCode := ""
	if result.Status != "succeeded" {
		status = models.RestoreStatusFailed
		auditResult = "failure"
		auditErrorCode = "RESTORE_REHEARSAL_FAILED"
	}
	restore, err := s.store.CreateRestoreJob(r.Context(), store.RestoreJobCreate{
		RestoreNumber: numbered("RST"),
		BackupID:      job.ID,
		Status:        status,
		DryRun:        requestedDryRun,
		RequestedBy:   actor.ID,
		Plan:          plan,
		Result:        result,
		StartedAt:     startedAt,
		CompletedAt:   result.CompletedAt,
	}, s.backupAuditEvent(r, actor, idempotencyKey, "restore.rehearsed", job.ID, auditResult, auditErrorCode, result.Message))
	if err != nil {
		s.writeStoreError(w, r, err, "RESTORE_CREATE_FAILED", "could not create restore job")
		return
	}
	restore.Plan = restorePlanWithCurrentRehearsal(restore)
	writeJSON(w, r, http.StatusAccepted, restore)
}

func backupStatusRestorable(status models.BackupStatus) bool {
	return status == models.BackupStatusSucceeded || status == models.BackupStatusVerified
}

func backupStatusVerifiable(status models.BackupStatus) bool {
	return status == models.BackupStatusSucceeded || status == models.BackupStatusVerified
}

func backupJobRestorable(job models.BackupJob, now time.Time) bool {
	return backupStatusRestorable(job.Status) && !backupJobExpired(job, now) && archiveMaterialAvailable(job.StoragePath, job.ChecksumSHA256, job.SizeBytes) && backupJobManifestAvailable(job) && backupJobManifestArchiveChecksumConsistent(job)
}

func backupJobVerifiable(job models.BackupJob, now time.Time) bool {
	return backupStatusVerifiable(job.Status) && !backupJobExpired(job, now) && archiveMaterialAvailable(job.StoragePath, job.ChecksumSHA256, job.SizeBytes) && backupJobManifestAvailable(job) && backupJobManifestArchiveChecksumConsistent(job)
}

func backupJobArtifactReadable(job models.BackupJob, now time.Time) bool {
	return backupStatusRestorable(job.Status) && !backupJobExpired(job, now) && archiveMaterialAvailable(job.StoragePath, job.ChecksumSHA256, job.SizeBytes) && localArtifactPathAvailable(job.ManifestPath) && backupJobManifestIdentityReadable(job) && backupJobManifestArchiveChecksumReadable(job) && backupJobManifestArtifactChecksumsReadable(job)
}

func backupJobArtifactMetadataReadable(job models.BackupJob, now time.Time) bool {
	return backupJobArtifactReadable(job, now) && backupJobManifestAvailable(job)
}

func backupJobManifestAvailable(job models.BackupJob) bool {
	return job.Manifest != nil && strings.TrimSpace(job.Manifest.ManifestVersion) != ""
}

func backupJobManifestArchiveChecksumConsistent(job models.BackupJob) bool {
	if job.Manifest == nil {
		return true
	}
	manifestChecksum := job.Manifest.ArchiveChecksumSHA256
	if manifestChecksum == "" || manifestChecksum != strings.TrimSpace(manifestChecksum) || !validArchiveChecksumSHA256(manifestChecksum) {
		return true
	}
	return strings.EqualFold(manifestChecksum, job.ChecksumSHA256)
}

func backupJobManifestArchiveChecksumReadable(job models.BackupJob) bool {
	if job.Manifest == nil {
		return true
	}
	return manifestArchiveChecksumReadable(job.Manifest.ArchiveChecksumSHA256, job.ChecksumSHA256)
}

func backupJobManifestIdentityReadable(job models.BackupJob) bool {
	if job.Manifest == nil {
		return true
	}
	manifest := job.Manifest
	if strings.TrimSpace(manifest.ManifestVersion) == "" {
		return true
	}
	if manifest.ManifestVersion != backupops.ManifestVersion ||
		!readManifestText(manifest.Product, 128, false) || manifest.Product != "HexDNS Airgap" ||
		!readManifestText(manifest.ProductVersion, 128, false) ||
		!readManifestText(manifest.BackupNumber, 128, false) || !strings.HasPrefix(manifest.BackupNumber, "BKP-") ||
		manifest.BackupNumber != job.BackupNumber ||
		!readManifestRequiredCreatedAt(manifest.CreatedAt) ||
		!readManifestBackupKind(manifest.Kind) || manifest.Kind != job.Kind ||
		!readManifestBackupEncryptionStatus(manifest.EncryptionStatus) || manifest.EncryptionStatus != job.EncryptionStatus ||
		!readManifestTextList(manifest.Sections, 128, true) ||
		!readManifestTextList(manifest.Warnings, 512, false) ||
		!readManifestMetadataSafe(manifest.Metadata) {
		return false
	}
	return true
}

func backupJobManifestArtifactChecksumsReadable(job models.BackupJob) bool {
	if job.Manifest == nil {
		return true
	}
	return manifestArtifactsReadable(job.Manifest.Artifacts)
}

func archiveMaterialAvailable(storagePath, checksumSHA256 string, sizeBytes int64) bool {
	return archiveSizeReadable(sizeBytes) && localArtifactPathAvailable(storagePath) && checksumSHA256 == strings.TrimSpace(checksumSHA256) && validArchiveChecksumSHA256(checksumSHA256)
}

func archiveSizeReadable(sizeBytes int64) bool {
	return sizeBytes >= 0 && sizeBytes <= maxReadManifestArtifactSizeBytes
}

func localArtifactPathAvailable(localPath string) bool {
	if localPath == "" || localPath != strings.TrimSpace(localPath) || !utf8.ValidString(localPath) {
		return false
	}
	for _, r := range localPath {
		if r == utf8.RuneError || unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func manifestArchiveChecksumReadable(manifestChecksum, archiveChecksum string) bool {
	if manifestChecksum == "" {
		return true
	}
	if manifestChecksum != strings.TrimSpace(manifestChecksum) || !validArchiveChecksumSHA256(manifestChecksum) {
		return false
	}
	return strings.EqualFold(manifestChecksum, archiveChecksum)
}

func manifestArtifactsReadable(artifacts []models.BackupArtifact) bool {
	if len(artifacts) > maxReadManifestArtifacts {
		return false
	}
	seen := make(map[string]struct{}, len(artifacts))
	for _, artifact := range artifacts {
		name := firstNonEmptyReadArtifactName(artifact.Path, artifact.Name)
		cleanName := cleanReadArtifactPath(name)
		if cleanName == "" || cleanName != name {
			return false
		}
		if artifact.Path != "" && artifact.Name != "" && artifact.Path != artifact.Name {
			return false
		}
		if _, ok := seen[cleanName]; ok {
			return false
		}
		seen[cleanName] = struct{}{}
		if artifact.SizeBytes < 0 || artifact.SizeBytes > maxReadManifestArtifactSizeBytes {
			return false
		}
		if !readManifestSHA256(artifact.ChecksumSHA256) ||
			!readManifestText(artifact.Kind, 128, true) ||
			!readManifestText(artifact.ID, 128, true) ||
			!readManifestText(artifact.BackupID, 128, true) ||
			!readManifestCreatedAt(artifact.CreatedAt) {
			return false
		}
	}
	return true
}

func firstNonEmptyReadArtifactName(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

func cleanReadArtifactPath(name string) string {
	if !utf8.ValidString(name) {
		return ""
	}
	name = strings.TrimSpace(strings.ReplaceAll(filepath.ToSlash(name), "\\", "/"))
	if name == "" || len(name) > maxReadManifestArtifactPathBytes || strings.ContainsRune(name, '\x00') || strings.HasPrefix(name, "/") || filepath.IsAbs(name) || hasWindowsVolumePrefix(name) {
		return ""
	}
	for _, r := range name {
		if r == utf8.RuneError || unicode.IsControl(r) {
			return ""
		}
	}
	for _, segment := range strings.Split(name, "/") {
		if segment == "." || segment == ".." {
			return ""
		}
	}
	cleaned := path.Clean(name)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return ""
	}
	return cleaned
}

func hasWindowsVolumePrefix(name string) bool {
	if len(name) < 2 || name[1] != ':' {
		return false
	}
	letter := name[0]
	return (letter >= 'a' && letter <= 'z') || (letter >= 'A' && letter <= 'Z')
}

func readManifestSHA256(value string) bool {
	return strings.TrimSpace(value) != "" && value == strings.TrimSpace(value) && validArchiveChecksumSHA256(value)
}

func readManifestText(value string, maxLen int, optional bool) bool {
	if value == "" {
		return optional
	}
	if len(value) > maxLen || value != strings.TrimSpace(value) || !utf8.ValidString(value) {
		return false
	}
	for _, ch := range value {
		if ch == utf8.RuneError || ch < 0x20 || ch == 0x7f {
			return false
		}
	}
	return true
}

func readManifestCreatedAt(value string) bool {
	if value == "" {
		return true
	}
	if value != strings.TrimSpace(value) {
		return false
	}
	if _, err := time.Parse(time.RFC3339Nano, value); err == nil {
		return true
	}
	_, err := time.Parse(time.RFC3339, value)
	return err == nil
}

func readManifestRequiredCreatedAt(value string) bool {
	if !readManifestText(value, 64, false) {
		return false
	}
	createdAt, err := time.Parse(time.RFC3339Nano, value)
	if err != nil || createdAt.IsZero() {
		return false
	}
	return createdAt.UTC().Format(time.RFC3339Nano) == value
}

func readManifestBackupKind(kind models.BackupKind) bool {
	switch kind {
	case models.BackupKindFull, models.BackupKindConfigOnly, models.BackupKindDatabaseOnly, models.BackupKindDNSExport:
		return true
	default:
		return false
	}
}

func readManifestBackupEncryptionStatus(status string) bool {
	switch status {
	case "encrypted", "not_encrypted", "warning":
		return true
	default:
		return false
	}
}

func readManifestTextList(values []string, maxLen int, rejectDuplicates bool) bool {
	if len(values) > maxReadManifestTextListValues {
		return false
	}
	seen := map[string]struct{}{}
	for _, value := range values {
		if !readManifestText(value, maxLen, false) {
			return false
		}
		if rejectDuplicates {
			if _, exists := seen[value]; exists {
				return false
			}
			seen[value] = struct{}{}
		}
	}
	return true
}

func readManifestMetadataSafe(metadata map[string]any) bool {
	if len(metadata) == 0 {
		return true
	}
	return readManifestMetadataValueSafe(metadata, 0)
}

func readManifestMetadataValueSafe(value any, depth int) bool {
	if depth > maxReadManifestMetadataDepth {
		return false
	}
	switch typed := value.(type) {
	case map[string]any:
		if len(typed) > maxReadManifestMetadataEntries {
			return false
		}
		for key, child := range typed {
			if !readManifestText(key, 128, false) {
				return false
			}
			if readManifestSensitiveKey(key) {
				if !readManifestRedactedValue(child) {
					return false
				}
				continue
			}
			if !readManifestMetadataValueSafe(child, depth+1) {
				return false
			}
		}
	case []any:
		if len(typed) > maxReadManifestMetadataEntries {
			return false
		}
		for _, child := range typed {
			if !readManifestMetadataValueSafe(child, depth+1) {
				return false
			}
		}
	case string:
		if !readManifestText(typed, maxReadManifestMetadataTextBytes, true) || readManifestLooksSensitive(typed) {
			return false
		}
	}
	return true
}

func readManifestSensitiveKey(key string) bool {
	normalized := strings.NewReplacer("_", "", "-", "", ".", "").Replace(strings.ToLower(strings.TrimSpace(key)))
	switch normalized {
	case "eventhash", "previoushash", "hashalgorithm":
		return false
	}
	key = strings.ToLower(key)
	markers := []string{"password", "token", "secret", "private", "credential", "api_key", "apikey", "hash", "keyfile", "nodecredential"}
	for _, marker := range markers {
		if strings.Contains(key, marker) {
			return true
		}
	}
	return false
}

func readManifestRedactedValue(value any) bool {
	switch typed := value.(type) {
	case nil:
		return true
	case string:
		trimmed := strings.TrimSpace(strings.ToLower(typed))
		return trimmed == "" || strings.Contains(trimmed, "redacted") || strings.Contains(trimmed, "masked") || strings.Contains(trimmed, "hidden")
	case bool:
		return typed
	default:
		return false
	}
}

func readManifestLooksSensitive(value string) bool {
	lower := strings.ToLower(value)
	if strings.Contains(lower, "begin ") && strings.Contains(lower, "private key") {
		return true
	}
	markers := []string{"begin private key", "hexdns_tok", "hexdns_node", "hexdns_enroll", "lab-api-key", "hexdns-lab-admin-change-me", "password=", "api_key"}
	for _, marker := range markers {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func validArchiveChecksumSHA256(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, ch := range value {
		if (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F') {
			continue
		}
		return false
	}
	return true
}

func backupJobMetadataResponses(jobs []models.BackupJob, now time.Time) []models.BackupJob {
	out := make([]models.BackupJob, len(jobs))
	for i, job := range jobs {
		out[i] = backupJobMetadataResponse(job, now)
	}
	return out
}

func backupJobMetadataResponse(job models.BackupJob, now time.Time) models.BackupJob {
	if backupJobArtifactMetadataReadable(job, now) {
		return job
	}
	job.StoragePath = ""
	job.ManifestPath = ""
	job.SizeBytes = 0
	job.ChecksumSHA256 = ""
	job.Signature = ""
	job.Manifest = nil
	return job
}

func backupJobExpired(job models.BackupJob, now time.Time) bool {
	expiresAt := strings.TrimSpace(job.ExpiresAt)
	if expiresAt == "" {
		return true
	}
	parsed, err := time.Parse(time.RFC3339Nano, expiresAt)
	if err != nil {
		parsed, err = time.Parse(time.RFC3339, expiresAt)
	}
	if err != nil {
		return true
	}
	return !parsed.After(now)
}

func backupJobNotRestorableReason(job models.BackupJob) string {
	if !backupStatusRestorable(job.Status) {
		return "backup status " + string(job.Status) + " is not restorable"
	}
	if backupJobExpired(job, time.Now().UTC()) {
		return "backup expiresAt " + job.ExpiresAt + " is not restorable"
	}
	if !archiveMaterialAvailable(job.StoragePath, job.ChecksumSHA256, job.SizeBytes) {
		return "backup archive metadata is not restorable"
	}
	if !backupJobManifestAvailable(job) {
		return "backup manifest metadata is not restorable"
	}
	if !backupJobManifestArchiveChecksumConsistent(job) {
		return "backup manifest archive checksum metadata is not restorable"
	}
	return "backup expiresAt " + job.ExpiresAt + " is not restorable"
}

func backupJobNotVerifiableReason(job models.BackupJob) string {
	if !backupStatusVerifiable(job.Status) {
		return "backup status " + string(job.Status) + " is not verifiable"
	}
	if backupJobExpired(job, time.Now().UTC()) {
		return "backup expiresAt " + job.ExpiresAt + " is not verifiable"
	}
	if !archiveMaterialAvailable(job.StoragePath, job.ChecksumSHA256, job.SizeBytes) {
		return "backup archive metadata is not verifiable"
	}
	if !backupJobManifestAvailable(job) {
		return "backup manifest metadata is not verifiable"
	}
	if !backupJobManifestArchiveChecksumConsistent(job) {
		return "backup manifest archive checksum metadata is not verifiable"
	}
	return "backup expiresAt " + job.ExpiresAt + " is not verifiable"
}

func restorePlanBlockedMetadataGate(plan models.RestorePlan) (string, bool) {
	for _, step := range plan.Steps {
		if step.Status != "blocked" {
			continue
		}
		switch step.Name {
		case "verify-manifest", "verify-archive-checksum", "verify-replay-safety-metadata", "verify-recovery-metadata-artifacts":
			return step.Name, true
		}
	}
	return "", false
}

func (s *Server) enrichRestorePlanRehearsalStatus(ctx context.Context, backupID string, plan models.RestorePlan) models.RestorePlan {
	latest, ok := s.latestRestoreJobForBackup(ctx, backupID)
	if !ok {
		plan.SatisfiedDestructiveRestoreProofs, plan.MissingDestructiveRestoreProofs = restorePlanDestructiveProofStatus(plan.RequiredDestructiveRestoreProofs, false)
		return plan
	}
	return restorePlanWithLatestRehearsal(plan, latest)
}

func restorePlanWithCurrentRehearsal(job models.RestoreJob) models.RestorePlan {
	return restorePlanWithLatestRehearsal(job.Plan, job)
}

func (s *Server) enrichRestoreJobResponses(ctx context.Context, jobs []models.RestoreJob) []models.RestoreJob {
	enriched := make([]models.RestoreJob, len(jobs))
	for i, job := range jobs {
		enriched[i] = s.enrichRestoreJobResponse(ctx, job)
	}
	return enriched
}

func (s *Server) enrichRestoreJobResponse(ctx context.Context, job models.RestoreJob) models.RestoreJob {
	if strings.TrimSpace(job.BackupID) == "" {
		job.Plan = restorePlanWithCurrentRehearsal(job)
		return job
	}
	job.Plan = s.enrichRestorePlanRehearsalStatus(ctx, job.BackupID, job.Plan)
	return job
}

func restorePlanWithLatestRehearsal(plan models.RestorePlan, job models.RestoreJob) models.RestorePlan {
	rehearsalStatus := restoreVerificationStatus(job)
	plan.LatestRehearsalStatus = rehearsalStatus
	plan.LatestRehearsalJobID = job.ID
	plan.LatestRehearsalCompletedAt = job.CompletedAt
	plan.SatisfiedDestructiveRestoreProofs, plan.MissingDestructiveRestoreProofs = restorePlanDestructiveProofStatus(plan.RequiredDestructiveRestoreProofs, rehearsalStatus == "verified")
	return plan
}

func restorePlanDestructiveProofStatus(requiredProofs []string, rehearsalVerified bool) ([]string, []string) {
	if len(requiredProofs) == 0 {
		requiredProofs = backupops.RequiredDestructiveRestoreProofs()
	}
	satisfied := []string{}
	missing := make([]string, 0, len(requiredProofs))
	for _, proof := range requiredProofs {
		if proof == "successful-restore-rehearsal" && rehearsalVerified {
			satisfied = append(satisfied, proof)
			continue
		}
		missing = append(missing, proof)
	}
	return satisfied, missing
}

func restoreJobSupportSummaries(jobs []models.RestoreJob) []restoreJobSupportSummary {
	summaries := make([]restoreJobSupportSummary, len(jobs))
	for i, job := range jobs {
		satisfiedProofs, missingProofs := restorePlanDestructiveProofStatus(job.Plan.RequiredDestructiveRestoreProofs, restoreVerificationStatus(job) == "verified")
		summaries[i] = restoreJobSupportSummary{
			ID:            job.ID,
			RestoreNumber: job.RestoreNumber,
			BackupID:      job.BackupID,
			Status:        job.Status,
			DryRun:        job.DryRun,
			RequestedBy:   job.RequestedBy,
			Plan: restorePlanSupportSummary{
				DryRun:                            job.Plan.DryRun,
				CanExecute:                        job.Plan.CanExecute,
				ExecutionEnabled:                  job.Plan.ExecutionEnabled,
				DestructiveExecutionAvailable:     job.Plan.DestructiveExecutionAvailable,
				SatisfiedDestructiveRestoreProofs: satisfiedProofs,
				MissingDestructiveRestoreProofs:   missingProofs,
				RequiredPostRestoreControls:       restorePlanPostRestoreControlSummary(job.Plan.RequiredPostRestoreControls),
				PhysicalRestoreRequired:           job.Plan.PhysicalRestoreRequired,
				PostgreSQLPITRRequired:            job.Plan.PostgreSQLPITRRequired,
				IsolatedRestoreTargetRequired:     job.Plan.IsolatedRestoreTargetRequired,
				PreRestoreBackupRequired:          job.Plan.PreRestoreBackupRequired,
				RecoveryEpochAssignmentRequired:   job.Plan.RecoveryEpochAssignmentRequired,
				PostRestoreReconciliationRequired: job.Plan.PostRestoreReconciliationRequired,
				StaleWriterRejectionRequired:      job.Plan.StaleWriterRejectionRequired,
				ForwardRecoveryGenerationRequired: job.Plan.ForwardRecoveryGenerationRequired,
				RestoreRehearsalRequired:          job.Plan.RestoreRehearsalRequired,
				LatestRehearsalStatus:             restoreVerificationStatus(job),
				StepStatuses:                      restoreStepStatusSummaries(job.Plan.Steps),
			},
			Result: restoreResultSupportSummary{
				Status:                job.Result.Status,
				Rehearsal:             job.Result.Rehearsal,
				ArchiveChecksumValid:  job.Result.ArchiveChecksumValid,
				DecryptedArchiveValid: job.Result.DecryptedArchiveValid,
				ArtifactCount:         job.Result.ArtifactCount,
				VerifiedArtifacts:     job.Result.VerifiedArtifacts,
				CompletedAt:           job.Result.CompletedAt,
			},
			StartedAt:   job.StartedAt,
			CompletedAt: job.CompletedAt,
			CreatedAt:   job.CreatedAt,
			UpdatedAt:   job.UpdatedAt,
		}
	}
	return summaries
}

func restorePlanPostRestoreControlSummary(controls []string) []string {
	if len(controls) == 0 {
		return nil
	}
	allowed := map[string]struct{}{}
	for _, control := range backupops.RequiredPostRestoreControls() {
		allowed[control] = struct{}{}
	}
	out := make([]string, 0, len(controls))
	seen := map[string]struct{}{}
	for _, control := range controls {
		if _, ok := allowed[control]; !ok {
			continue
		}
		if _, ok := seen[control]; ok {
			continue
		}
		seen[control] = struct{}{}
		out = append(out, control)
	}
	return out
}

func restoreStepStatusSummaries(steps []models.RestoreStep) []string {
	out := make([]string, 0, len(steps))
	for _, step := range steps {
		name := strings.TrimSpace(step.Name)
		status := strings.TrimSpace(step.Status)
		if !restoreSummaryStepNameAllowed(name) || !restoreSummaryStepStatusAllowed(status) {
			continue
		}
		out = append(out, name+":"+status)
	}
	return out
}

func restoreSummaryStepNameAllowed(name string) bool {
	switch name {
	case "verify-manifest",
		"verify-archive-checksum",
		"verify-restorable-artifacts",
		"verify-replay-safety-metadata",
		"verify-recovery-metadata-artifacts",
		"pre-restore-backup",
		"restore-control-plane-state",
		"assign-recovery-epoch",
		"restore-reconciliation",
		"reject-stale-writers-after-restore",
		"forward-recovery-generation",
		"restart-services":
		return true
	default:
		return false
	}
}

func restoreSummaryStepStatusAllowed(status string) bool {
	switch status {
	case "planned", "blocked", "succeeded", "failed", "cancelled":
		return true
	default:
		return false
	}
}

func secureDNSSupportSummaryFromState(enabled bool, policies []models.SecureDNSPolicy, listeners []models.SecureDNSListener, certs []models.SecureDNSCertificate, probes []models.SecureDNSProbeResult) secureDNSSupportSummary {
	return secureDNSSupportSummary{
		Enabled:      enabled,
		Policies:     secureDNSPolicySupportSummaries(policies),
		Listeners:    secureDNSListenerSupportSummaries(listeners),
		Certificates: secureDNSCertificateSupportSummaries(certs),
		Probes:       secureDNSProbeResultSupportSummaries(probes),
	}
}

func secureDNSPolicySupportSummaries(policies []models.SecureDNSPolicy) []secureDNSPolicySupportSummary {
	out := make([]secureDNSPolicySupportSummary, len(policies))
	for i, policy := range policies {
		out[i] = secureDNSPolicySupportSummary{
			ID:                policy.ID,
			Name:              policy.Name,
			Enabled:           policy.Enabled,
			Mode:              policy.Mode,
			Site:              policy.Site,
			Protocols:         append([]string(nil), policy.Protocols...),
			CAMode:            policy.CAMode,
			MinTLSVersion:     policy.MinTLSVersion,
			RequireClientAuth: policy.RequireClientAuth,
			Status:            policy.Status,
			CreatedAt:         policy.CreatedAt,
			UpdatedAt:         policy.UpdatedAt,
		}
	}
	return out
}

func secureDNSListenerSupportSummaries(listeners []models.SecureDNSListener) []secureDNSListenerSupportSummary {
	out := make([]secureDNSListenerSupportSummary, len(listeners))
	for i, listener := range listeners {
		out[i] = secureDNSListenerSupportSummary{
			ID:        listener.ID,
			PolicyID:  listener.PolicyID,
			Name:      listener.Name,
			NodeID:    listener.NodeID,
			Site:      listener.Site,
			Service:   listener.Service,
			Protocol:  listener.Protocol,
			Address:   listener.Address,
			Port:      listener.Port,
			CertID:    listener.CertID,
			Enabled:   listener.Enabled,
			Supported: listener.Supported,
			Status:    listener.Status,
			CreatedAt: listener.CreatedAt,
			UpdatedAt: listener.UpdatedAt,
		}
	}
	return out
}

func secureDNSCertificateSupportSummaries(certs []models.SecureDNSCertificate) []secureDNSCertificateSupportSummary {
	out := make([]secureDNSCertificateSupportSummary, len(certs))
	for i, cert := range certs {
		out[i] = secureDNSCertificateSupportSummary{
			ID:          cert.ID,
			Name:        cert.Name,
			CommonName:  cert.CommonName,
			SANs:        append([]string(nil), cert.SANs...),
			Issuer:      cert.Issuer,
			CAMode:      cert.CAMode,
			Fingerprint: cert.Fingerprint,
			NotAfter:    cert.NotAfter,
			Status:      cert.Status,
			CreatedAt:   cert.CreatedAt,
			UpdatedAt:   cert.UpdatedAt,
		}
	}
	return out
}

func secureDNSProbeResultSupportSummaries(probes []models.SecureDNSProbeResult) []secureDNSProbeResultSupportSummary {
	out := make([]secureDNSProbeResultSupportSummary, len(probes))
	for i, probe := range probes {
		out[i] = secureDNSProbeResultSupportSummary{
			ID:         probe.ID,
			ListenerID: probe.ListenerID,
			Protocol:   probe.Protocol,
			Status:     probe.Status,
			Supported:  probe.Supported,
			LatencyMs:  probe.LatencyMs,
			CheckedAt:  probe.CheckedAt,
		}
	}
	return out
}

func changeRequestSupportSummaries(requests []models.ChangeRequest) []changeRequestSupportSummary {
	out := make([]changeRequestSupportSummary, len(requests))
	for i, request := range requests {
		out[i] = changeRequestSupportSummary{
			ID:                   request.ID,
			RequestNumber:        request.RequestNumber,
			Status:               request.Status,
			Risk:                 request.Risk,
			RequesterActorID:     request.RequesterActorID,
			RequesterPrincipalID: request.RequesterPrincipalID,
			ApproverActorID:      request.ApproverActorID,
			ZoneID:               request.ZoneID,
			ZoneName:             request.ZoneName,
			ItemCount:            len(request.Items),
			OperationCounts:      changeRequestOperationCounts(request.Items),
			Approval:             workflowApprovalSupportSummaryFromModel(request.ApprovalSummary),
			Execution:            workflowExecutionSupportSummaryFromModel(request.ExecutionResult),
			Rollback:             workflowExecutionSupportSummaryFromModel(request.RollbackResult),
			ScheduledFor:         request.ScheduledFor,
			RolledBackAt:         request.RolledBackAt,
			RollbackEligible:     request.RollbackEligible,
			StaleDiffDetected:    request.StaleDiffDetected,
			CreatedAt:            request.CreatedAt,
			UpdatedAt:            request.UpdatedAt,
			SubmittedAt:          request.SubmittedAt,
			ApprovedAt:           request.ApprovedAt,
			RejectedAt:           request.RejectedAt,
			ExecutedAt:           request.ExecutedAt,
		}
	}
	return out
}

func changeRequestOperationCounts(items []models.ChangeRequestItem) map[string]int {
	if len(items) == 0 {
		return nil
	}
	counts := map[string]int{}
	for _, item := range items {
		operation := string(item.Operation)
		if !workflowOperationAllowed(item.Operation) {
			operation = "unknown"
		}
		counts[operation]++
	}
	return counts
}

func workflowOperationAllowed(operation models.ChangeOperation) bool {
	switch operation {
	case models.ChangeOperationCreateZone,
		models.ChangeOperationUpdateZone,
		models.ChangeOperationDeleteZone,
		models.ChangeOperationUpsertRecord,
		models.ChangeOperationDeleteRecord,
		models.ChangeOperationMultiItem:
		return true
	default:
		return false
	}
}

func workflowApprovalSupportSummaryFromModel(summary *models.ApprovalSummary) *workflowApprovalSupportSummary {
	if summary == nil {
		return nil
	}
	return &workflowApprovalSupportSummary{
		RequiredApprovals: summary.RequiredApprovals,
		ReceivedApprovals: summary.ReceivedApprovals,
		QuorumSatisfied:   summary.QuorumSatisfied,
		DecisionCount:     len(summary.Decisions),
	}
}

func workflowExecutionSupportSummaryFromModel(result *models.ExecutionResult) *workflowExecutionSupportSummary {
	if result == nil {
		return nil
	}
	summary := &workflowExecutionSupportSummary{
		Type:            result.Type,
		Status:          result.Status,
		Provider:        result.Provider,
		StartedAt:       result.StartedAt,
		FinishedAt:      result.FinishedAt,
		ItemResultCount: len(result.ItemResults),
	}
	for _, item := range result.ItemResults {
		if item.Applied {
			summary.AppliedCount++
		}
	}
	return summary
}

func deploymentPlanSupportSummaries(plans []models.DeploymentPlan) []deploymentPlanSupportSummary {
	out := make([]deploymentPlanSupportSummary, len(plans))
	for i, plan := range plans {
		stepSummary := deploymentStepSupportSummaryFromWaves(plan.Waves)
		out[i] = deploymentPlanSupportSummary{
			ID:                        plan.ID,
			PlanNumber:                plan.PlanNumber,
			Environment:               deploymentEnvironmentSupportValue(plan.Environment),
			TopologyVersionID:         plan.TopologyVersionID,
			InventoryHash:             plan.InventoryHash,
			BundleVersion:             plan.BundleVersion,
			Status:                    deploymentStatusSupportValue(plan.Status),
			Risk:                      riskSupportValue(plan.Risk),
			Validation:                deploymentValidationSupportSummaryFromModel(plan.ValidationResult),
			WaveCount:                 len(plan.Waves),
			StepCount:                 stepSummary.StepCount,
			DestructiveStepCount:      stepSummary.DestructiveStepCount,
			ApprovalRequiredStepCount: stepSummary.ApprovalRequiredStepCount,
			ActionTypeCounts:          stepSummary.ActionTypeCounts,
			StepStatusCounts:          stepSummary.StepStatusCounts,
			Rollback:                  deploymentRollbackSupportSummaryFromModel(plan.RollbackPlan),
			Acceptance:                deploymentAcceptanceSupportSummaryFromModel(plan.AcceptanceGates),
			Simulation:                deploymentSimulationSupportSummaryFromModel(plan.SimulationResult),
			CreatedBy:                 plan.CreatedBy,
			CreatedAt:                 plan.CreatedAt,
			UpdatedAt:                 plan.UpdatedAt,
		}
	}
	return out
}

type deploymentStepSupportSummary struct {
	StepCount                 int
	DestructiveStepCount      int
	ApprovalRequiredStepCount int
	ActionTypeCounts          map[string]int
	StepStatusCounts          map[string]int
}

func deploymentStepSupportSummaryFromWaves(waves []models.DeploymentWave) deploymentStepSupportSummary {
	summary := deploymentStepSupportSummary{}
	for _, wave := range waves {
		for _, step := range wave.Steps {
			deploymentAccumulateStepSupportSummary(&summary, step)
		}
	}
	return summary
}

func deploymentStepSupportSummaryFromSteps(steps []models.DeploymentPlanStep) deploymentStepSupportSummary {
	summary := deploymentStepSupportSummary{}
	for _, step := range steps {
		deploymentAccumulateStepSupportSummary(&summary, step)
	}
	return summary
}

func deploymentAccumulateStepSupportSummary(summary *deploymentStepSupportSummary, step models.DeploymentPlanStep) {
	summary.StepCount++
	if step.Destructive {
		summary.DestructiveStepCount++
	}
	if step.RequiresApproval {
		summary.ApprovalRequiredStepCount++
	}
	if summary.ActionTypeCounts == nil {
		summary.ActionTypeCounts = map[string]int{}
	}
	if summary.StepStatusCounts == nil {
		summary.StepStatusCounts = map[string]int{}
	}
	summary.ActionTypeCounts[deploymentActionTypeSupportValue(step.ActionType)]++
	summary.StepStatusCounts[deploymentStepStatusSupportValue(step.Status)]++
}

func deploymentValidationSupportSummaryFromModel(result models.DeploymentValidationResult) deploymentValidationSupportSummary {
	summary := deploymentValidationSupportSummary{
		Status:        topologyValidationStatusSupportValue(result.Status),
		Risk:          riskSupportValue(result.Risk),
		InventoryHash: result.InventoryHash,
		FindingCount:  len(result.Findings),
	}
	for _, finding := range result.Findings {
		if summary.FindingSeverityCounts == nil {
			summary.FindingSeverityCounts = map[string]int{}
		}
		summary.FindingSeverityCounts[deploymentFindingSeveritySupportValue(finding.Severity)]++
	}
	return summary
}

func deploymentRollbackSupportSummaryFromModel(rollback models.DeploymentRollbackPlan) deploymentRollbackSupportSummary {
	stepSummary := deploymentStepSupportSummaryFromSteps(rollback.Steps)
	return deploymentRollbackSupportSummary{
		StepCount:                 stepSummary.StepCount,
		DestructiveStepCount:      stepSummary.DestructiveStepCount,
		ApprovalRequiredStepCount: stepSummary.ApprovalRequiredStepCount,
		ActionTypeCounts:          stepSummary.ActionTypeCounts,
		StepStatusCounts:          stepSummary.StepStatusCounts,
		WarningCount:              len(rollback.Warnings),
		CreatedAt:                 rollback.CreatedAt,
	}
}

func deploymentAcceptanceSupportSummaryFromModel(gates []models.DeploymentAcceptanceGate) deploymentAcceptanceSupportSummary {
	summary := deploymentAcceptanceSupportSummary{GateCount: len(gates)}
	for _, gate := range gates {
		if gate.Required {
			summary.RequiredGateCount++
		}
		summary.CheckCount += len(gate.Checks)
		if summary.GateStatusCounts == nil {
			summary.GateStatusCounts = map[string]int{}
		}
		summary.GateStatusCounts[deploymentStepStatusSupportValue(gate.Status)]++
	}
	return summary
}

func deploymentSimulationSupportSummaryFromModel(result *models.DeploymentSimulationResult) *deploymentSimulationSupportSummary {
	if result == nil {
		return nil
	}
	summary := &deploymentSimulationSupportSummary{
		ID:                 result.ID,
		Status:             deploymentStatusSupportValue(result.Status),
		StepResultCount:    len(result.StepResults),
		SimulatedAt:        result.SimulatedAt,
		SummaryMetricCount: len(result.Summary),
	}
	for _, check := range result.StepResults {
		if summary.StepStatusCounts == nil {
			summary.StepStatusCounts = map[string]int{}
		}
		summary.StepStatusCounts[deploymentStepStatusSupportValue(check.Status)]++
	}
	return summary
}

func deploymentEnvironmentSupportValue(value models.DeploymentEnvironment) models.DeploymentEnvironment {
	switch value {
	case models.DeploymentEnvironmentLab, models.DeploymentEnvironmentStaging, models.DeploymentEnvironmentProduction:
		return value
	default:
		return "unknown"
	}
}

func deploymentStatusSupportValue(value models.DeploymentStatus) models.DeploymentStatus {
	switch value {
	case models.DeploymentStatusDraft,
		models.DeploymentStatusValidated,
		models.DeploymentStatusPlanned,
		models.DeploymentStatusBlocked,
		models.DeploymentStatusReady,
		models.DeploymentStatusSimulated,
		models.DeploymentStatusAccepted,
		models.DeploymentStatusFailed,
		models.DeploymentStatusCancelled:
		return value
	default:
		return "unknown"
	}
}

func topologyValidationStatusSupportValue(value models.TopologyValidationStatus) models.TopologyValidationStatus {
	switch value {
	case models.TopologyValidationPass, models.TopologyValidationWarning, models.TopologyValidationFail:
		return value
	default:
		return "unknown"
	}
}

func riskSupportValue(value models.Risk) models.Risk {
	switch value {
	case models.RiskLow, models.RiskMedium, models.RiskHigh, models.RiskCritical:
		return value
	default:
		return "unknown"
	}
}

func deploymentActionTypeSupportValue(value string) string {
	switch value {
	case "apply", "backup", "rollback", "simulate", "validate", "verify":
		return value
	default:
		return "unknown"
	}
}

func deploymentStepStatusSupportValue(value string) string {
	switch value {
	case "accepted", "blocked", "cancelled", "failed", "pass", "passed", "pending", "planned", "ready", "running", "simulated", "skipped", "succeeded", "validated":
		return value
	default:
		return "unknown"
	}
}

func deploymentFindingSeveritySupportValue(value string) string {
	switch value {
	case "fail", "info", "pass", "warning":
		return value
	default:
		return "unknown"
	}
}

func nodeSupportSummaries(nodes []models.Node) []nodeSupportSummary {
	out := make([]nodeSupportSummary, len(nodes))
	for i, node := range nodes {
		out[i] = nodeSupportSummaryFromModel(node)
	}
	return out
}

func nodeSupportSummaryFromModel(node models.Node) nodeSupportSummary {
	return nodeSupportSummary{
		ID:                   node.ID,
		Roles:                nodeRoleSupportValues(node.Roles),
		Status:               nodeStatusSupportValue(node.Status),
		AgentVersion:         node.AgentVersion,
		ConfigVersion:        node.ConfigVersion,
		LastKnownGoodVersion: node.LastKnownGoodVersion,
		LastHeartbeatAt:      node.LastHeartbeatAt,
		CredentialExpiresAt:  node.CredentialExpiresAt,
		CertFingerprint:      node.CertFingerprint,
		CertExpiresAt:        node.CertExpiresAt,
		CreatedAt:            node.CreatedAt,
		UpdatedAt:            node.UpdatedAt,
	}
}

func nodeHealthSupportSummaries(health []store.NodeHealth) []nodeHealthSupportSummary {
	out := make([]nodeHealthSupportSummary, len(health))
	for i, item := range health {
		out[i] = nodeHealthSupportSummaryFromModel(item)
	}
	return out
}

func nodeHealthSupportSummaryFromModel(health store.NodeHealth) nodeHealthSupportSummary {
	node := health.Node
	summary := nodeHealthSupportSummary{
		NodeID:                    node.ID,
		Roles:                     nodeRoleSupportValues(node.Roles),
		Status:                    nodeStatusSupportValue(node.Status),
		AgentVersion:              node.AgentVersion,
		ConfigVersion:             node.ConfigVersion,
		LastKnownGoodVersion:      node.LastKnownGoodVersion,
		LastHeartbeatAt:           node.LastHeartbeatAt,
		CertFingerprint:           node.CertFingerprint,
		CertExpiresAt:             node.CertExpiresAt,
		DirectServiceCount:        len(health.ServiceHealth),
		DirectServiceStatusCounts: nodeServiceHealthStatusCounts(health.ServiceHealth),
		ConfigApplyCount:          len(health.ConfigApplies),
		ConfigApplyStatusCounts:   nodeConfigApplyStatusCounts(health.ConfigApplies),
	}
	if health.Heartbeat != nil {
		summary.Heartbeat = nodeHeartbeatSupportSummaryFromModel(*health.Heartbeat)
	}
	if health.Preflight != nil {
		summary.Preflight = nodePreflightSupportSummaryFromModel(*health.Preflight)
	}
	return summary
}

func nodeHeartbeatSupportSummaryFromModel(heartbeat models.NodeHeartbeat) *nodeHeartbeatSupportSummary {
	return &nodeHeartbeatSupportSummary{
		ID:                   heartbeat.ID,
		AgentVersion:         heartbeat.AgentVersion,
		ActiveConfigVersion:  heartbeat.ActiveConfigVersion,
		LastKnownGoodVersion: heartbeat.LastKnownGoodVersion,
		DiskFreeBytes:        heartbeat.DiskFreeBytes,
		CurrentTime:          heartbeat.CurrentTime,
		CertFingerprint:      heartbeat.CertFingerprint,
		CertExpiresAt:        heartbeat.CertExpiresAt,
		SignatureStatus:      nodeAgentStatusSupportValue(heartbeat.SignatureStatus),
		HealthGateStatus:     nodeAgentStatusSupportValue(heartbeat.HealthGateStatus),
		ServiceReloadStatus:  nodeAgentStatusSupportValue(heartbeat.ServiceReloadStatus),
		RollbackStatus:       nodeAgentStatusSupportValue(heartbeat.RollbackStatus),
		WarningCount:         len(heartbeat.Warnings),
		ErrorCount:           len(heartbeat.Errors),
		ServiceCount:         len(heartbeat.ServiceHealth),
		ServiceStatusCounts:  nodeServiceHealthStatusCounts(heartbeat.ServiceHealth),
		MetadataKeyCount:     len(heartbeat.Metadata),
		CreatedAt:            heartbeat.CreatedAt,
	}
}

func nodePreflightSupportSummaryFromModel(preflight models.NodePreflightResult) *nodePreflightSupportSummary {
	summary := &nodePreflightSupportSummary{
		ID:         preflight.ID,
		CheckCount: len(preflight.Checks),
		CreatedAt:  preflight.CreatedAt,
	}
	for _, check := range preflight.Checks {
		incrementStringCount(&summary.SeverityCounts, nodePreflightSeveritySupportValue(check.Severity))
		incrementStringCount(&summary.StatusCounts, nodePreflightStatusSupportValue(check.Status))
	}
	return summary
}

func nodeServiceHealthStatusCounts(items []models.NodeServiceHealth) map[string]int {
	var counts map[string]int
	for _, item := range items {
		incrementStringCount(&counts, nodeServiceHealthStatusSupportValue(item.Status))
	}
	return counts
}

func nodeConfigApplyStatusCounts(items []models.NodeConfigApply) map[string]int {
	var counts map[string]int
	for _, item := range items {
		incrementStringCount(&counts, nodeConfigApplyStatusSupportValue(item.Status))
	}
	return counts
}

func incrementStringCount(counts *map[string]int, value string) {
	if *counts == nil {
		*counts = map[string]int{}
	}
	(*counts)[value]++
}

func nodeRoleSupportValues(values []models.NodeRole) []models.NodeRole {
	if len(values) == 0 {
		return nil
	}
	out := make([]models.NodeRole, len(values))
	for i, value := range values {
		out[i] = nodeRoleSupportValue(value)
	}
	return out
}

func nodeRoleSupportValue(value models.NodeRole) models.NodeRole {
	switch value {
	case models.NodeRoleManager, models.NodeRoleAuthPrimary, models.NodeRoleAuthSecondary, models.NodeRoleResolver, models.NodeRoleEdge:
		return value
	default:
		return "unknown"
	}
}

func nodeStatusSupportValue(value models.NodeStatus) models.NodeStatus {
	switch value {
	case models.NodeStatusPending, models.NodeStatusEnrolling, models.NodeStatusHealthy, models.NodeStatusWarning, models.NodeStatusCritical, models.NodeStatusOffline, models.NodeStatusDisabled:
		return value
	default:
		return "unknown"
	}
}

func nodeServiceHealthStatusSupportValue(value string) string {
	switch value {
	case "failed", "healthy", "not_reloaded", "skipped", "warning":
		return value
	default:
		return "unknown"
	}
}

func nodeAgentStatusSupportValue(value string) string {
	switch value {
	case "", "blocked", "disabled", "failed", "not_required", "not_run", "passed", "recovered", "skipped", "skipped_dry_run", "succeeded", "verified":
		return value
	default:
		return "unknown"
	}
}

func nodePreflightSeveritySupportValue(value string) string {
	switch value {
	case "critical", "fail", "info", "pass", "warning":
		return value
	default:
		return "unknown"
	}
}

func nodePreflightStatusSupportValue(value string) string {
	switch value {
	case "fail", "failed", "pass", "passed", "skipped", "warning":
		return value
	default:
		return "unknown"
	}
}

func nodeConfigApplyStatusSupportValue(value string) string {
	switch value {
	case "failed", "succeeded":
		return value
	default:
		return "unknown"
	}
}

func dnssecStatusSupportSummaries(statuses []models.DNSSECZoneStatus) []dnssecStatusSupportSummary {
	out := make([]dnssecStatusSupportSummary, len(statuses))
	for i, status := range statuses {
		out[i] = dnssecStatusSupportSummaryFromModel(status)
	}
	return out
}

func dnssecStatusSupportSummaryFromModel(status models.DNSSECZoneStatus) dnssecStatusSupportSummary {
	return dnssecStatusSupportSummary{
		ZoneID:               status.ZoneID,
		Enabled:              status.Enabled,
		Signed:               status.Signed,
		ProviderSupported:    status.ProviderSupported,
		ProviderStatus:       dnssecProviderStatusSupportValue(status.ProviderStatus),
		TrustAnchorPublished: status.TrustAnchorPublished,
		KeyCount:             status.KeyCount,
		ValidationStatus:     dnssecValidationStatusSupportValue(status.ValidationStatus),
		LastValidatedAt:      status.LastValidatedAt,
		WarningCount:         len(status.Warnings),
		UpdatedAt:            status.UpdatedAt,
	}
}

func dnssecProviderStatusSupportValue(value string) string {
	switch value {
	case "disabled", "enabled", "failed", "not_checked", "unknown", "unsupported":
		return value
	default:
		return "unknown"
	}
}

func dnssecValidationStatusSupportValue(value string) string {
	switch value {
	case "failed", "not_signed", "not_validated", "unknown", "unsupported", "valid":
		return value
	default:
		return "unknown"
	}
}

func acceptanceRunSupportSummaries(runs []models.OpsAcceptanceRun) []acceptanceRunSupportSummary {
	out := make([]acceptanceRunSupportSummary, len(runs))
	for i, run := range runs {
		out[i] = acceptanceRunSupportSummaryFromModel(run)
	}
	return out
}

func acceptanceRunSupportSummaryFromModel(run models.OpsAcceptanceRun) acceptanceRunSupportSummary {
	return acceptanceRunSupportSummary{
		ID:                run.ID,
		RunNumber:         run.RunNumber,
		Status:            acceptanceStatusSupportValue(run.Status),
		StartedBy:         run.StartedBy,
		StartedAt:         run.StartedAt,
		CompletedAt:       run.CompletedAt,
		SummaryKeyCount:   len(run.Summary),
		CheckCount:        len(run.Checks),
		CheckStatusCounts: acceptanceCheckStatusCounts(run.Checks),
		CreatedAt:         run.CreatedAt,
		UpdatedAt:         run.UpdatedAt,
	}
}

func acceptanceCheckStatusCounts(checks []models.AcceptanceCheck) map[string]int {
	var counts map[string]int
	for _, check := range checks {
		incrementStringCount(&counts, acceptanceCheckStatusSupportValue(check.Status))
	}
	return counts
}

func acceptanceStatusSupportValue(value models.AcceptanceStatus) models.AcceptanceStatus {
	switch value {
	case models.AcceptanceStatusRunning, models.AcceptanceStatusSucceeded, models.AcceptanceStatusFailed:
		return value
	default:
		return "unknown"
	}
}

func acceptanceCheckStatusSupportValue(value string) string {
	switch value {
	case "fail", "pass", "skipped", "warn":
		return value
	default:
		return "unknown"
	}
}

func topologySupportSummaryFromSnapshot(snapshot models.TopologySnapshot) topologySupportSummary {
	summary := topologySupportSummary{
		SiteCount:                  len(snapshot.Sites),
		NodeCount:                  len(snapshot.Nodes),
		AuthoritativeClusterCount:  len(snapshot.AuthoritativeClusters),
		ResolverPoolCount:          len(snapshot.ResolverPools),
		EdgePoolCount:              len(snapshot.EdgePools),
		ZoneReplicationPolicyCount: len(snapshot.ZoneReplicationPolicies),
		ZoneReplicationStatusCount: len(snapshot.ZoneReplicationStatus),
		TSIGKeyCount:               len(snapshot.TSIGKeys),
		FailoverEventCount:         len(snapshot.FailoverEvents),
		HealthSiteCount:            len(snapshot.Health),
	}
	for _, site := range snapshot.Sites {
		incrementStringCount(&summary.SiteStatusCounts, topologySiteStatusSupportValue(site.Status))
		if site.Production {
			summary.ProductionSiteCount++
		}
		summary.NetworkCIDRCount += len(site.NetworkCIDRs)
	}
	for _, node := range snapshot.Nodes {
		incrementStringCount(&summary.NodeStatusCounts, string(nodeStatusSupportValue(node.Status)))
		for _, role := range node.Roles {
			incrementStringCount(&summary.NodeRoleCounts, string(nodeRoleSupportValue(role)))
		}
		if node.ClientFacing {
			summary.ClientFacingNodeCount++
		}
		if node.HiddenPrimary {
			summary.HiddenPrimaryNodeCount++
		}
	}
	for _, cluster := range snapshot.AuthoritativeClusters {
		incrementStringCount(&summary.AuthoritativeClusterStatusCounts, topologyStatusSupportValue(cluster.Status))
		summary.AuthoritativeClusterMemberCount += len(cluster.Members)
	}
	for _, pool := range snapshot.ResolverPools {
		incrementStringCount(&summary.ResolverPoolStatusCounts, topologyStatusSupportValue(pool.Status))
		summary.ResolverPoolMemberCount += len(pool.Members)
		summary.ResolverPoolAuthServerCount += len(pool.AuthServers)
		summary.ResolverPoolTrustedCIDRCount += len(pool.TrustedCIDRs)
	}
	for _, pool := range snapshot.EdgePools {
		incrementStringCount(&summary.EdgePoolStatusCounts, topologyStatusSupportValue(pool.Status))
		summary.EdgePoolMemberCount += len(pool.Members)
		summary.EdgePoolBackendCount += len(pool.Backends)
	}
	for _, policy := range snapshot.ZoneReplicationPolicies {
		incrementStringCount(&summary.ZoneReplicationPolicyStatusCounts, topologyStatusSupportValue(policy.Status))
		summary.ZoneReplicationTargetCount += len(policy.TargetNodeIDs)
	}
	for _, status := range snapshot.ZoneReplicationStatus {
		incrementStringCount(&summary.ZoneReplicationStatusCounts, topologyStatusSupportValue(status.Status))
	}
	for _, key := range snapshot.TSIGKeys {
		incrementStringCount(&summary.TSIGKeyStatusCounts, topologyStatusSupportValue(key.Status))
	}
	for _, event := range snapshot.FailoverEvents {
		incrementStringCount(&summary.FailoverEventResultCounts, topologyStatusSupportValue(event.Result))
	}
	for _, health := range snapshot.Health {
		incrementStringCount(&summary.HealthStatusCounts, topologyStatusSupportValue(health.Status))
	}
	return summary
}

func topologySiteStatusSupportValue(value models.SiteStatus) string {
	switch value {
	case models.SiteStatusActive, models.SiteStatusWarning, models.SiteStatusCritical, models.SiteStatusDisabled:
		return string(value)
	default:
		return "unknown"
	}
}

func topologyStatusSupportValue(value string) string {
	switch value {
	case "active", "blocked", "critical", "degraded", "disabled", "failed", "healthy", "planned", "ready", "succeeded", "unknown", "warning":
		return value
	default:
		return "unknown"
	}
}

func opsStatusSupportSummaryFromStatus(status models.OpsStatus) opsStatusSupportSummary {
	return opsStatusSupportSummary{
		ManagerStatus:              stringValueFromAny(status.Manager["status"]),
		DatabaseReady:              boolValueFromAny(status.Database["ready"]),
		DNSProviderSeriesCount:     len(numberMapFromAny(status.DNSProvider["health"])),
		DNSProviderUnhealthyCount:  countFloatValuesBelow(numberMapFromAny(status.DNSProvider["health"]), 1),
		WorkflowCount:              sumIntMap(status.Workflows),
		NodeCount:                  sumIntMap(status.Nodes),
		AgentDeliveryTaskCount:     sumNumberMapFromAnyMap(status.AgentDelivery, "tasks"),
		ObservedStateArtifactCount: sumNumberMapFromAnyMap(status.ObservedState, "artifacts"),
		ObservedStateFailedTargets: int64ValueFromAny(status.ObservedState["failedTargets"]),
		BackupJobCount:             sumNumberMapFromAnyMap(status.Backups, "counts"),
		RestoreReplaySafetyBlocked: int64ValueFromAny(status.Backups["restoreReplaySafetyBlocked"]),
		RestoreRecoveryBlocked:     int64ValueFromAny(status.Backups["restoreRecoveryMetadataBlocked"]),
		RestoreVerificationStatus:  stringValueFromAny(status.Backups["restoreVerificationStatus"]),
		FeatureFlags:               copyBoolMap(status.Features),
		AlertSummary:               opsAlertAggregateSummaryFromAlerts(status.ActiveAlerts),
		WarningCount:               len(status.Warnings),
		Metrics:                    opsMetricsSupportSummaryFromMetrics(status.MetricsSummary),
		GeneratedAt:                status.GeneratedAt,
	}
}

func opsDiagnosticsSupportSummaryFromDiagnostics(diagnostics models.OpsDiagnostics, alerts []models.OpsAlert) opsDiagnosticsSupportSummary {
	return opsDiagnosticsSupportSummary{
		Version:      fixedOpsVersionSummary(diagnostics.Version),
		ConfigFlags:  fixedOpsConfigSummary(diagnostics.ConfigSummary),
		Enabled:      copyBoolMap(diagnostics.Enabled),
		SummaryKeys:  sortedAnyMapKeys(diagnostics.Summaries),
		AlertSummary: opsAlertAggregateSummaryFromAlerts(alerts),
		WarningCount: len(diagnostics.Warnings),
		Redaction: map[string]any{
			"enabled": true,
		},
		GeneratedAt: diagnostics.GeneratedAt,
	}
}

func opsAlertSupportSummaries(alerts []models.OpsAlert) []opsAlertSupportSummary {
	out := make([]opsAlertSupportSummary, len(alerts))
	for i, alert := range alerts {
		out[i] = opsAlertSupportSummary{
			Name:     opsAlertNameSupportValue(alert.Name),
			Severity: opsAlertSeveritySupportValue(alert.Severity),
			ActiveAt: alert.ActiveAt,
		}
	}
	return out
}

func opsAlertAggregateSummaryFromAlerts(alerts []models.OpsAlert) opsAlertAggregateSummary {
	summary := opsAlertAggregateSummary{Count: len(alerts)}
	for _, alert := range alerts {
		incrementStringCount(&summary.SeverityCounts, opsAlertSeveritySupportValue(alert.Severity))
		incrementStringCount(&summary.NameCounts, opsAlertNameSupportValue(alert.Name))
	}
	return summary
}

func opsAlertNameSupportValue(value string) string {
	switch value {
	case "AgentApplyFailures", "AgentAutoRollbackFailures", "AgentDeliveryDeadLetter", "AgentDeliveryOutboxStale", "AgentDNSProbeFailures", "AgentHealthGateFailures", "AgentLeaseClockUnsafe", "AgentServiceReloadFailures", "APITokensExpiring", "AuditIntegrityFailure", "AuthoritativeSecondaryDown", "BackupEncryptionDisabledInProduction", "BackupStale", "BreakGlassActive", "CertExpiryCritical", "DeploymentAcceptanceFailed", "DeploymentValidationFailed", "DesiredStateSignatureFailures", "DNSProviderUnhealthy", "DNSSECKeyRolloverDue", "DNSSECTrustAnchorMissing", "DNSSECValidationFailed", "EdgePoolDegraded", "FailoverEventRecorded", "IXFRNotProven", "LockedAccountsDetected", "ManagerDBNotReady", "NodeCertExpiringSoon", "NodeHeartbeatStale", "ObservedStateDrift", "ObservedStateTargetFailures", "ObserverEvidenceStale", "OpenAXFRDetected", "ProductionTopologyApplyBlocked", "ResolverPoolDegraded", "RestoreJobFailures", "RestoreRehearsalStale", "RestoreRecoveryMetadataBlocked", "RestoreReplaySafetyBlocked", "SecureDNSCertificateExpiringSoon", "SecureDNSProbeFailures", "StaleWriterAttempts", "TopologyValidationFailed", "TSIGCustodyMisconfigured", "TSIGRotationDue", "TSIGRotationOverdue", "TSIGSecretUnencrypted", "TSIGTransferFailed", "WorkflowExecutionFailures", "ZoneReplicationCriticalLag", "ZoneReplicationFailed", "ZoneReplicationLagging", "ZoneReplicationSLOBreach", "ZoneSerialMismatch":
		return value
	default:
		return "unknown"
	}
}

func opsAlertSeveritySupportValue(value string) string {
	switch value {
	case "critical", "info", "warning":
		return value
	default:
		return "unknown"
	}
}

func opsMetricsSupportSummaryFromMetrics(metrics models.OpsMetricsSummary) opsMetricsSupportSummary {
	return opsMetricsSupportSummary{
		HTTPRequests:       metrics.HTTPRequests,
		AuthFailures:       metrics.AuthFailures,
		RBACDenials:        metrics.RBACDenials,
		DNSOperations:      metrics.DNSOperations,
		WorkflowExecutions: metrics.WorkflowExecutions,
		NodeApplyFailures:  metrics.NodeApplyFailures,
		BackupFailures:     metrics.BackupFailures,
		LabelSeriesCount:   len(metrics.Labels),
	}
}

func renderOpsMetricsSupportPrometheus(summary opsMetricsSupportSummary) string {
	var b strings.Builder
	writeSupportPrometheusCounter(&b, "hexdns_support_metrics_http_requests_total", summary.HTTPRequests)
	writeSupportPrometheusCounter(&b, "hexdns_support_metrics_auth_failures_total", summary.AuthFailures)
	writeSupportPrometheusCounter(&b, "hexdns_support_metrics_rbac_denials_total", summary.RBACDenials)
	writeSupportPrometheusCounter(&b, "hexdns_support_metrics_dns_operations_total", summary.DNSOperations)
	writeSupportPrometheusCounter(&b, "hexdns_support_metrics_workflow_executions_total", summary.WorkflowExecutions)
	writeSupportPrometheusCounter(&b, "hexdns_support_metrics_node_apply_failures_total", summary.NodeApplyFailures)
	writeSupportPrometheusCounter(&b, "hexdns_support_metrics_backup_failures_total", summary.BackupFailures)
	writeSupportPrometheusGauge(&b, "hexdns_support_metrics_label_series_count", int64(summary.LabelSeriesCount))
	return b.String()
}

func writeSupportPrometheusCounter(b *strings.Builder, name string, value int64) {
	b.WriteString("# TYPE ")
	b.WriteString(name)
	b.WriteString(" counter\n")
	b.WriteString(name)
	b.WriteByte(' ')
	b.WriteString(strconv.FormatInt(value, 10))
	b.WriteByte('\n')
}

func writeSupportPrometheusGauge(b *strings.Builder, name string, value int64) {
	b.WriteString("# TYPE ")
	b.WriteString(name)
	b.WriteString(" gauge\n")
	b.WriteString(name)
	b.WriteByte(' ')
	b.WriteString(strconv.FormatInt(value, 10))
	b.WriteByte('\n')
}

func supportBundleRedactionReportFromEntries(entries []backupops.Entry) supportBundleRedactionReport {
	names := make([]string, 0, len(entries))
	kindCounts := make(map[string]int)
	for _, entry := range entries {
		names = append(names, entry.Name)
		kindCounts[entry.Kind]++
	}
	sort.Strings(names)
	return supportBundleRedactionReport{
		Enabled:           true,
		Sanitized:         true,
		RedactionPolicy:   supportBundleRedactionPolicy,
		CoveredEntryCount: len(entries),
		CoveredEntryNames: names,
		CoveredKindCounts: kindCounts,
	}
}

func fixedOpsVersionSummary(version map[string]any) map[string]any {
	out := map[string]any{}
	for _, key := range []string{"product", "service", "version"} {
		if value, ok := version[key]; ok {
			out[key] = value
		}
	}
	return out
}

func fixedOpsConfigSummary(config map[string]any) map[string]any {
	out := map[string]any{}
	for _, key := range []string{
		"agentZoneDeliveryFencesRequired",
		"backupEncryptionMode",
		"breakGlassEnabled",
		"directDnsApplyEnabled",
		"dnssecEnabled",
		"metricsEnabled",
		"metricsRequireAuth",
		"passwordPolicyMode",
		"redaction",
		"restoreExecutionEnabled",
		"secureDnsEnabled",
		"topologyApplyEnabled",
		"workflowExecutionEnabled",
		"workflowRollbackEnabled",
		"zoneChangeSetsEnabled",
	} {
		if value, ok := config[key]; ok {
			out[key] = value
		}
	}
	return out
}

func sortedAnyMapKeys(values map[string]any) []string {
	if len(values) == 0 {
		return nil
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func copyBoolMap(values map[string]bool) map[string]bool {
	if len(values) == 0 {
		return nil
	}
	out := make(map[string]bool, len(values))
	for key, value := range values {
		out[key] = value
	}
	return out
}

func sumIntMap(values map[string]int) int {
	total := 0
	for _, value := range values {
		total += value
	}
	return total
}

func sumNumberMapFromAnyMap(values map[string]any, key string) int64 {
	return sumNumberMap(numberMapFromAny(values[key]))
}

func numberMapFromAny(value any) map[string]float64 {
	out := map[string]float64{}
	switch typed := value.(type) {
	case map[string]float64:
		for key, number := range typed {
			out[key] = number
		}
	case map[string]int64:
		for key, number := range typed {
			out[key] = float64(number)
		}
	case map[string]int:
		for key, number := range typed {
			out[key] = float64(number)
		}
	case map[string]any:
		for key, number := range typed {
			out[key] = float64ValueFromAny(number)
		}
	}
	return out
}

func sumNumberMap(values map[string]float64) int64 {
	var total int64
	for _, value := range values {
		total += int64(value)
	}
	return total
}

func countFloatValuesBelow(values map[string]float64, threshold float64) int {
	count := 0
	for _, value := range values {
		if value < threshold {
			count++
		}
	}
	return count
}

func stringValueFromAny(value any) string {
	if typed, ok := value.(string); ok {
		return typed
	}
	return ""
}

func boolValueFromAny(value any) bool {
	if typed, ok := value.(bool); ok {
		return typed
	}
	return false
}

func int64ValueFromAny(value any) int64 {
	return int64(float64ValueFromAny(value))
}

func float64ValueFromAny(value any) float64 {
	switch typed := value.(type) {
	case int:
		return float64(typed)
	case int64:
		return float64(typed)
	case float64:
		return typed
	default:
		return 0
	}
}

func securityComplianceSupportSummaryFromModel(summary security.ComplianceSummary) securityComplianceSupportSummary {
	return securityComplianceSupportSummary{
		GeneratedAt:               summary.GeneratedAt,
		PasswordPolicy:            securityPasswordPolicySupportSummaryFromModel(summary.PasswordPolicy),
		LockoutPolicy:             fixedAnyMap(summary.LockoutPolicy, "maxFailedAttempts", "lockoutMinutes"),
		SessionPolicy:             fixedAnyMap(summary.SessionPolicy, "ttlMinutes", "idleTimeoutMinutes", "absoluteTimeoutHours", "actionAuthenticationMaxAgeSeconds"),
		APITokenPolicy:            fixedAnyMap(summary.APITokenPolicy, "defaultTtlDays", "maxTtlDays", "inactivityDays", "rotationWarningDays"),
		Identity:                  securityIdentitySupportSummaryFromMap(summary.Identity),
		MFA:                       securityMFASupportSummaryFromModel(summary.MFA),
		AuditIntegrity:            auditIntegritySupportSummaryFromModel(summary.AuditIntegrity),
		BackupEncryption:          backupEncryptionSupportSummaryFromModel(summary.BackupEncryption),
		BreakGlass:                breakGlassSupportSummaryFromModel(summary.BreakGlass),
		DesiredStateSigning:       fixedAnyMap(summary.DesiredStateSigning, "enabled", "status", "trustedPublicKeyCount", "overlapKeyCount"),
		TSIGCustody:               fixedAnyMap(summary.TSIGCustody, "totalKeys", "unencryptedSecrets", "encryptionRequired"),
		NodeCertificates:          fixedAnyMap(summary.NodeCertificates, "nodes", "expiringSoon"),
		SupportBundleRedaction:    fixedAnyMap(summary.SupportBundleRedaction, "enabled", "mode"),
		OfflineBundleVerification: fixedAnyMap(summary.OfflineBundleVerification, "status"),
		OpenDecisionCount:         len(summary.OpenDecisions),
		KnownGapCount:             len(summary.KnownGaps),
	}
}

func securityPasswordPolicySupportSummaryFromModel(policy security.PasswordPolicy) securityPasswordPolicySummary {
	normalized := policy.Normalize()
	return securityPasswordPolicySummary{
		MinLength:        normalized.MinLength,
		RequireUpper:     normalized.RequireUpper,
		RequireLower:     normalized.RequireLower,
		RequireDigit:     normalized.RequireDigit,
		RequireSymbol:    normalized.RequireSymbol,
		BlockUsername:    normalized.BlockUsername,
		MaxAgeDays:       normalized.MaxAgeDays,
		HistoryCount:     normalized.HistoryCount,
		Mode:             securityPolicyModeSupportValue(normalized.Mode),
		EffectiveEnforce: normalized.EffectiveEnforce,
	}
}

func securityIdentitySupportSummaryFromMap(identity map[string]any) securityIdentitySupportSummary {
	providers := identityProvidersFromAny(identity["providers"])
	summary := securityIdentitySupportSummary{
		ActiveProvider: securityIdentityProviderTypeSupportValue(stringValueFromAny(identity["activeProvider"])),
		LDAPEnabled:    boolValueFromAny(identity["ldapEnabled"]),
		OIDCEnabled:    boolValueFromAny(identity["oidcEnabled"]),
		LocalFallback:  boolValueFromAny(identity["localFallback"]),
		ProviderCount:  len(providers),
	}
	for _, provider := range providers {
		if provider.Enabled {
			summary.EnabledProviderCount++
		}
		incrementStringCount(&summary.ProviderTypeCounts, securityIdentityProviderTypeSupportValue(provider.Type))
		incrementStringCount(&summary.ProviderStatusCounts, securityProviderStatusSupportValue(provider.Status))
		summary.GroupMappingCount += len(provider.GroupMappings)
		if strings.TrimSpace(provider.Warning) != "" {
			summary.WarningCount++
		}
	}
	return summary
}

func identityProvidersFromAny(value any) []security.IdentityProvider {
	switch typed := value.(type) {
	case []security.IdentityProvider:
		return append([]security.IdentityProvider(nil), typed...)
	case []any:
		out := make([]security.IdentityProvider, 0, len(typed))
		for _, item := range typed {
			if provider, ok := item.(security.IdentityProvider); ok {
				out = append(out, provider)
			}
		}
		return out
	default:
		return nil
	}
}

func securityMFASupportSummaryFromModel(mfa security.MFAPolicy) securityMFASupportSummary {
	return securityMFASupportSummary{
		Enabled:              mfa.Enabled,
		RequiredForAdmins:    mfa.RequiredForAdmins,
		SupportedMethodCount: len(mfa.SupportedMethods),
		Status:               securityProviderStatusSupportValue(mfa.Status),
		WarningPresent:       strings.TrimSpace(mfa.Warning) != "",
	}
}

func auditIntegritySupportSummaryFromModel(result security.AuditIntegrityResult) auditIntegritySupportSummary {
	return auditIntegritySupportSummary{
		Status:             auditIntegrityStatusSupportValue(result.Status),
		VerifiedEvents:     result.VerifiedEvents,
		LegacyEvents:       result.LegacyEvents,
		MessagePresent:     strings.TrimSpace(result.Message) != "",
		GeneratedAt:        result.GeneratedAt,
		HashAlgorithm:      auditHashAlgorithmSupportValue(result.HashAlgorithm),
		LastHashPresent:    strings.TrimSpace(result.LastVerifiableHash) != "",
		BrokenEventPresent: strings.TrimSpace(result.BrokenAtEventID) != "",
	}
}

func backupEncryptionSupportSummaryFromModel(policy security.BackupEncryptionPolicy) backupEncryptionSupportSummary {
	return backupEncryptionSupportSummary{
		Mode:              backupEncryptionModeSupportValue(policy.Mode),
		RequireEncryption: policy.RequireEncryption,
		KeyFileConfigured: policy.KeyFileConfigured,
		Status:            securityProviderStatusSupportValue(policy.Status),
		WarningPresent:    strings.TrimSpace(policy.Warning) != "",
	}
}

func breakGlassSupportSummaryFromModel(status security.BreakGlassStatus) breakGlassSupportSummary {
	return breakGlassSupportSummary{
		Enabled:        status.Enabled,
		Active:         status.Active,
		LocalRequired:  status.LocalRequired,
		Activated:      strings.TrimSpace(status.ActivatedAt) != "" || strings.TrimSpace(status.ActivatedBy) != "",
		ActivatedAt:    status.ActivatedAt,
		ExpiresAt:      status.ExpiresAt,
		RemainingSecs:  status.RemainingSecs,
		WarningPresent: strings.TrimSpace(status.Warning) != "",
	}
}

func securityPolicyModeSupportValue(value string) string {
	switch value {
	case security.PolicyModeEnforce, security.PolicyModeWarn:
		return value
	default:
		return "unknown"
	}
}

func securityIdentityProviderTypeSupportValue(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "ldap", "local", "oidc":
		return strings.ToLower(strings.TrimSpace(value))
	default:
		return "unknown"
	}
}

func securityProviderStatusSupportValue(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "active", "configured", "disabled", "non_compliant", "unknown", "warning":
		return strings.ToLower(strings.TrimSpace(value))
	default:
		return "unknown"
	}
}

func auditIntegrityStatusSupportValue(value security.AuditIntegrityStatus) security.AuditIntegrityStatus {
	switch value {
	case security.AuditIntegrityVerified, security.AuditIntegrityBroken, security.AuditIntegrityUnverifiable:
		return value
	default:
		return "unknown"
	}
}

func auditHashAlgorithmSupportValue(value string) string {
	switch value {
	case security.AuditHashAlgorithm, "sha256":
		return value
	default:
		return ""
	}
}

func backupEncryptionModeSupportValue(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "dev-auto", "disabled", "file-key":
		return strings.ToLower(strings.TrimSpace(value))
	default:
		return "unknown"
	}
}

func fixedAnyMap(values map[string]any, keys ...string) map[string]any {
	if len(values) == 0 {
		return nil
	}
	out := map[string]any{}
	for _, key := range keys {
		if value, ok := values[key]; ok {
			out[key] = value
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (s *Server) latestRestoreJobForBackup(ctx context.Context, backupID string) (models.RestoreJob, bool) {
	jobs, err := s.store.ListRestoreJobs(ctx)
	if err != nil {
		return models.RestoreJob{}, false
	}
	var latest models.RestoreJob
	var latestAt time.Time
	found := false
	for _, job := range jobs {
		if job.BackupID != backupID {
			continue
		}
		jobAt := latestRestoreJobTimestamp(job)
		if !found || jobAt.After(latestAt) {
			latest = job
			latestAt = jobAt
			found = true
		}
	}
	return latest, found
}

func latestRestoreJobTimestamp(job models.RestoreJob) time.Time {
	for _, value := range []string{job.CompletedAt, job.UpdatedAt, job.StartedAt, job.CreatedAt} {
		if strings.TrimSpace(value) == "" {
			continue
		}
		if ts, err := time.Parse(time.RFC3339Nano, value); err == nil {
			return ts
		}
		if ts, err := time.Parse(time.RFC3339, value); err == nil {
			return ts
		}
	}
	return time.Time{}
}

func restorePlanBlockedMessage(gate string) string {
	switch gate {
	case "verify-manifest":
		return "restore plan is blocked by unsupported backup manifest metadata; use restore plan for details"
	case "verify-archive-checksum":
		return "restore plan is blocked by invalid backup archive checksum metadata; use restore plan for details"
	default:
		return "restore plan is blocked by missing recovery metadata; use restore plan for details"
	}
}

type restoreReplaySafetyHighWater struct {
	ZoneDesiredStateCount           int
	ZoneDesiredStateGenerationCount int
	NodeDesiredStateCount           int
	NodeDesiredStateGenerationCount int
	ZoneDeliveryFenceCount          int
	MaxZoneGeneration               int64
	MaxNodeDesiredGeneration        int64
	MaxZoneEpoch                    int64
	MaxRecoveryEpoch                int64
	MaxFencingToken                 int64
}

func (s *Server) applyCurrentRestoreReplaySafetyPreflight(ctx context.Context, result models.RestoreResult) models.RestoreResult {
	preflight := result.ReplaySafetyPreflight
	if preflight == nil {
		return result
	}
	preflight.CurrentStateChecked = true
	current, err := s.currentRestoreReplaySafetyHighWater(ctx)
	if err != nil {
		warning := "current Manager replay-safety high-water could not be read"
		preflight.Warnings = append(preflight.Warnings, warning)
		preflight.Status = "blocked"
		result.Warnings = append(result.Warnings, "restore replay-safety preflight: "+warning)
		result.Status = "failed"
		result.Message = "restore rehearsal could not verify current Manager replay-safety high-water; database replacement remains blocked"
		result.ReplaySafetyPreflight = preflight
		return result
	}
	preflight.CurrentZoneDesiredStateCount = current.ZoneDesiredStateCount
	preflight.CurrentZoneDesiredStateGenerationCount = current.ZoneDesiredStateGenerationCount
	preflight.CurrentNodeDesiredStateCount = current.NodeDesiredStateCount
	preflight.CurrentNodeDesiredStateGenerationCount = current.NodeDesiredStateGenerationCount
	preflight.CurrentZoneDeliveryFenceCount = current.ZoneDeliveryFenceCount
	preflight.CurrentMaxZoneGeneration = current.MaxZoneGeneration
	preflight.CurrentMaxNodeDesiredGeneration = current.MaxNodeDesiredGeneration
	preflight.CurrentMaxZoneEpoch = current.MaxZoneEpoch
	preflight.CurrentMaxRecoveryEpoch = current.MaxRecoveryEpoch
	preflight.CurrentMaxFencingToken = current.MaxFencingToken

	reasons := []string{}
	if current.ZoneDesiredStateGenerationCount > preflight.ZoneDesiredStateGenerationCount {
		reasons = append(reasons, "current Manager has generated zone desired-state snapshots absent from backup")
	}
	if current.NodeDesiredStateGenerationCount > preflight.NodeDesiredStateGenerationCount {
		reasons = append(reasons, "current Manager has generated node desired-state snapshots absent from backup")
	}
	if current.ZoneDeliveryFenceCount > preflight.ZoneDeliveryFenceCount {
		reasons = append(reasons, "current Manager has zone delivery fences absent from backup")
	}
	if current.MaxZoneGeneration > preflight.MaxZoneGeneration {
		reasons = append(reasons, "current zone generation exceeds backup generation")
	}
	if current.MaxNodeDesiredGeneration > preflight.MaxNodeDesiredGeneration {
		reasons = append(reasons, "current node desired-state generation exceeds backup generation")
	}
	if current.MaxZoneEpoch > preflight.MaxZoneEpoch {
		reasons = append(reasons, "current zone epoch exceeds backup epoch")
	}
	if current.MaxRecoveryEpoch > preflight.MaxRecoveryEpoch {
		reasons = append(reasons, "current recovery epoch exceeds backup epoch")
	}
	if current.MaxFencingToken > preflight.MaxFencingToken {
		reasons = append(reasons, "current fencing token exceeds backup token")
	}
	if len(reasons) > 0 {
		preflight.StaleRestoreBlocked = true
		preflight.Status = "blocked"
		for _, reason := range reasons {
			warning := "stale backup replay blocked: " + reason
			preflight.Warnings = append(preflight.Warnings, warning)
			result.Warnings = append(result.Warnings, "restore replay-safety preflight: "+warning)
		}
		result.Status = "failed"
		result.Message = "restore rehearsal blocked stale backup replay-safety metadata; database replacement remains blocked"
	}
	result.ReplaySafetyPreflight = preflight
	return result
}

func (s *Server) currentRestoreReplaySafetyHighWater(ctx context.Context) (restoreReplaySafetyHighWater, error) {
	var current restoreReplaySafetyHighWater
	zones, err := s.store.ListZones(ctx)
	if err != nil {
		return current, err
	}
	for _, zone := range zones {
		desired, err := s.store.GetZoneDesiredState(ctx, zone.ID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				continue
			}
			return current, err
		}
		current.ZoneDesiredStateCount++
		if desired.ZoneGeneration > current.MaxZoneGeneration {
			current.MaxZoneGeneration = desired.ZoneGeneration
		}
		if desired.ZoneGeneration > 0 && strings.TrimSpace(desired.DesiredZoneHash) != "" {
			current.ZoneDesiredStateGenerationCount++
		}
	}
	nodes, err := s.store.ListNodes(ctx)
	if err != nil {
		return current, err
	}
	for _, node := range nodes {
		desired, err := s.store.GetNodeDesiredState(ctx, node.ID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				continue
			}
			return current, err
		}
		current.NodeDesiredStateCount++
		if desired.Generation > current.MaxNodeDesiredGeneration {
			current.MaxNodeDesiredGeneration = desired.Generation
		}
		if desired.Generation > 0 {
			current.NodeDesiredStateGenerationCount++
		}
		for _, fence := range desired.ZoneDeliveryFences {
			current.ZoneDeliveryFenceCount++
			if fence.ZoneEpoch > current.MaxZoneEpoch {
				current.MaxZoneEpoch = fence.ZoneEpoch
			}
			if fence.RecoveryEpoch > current.MaxRecoveryEpoch {
				current.MaxRecoveryEpoch = fence.RecoveryEpoch
			}
			if fence.FencingToken > current.MaxFencingToken {
				current.MaxFencingToken = fence.FencingToken
			}
		}
	}
	return current, nil
}

func (s *Server) listRestores(w http.ResponseWriter, r *http.Request) {
	if rejectBackupRestoreSupportReadQuery(w, r, "restore inventory") {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	jobs, err := s.store.ListRestoreJobs(r.Context())
	if err != nil {
		s.writeStoreError(w, r, err, "RESTORE_LIST_FAILED", "could not list restore jobs")
		return
	}
	writeJSON(w, r, http.StatusOK, s.enrichRestoreJobResponses(r.Context(), jobs))
}

func (s *Server) getRestore(w http.ResponseWriter, r *http.Request) {
	if rejectBackupRestoreSupportReadQuery(w, r, "restore read") {
		return
	}
	id, ok := backupRestoreSupportPathID(w, r)
	if !ok {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	job, err := s.store.GetRestoreJob(r.Context(), id)
	if err != nil {
		s.writeStoreError(w, r, err, "RESTORE_GET_FAILED", "could not get restore job")
		return
	}
	writeJSON(w, r, http.StatusOK, s.enrichRestoreJobResponse(r.Context(), job))
}

func (s *Server) cancelRestore(w http.ResponseWriter, r *http.Request) {
	if rejectBackupRestoreSupportPostQuery(w, r, "restore cancellation") {
		return
	}
	id, ok := backupRestoreSupportPathID(w, r)
	if !ok {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	current, err := s.store.GetRestoreJob(r.Context(), id)
	if err != nil {
		s.writeStoreError(w, r, err, "RESTORE_GET_FAILED", "could not get restore job")
		return
	}
	if !restoreStatusCancellable(current.Status) {
		_, _ = s.store.AppendAudit(r.Context(), s.backupAuditEvent(r, actor, idempotencyKey, "restore.cancel_denied", current.ID, "denied", "RESTORE_NOT_CANCELLABLE", "restore status "+string(current.Status)+" is terminal"))
		writeError(w, r, http.StatusConflict, "RESTORE_NOT_CANCELLABLE", "restore job is already terminal and cannot be cancelled")
		return
	}
	result := models.RestoreResult{Status: "cancelled", Message: "restore job cancelled before execution", CompletedAt: time.Now().UTC().Format(time.RFC3339Nano)}
	job, err := s.store.UpdateRestoreJob(r.Context(), current.ID, models.RestoreStatusCancelled, result, s.backupAuditEvent(r, actor, idempotencyKey, "restore.cancelled", current.ID, "success", "", ""))
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			_, _ = s.store.AppendAudit(r.Context(), s.backupAuditEvent(r, actor, idempotencyKey, "restore.cancel_denied", current.ID, "denied", "RESTORE_NOT_CANCELLABLE", "restore became terminal before cancellation"))
			writeError(w, r, http.StatusConflict, "RESTORE_NOT_CANCELLABLE", "restore job is already terminal and cannot be cancelled")
			return
		}
		s.writeStoreError(w, r, err, "RESTORE_CANCEL_FAILED", "could not cancel restore job")
		return
	}
	job = s.enrichRestoreJobResponse(r.Context(), job)
	writeJSON(w, r, http.StatusOK, job)
}

func restoreStatusCancellable(status models.RestoreStatus) bool {
	return status == models.RestoreStatusPlanned || status == models.RestoreStatusRunning
}

func (s *Server) createSupportBundle(w http.ResponseWriter, r *http.Request) {
	if rejectBackupRestoreSupportPostQuery(w, r, "support bundle creation") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	number := numbered("SUP")
	started := time.Now().UTC()
	entries, err := s.supportEntries(r)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "SUPPORT_BUNDLE_BUILD_FAILED", "could not build support bundle")
		return
	}
	manifest := models.SupportBundleManifest{
		ManifestVersion: backupops.SupportManifestVersion,
		BundleNumber:    number,
		CreatedAt:       started.Format(time.RFC3339Nano),
		Sanitized:       true,
		RedactionPolicy: supportBundleRedactionPolicy,
		Warnings:        []string{"support bundle is sanitized by default and excludes raw runtime secrets"},
	}
	result, err := backupops.WriteArchive(s.supportBundleDir, number, entries, manifest)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "SUPPORT_BUNDLE_ARCHIVE_FAILED", "could not write support bundle archive")
		return
	}
	manifest.ArchiveChecksumSHA256 = result.ChecksumSHA256
	manifest.Artifacts = result.Artifacts
	if err := writeJSONFile(result.ManifestPath, manifest); err != nil {
		writeError(w, r, http.StatusInternalServerError, "SUPPORT_BUNDLE_MANIFEST_FAILED", "could not write support bundle manifest")
		return
	}
	expiresAt := time.Now().UTC().Add(time.Duration(s.supportBundleRetentionDays) * 24 * time.Hour).Format(time.RFC3339Nano)
	bundle, err := s.store.CreateSupportBundle(r.Context(), store.SupportBundleCreate{
		BundleNumber:   number,
		Status:         models.SupportBundleStatusSucceeded,
		RequestedBy:    actor.ID,
		StoragePath:    result.ArchivePath,
		ManifestPath:   result.ManifestPath,
		Sanitized:      true,
		SizeBytes:      result.SizeBytes,
		ChecksumSHA256: result.ChecksumSHA256,
		Manifest:       manifest,
		ExpiresAt:      expiresAt,
	}, s.backupAuditEvent(r, actor, idempotencyKey, "support_bundle.created", "", "success", "", ""))
	if err != nil {
		s.writeStoreError(w, r, err, "SUPPORT_BUNDLE_CREATE_FAILED", "could not store support bundle metadata")
		return
	}
	writeJSON(w, r, http.StatusCreated, bundle)
}

func rejectBackupRestoreSupportPostQuery(w http.ResponseWriter, r *http.Request, operation string) bool {
	return rejectBackupRestoreSupportQuery(w, r, operation+" does not support query parameters; supply backup, restore or support fields in the JSON body when required")
}

func rejectBackupRestoreSupportReadQuery(w http.ResponseWriter, r *http.Request, operation string) bool {
	return rejectBackupRestoreSupportQuery(w, r, operation+" does not support query parameters")
}

func rejectBackupRestoreSupportQuery(w http.ResponseWriter, r *http.Request, message string) bool {
	if r.URL.RawQuery == "" {
		return false
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", "query parameters must be valid URL-encoded values", "query")
		return true
	}
	names := make([]string, 0, len(query))
	for name := range query {
		names = append(names, name)
	}
	sort.Strings(names)
	field := "query"
	if len(names) > 0 {
		field = names[0]
	}
	writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", message, field)
	return true
}

func backupRestoreSupportPathID(w http.ResponseWriter, r *http.Request) (string, bool) {
	id := r.PathValue("id")
	if !validBackupRestoreSupportPathID(id) {
		writeFieldError(w, r, http.StatusBadRequest, "BACKUP_RESTORE_SUPPORT_ID_INVALID", "id must be a non-empty exact path identifier using only letters, digits, dot, underscore or hyphen", "id")
		return "", false
	}
	return id, true
}

func validBackupRestoreSupportPathID(id string) bool {
	if id == "" || id != strings.TrimSpace(id) || len(id) > 128 || !utf8.ValidString(id) || strings.ContainsRune(id, utf8.RuneError) {
		return false
	}
	for _, ch := range id {
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' || ch == '.' {
			continue
		}
		return false
	}
	return true
}

func (s *Server) listSupportBundles(w http.ResponseWriter, r *http.Request) {
	if rejectBackupRestoreSupportReadQuery(w, r, "support bundle inventory") {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	bundles, err := s.store.ListSupportBundles(r.Context())
	if err != nil {
		s.writeStoreError(w, r, err, "SUPPORT_BUNDLE_LIST_FAILED", "could not list support bundles")
		return
	}
	writeJSON(w, r, http.StatusOK, supportBundleMetadataResponses(bundles, time.Now().UTC()))
}

func (s *Server) getSupportBundle(w http.ResponseWriter, r *http.Request) {
	if rejectBackupRestoreSupportReadQuery(w, r, "support bundle read") {
		return
	}
	id, ok := backupRestoreSupportPathID(w, r)
	if !ok {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	bundle, err := s.store.GetSupportBundle(r.Context(), id)
	if err != nil {
		s.writeStoreError(w, r, err, "SUPPORT_BUNDLE_GET_FAILED", "could not get support bundle")
		return
	}
	writeJSON(w, r, http.StatusOK, supportBundleMetadataResponse(bundle, time.Now().UTC()))
}

func (s *Server) getSupportBundleManifest(w http.ResponseWriter, r *http.Request) {
	if rejectBackupRestoreSupportReadQuery(w, r, "support bundle manifest read") {
		return
	}
	id, ok := backupRestoreSupportPathID(w, r)
	if !ok {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	bundle, err := s.store.GetSupportBundle(r.Context(), id)
	if err != nil {
		s.writeStoreError(w, r, err, "SUPPORT_BUNDLE_GET_FAILED", "could not get support bundle")
		return
	}
	if !supportBundleArtifactReadable(bundle, time.Now().UTC()) {
		writeError(w, r, http.StatusConflict, "SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE", "support bundle artifact is not available for manifest or download reads")
		return
	}
	if !supportBundleManifestAvailable(bundle) {
		writeError(w, r, http.StatusConflict, "SUPPORT_BUNDLE_MANIFEST_UNAVAILABLE", "support bundle manifest is not available")
		return
	}
	writeJSON(w, r, http.StatusOK, bundle.Manifest)
}

func (s *Server) getSupportBundleDownload(w http.ResponseWriter, r *http.Request) {
	if rejectBackupRestoreSupportReadQuery(w, r, "support bundle download read") {
		return
	}
	id, ok := backupRestoreSupportPathID(w, r)
	if !ok {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	bundle, err := s.store.GetSupportBundle(r.Context(), id)
	if err != nil {
		s.writeStoreError(w, r, err, "SUPPORT_BUNDLE_GET_FAILED", "could not get support bundle")
		return
	}
	if !supportBundleArtifactMetadataReadable(bundle, time.Now().UTC()) {
		writeError(w, r, http.StatusConflict, "SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE", "support bundle artifact is not available for manifest or download reads")
		return
	}
	if !streamArchiveFile(w, r, bundle.StoragePath, bundle.ChecksumSHA256, bundle.SizeBytes, bundle.BundleNumber, "support-bundle") {
		writeError(w, r, http.StatusConflict, "SUPPORT_BUNDLE_ARTIFACT_UNAVAILABLE", "support bundle artifact is not available for manifest or download reads")
	}
}

func streamArchiveFile(w http.ResponseWriter, r *http.Request, archivePath string, checksumSHA256 string, sizeBytes int64, baseName string, artifactType string) bool {
	info, err := os.Lstat(archivePath)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Size() != sizeBytes {
		return false
	}
	file, err := os.Open(archivePath)
	if err != nil {
		return false
	}
	defer file.Close()
	actualChecksum, actualSize, err := checksumOpenFile(file)
	if err != nil || actualSize != sizeBytes || !strings.EqualFold(actualChecksum, checksumSHA256) {
		return false
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return false
	}
	filename := cleanDownloadFilename(baseName, artifactType)
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Length", strconv.FormatInt(sizeBytes, 10))
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	w.Header().Set("X-Archive-Type", artifactType)
	w.Header().Set("X-Checksum-Sha256", strings.ToLower(checksumSHA256))
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, file)
	return true
}

func checksumOpenFile(file *os.File) (string, int64, error) {
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return "", 0, err
	}
	hash := sha256.New()
	size, err := io.Copy(hash, file)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(hash.Sum(nil)), size, nil
}

func cleanDownloadFilename(baseName string, artifactType string) string {
	name := strings.TrimSpace(baseName)
	if name == "" {
		name = strings.TrimSpace(artifactType)
	}
	cleaned := strings.Builder{}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			cleaned.WriteRune(r)
		}
	}
	if cleaned.Len() == 0 {
		return "hexdns-archive.tar.gz"
	}
	return cleaned.String() + ".tar.gz"
}

func supportBundleArtifactReadable(bundle models.SupportBundle, now time.Time) bool {
	return bundle.Status == models.SupportBundleStatusSucceeded && bundle.Sanitized && !supportBundleExpired(bundle, now) && archiveMaterialAvailable(bundle.StoragePath, bundle.ChecksumSHA256, bundle.SizeBytes) && localArtifactPathAvailable(bundle.ManifestPath) && supportBundleManifestIdentityReadable(bundle) && supportBundleManifestArchiveChecksumReadable(bundle) && supportBundleManifestArtifactChecksumsReadable(bundle)
}

func supportBundleArtifactMetadataReadable(bundle models.SupportBundle, now time.Time) bool {
	return supportBundleArtifactReadable(bundle, now) && supportBundleManifestAvailable(bundle)
}

func supportBundleManifestAvailable(bundle models.SupportBundle) bool {
	return bundle.Manifest != nil && strings.TrimSpace(bundle.Manifest.ManifestVersion) != ""
}

func supportBundleManifestArchiveChecksumConsistent(bundle models.SupportBundle) bool {
	if bundle.Manifest == nil {
		return true
	}
	manifestChecksum := bundle.Manifest.ArchiveChecksumSHA256
	if manifestChecksum == "" || manifestChecksum != strings.TrimSpace(manifestChecksum) || !validArchiveChecksumSHA256(manifestChecksum) {
		return true
	}
	return strings.EqualFold(manifestChecksum, bundle.ChecksumSHA256)
}

func supportBundleManifestArchiveChecksumReadable(bundle models.SupportBundle) bool {
	if bundle.Manifest == nil {
		return true
	}
	return manifestArchiveChecksumReadable(bundle.Manifest.ArchiveChecksumSHA256, bundle.ChecksumSHA256)
}

func supportBundleManifestIdentityReadable(bundle models.SupportBundle) bool {
	if bundle.Manifest == nil {
		return true
	}
	manifest := bundle.Manifest
	if strings.TrimSpace(manifest.ManifestVersion) == "" {
		return true
	}
	if manifest.ManifestVersion != backupops.SupportManifestVersion ||
		!readManifestText(manifest.BundleNumber, 128, false) || !strings.HasPrefix(manifest.BundleNumber, "SUP-") ||
		manifest.BundleNumber != bundle.BundleNumber ||
		!readManifestRequiredCreatedAt(manifest.CreatedAt) ||
		manifest.Sanitized != bundle.Sanitized ||
		!readManifestText(manifest.RedactionPolicy, 512, false) || manifest.RedactionPolicy != supportBundleRedactionPolicy ||
		!readManifestTextList(manifest.Warnings, 512, false) {
		return false
	}
	return true
}

func supportBundleManifestArtifactChecksumsReadable(bundle models.SupportBundle) bool {
	if bundle.Manifest == nil {
		return true
	}
	return manifestArtifactsReadable(bundle.Manifest.Artifacts)
}

func supportBundleMetadataResponses(bundles []models.SupportBundle, now time.Time) []models.SupportBundle {
	out := make([]models.SupportBundle, len(bundles))
	for i, bundle := range bundles {
		out[i] = supportBundleMetadataResponse(bundle, now)
	}
	return out
}

func supportBundleMetadataResponse(bundle models.SupportBundle, now time.Time) models.SupportBundle {
	if supportBundleArtifactMetadataReadable(bundle, now) {
		return bundle
	}
	bundle.StoragePath = ""
	bundle.ManifestPath = ""
	bundle.SizeBytes = 0
	bundle.ChecksumSHA256 = ""
	bundle.Manifest = nil
	return bundle
}

func supportBundleExpired(bundle models.SupportBundle, now time.Time) bool {
	expiresAt := strings.TrimSpace(bundle.ExpiresAt)
	if expiresAt == "" {
		return true
	}
	parsed, err := time.Parse(time.RFC3339Nano, expiresAt)
	if err != nil {
		parsed, err = time.Parse(time.RFC3339, expiresAt)
	}
	if err != nil {
		return true
	}
	return !parsed.After(now)
}

func (s *Server) backupEntries(r *http.Request, kind models.BackupKind) ([]backupops.Entry, []string, []string, error) {
	ctx := r.Context()
	zones, err := s.store.ListZones(ctx)
	if err != nil {
		return nil, nil, nil, err
	}
	records, err := s.store.SearchRecords(ctx, store.RecordSearchFilter{})
	if err != nil {
		return nil, nil, nil, err
	}
	nodes, err := s.store.ListNodes(ctx)
	if err != nil {
		return nil, nil, nil, err
	}
	warnings := []string{}
	zoneRestoreSafetySnapshots := []backupops.RestoreSafetyZoneSnapshot{}
	for _, zone := range zones {
		desired, desiredErr := s.store.GetZoneDesiredState(ctx, zone.ID)
		if desiredErr != nil {
			if !errors.Is(desiredErr, store.ErrNotFound) {
				warnings = append(warnings, "zone desired-state backup snapshot skipped for "+zone.ID)
			}
			continue
		}
		zoneRestoreSafetySnapshots = append(zoneRestoreSafetySnapshots, backupops.RestoreSafetyZoneSnapshot{
			ZoneID:          desired.ZoneID,
			ZoneName:        desired.ZoneName,
			ZoneGeneration:  desired.ZoneGeneration,
			DesiredZoneHash: desired.DesiredZoneHash,
			Managed:         desired.Managed,
		})
	}
	nodeRestoreSafetySnapshots := []backupops.RestoreSafetyNodeSnapshot{}
	for _, node := range nodes {
		desired, desiredErr := s.store.GetNodeDesiredState(ctx, node.ID)
		if desiredErr != nil {
			if !errors.Is(desiredErr, store.ErrNotFound) {
				warnings = append(warnings, "node desired-state backup snapshot skipped for "+node.ID)
			}
			continue
		}
		nodeRestoreSafetySnapshots = append(nodeRestoreSafetySnapshots, backupops.RestoreSafetyNodeSnapshot{
			NodeID:             desired.NodeID,
			Generation:         desired.Generation,
			ZoneDeliveryFences: append([]models.DesiredStateZoneDeliveryFence(nil), desired.ZoneDeliveryFences...),
		})
	}
	requests, _ := s.store.ListChangeRequests(ctx, store.ChangeRequestFilter{})
	auditEvents, _ := s.store.ListAuditEvents(ctx, 5000)
	topologySnapshot, _ := s.store.GetTopology(ctx)
	deploymentPlans, _ := s.store.ListDeploymentPlans(ctx)
	tsigKeys, _ := s.store.ListTSIGKeys(ctx)
	dnssecStatuses, _ := s.store.ListDNSSECZoneStatus(ctx)
	dnssecKeys := []models.DNSSECKey{}
	trustAnchors := []models.TrustAnchor{}
	for _, zone := range zones {
		if keys, keysErr := s.store.ListDNSSECKeys(ctx, zone.ID); keysErr == nil {
			dnssecKeys = append(dnssecKeys, keys...)
		} else if !errors.Is(keysErr, store.ErrNotFound) {
			warnings = append(warnings, "dnssec key backup snapshot skipped for "+zone.ID)
		}
		if anchor, anchorErr := s.store.GetTrustAnchor(ctx, zone.ID); anchorErr == nil {
			trustAnchors = append(trustAnchors, anchor)
		} else if !errors.Is(anchorErr, store.ErrNotFound) {
			warnings = append(warnings, "dnssec trust-anchor backup snapshot skipped for "+zone.ID)
		}
	}
	secureDNSPolicies, _ := s.store.ListSecureDNSPolicies(ctx)
	secureDNSListeners, _ := s.store.ListSecureDNSListeners(ctx)
	signingInfo := s.desiredStateSigningInfo()
	secureTransmissionProjection := map[string]any{
		"source": "hexdns", "sourceGeneration": int64(0),
		"records": []map[string]any{}, "resolverViews": []map[string]any{},
	}
	if projection, projectionErr := s.store.GetSecureTransmissionProjection(ctx, secureTransmissionSnapshotSource); projectionErr == nil {
		projectedRecords := []map[string]any{}
		projectedViews := []map[string]any{}
		for _, projected := range projection.Records {
			record, recordErr := secureTransmissionSnapshotRecord(projected.Zone, projected.ChangeSet, projected.ObservedState)
			if recordErr != nil {
				return nil, nil, nil, errors.New("Secure Transmission projection backup is inconsistent")
			}
			projectedRecords = append(projectedRecords, record)
			projectedViews = append(projectedViews, secureTransmissionResolverViews(projected.Zone, projected.ChangeSet, projected.ObservedState)...)
		}
		secureTransmissionSortRecords(projectedRecords)
		secureTransmissionSortResolverViews(projectedViews)
		secureTransmissionProjection = map[string]any{
			"source": "hexdns", "sourceGeneration": projection.SourceGeneration,
			"records": projectedRecords, "resolverViews": projectedViews,
		}
	} else {
		return nil, nil, nil, errors.New("Secure Transmission projection backup snapshot is unavailable")
	}
	secureTransmissionSigningInfo := map[string]any{"enabled": false, "status": "disabled"}
	if s.secureTransmissionSnapshotSigner != nil {
		info := s.secureTransmissionSnapshotSigner.Info()
		secureTransmissionSigningInfo = map[string]any{
			"enabled": info.Enabled, "status": info.Status, "activeKeyId": info.ActiveKeyID,
			"trustedPublicKeyCount": info.TrustedPublicKeyCount, "overlapKeyCount": info.OverlapKeyCount,
		}
	}
	agentJournalPolicy := map[string]any{
		"managerBackupContainsAgentJournal": false,
		"policy":                            "Agent durable inbox, local journal, durable fence state and last-known-good state are node-local runtime artifacts and must be backed up on each Agent host with node identity, file ownership, and monotonic fence custody preserved.",
		"requiredNodeLocalArtifacts": []string{
			"durable inbox",
			"local journal",
			"durable fence state",
			"last-known-good state",
			"enrolled node identity",
		},
	}
	postRestoreReconciliationPolicy := map[string]any{
		"databaseReplacementBlocked":                true,
		"recoveryEpochAssignmentRequired":           true,
		"postRestoreReconciliationRequired":         true,
		"authoritativeObservationRequired":          true,
		"staleWriterRejectionRequired":              true,
		"forwardRecoveryGenerationRequired":         true,
		"secureTransmissionGenerationMustNotRewind": true,
		"destructiveRestoreBlockers":                backupops.DestructiveRestoreBlockers(),
		"requiredDestructiveRestoreProofs":          backupops.RequiredDestructiveRestoreProofs(),
		"policy":                                    "Destructive database replacement remains blocked until restore assigns a new recovery epoch, reconciles restored Manager state with PowerDNS and independent authoritative observations, rejects stale restored writers, and advances superseded desired state through a forward recovery generation.",
		"requiredPostRestoreControls": []string{
			"assign recovery epoch",
			"reconcile Manager database with PowerDNS state",
			"verify independent authoritative observations",
			"reject stale writers",
			"advance forward recovery generation",
		},
	}
	entries := []backupops.Entry{
		backupops.JSONEntry("manager/zones.json", zones, "manager-state"),
		backupops.JSONEntry("manager/records.json", records, "manager-state"),
		backupops.JSONEntry("manager/nodes.json", nodes, "manager-state"),
		backupops.JSONEntry("manager/audit-events.json", auditEvents, "audit-state"),
		backupops.PlainJSONEntry("manager/zone-desired-states.json", zoneRestoreSafetySnapshots, "restore-safety-state"),
		backupops.PlainJSONEntry("manager/node-desired-states.json", nodeRestoreSafetySnapshots, "restore-safety-state"),
		backupops.PlainJSONEntry("manager/secure-transmission-projection.json", secureTransmissionProjection, "restore-safety-state"),
		backupops.JSONEntry("manager/topology.json", topologySnapshot, "topology-state"),
		backupops.JSONEntry("manager/deployment-plans.json", deploymentPlans, "deployment-state"),
		backupops.JSONEntry("manager/tsig-keys.json", tsigKeys, "tsig-state"),
		backupops.JSONEntry("manager/dnssec-status.json", dnssecStatuses, "dnssec-state"),
		backupops.JSONEntry("manager/dnssec-keys.json", dnssecKeys, "dnssec-state"),
		backupops.JSONEntry("manager/dnssec-trust-anchors.json", trustAnchors, "dnssec-state"),
		backupops.JSONEntry("manager/secure-dns-policies.json", secureDNSPolicies, "secure-dns-state"),
		backupops.JSONEntry("manager/secure-dns-listeners.json", secureDNSListeners, "secure-dns-state"),
		backupops.JSONEntry("manager/change-requests.json", requests, "workflow-state"),
		backupops.JSONEntry("metadata/signing-key-metadata.json", signingInfo, "signing-key-metadata"),
		backupops.PlainJSONEntry("metadata/secure-transmission-snapshot-signing.json", secureTransmissionSigningInfo, "signing-key-metadata"),
		backupops.JSONEntry("metadata/agent-journal-backup-policy.json", agentJournalPolicy, "agent-journal-policy"),
		backupops.JSONEntry("metadata/post-restore-reconciliation-policy.json", postRestoreReconciliationPolicy, "post-restore-reconciliation-policy"),
		backupops.TextEntry("metadata/product-version.txt", s.version+"\n", "metadata"),
		backupops.TextEntry("metadata/export-format.txt", "portable-json-fallback\n", "metadata"),
	}
	if data, err := os.ReadFile("openapi/openapi.yaml"); err == nil {
		entries = append(entries, backupops.Entry{Name: "openapi/openapi.yaml", Body: data, Kind: "contract"})
	}
	if migrations, err := filepath.Glob("migrations/*.sql"); err == nil {
		for _, path := range migrations {
			data, readErr := os.ReadFile(path)
			if readErr == nil {
				entries = append(entries, backupops.Entry{Name: filepath.ToSlash(path), Body: data, Kind: "migration"})
			}
		}
	}
	sections := []string{"manager-state", "audit-state", "restore-safety-state", "topology-state", "deployment-state", "tsig-state", "dnssec-state", "secure-dns-state", "workflow-state", "signing-key-metadata", "agent-journal-policy", "post-restore-reconciliation-policy", "node-inventory", "openapi", "migrations"}
	warnings = append(warnings, "pg_dump is not required for this portable JSON fallback backup")
	if kind == models.BackupKindDatabaseOnly {
		warnings = append(warnings, "database-only backup uses portable JSON fallback in this slice")
	}
	return entries, sections, warnings, nil
}

func (s *Server) supportEntries(r *http.Request) ([]backupops.Entry, error) {
	ctx := r.Context()
	nodes, _ := s.store.ListNodes(ctx)
	nodeSummaries := nodeSupportSummaries(nodes)
	backups, _ := s.store.ListBackupJobs(ctx)
	restores, _ := s.store.ListRestoreJobs(ctx)
	bundles, _ := s.store.ListSupportBundles(ctx)
	now := time.Now().UTC()
	backupSummaries := backupJobMetadataResponses(backups, now)
	restoreSummaries := restoreJobSupportSummaries(restores)
	bundleSummaries := supportBundleMetadataResponses(bundles, now)
	requests, _ := s.store.ListChangeRequests(ctx, store.ChangeRequestFilter{})
	requestSummaries := changeRequestSupportSummaries(requests)
	acceptanceRuns, _ := s.store.ListAcceptanceRuns(ctx)
	acceptanceRunSummaries := acceptanceRunSupportSummaries(acceptanceRuns)
	deploymentPlans, _ := s.store.ListDeploymentPlans(ctx)
	deploymentPlanSummaries := deploymentPlanSupportSummaries(deploymentPlans)
	topologySnapshot, _ := s.store.GetTopology(ctx)
	topologySummary := topologySupportSummaryFromSnapshot(topologySnapshot)
	dnssecStatuses, _ := s.store.ListDNSSECZoneStatus(ctx)
	dnssecStatusSummaries := dnssecStatusSupportSummaries(dnssecStatuses)
	secureDNSPolicies, _ := s.store.ListSecureDNSPolicies(ctx)
	secureDNSListeners, _ := s.store.ListSecureDNSListeners(ctx)
	secureDNSCerts, _ := s.store.ListSecureDNSCertificates(ctx)
	secureDNSProbes, _ := s.store.ListSecureDNSProbeResults(ctx, "", 25)
	secureDNSSummary := secureDNSSupportSummaryFromState(s.secureDNSEnabled, secureDNSPolicies, secureDNSListeners, secureDNSCerts, secureDNSProbes)
	serviceHealthSummary := []store.NodeHealth{}
	for _, node := range nodes {
		if health, err := s.store.GetNodeHealth(ctx, node.ID); err == nil {
			serviceHealthSummary = append(serviceHealthSummary, health)
		}
	}
	nodeHealthSummaries := nodeHealthSupportSummaries(serviceHealthSummary)
	opsStatus := s.buildOpsStatus(r)
	opsStatusSummary := opsStatusSupportSummaryFromStatus(opsStatus)
	metricsSummary := opsMetricsSupportSummaryFromMetrics(s.metrics.Summary())
	opsDiagnostics := models.OpsDiagnostics{
		Version: map[string]any{"product": "HexDNS Airgap", "service": "manager-api", "version": s.version},
		ConfigSummary: map[string]any{
			"metricsEnabled":                  s.metricsConfig.Enabled,
			"metricsRequireAuth":              s.metricsConfig.RequireAuth,
			"directDnsApplyEnabled":           s.allowDirectDNSApply,
			"zoneChangeSetsEnabled":           s.enableZoneChangeSets,
			"workflowExecutionEnabled":        s.enableWorkflowDNSExecution,
			"workflowRollbackEnabled":         s.enableWorkflowRollback,
			"agentZoneDeliveryFencesRequired": s.requireAgentZoneDeliveryFences,
			"restoreExecutionEnabled":         s.enableRestore,
			"topologyApplyEnabled":            s.enableTopologyApply,
			"dnssecEnabled":                   s.dnssecEnabled,
			"secureDnsEnabled":                s.secureDNSEnabled,
			"passwordPolicyMode":              s.passwordPolicy.Mode,
			"breakGlassEnabled":               s.breakGlassEnabled,
			"backupEncryptionMode":            s.backupEncryptionMode,
			"redaction":                       "enabled",
		},
		Enabled:     opsStatus.Features,
		Redaction:   map[string]any{"enabled": true, "policy": "default support bundle sanitizer"},
		GeneratedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}
	opsDiagnosticsSummary := opsDiagnosticsSupportSummaryFromDiagnostics(opsDiagnostics, opsStatus.ActiveAlerts)
	activeAlertSummaries := opsAlertSupportSummaries(opsStatus.ActiveAlerts)
	complianceSummary := s.buildComplianceSummary(r)
	complianceSupportSummary := securityComplianceSupportSummaryFromModel(complianceSummary)
	auditIntegritySummary := auditIntegritySupportSummaryFromModel(s.buildAuditIntegrity(r))
	breakGlassSummary := breakGlassSupportSummaryFromModel(s.currentBreakGlassStatus())
	entries := []backupops.Entry{
		backupops.JSONEntry("summary/product.json", map[string]any{"product": "HexDNS Airgap", "version": s.version}, "summary"),
		backupops.JSONEntry("summary/nodes.json", nodeSummaries, "node-health"),
		backupops.JSONEntry("summary/change-requests.json", requestSummaries, "workflow-summary"),
		backupops.JSONEntry("summary/backups.json", backupSummaries, "backup-summary"),
		backupops.JSONEntry("summary/restores.json", restoreSummaries, "restore-summary"),
		backupops.JSONEntry("summary/support-bundles.json", bundleSummaries, "support-summary"),
		backupops.JSONEntry("summary/service-health.json", nodeHealthSummaries, "service-health"),
		backupops.JSONEntry("summary/topology.json", topologySummary, "topology"),
		backupops.JSONEntry("summary/deployment-plans.json", deploymentPlanSummaries, "deployment"),
		backupops.JSONEntry("summary/dnssec-status.json", dnssecStatusSummaries, "dnssec"),
		backupops.JSONEntry("summary/secure-dns.json", secureDNSSummary, "secure-dns"),
		backupops.JSONEntry("observability/ops-status.json", opsStatusSummary, "ops-status"),
		backupops.JSONEntry("observability/diagnostics.json", opsDiagnosticsSummary, "diagnostics"),
		backupops.JSONEntry("observability/active-alerts.json", activeAlertSummaries, "alerts"),
		backupops.JSONEntry("observability/metrics-summary.json", metricsSummary, "metrics"),
		backupops.TextEntry("observability/metrics.prom", renderOpsMetricsSupportPrometheus(metricsSummary), "metrics"),
		backupops.JSONEntry("observability/acceptance-runs.json", acceptanceRunSummaries, "acceptance"),
		backupops.JSONEntry("security/compliance-summary.json", complianceSupportSummary, "security"),
		backupops.JSONEntry("security/audit-integrity.json", auditIntegritySummary, "security"),
		backupops.JSONEntry("security/break-glass.json", breakGlassSummary, "security"),
		backupops.TextEntry("summary/redaction.txt", "Support bundle generated with default secret redaction.\n", "summary"),
	}
	if data, err := os.ReadFile("openapi/openapi.yaml"); err == nil {
		entries = append(entries, backupops.Entry{Name: "openapi/openapi.yaml", Body: data, Kind: "contract"})
	}
	entries = append(entries, backupops.JSONEntry("observability/redaction-report.json", supportBundleRedactionReportFromEntries(entries), "redaction"))
	return entries, nil
}

func writeJSONFile(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

func backupEncryptionKeyID(manager interface{ KeyID() string }) string {
	if manager == nil {
		return ""
	}
	return manager.KeyID()
}

func numbered(prefix string) string {
	return prefix + "-" + time.Now().UTC().Format("20060102-150405.000000000")
}

func (s *Server) backupAuditEvent(r *http.Request, actor auth.Actor, idempotencyKey string, action string, objectID string, result string, errorCode string, errorMessage string) audit.Event {
	return audit.Event{
		CorrelationID:    requestID(r),
		EventType:        action,
		ActorID:          actor.ID,
		ActorType:        actor.Type,
		ActorDisplayName: actor.DisplayName,
		SourceIP:         r.RemoteAddr,
		Action:           action,
		ObjectType:       "backup_restore",
		ObjectID:         objectID,
		IdempotencyKey:   idempotencyKey,
		Result:           result,
		UserAgent:        r.UserAgent(),
		ErrorCode:        errorCode,
		ErrorMessage:     safeAuditMessage(errorMessage),
	}
}
