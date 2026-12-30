package models

type BackupKind string

const (
	BackupKindFull         BackupKind = "full"
	BackupKindConfigOnly   BackupKind = "config-only"
	BackupKindDatabaseOnly BackupKind = "database-only"
	BackupKindDNSExport    BackupKind = "dns-export"
	BackupKindSupport      BackupKind = "support"
)

type BackupStatus string

const (
	BackupStatusPending   BackupStatus = "pending"
	BackupStatusRunning   BackupStatus = "running"
	BackupStatusSucceeded BackupStatus = "succeeded"
	BackupStatusFailed    BackupStatus = "failed"
	BackupStatusVerified  BackupStatus = "verified"
	BackupStatusExpired   BackupStatus = "expired"
)

type RestoreStatus string

const (
	RestoreStatusPlanned   RestoreStatus = "planned"
	RestoreStatusRunning   RestoreStatus = "running"
	RestoreStatusSucceeded RestoreStatus = "succeeded"
	RestoreStatusFailed    RestoreStatus = "failed"
	RestoreStatusCancelled RestoreStatus = "cancelled"
)

type SupportBundleStatus string

const (
	SupportBundleStatusRunning   SupportBundleStatus = "running"
	SupportBundleStatusSucceeded SupportBundleStatus = "succeeded"
	SupportBundleStatusFailed    SupportBundleStatus = "failed"
	SupportBundleStatusExpired   SupportBundleStatus = "expired"
)

type BackupJob struct {
	ID               string                    `json:"id"`
	BackupNumber     string                    `json:"backupNumber"`
	Kind             BackupKind                `json:"kind"`
	Status           BackupStatus              `json:"status"`
	RequestedBy      string                    `json:"requestedBy"`
	StoragePath      string                    `json:"storagePath,omitempty"`
	ManifestPath     string                    `json:"manifestPath,omitempty"`
	SizeBytes        int64                     `json:"sizeBytes,omitempty"`
	ChecksumSHA256   string                    `json:"checksumSha256,omitempty"`
	Signature        string                    `json:"signature,omitempty"`
	EncryptionStatus string                    `json:"encryptionStatus"`
	Manifest         *BackupManifest           `json:"manifest,omitempty"`
	Verification     *BackupVerificationResult `json:"verification,omitempty"`
	StartedAt        string                    `json:"startedAt,omitempty"`
	CompletedAt      string                    `json:"completedAt,omitempty"`
	ExpiresAt        string                    `json:"expiresAt,omitempty"`
	CreatedAt        string                    `json:"createdAt"`
	UpdatedAt        string                    `json:"updatedAt"`
}

type BackupArtifact struct {
	ID             string `json:"id,omitempty"`
	BackupID       string `json:"backupId,omitempty"`
	Name           string `json:"name"`
	Path           string `json:"path"`
	Kind           string `json:"kind"`
	SizeBytes      int64  `json:"sizeBytes"`
	ChecksumSHA256 string `json:"checksumSha256"`
	CreatedAt      string `json:"createdAt,omitempty"`
}

type BackupManifest struct {
	ManifestVersion       string           `json:"manifestVersion"`
	Product               string           `json:"product"`
	ProductVersion        string           `json:"productVersion"`
	BackupNumber          string           `json:"backupNumber"`
	Kind                  BackupKind       `json:"kind"`
	CreatedAt             string           `json:"createdAt"`
	EncryptionStatus      string           `json:"encryptionStatus"`
	ArchiveChecksumSHA256 string           `json:"archiveChecksumSha256,omitempty"`
	Artifacts             []BackupArtifact `json:"artifacts"`
	Sections              []string         `json:"sections"`
	Warnings              []string         `json:"warnings,omitempty"`
	Metadata              map[string]any   `json:"metadata,omitempty"`
}

type BackupVerificationResult struct {
	Status        string   `json:"status"`
	ChecksumValid bool     `json:"checksumValid"`
	ManifestValid bool     `json:"manifestValid"`
	Warnings      []string `json:"warnings,omitempty"`
	VerifiedAt    string   `json:"verifiedAt"`
}

type RestorePlan struct {
	BackupNumber                      string        `json:"backupNumber"`
	DryRun                            bool          `json:"dryRun"`
	CanExecute                        bool          `json:"canExecute"`
	ExecutionEnabled                  bool          `json:"executionEnabled"`
	DatabaseRestoreMode               string        `json:"databaseRestoreMode"`
	DestructiveExecutionAvailable     bool          `json:"destructiveExecutionAvailable"`
	DestructiveRestoreBlockers        []string      `json:"destructiveRestoreBlockers"`
	RequiredDestructiveRestoreProofs  []string      `json:"requiredDestructiveRestoreProofs"`
	SatisfiedDestructiveRestoreProofs []string      `json:"satisfiedDestructiveRestoreProofs"`
	MissingDestructiveRestoreProofs   []string      `json:"missingDestructiveRestoreProofs"`
	RequiredPostRestoreControls       []string      `json:"requiredPostRestoreControls"`
	PhysicalRestoreRequired           bool          `json:"physicalRestoreRequired"`
	PostgreSQLPITRRequired            bool          `json:"postgresqlPitrRequired"`
	IsolatedRestoreTargetRequired     bool          `json:"isolatedRestoreTargetRequired"`
	PreRestoreBackupRequired          bool          `json:"preRestoreBackupRequired"`
	RecoveryEpochAssignmentRequired   bool          `json:"recoveryEpochAssignmentRequired"`
	PostRestoreReconciliationRequired bool          `json:"postRestoreReconciliationRequired"`
	StaleWriterRejectionRequired      bool          `json:"staleWriterRejectionRequired"`
	ForwardRecoveryGenerationRequired bool          `json:"forwardRecoveryGenerationRequired"`
	RestoreRehearsalRequired          bool          `json:"restoreRehearsalRequired"`
	LatestRehearsalStatus             string        `json:"latestRehearsalStatus"`
	LatestRehearsalJobID              string        `json:"latestRehearsalJobId,omitempty"`
	LatestRehearsalCompletedAt        string        `json:"latestRehearsalCompletedAt,omitempty"`
	Compatibility                     string        `json:"compatibility"`
	Warnings                          []string      `json:"warnings,omitempty"`
	Steps                             []RestoreStep `json:"steps"`
}

type RestoreJob struct {
	ID            string        `json:"id"`
	RestoreNumber string        `json:"restoreNumber"`
	BackupID      string        `json:"backupId,omitempty"`
	Status        RestoreStatus `json:"status"`
	DryRun        bool          `json:"dryRun"`
	RequestedBy   string        `json:"requestedBy"`
	Plan          RestorePlan   `json:"plan"`
	Result        RestoreResult `json:"result,omitempty"`
	StartedAt     string        `json:"startedAt,omitempty"`
	CompletedAt   string        `json:"completedAt,omitempty"`
	CreatedAt     string        `json:"createdAt"`
	UpdatedAt     string        `json:"updatedAt"`
}

type RestoreStep struct {
	Name        string `json:"name"`
	Status      string `json:"status"`
	Description string `json:"description,omitempty"`
	Destructive bool   `json:"destructive,omitempty"`
}

type RestoreResult struct {
	Status                    string                            `json:"status,omitempty"`
	Message                   string                            `json:"message,omitempty"`
	Warnings                  []string                          `json:"warnings,omitempty"`
	Rehearsal                 bool                              `json:"rehearsal,omitempty"`
	ArchiveChecksumValid      bool                              `json:"archiveChecksumValid,omitempty"`
	DecryptedArchiveValid     bool                              `json:"decryptedArchiveValid,omitempty"`
	ReplaySafetyPreflight     *RestoreReplaySafetyPreflight     `json:"replaySafetyPreflight,omitempty"`
	RecoveryMetadataPreflight *RestoreRecoveryMetadataPreflight `json:"recoveryMetadataPreflight,omitempty"`
	ArtifactCount             int                               `json:"artifactCount,omitempty"`
	VerifiedArtifacts         int                               `json:"verifiedArtifacts,omitempty"`
	CompletedAt               string                            `json:"completedAt,omitempty"`
}

type RestoreReplaySafetyPreflight struct {
	Status                                 string   `json:"status"`
	RequiredMetadataPresent                bool     `json:"requiredMetadataPresent"`
	ZoneDesiredStateArtifactPresent        bool     `json:"zoneDesiredStateArtifactPresent"`
	NodeDesiredStateArtifactPresent        bool     `json:"nodeDesiredStateArtifactPresent"`
	CurrentStateChecked                    bool     `json:"currentStateChecked,omitempty"`
	StaleRestoreBlocked                    bool     `json:"staleRestoreBlocked,omitempty"`
	ZoneDesiredStateCount                  int      `json:"zoneDesiredStateCount"`
	ZoneDesiredStateGenerationCount        int      `json:"zoneDesiredStateGenerationCount"`
	NodeDesiredStateCount                  int      `json:"nodeDesiredStateCount"`
	NodeDesiredStateGenerationCount        int      `json:"nodeDesiredStateGenerationCount"`
	ZoneDeliveryFenceCount                 int      `json:"zoneDeliveryFenceCount"`
	MaxZoneGeneration                      int64    `json:"maxZoneGeneration,omitempty"`
	MaxNodeDesiredGeneration               int64    `json:"maxNodeDesiredGeneration,omitempty"`
	MaxZoneEpoch                           int64    `json:"maxZoneEpoch,omitempty"`
	MaxRecoveryEpoch                       int64    `json:"maxRecoveryEpoch,omitempty"`
	MaxFencingToken                        int64    `json:"maxFencingToken,omitempty"`
	CurrentZoneDesiredStateCount           int      `json:"currentZoneDesiredStateCount,omitempty"`
	CurrentZoneDesiredStateGenerationCount int      `json:"currentZoneDesiredStateGenerationCount,omitempty"`
	CurrentNodeDesiredStateCount           int      `json:"currentNodeDesiredStateCount,omitempty"`
	CurrentNodeDesiredStateGenerationCount int      `json:"currentNodeDesiredStateGenerationCount,omitempty"`
	CurrentZoneDeliveryFenceCount          int      `json:"currentZoneDeliveryFenceCount,omitempty"`
	CurrentMaxZoneGeneration               int64    `json:"currentMaxZoneGeneration,omitempty"`
	CurrentMaxNodeDesiredGeneration        int64    `json:"currentMaxNodeDesiredGeneration,omitempty"`
	CurrentMaxZoneEpoch                    int64    `json:"currentMaxZoneEpoch,omitempty"`
	CurrentMaxRecoveryEpoch                int64    `json:"currentMaxRecoveryEpoch,omitempty"`
	CurrentMaxFencingToken                 int64    `json:"currentMaxFencingToken,omitempty"`
	Warnings                               []string `json:"warnings,omitempty"`
}

type RestoreRecoveryMetadataPreflight struct {
	Status                                   string   `json:"status"`
	RequiredMetadataPresent                  bool     `json:"requiredMetadataPresent"`
	AuditArtifactPresent                     bool     `json:"auditArtifactPresent"`
	TSIGKeysArtifactPresent                  bool     `json:"tsigKeysArtifactPresent"`
	DNSSECStatusArtifactPresent              bool     `json:"dnssecStatusArtifactPresent"`
	DNSSECKeysArtifactPresent                bool     `json:"dnssecKeysArtifactPresent"`
	DNSSECTrustAnchorsArtifactPresent        bool     `json:"dnssecTrustAnchorsArtifactPresent"`
	SigningKeyMetadataArtifactPresent        bool     `json:"signingKeyMetadataArtifactPresent"`
	AgentJournalPolicyArtifactPresent        bool     `json:"agentJournalPolicyArtifactPresent"`
	PostRestoreReconciliationPolicyPresent   bool     `json:"postRestoreReconciliationPolicyPresent"`
	RequiredPostRestoreControlsVerified      bool     `json:"requiredPostRestoreControlsVerified"`
	DestructiveRestoreBlockersVerified       bool     `json:"destructiveRestoreBlockersVerified"`
	RequiredDestructiveRestoreProofsVerified bool     `json:"requiredDestructiveRestoreProofsVerified"`
	VerifiedRecoveryMetadataArtifactCount    int      `json:"verifiedRecoveryMetadataArtifactCount"`
	RequiredRecoveryMetadataArtifactCount    int      `json:"requiredRecoveryMetadataArtifactCount"`
	Warnings                                 []string `json:"warnings,omitempty"`
}

type SupportBundle struct {
	ID             string                 `json:"id"`
	BundleNumber   string                 `json:"bundleNumber"`
	Status         SupportBundleStatus    `json:"status"`
	RequestedBy    string                 `json:"requestedBy"`
	StoragePath    string                 `json:"storagePath,omitempty"`
	ManifestPath   string                 `json:"manifestPath,omitempty"`
	Sanitized      bool                   `json:"sanitized"`
	SizeBytes      int64                  `json:"sizeBytes,omitempty"`
	ChecksumSHA256 string                 `json:"checksumSha256,omitempty"`
	Manifest       *SupportBundleManifest `json:"manifest,omitempty"`
	CreatedAt      string                 `json:"createdAt"`
	ExpiresAt      string                 `json:"expiresAt,omitempty"`
}

type SupportBundleManifest struct {
	ManifestVersion       string           `json:"manifestVersion"`
	BundleNumber          string           `json:"bundleNumber"`
	CreatedAt             string           `json:"createdAt"`
	Sanitized             bool             `json:"sanitized"`
	ArchiveChecksumSHA256 string           `json:"archiveChecksumSha256,omitempty"`
	Artifacts             []BackupArtifact `json:"artifacts"`
	RedactionPolicy       string           `json:"redactionPolicy"`
	Warnings              []string         `json:"warnings,omitempty"`
}

type OfflineArtifactManifest struct {
	ManifestVersion string           `json:"manifestVersion"`
	BundleName      string           `json:"bundleName"`
	CreatedAt       string           `json:"createdAt"`
	Artifacts       []BackupArtifact `json:"artifacts"`
	Signature       string           `json:"signature,omitempty"`
}
