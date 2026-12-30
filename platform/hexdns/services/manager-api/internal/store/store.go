package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/dns"
	"hexdns.local/manager-api/internal/models"
	"hexdns.local/manager-api/internal/security"
)

var (
	ErrNotFound                        = errors.New("not found")
	ErrConflict                        = errors.New("conflict")
	ErrDuplicate                       = errors.New("duplicate")
	ErrUnknownDelivery                 = errors.New("unknown delivery")
	ErrDeliveryMismatch                = errors.New("delivery mismatch")
	ErrDeliveryClaim                   = errors.New("delivery claim is invalid")
	ErrDeliveryResultInvalid           = errors.New("delivery result is invalid")
	ErrZoneChangeSetManaged            = errors.New("zone is managed by zone change sets")
	ErrZoneChangeSetIdempotency        = errors.New("zone change-set idempotency conflict")
	ErrZoneDesiredStateDrift           = errors.New("zone desired-state projection drift")
	ErrZoneProviderMutationUnresolved  = errors.New("zone has an unresolved provider mutation")
	ErrAgentZoneDeliveryRequired       = errors.New("direct DNS apply is unavailable while Agent zone delivery fences are required")
	ErrZoneDeliveryFenceNodeRole       = errors.New("zone delivery fence requires an auth-primary node")
	ErrZoneDeliveryFenceStale          = errors.New("zone delivery fence request is stale or unmanaged")
	ErrZoneDeliveryFenceOwnership      = errors.New("zone delivery fence is assigned to another node")
	ErrACMEDNS01IntentReplayNotPending = errors.New("ACME DNS-01 intent replay is no longer pending")
)

const (
	acmeDNS01RecordOwner = "securecomm_acme_dns01_writer"
	acmeDNS01MinTTL      = 30
	acmeDNS01MaxTTL      = 300
	acmeDNS01ValueLength = 43
)

type ZoneDesiredStateConflictError struct {
	Current models.ZoneDesiredState
}

func (e *ZoneDesiredStateConflictError) Error() string {
	return "zone desired-state concurrency pair is stale"
}

func (e *ZoneDesiredStateConflictError) Unwrap() error {
	return ErrConflict
}

type ZoneChangeSetValidationError struct {
	Cause error
}

func (e *ZoneChangeSetValidationError) Error() string {
	if e.Cause == nil {
		return "zone change set is invalid"
	}
	return e.Cause.Error()
}

func (e *ZoneChangeSetValidationError) Unwrap() error {
	return e.Cause
}

type Store interface {
	Ready(ctx context.Context) error
	GetIdempotencyReplay(ctx context.Context, scope string, idempotencyKey string) (IdempotencyReplay, error)
	RetainIdempotencyReplay(ctx context.Context, input IdempotencyReplayRetain) (IdempotencyReplay, error)
	PurgeExpiredIdempotencyReplays(ctx context.Context, cutoff time.Time) (int64, error)

	CountUsers(ctx context.Context) (int, error)
	CreateUser(ctx context.Context, input UserCreate, event audit.Event) (AuthUser, error)
	ListUsers(ctx context.Context, filter UserListFilter) ([]AuthUser, error)
	GetUserByUsername(ctx context.Context, username string) (AuthUser, error)
	GetUserByID(ctx context.Context, id string) (AuthUser, error)
	UpdateUserProfile(ctx context.Context, id string, input UserProfileUpdate, event audit.Event) (AuthUser, error)
	ReplaceUserRoles(ctx context.Context, id string, roles []string, event audit.Event) (AuthUser, error)
	SetUserStatus(ctx context.Context, id string, status string, event audit.Event) (AuthUser, error)
	GetUserByOIDCIdentity(ctx context.Context, issuer string, subject string) (AuthUser, error)
	CreateOIDCIdentityBinding(ctx context.Context, input OIDCIdentityBindingCreate, event audit.Event) (OIDCIdentityBinding, error)
	ListOIDCIdentityBindings(ctx context.Context) ([]OIDCIdentityBinding, error)
	RevokeOIDCIdentityBinding(ctx context.Context, id string, event audit.Event) (OIDCIdentityBinding, error)
	UpdateUserLogin(ctx context.Context, id string, success bool) error
	ChangeUserPassword(ctx context.Context, id string, passwordHash string, passwordAlgorithm string, event audit.Event) (AuthUser, error)
	UnlockUser(ctx context.Context, id string, event audit.Event) (AuthUser, error)
	CreateSession(ctx context.Context, input SessionCreate) (AuthSession, error)
	GetSessionByTokenHash(ctx context.Context, tokenHash string) (AuthSession, error)
	RecordSessionMFAVerification(ctx context.Context, tokenHash string, verifiedAt time.Time) (AuthSession, error)
	RevokeSessionByTokenHash(ctx context.Context, tokenHash string) error
	ListSessions(ctx context.Context) ([]AuthSession, error)
	RevokeSession(ctx context.Context, id string, reason string, event audit.Event) (AuthSession, error)
	CreateTOTPEnrollment(ctx context.Context, input TOTPEnrollmentCreate, event audit.Event) (MFACredential, error)
	GetTOTPEnrollment(ctx context.Context, id string) (MFACredential, error)
	ListUserMFACredentials(ctx context.Context, userID string) ([]MFACredential, error)
	ActivateTOTPEnrollment(ctx context.Context, id string, event audit.Event) (MFACredential, error)
	CountActiveTOTPUsers(ctx context.Context) (int, error)
	CreateAPIToken(ctx context.Context, input APITokenCreate, event audit.Event) (APIToken, error)
	GetAPITokenByHash(ctx context.Context, tokenHash string) (APIToken, error)
	ListAPITokens(ctx context.Context) ([]APIToken, error)
	RevokeAPIToken(ctx context.Context, id string, event audit.Event) (APIToken, error)
	RotateAPIToken(ctx context.Context, id string, input APITokenRotate, event audit.Event) (APIToken, error)

	CreateNodeEnrollmentToken(ctx context.Context, input NodeEnrollmentTokenCreate, event audit.Event) (models.NodeEnrollmentToken, error)
	ListNodeEnrollmentTokens(ctx context.Context) ([]models.NodeEnrollmentToken, error)
	RevokeNodeEnrollmentToken(ctx context.Context, id string, event audit.Event) (models.NodeEnrollmentToken, error)
	EnrollNode(ctx context.Context, input NodeEnroll, event audit.Event) (models.Node, NodeCredential, error)
	GetNodeCredentialByHash(ctx context.Context, tokenHash string) (NodeCredential, error)
	RotateNodeCredential(ctx context.Context, input NodeCredentialRotate, event audit.Event) (NodeCredential, error)
	GetNodeByCertificateFingerprint(ctx context.Context, fingerprint string) (models.Node, error)
	UpdateNodeCertificate(ctx context.Context, nodeID string, input NodeCertificateUpdate, event audit.Event) (models.Node, error)
	ListNodeCertificateOverlaps(ctx context.Context, nodeID string) ([]models.NodeCertificateOverlap, error)
	RevokeNodeCertificateOverlap(ctx context.Context, nodeID string, fingerprint string, event audit.Event) (models.Node, error)
	PurgeExpiredNodeCertificateOverlaps(ctx context.Context) (int64, error)
	ListNodes(ctx context.Context) ([]models.Node, error)
	GetNode(ctx context.Context, id string) (models.Node, error)
	UpdateNode(ctx context.Context, id string, input NodeUpdate, event audit.Event) (models.Node, error)
	DisableNode(ctx context.Context, id string, event audit.Event) (models.Node, error)
	AllocateNodeDesiredStateGeneration(ctx context.Context, nodeID string) (int64, error)
	AllocateNodeDesiredStateZoneDeliveryFences(ctx context.Context, nodeID string, requests []NodeDesiredStateZoneDeliveryFenceRequest, notBefore time.Time, expiresAt time.Time) ([]models.DesiredStateZoneDeliveryFence, error)
	SetNodeDesiredState(ctx context.Context, nodeID string, input NodeDesiredStateSet, event audit.Event) (models.NodeDesiredState, error)
	GetNodeDesiredState(ctx context.Context, nodeID string) (models.NodeDesiredState, error)
	ClaimNodeDesiredStateDelivery(ctx context.Context, nodeID string, now time.Time, leaseDuration time.Duration, event audit.Event) (NodeDesiredStateClaim, error)
	RenewNodeDesiredStateDeliveryClaim(ctx context.Context, nodeID string, taskID string, claimToken string, now time.Time, leaseDuration time.Duration, event audit.Event) (NodeDesiredStateClaimRenewal, error)
	ListNodeDesiredStateDeliveryTasks(ctx context.Context, nodeID string, filter NodeDesiredStateDeliveryTaskFilter) ([]NodeDesiredStateDeliveryTask, error)
	DispositionNodeDesiredStateDelivery(ctx context.Context, nodeID string, taskID string, input NodeDesiredStateDeliveryDisposition, event audit.Event) (NodeDesiredStateDeliveryTask, error)
	CreateResolverCacheInvalidation(ctx context.Context, input ResolverCacheInvalidationCreate, event audit.Event) (ResolverCacheInvalidationEvent, error)
	ListZoneResolverCacheInvalidations(ctx context.Context, zoneID string, limit int) ([]ResolverCacheInvalidationEvent, error)
	ClaimResolverCacheInvalidation(ctx context.Context, nodeID string, now time.Time, leaseDuration time.Duration, event audit.Event) (ResolverCacheInvalidationClaim, error)
	RenewResolverCacheInvalidationClaim(ctx context.Context, nodeID string, taskID string, claimToken string, now time.Time, leaseDuration time.Duration, event audit.Event) (ResolverCacheInvalidationClaimRenewal, error)
	RecordResolverCacheInvalidationResult(ctx context.Context, nodeID string, taskID string, input ResolverCacheInvalidationResult, now time.Time, event audit.Event) (ResolverCacheInvalidationTask, error)
	RecordNodeHeartbeat(ctx context.Context, nodeID string, input models.NodeHeartbeat, event audit.Event) (models.NodeHeartbeat, error)
	RecordNodePreflight(ctx context.Context, nodeID string, input models.NodePreflightResult, event audit.Event) (models.NodePreflightResult, error)
	RecordNodeConfigApply(ctx context.Context, nodeID string, input NodeConfigApplyResult, event audit.Event) (models.NodeConfigApply, error)
	RecordNodeServiceHealth(ctx context.Context, nodeID string, input []models.NodeServiceHealth, event audit.Event) ([]models.NodeServiceHealth, error)
	GetNodeHealth(ctx context.Context, nodeID string) (NodeHealth, error)
	ListNodeConfigApplies(ctx context.Context, nodeID string) ([]models.NodeConfigApply, error)

	ListZones(ctx context.Context) ([]models.Zone, error)
	CreateZone(ctx context.Context, input ZoneCreate, event audit.Event) (models.Zone, error)
	GetZone(ctx context.Context, id string) (models.Zone, error)
	UpdateZone(ctx context.Context, id string, input ZoneUpdate, event audit.Event) (models.Zone, error)
	SoftDeleteZone(ctx context.Context, id string, event audit.Event) (models.Zone, error)
	GetZoneDesiredState(ctx context.Context, zoneID string) (models.ZoneDesiredState, error)
	ApplyZoneChangeSet(ctx context.Context, zoneID string, input ZoneChangeSetApply, event audit.Event) (models.ZoneChangeSetResult, error)
	GetZoneChangeSet(ctx context.Context, changeSetID string) (models.ZoneChangeSetResult, error)
	GetZoneChangeSetReplay(ctx context.Context, zoneID string, idempotencyKey string, requestHash string) (models.ZoneChangeSetResult, bool, error)
	GetIntegrationSourceGeneration(ctx context.Context, source string) (int64, error)
	ListIntegrationApplicationRecordChangeSets(ctx context.Context, source string) ([]models.ZoneChangeSetResult, error)
	GetSecureTransmissionProjection(ctx context.Context, source string) (models.SecureTransmissionProjection, error)
	IsZoneChangeSetManaged(ctx context.Context, zoneID string) (bool, error)
	BeginZoneProviderMutation(ctx context.Context, input ZoneProviderMutationStart, event audit.Event) (ZoneProviderMutationAttempt, error)
	FinishZoneProviderMutation(ctx context.Context, id string, input ZoneProviderMutationFinish, event audit.Event) (ZoneProviderMutationAttempt, error)
	GetZoneProviderMutation(ctx context.Context, id string) (ZoneProviderMutationAttempt, error)
	ListUnresolvedZoneProviderMutations(ctx context.Context, zoneID string) ([]ZoneProviderMutationAttempt, error)
	ReconcileZoneProviderMutation(ctx context.Context, zoneID string, attemptID string, input ZoneProviderMutationReconciliation, event audit.Event) (ZoneProviderMutationAttempt, error)
	ClearZoneProviderMutation(ctx context.Context, zoneID string, attemptID string, input ZoneProviderMutationClear, event audit.Event) (ZoneProviderMutationAttempt, error)
	RecoverZoneProviderMutations(ctx context.Context, staleBefore time.Time, event audit.Event) (int, error)

	ListRecords(ctx context.Context, zoneID string) ([]models.DNSRecord, error)
	GetRecord(ctx context.Context, id string) (models.DNSRecord, error)
	CreateRecord(ctx context.Context, zoneID string, input RecordCreate, event audit.Event) (models.DNSRecord, error)
	UpdateRecord(ctx context.Context, id string, input RecordUpdate, event audit.Event) (models.DNSRecord, error)
	SoftDeleteRecord(ctx context.Context, id string, event audit.Event) (models.DNSRecord, error)
	CreateACMEDNS01ChallengeIntent(ctx context.Context, input ACMEDNS01ChallengeIntentCreate, event audit.Event) (ACMEDNS01ChallengeIntent, error)
	GetACMEDNS01ChallengeIntent(ctx context.Context, id string) (ACMEDNS01ChallengeIntent, error)
	ListRequestedACMEDNS01ChallengeIntentProtectedValues(ctx context.Context, zoneID string, now time.Time) ([]ACMEDNS01ChallengeIntentProtectedValue, error)
	ListCleanupRequestedACMEDNS01ChallengeIntentProtectedValues(ctx context.Context, zoneID string, now time.Time) ([]ACMEDNS01ChallengeIntentProtectedValue, error)
	CompileACMEDNS01ChallengeIntentDesiredState(ctx context.Context, zoneID string, input ACMEDNS01ChallengeIntentDesiredStateCompile, event audit.Event) (models.ZoneDesiredState, []ACMEDNS01ChallengeIntent, error)
	CompileACMEDNS01ChallengeIntentCleanupDesiredState(ctx context.Context, zoneID string, input ACMEDNS01ChallengeIntentDesiredStateCompile, event audit.Event) (models.ZoneDesiredState, []ACMEDNS01ChallengeIntent, error)
	MarkACMEDNS01ChallengeIntentDesired(ctx context.Context, id string, input ACMEDNS01ChallengeIntentDesiredInput, event audit.Event) (ACMEDNS01ChallengeIntent, error)
	MarkACMEDNS01ChallengeIntentQueued(ctx context.Context, id string, event audit.Event) (ACMEDNS01ChallengeIntent, error)
	MarkACMEDNS01ChallengeIntentsObserved(ctx context.Context, zoneID string, challengeFQDN string, valueFingerprint string, event audit.Event) ([]ACMEDNS01ChallengeIntent, error)
	MarkACMEDNS01ChallengeIntentsExpired(ctx context.Context, zoneID string, challengeFQDN string, valueFingerprint string, event audit.Event) ([]ACMEDNS01ChallengeIntent, error)
	MarkACMEDNS01ChallengeIntentsCleanupRequested(ctx context.Context, zoneID string, challengeFQDN string, valueFingerprint string, event audit.Event) ([]ACMEDNS01ChallengeIntent, error)
	MarkStaleACMEDNS01ChallengeIntentsCleanupRequested(ctx context.Context, zoneID string, staleBefore time.Time, event audit.Event) ([]ACMEDNS01ChallengeIntent, error)
	MarkACMEDNS01ChallengeIntentsCleaned(ctx context.Context, zoneID string, challengeFQDN string, valueFingerprint string, event audit.Event) ([]ACMEDNS01ChallengeIntent, error)
	CreateACMEDNS01Record(ctx context.Context, zoneID string, input RecordCreate, event audit.Event) (models.DNSRecord, error)
	ActivateACMEDNS01Record(ctx context.Context, id string, event audit.Event) (models.DNSRecord, error)
	UpdateACMEDNS01PendingRecordTTL(ctx context.Context, id string, ttl int, event audit.Event) (models.DNSRecord, error)
	SoftDeleteACMEDNS01Record(ctx context.Context, id string, event audit.Event) (models.DNSRecord, error)
	SearchRecords(ctx context.Context, filter RecordSearchFilter) ([]models.DNSRecord, error)
	GetDNSSECPolicy(ctx context.Context, zoneID string) (models.DNSSECPolicy, error)
	SaveDNSSECPolicy(ctx context.Context, input DNSSECPolicySet, event audit.Event) (models.DNSSECPolicy, error)
	GetDNSSECZoneStatus(ctx context.Context, zoneID string) (models.DNSSECZoneStatus, error)
	ListDNSSECZoneStatus(ctx context.Context) ([]models.DNSSECZoneStatus, error)
	SaveDNSSECZoneStatus(ctx context.Context, input models.DNSSECZoneStatus, event audit.Event) (models.DNSSECZoneStatus, error)
	ListDNSSECKeys(ctx context.Context, zoneID string) ([]models.DNSSECKey, error)
	ReplaceDNSSECKeys(ctx context.Context, zoneID string, keys []models.DNSSECKey, event audit.Event) ([]models.DNSSECKey, error)
	GetTrustAnchor(ctx context.Context, zoneID string) (models.TrustAnchor, error)
	SaveTrustAnchor(ctx context.Context, input models.TrustAnchor, event audit.Event) (models.TrustAnchor, error)
	ListSecureDNSPolicies(ctx context.Context) ([]models.SecureDNSPolicy, error)
	SaveSecureDNSPolicy(ctx context.Context, input SecureDNSPolicySet, event audit.Event) (models.SecureDNSPolicy, error)
	ListSecureDNSListeners(ctx context.Context) ([]models.SecureDNSListener, error)
	GetSecureDNSListener(ctx context.Context, id string) (models.SecureDNSListener, error)
	SaveSecureDNSListener(ctx context.Context, input SecureDNSListenerSet, event audit.Event) (models.SecureDNSListener, error)
	ListSecureDNSCertificates(ctx context.Context) ([]models.SecureDNSCertificate, error)
	SaveSecureDNSCertificate(ctx context.Context, input SecureDNSCertificateSet, event audit.Event) (models.SecureDNSCertificate, error)
	RecordSecureDNSProbeResult(ctx context.Context, input SecureDNSProbeResultSet, event audit.Event) (models.SecureDNSProbeResult, error)
	ListSecureDNSProbeResults(ctx context.Context, listenerID string, limit int) ([]models.SecureDNSProbeResult, error)

	CreateChangeRequest(ctx context.Context, input ChangeRequestCreate, event audit.Event) (models.ChangeRequest, error)
	ListChangeRequests(ctx context.Context, filter ChangeRequestFilter) ([]models.ChangeRequest, error)
	GetChangeRequest(ctx context.Context, id string) (models.ChangeRequest, error)
	UpdateChangeRequest(ctx context.Context, id string, input ChangeRequestUpdate, event audit.Event) (models.ChangeRequest, error)
	SubmitChangeRequest(ctx context.Context, id string, input ChangeRequestSubmit, event audit.Event) (models.ChangeRequest, error)
	AddApproval(ctx context.Context, id string, input ApprovalCreate, event audit.Event) (models.ChangeRequest, error)
	RejectChangeRequest(ctx context.Context, id string, input ApprovalCreate, event audit.Event) (models.ChangeRequest, error)
	CancelChangeRequest(ctx context.Context, id string, event audit.Event) (models.ChangeRequest, error)
	ScheduleChangeRequest(ctx context.Context, id string, scheduledFor time.Time, event audit.Event) (models.ChangeRequest, error)
	UnscheduleChangeRequest(ctx context.Context, id string, event audit.Event) (models.ChangeRequest, error)
	ListScheduledChangeRequests(ctx context.Context, dueOnly bool) ([]models.ChangeRequest, error)
	ClaimDueWorkflowScheduleJobs(ctx context.Context, owner string, now time.Time, leaseDuration time.Duration, limit int, event audit.Event) ([]WorkflowScheduleClaim, error)
	FinishWorkflowScheduleJob(ctx context.Context, claim WorkflowScheduleClaim, finish WorkflowScheduleFinish, event audit.Event) error
	RecoverWorkflowScheduleJobs(ctx context.Context, now time.Time, event audit.Event) (int, error)
	MarkChangeRequestStale(ctx context.Context, id string, event audit.Event) (models.ChangeRequest, error)
	RecordExecutionStart(ctx context.Context, id string, condition ExecutionStartCondition, result models.ExecutionResult, desiredState []DesiredStateMutation, event audit.Event) (models.ChangeRequest, error)
	GetWorkflowExecutionByIdempotencyKey(ctx context.Context, idempotencyKey string) (WorkflowExecutionIdempotency, error)
	MarkWorkflowExecutionDispatching(ctx context.Context, id string) error
	GetWorkflowExecutionOutbox(ctx context.Context, id string) (WorkflowExecutionOutbox, error)
	ListWorkflowExecutionAttempts(ctx context.Context, id string) ([]WorkflowExecutionAttempt, error)
	RecordExecutionSuccess(ctx context.Context, id string, result models.ExecutionResult, event audit.Event) (models.ChangeRequest, error)
	RecordExecutionFailure(ctx context.Context, id string, result models.ExecutionResult, event audit.Event) (models.ChangeRequest, error)
	RecordExecutionAmbiguous(ctx context.Context, id string, result models.ExecutionResult, event audit.Event) (models.ChangeRequest, error)
	RecoverWorkflowExecutionOutbox(ctx context.Context, staleBefore time.Time, event audit.Event) (WorkflowExecutionRecovery, error)
	RecordRollbackStart(ctx context.Context, id string, result models.ExecutionResult, event audit.Event) (models.ChangeRequest, error)
	RecordRollbackSuccess(ctx context.Context, id string, result models.ExecutionResult, desiredState []DesiredStateMutation, event audit.Event) (models.ChangeRequest, error)
	RecordRollbackFailure(ctx context.Context, id string, result models.ExecutionResult, desiredState []DesiredStateMutation, event audit.Event) (models.ChangeRequest, error)
	GetRollbackPlan(ctx context.Context, id string) (models.RollbackPlan, error)

	CreateBackupJob(ctx context.Context, input BackupJobCreate, event audit.Event) (models.BackupJob, error)
	ListBackupJobs(ctx context.Context) ([]models.BackupJob, error)
	GetBackupJob(ctx context.Context, id string) (models.BackupJob, error)
	ExpireBackupJobs(ctx context.Context, cutoff time.Time, event audit.Event) ([]models.BackupJob, error)
	UpdateBackupVerification(ctx context.Context, id string, verification models.BackupVerificationResult, event audit.Event) (models.BackupJob, error)
	CreateRestoreJob(ctx context.Context, input RestoreJobCreate, event audit.Event) (models.RestoreJob, error)
	ListRestoreJobs(ctx context.Context) ([]models.RestoreJob, error)
	GetRestoreJob(ctx context.Context, id string) (models.RestoreJob, error)
	UpdateRestoreJob(ctx context.Context, id string, status models.RestoreStatus, result models.RestoreResult, event audit.Event) (models.RestoreJob, error)
	CreateSupportBundle(ctx context.Context, input SupportBundleCreate, event audit.Event) (models.SupportBundle, error)
	ListSupportBundles(ctx context.Context) ([]models.SupportBundle, error)
	GetSupportBundle(ctx context.Context, id string) (models.SupportBundle, error)
	PurgeExpiredSupportBundles(ctx context.Context, cutoff time.Time) (int64, error)
	CreateAcceptanceRun(ctx context.Context, input AcceptanceRunCreate, event audit.Event) (models.OpsAcceptanceRun, error)
	ListAcceptanceRuns(ctx context.Context) ([]models.OpsAcceptanceRun, error)
	GetAcceptanceRun(ctx context.Context, id string) (models.OpsAcceptanceRun, error)
	CreateDeploymentProfile(ctx context.Context, input DeploymentProfileCreate, event audit.Event) (models.DeploymentProfile, error)
	ListDeploymentProfiles(ctx context.Context) ([]models.DeploymentProfile, error)
	GetDeploymentProfile(ctx context.Context, id string) (models.DeploymentProfile, error)
	CreateDeploymentPlan(ctx context.Context, input DeploymentPlanCreate, event audit.Event) (models.DeploymentPlan, error)
	ListDeploymentPlans(ctx context.Context) ([]models.DeploymentPlan, error)
	GetDeploymentPlan(ctx context.Context, id string) (models.DeploymentPlan, error)
	UpdateDeploymentPlan(ctx context.Context, id string, input DeploymentPlanUpdate, event audit.Event) (models.DeploymentPlan, error)

	CreateTopologySite(ctx context.Context, input TopologySiteCreate, event audit.Event) (models.Site, error)
	ListTopologySites(ctx context.Context) ([]models.Site, error)
	GetTopologySite(ctx context.Context, id string) (models.Site, error)
	UpdateTopologySite(ctx context.Context, id string, input TopologySiteUpdate, event audit.Event) (models.Site, error)
	DisableTopologySite(ctx context.Context, id string, event audit.Event) (models.Site, error)
	GetTopology(ctx context.Context) (models.TopologySnapshot, error)
	CreateAuthoritativeCluster(ctx context.Context, input AuthoritativeClusterCreate, event audit.Event) (models.AuthoritativeCluster, error)
	ListAuthoritativeClusters(ctx context.Context) ([]models.AuthoritativeCluster, error)
	GetAuthoritativeCluster(ctx context.Context, id string) (models.AuthoritativeCluster, error)
	CreateResolverPool(ctx context.Context, input ResolverPoolCreate, event audit.Event) (models.ResolverPool, error)
	ListResolverPools(ctx context.Context) ([]models.ResolverPool, error)
	CreateEdgePool(ctx context.Context, input EdgePoolCreate, event audit.Event) (models.EdgePool, error)
	ListEdgePools(ctx context.Context) ([]models.EdgePool, error)
	SetZoneReplicationPolicy(ctx context.Context, zoneID string, input ZoneReplicationPolicySet, event audit.Event) (models.ZoneReplicationPolicy, error)
	GetZoneReplicationPolicy(ctx context.Context, zoneID string) (models.ZoneReplicationPolicy, error)
	GetZoneReplicationStatus(ctx context.Context, zoneID string) ([]models.ZoneReplicationStatus, error)
	ListZoneReplicationStatus(ctx context.Context) ([]models.ZoneReplicationStatus, error)
	RecordZoneReplicationStatus(ctx context.Context, input models.ZoneReplicationStatus, event audit.Event) (models.ZoneReplicationStatus, error)
	RecordZoneObservedState(ctx context.Context, zoneID string, input models.ZoneObservedStateArtifact, event audit.Event) (models.ZoneObservedState, error)
	GetZoneObservedState(ctx context.Context, zoneID string) (models.ZoneObservedState, error)
	GetRemovalObservation(ctx context.Context, removal models.ZoneChangeSetResult) (models.ZoneObservedState, error)
	ListZoneObservedStates(ctx context.Context) ([]models.ZoneObservedState, error)
	ListZoneObservedStateHistory(ctx context.Context, zoneID string, limit int) ([]models.ZoneObservedState, error)
	CreateTSIGKey(ctx context.Context, input TSIGKeyCreate, event audit.Event) (models.TSIGKey, error)
	ListTSIGKeys(ctx context.Context) ([]models.TSIGKey, error)
	RotateTSIGKey(ctx context.Context, id string, input TSIGKeyRotate, event audit.Event) (models.TSIGKey, error)
	DeprecateTSIGKey(ctx context.Context, id string, event audit.Event) (models.TSIGKey, error)
	RevokeTSIGKey(ctx context.Context, id string, event audit.Event) (models.TSIGKey, error)
	CreateTopologyVersion(ctx context.Context, input TopologyVersionCreate, event audit.Event) (models.TopologyPlan, error)
	CreateFailoverEvent(ctx context.Context, input FailoverEventCreate, event audit.Event) (models.FailoverEvent, error)
	ListFailoverEvents(ctx context.Context) ([]models.FailoverEvent, error)

	AppendAudit(ctx context.Context, event audit.Event) (audit.Event, error)
	ListAuditEvents(ctx context.Context, limit int) ([]audit.Event, error)
}

type ZoneCreate struct {
	Name          string
	Type          models.ZoneType
	Status        models.ZoneStatus
	DefaultTTL    int
	Owner         string
	SOAMName      string
	SOARName      string
	SOASerial     int64
	SOARefresh    int
	SOARetry      int
	SOAExpire     int
	SOAMinimum    int
	DNSSECEnabled bool
	Warnings      []string
}

type IdempotencyReplay struct {
	Scope          string
	IdempotencyKey string
	RequestHash    string
	PrincipalHash  string
	Method         string
	Path           string
	StatusCode     int
	ContentType    string
	ResponseBody   []byte
	RetentionUntil time.Time
	CreatedAt      time.Time
	LastReplayedAt time.Time
	ReplayCount    int
}

type IdempotencyReplayRetain struct {
	Scope          string
	IdempotencyKey string
	RequestHash    string
	PrincipalHash  string
	Method         string
	Path           string
	StatusCode     int
	ContentType    string
	ResponseBody   []byte
	RetentionUntil time.Time
}

type ZoneUpdate struct {
	Name       *string
	Type       *models.ZoneType
	Status     *models.ZoneStatus
	DefaultTTL *int
	Owner      *string
	Warnings   []string
}

type RecordCreate struct {
	Name   string
	Type   models.RecordType
	TTL    int
	Value  string
	Status models.RecordStatus
	Owner  string
}

type RecordUpdate struct {
	Name   *string
	Type   *models.RecordType
	TTL    *int
	Value  *string
	Status *models.RecordStatus
	Owner  *string
}

type RecordSearchFilter struct {
	Query           string
	Type            models.RecordType
	ZoneID          string
	IncludeDisabled bool
}

type ZoneChangeSetApply struct {
	SchemaVersion           string
	CanonicalizerVersion    string
	ExpectedZoneGeneration  int64
	ExpectedDesiredZoneHash string
	Operations              []models.ZoneChangeSetOperation
	IdempotencyKey          string
	RequestHash             string
	IntegrationKind         string
	IntegrationMetadata     map[string]any
}

type DNSSECPolicySet struct {
	ZoneID         string
	ZoneName       string
	Enabled        bool
	Mode           string
	Algorithm      string
	KSKAlgorithm   string
	ZSKAlgorithm   string
	NSECMode       string
	Status         string
	ProviderStatus string
	Warnings       []string
}

type SecureDNSPolicySet struct {
	Name              string
	Enabled           bool
	Mode              string
	Site              string
	Protocols         []string
	CAMode            string
	MinTLSVersion     string
	RequireClientAuth bool
	Status            string
	Warnings          []string
}

type SecureDNSListenerSet struct {
	PolicyID string
	Name     string
	NodeID   string
	Site     string
	Service  string
	Protocol string
	Address  string
	Port     int
	CertID   string
	CertFile string
	KeyFile  string
	CAFile   string
	Path     string
	Enabled  bool
	Status   string
	Warnings []string
}

type SecureDNSCertificateSet struct {
	Name        string
	CommonName  string
	SANs        []string
	Issuer      string
	CAMode      string
	CertFile    string
	KeyFile     string
	CAFile      string
	Fingerprint string
	NotAfter    string
	Status      string
}

type SecureDNSProbeResultSet struct {
	ListenerID string
	Protocol   string
	Status     string
	Supported  bool
	Message    string
	LatencyMs  int
}

type ChangeRequestCreate struct {
	Title                string
	Description          string
	Reason               string
	TicketRef            string
	ZoneID               string
	ZoneName             string
	RequesterActorID     string
	RequesterPrincipalID string
	RequesterDisplayName string
	Items                []models.ChangeRequestItem
}

type ChangeRequestUpdate struct {
	Title       *string
	Description *string
	Reason      *string
	TicketRef   *string
	ZoneID      *string
	ZoneName    *string
	Items       *[]models.ChangeRequestItem
}

type ChangeRequestSubmit struct {
	Status           models.ChangeRequestStatus
	Risk             models.Risk
	Diff             models.DNSDiff
	RiskAssessment   models.RiskAssessment
	RollbackPlan     models.RollbackPlan
	ValidationResult models.ValidationResult
	Items            []models.ChangeRequestItem
	ApprovalSummary  models.ApprovalSummary
}

type ApprovalCreate struct {
	ActorID           string
	ActorType         string
	PrincipalID       string
	DisplayName       string
	Decision          string
	Note              string
	RequiredApprovals int
}

type ChangeRequestFilter struct {
	Status    models.ChangeRequestStatus
	Risk      models.Risk
	Requester string
	ZoneID    string
	From      string
	To        string
}

type ExecutionStartCondition struct {
	ExpectedStatus       models.ChangeRequestStatus
	ExpectedScheduledFor time.Time
}

const DefaultWorkflowSchedulerMaxAttempts = 5

type WorkflowScheduleJobStatus string

const (
	WorkflowScheduleJobQueued    WorkflowScheduleJobStatus = "queued"
	WorkflowScheduleJobClaimed   WorkflowScheduleJobStatus = "claimed"
	WorkflowScheduleJobRetry     WorkflowScheduleJobStatus = "retry"
	WorkflowScheduleJobCompleted WorkflowScheduleJobStatus = "completed"
	WorkflowScheduleJobDead      WorkflowScheduleJobStatus = "dead"
	WorkflowScheduleJobCancelled WorkflowScheduleJobStatus = "cancelled"
)

type WorkflowScheduleClaim struct {
	JobID           string
	ChangeRequestID string
	ZoneID          string
	ScheduledFor    time.Time
	ExecutionKey    string
	ClaimToken      string
	Attempt         int
	MaxAttempts     int
}

type WorkflowScheduleFinish struct {
	Status       WorkflowScheduleJobStatus
	AvailableAt  time.Time
	ErrorCode    string
	ErrorMessage string
}

type DesiredStateMutation struct {
	Operation   models.ChangeOperation
	ZoneID      string
	RecordID    string
	Zone        *ZoneCreate
	ZonePatch   *ZoneUpdate
	Record      *RecordCreate
	RecordPatch *RecordUpdate
}

type WorkflowExecutionOutboxStatus string

const (
	WorkflowExecutionOutboxPending     WorkflowExecutionOutboxStatus = "pending"
	WorkflowExecutionOutboxDispatching WorkflowExecutionOutboxStatus = "dispatching"
	WorkflowExecutionOutboxSucceeded   WorkflowExecutionOutboxStatus = "succeeded"
	WorkflowExecutionOutboxFailed      WorkflowExecutionOutboxStatus = "failed"
	WorkflowExecutionOutboxAmbiguous   WorkflowExecutionOutboxStatus = "ambiguous"
)

type WorkflowExecutionOutbox struct {
	ID                  string
	WorkflowExecutionID string
	ChangeRequestID     string
	Provider            string
	Status              WorkflowExecutionOutboxStatus
	IdempotencyKey      string
	DesiredState        []DesiredStateMutation
	LastErrorCode       string
	LastErrorMessage    string
	DispatchStartedAt   string
	CompletedAt         string
	CreatedAt           string
	UpdatedAt           string
}

// WorkflowExecutionIdempotency identifies the durable execution reserved by
// an Idempotency-Key. The outbox status is the source of truth for whether a
// terminal successful response is safe to replay.
type WorkflowExecutionIdempotency struct {
	ChangeRequestID string
	Status          WorkflowExecutionOutboxStatus
}

type WorkflowExecutionAttemptStatus string

const (
	WorkflowExecutionAttemptDispatching WorkflowExecutionAttemptStatus = "dispatching"
	WorkflowExecutionAttemptSucceeded   WorkflowExecutionAttemptStatus = "succeeded"
	WorkflowExecutionAttemptFailed      WorkflowExecutionAttemptStatus = "failed"
	WorkflowExecutionAttemptAmbiguous   WorkflowExecutionAttemptStatus = "ambiguous"
)

type WorkflowExecutionAttempt struct {
	ID                  string
	WorkflowOutboxID    string
	WorkflowExecutionID string
	ChangeRequestID     string
	Provider            string
	Attempt             int
	Status              WorkflowExecutionAttemptStatus
	Result              models.ExecutionResult
	ErrorCode           string
	ErrorMessage        string
	StartedAt           string
	FinishedAt          string
}

type WorkflowExecutionRecovery struct {
	PendingFailed int
	Ambiguous     int
}

func (r WorkflowExecutionRecovery) Total() int {
	return r.PendingFailed + r.Ambiguous
}

type UserCreate struct {
	Username          string
	DisplayName       string
	Email             string
	PasswordHash      string
	PasswordAlgorithm string
	Status            string
	Roles             []string
}

type UserListFilter struct {
	Search  string
	Role    string
	Status  string
	Limit   int
	Offset  int
	Enabled *bool
}

type UserProfileUpdate struct {
	DisplayName *string
	Email       *string
	Status      *string
}

type AuthUser struct {
	ID                string   `json:"id"`
	Username          string   `json:"username"`
	DisplayName       string   `json:"displayName"`
	Email             string   `json:"email,omitempty"`
	Status            string   `json:"status"`
	Version           int      `json:"version,omitempty"`
	PasswordHash      string   `json:"-"`
	PasswordAlgorithm string   `json:"-"`
	Roles             []string `json:"roles"`
	LastLoginAt       string   `json:"lastLoginAt,omitempty"`
	FailedAttempts    int      `json:"failedAttempts,omitempty"`
	LockedUntil       string   `json:"lockedUntil,omitempty"`
	PasswordChangedAt string   `json:"passwordChangedAt,omitempty"`
}

type OIDCIdentityBindingCreate struct {
	Issuer  string
	Subject string
	UserID  string
}

type OIDCIdentityBinding struct {
	ID          string `json:"id"`
	Issuer      string `json:"issuer"`
	Subject     string `json:"subject"`
	UserID      string `json:"userId"`
	Username    string `json:"username"`
	DisplayName string `json:"displayName"`
	Status      string `json:"status"`
	CreatedAt   string `json:"createdAt"`
	RevokedAt   string `json:"revokedAt,omitempty"`
}

type SessionCreate struct {
	TokenHash   string
	TokenPrefix string
	UserID      string
	ExpiresAt   time.Time
}

type AuthSession struct {
	ID            string     `json:"id"`
	TokenHash     string     `json:"-"`
	TokenPrefix   string     `json:"tokenPrefix"`
	User          AuthUser   `json:"user"`
	ExpiresAt     time.Time  `json:"expiresAt"`
	RevokedAt     *time.Time `json:"revokedAt,omitempty"`
	LastUsedAt    string     `json:"lastUsedAt,omitempty"`
	MFAVerifiedAt string     `json:"mfaVerifiedAt,omitempty"`
	CreatedAt     string     `json:"createdAt,omitempty"`
	RevokeReason  string     `json:"revokeReason,omitempty"`
}

type TOTPEnrollmentCreate struct {
	UserID           string
	SecretCiphertext string
	SecretKeyID      string
	DisplayName      string
}

type MFACredential struct {
	ID               string `json:"id"`
	UserID           string `json:"userId"`
	Method           string `json:"method"`
	DisplayName      string `json:"displayName"`
	Status           string `json:"status"`
	SecretCiphertext string `json:"-"`
	SecretKeyID      string `json:"secretKeyId,omitempty"`
	CreatedAt        string `json:"createdAt"`
	ActivatedAt      string `json:"activatedAt,omitempty"`
	LastUsedAt       string `json:"lastUsedAt,omitempty"`
}

type APITokenCreate struct {
	TokenHash   string
	TokenPrefix string
	DisplayName string
	OwnerUserID string
	Scopes      []string
	ExpiresAt   *time.Time
}

type APITokenRotate struct {
	TokenHash   string
	TokenPrefix string
	ExpiresAt   *time.Time
	Reason      string
}

type APIToken struct {
	ID           string   `json:"id"`
	TokenPrefix  string   `json:"tokenPrefix"`
	DisplayName  string   `json:"displayName"`
	OwnerUserID  string   `json:"ownerUserId"`
	OwnerName    string   `json:"ownerName,omitempty"`
	Scopes       []string `json:"scopes"`
	ExpiresAt    string   `json:"expiresAt,omitempty"`
	RevokedAt    string   `json:"revokedAt,omitempty"`
	RevokeReason string   `json:"revokeReason,omitempty"`
	LastUsedAt   string   `json:"lastUsedAt,omitempty"`
	CreatedAt    string   `json:"createdAt"`
	TokenHash    string   `json:"-"`
	User         AuthUser `json:"-"`
}

type NodeCredential struct {
	ID          string      `json:"id"`
	NodeID      string      `json:"nodeId"`
	TokenPrefix string      `json:"tokenPrefix"`
	ExpiresAt   string      `json:"expiresAt,omitempty"`
	RevokedAt   string      `json:"revokedAt,omitempty"`
	CreatedAt   string      `json:"createdAt"`
	TokenHash   string      `json:"-"`
	Node        models.Node `json:"-"`
}

type NodeEnrollmentTokenCreate struct {
	TokenHash    string
	TokenPrefix  string
	AllowedRoles []models.NodeRole
	AllowedSite  string
	ExpiresAt    *time.Time
	CreatedBy    string
}

type NodeEnroll struct {
	TokenHash           string
	CredentialHash      string
	CredentialPrefix    string
	Hostname            string
	Site                string
	ManagementIP        string
	Roles               []models.NodeRole
	AgentVersion        string
	Capabilities        []string
	CredentialExpiresAt *time.Time
	CertFingerprint     string
	CertSubject         string
	CertExpiresAt       *time.Time
}

type NodeCredentialRotate struct {
	NodeID              string
	CurrentCredentialID string
	CredentialHash      string
	CredentialPrefix    string
	CredentialExpiresAt *time.Time
	PreviousExpiresAt   time.Time
}

type NodeCertificateUpdate struct {
	Fingerprint  string
	Subject      string
	ExpiresAt    *time.Time
	OverlapUntil *time.Time
}

type NodeUpdate struct {
	Hostname     *string
	Site         *string
	ManagementIP *string
	Roles        *[]models.NodeRole
	Status       *models.NodeStatus
}

type NodeDesiredStateSet struct {
	SchemaVersion      string
	ContractVersion    string
	Environment        string
	ConfigVersion      string
	Generation         int64
	Roles              []models.NodeRole
	Site               string
	InternalZones      []string
	TrustedCIDRs       []string
	AuthServers        []string
	ResolverPool       []string
	TrustAnchors       []models.TrustAnchor
	SecureDNSListeners []models.SecureDNSListener
	ActivationProbes   []models.DesiredStateActivationProbe
	ZoneEpochs         []models.DesiredStateZoneEpoch
	RecoveryEpochs     []models.DesiredStateRecoveryEpoch
	FencingTokens      []models.DesiredStateFencingToken
	ZoneDigests        []models.DesiredStateZoneDigest
	RecordSetDigests   []models.DesiredStateRecordSetDigest
	ZoneDeliveryFences []models.DesiredStateZoneDeliveryFence
	ZoneRecordSets     []models.NodeDesiredStateZone
	ServicePorts       map[string]int
	StrictAirgap       bool
	RenderedConfig     map[string]string
	Checksum           string
	IssuedAt           string
	NotBefore          string
	ExpiresAt          string
	Nonce              string
	SigningKeyID       string
	PayloadHash        string
	Signature          *models.DesiredStateSignature
	CreatedBy          string
}

type NodeDesiredStateZoneDeliveryFenceRequest struct {
	ZoneID          string
	ZoneName        string
	ZoneGeneration  int64
	DesiredZoneHash string
}

type NodeConfigApplyResult struct {
	DeliveryID          string `json:"deliveryId,omitempty"`
	DeliveryClaimToken  string `json:"deliveryClaimToken,omitempty"`
	ConfigVersion       string
	Status              string
	Result              map[string]any
	SignatureStatus     string
	HealthGateStatus    string
	ServiceReloadStatus string
	RollbackStatus      string
	ValidationStatus    string
	DNSProbeStatus      string
	CertFingerprint     string
	StartedAt           string
	FinishedAt          string
}

const DefaultNodeDesiredStateDeliveryMaxAttempts = 5

type NodeDesiredStateDeliveryTaskStatus string

const (
	NodeDesiredStateTaskPending    NodeDesiredStateDeliveryTaskStatus = "pending"
	NodeDesiredStateTaskClaimed    NodeDesiredStateDeliveryTaskStatus = "claimed"
	NodeDesiredStateTaskRetryWait  NodeDesiredStateDeliveryTaskStatus = "retry_wait"
	NodeDesiredStateTaskDelivered  NodeDesiredStateDeliveryTaskStatus = "delivered"
	NodeDesiredStateTaskDeadLetter NodeDesiredStateDeliveryTaskStatus = "dead_letter"
	NodeDesiredStateTaskSuperseded NodeDesiredStateDeliveryTaskStatus = "superseded"
)

type NodeDesiredStateClaim struct {
	TaskID         string                  `json:"taskId"`
	ClaimToken     string                  `json:"claimToken"`
	ServerTime     string                  `json:"serverTime"`
	ClaimExpiresAt string                  `json:"claimExpiresAt"`
	Attempt        int                     `json:"attempt"`
	MaxAttempts    int                     `json:"maxAttempts"`
	DesiredState   models.NodeDesiredState `json:"desiredState"`
}

// NodeDesiredStateClaimRenewal intentionally excludes the opaque claim token.
// A renewal proves continued ownership of the existing lease; it never rotates
// or reissues Agent authentication material.
type NodeDesiredStateClaimRenewal struct {
	TaskID         string `json:"taskId"`
	ServerTime     string `json:"serverTime"`
	ClaimExpiresAt string `json:"claimExpiresAt"`
}

// NodeDesiredStateDeliveryTask is the operator-safe delivery projection. Claim
// tokens and their hashes are intentionally absent because they are Agent-only
// authentication material, not operational inventory.
type NodeDesiredStateDeliveryTask struct {
	ID             string                             `json:"id"`
	NodeID         string                             `json:"nodeId"`
	DeliveryID     string                             `json:"deliveryId"`
	Generation     int64                              `json:"generation"`
	Status         NodeDesiredStateDeliveryTaskStatus `json:"status"`
	AvailableAt    string                             `json:"availableAt"`
	AttemptCount   int                                `json:"attemptCount"`
	MaxAttempts    int                                `json:"maxAttempts"`
	ClaimExpiresAt string                             `json:"claimExpiresAt,omitempty"`
	LastErrorCode  string                             `json:"lastErrorCode,omitempty"`
	DeliveredAt    string                             `json:"deliveredAt,omitempty"`
	DeadLetteredAt string                             `json:"deadLetteredAt,omitempty"`
	SupersededAt   string                             `json:"supersededAt,omitempty"`
	CreatedAt      string                             `json:"createdAt"`
	UpdatedAt      string                             `json:"updatedAt"`
}

type NodeDesiredStateDeliveryTaskFilter struct {
	Status NodeDesiredStateDeliveryTaskStatus
	Limit  int
}

type NodeDesiredStateDeliveryDispositionAction string

const (
	NodeDesiredStateDispositionRetry     NodeDesiredStateDeliveryDispositionAction = "retry"
	NodeDesiredStateDispositionSupersede NodeDesiredStateDeliveryDispositionAction = "supersede"
)

type NodeDesiredStateDeliveryDisposition struct {
	Action NodeDesiredStateDeliveryDispositionAction `json:"action"`
	Reason string                                    `json:"reason"`
}

type NodeHealth struct {
	Node          models.Node                 `json:"node"`
	Heartbeat     *models.NodeHeartbeat       `json:"heartbeat,omitempty"`
	ServiceHealth []models.NodeServiceHealth  `json:"serviceHealth"`
	Preflight     *models.NodePreflightResult `json:"preflight,omitempty"`
	ConfigApplies []models.NodeConfigApply    `json:"configApplies,omitempty"`
}

type BackupJobCreate struct {
	BackupNumber     string
	Kind             models.BackupKind
	Status           models.BackupStatus
	RequestedBy      string
	StoragePath      string
	ManifestPath     string
	SizeBytes        int64
	ChecksumSHA256   string
	Signature        string
	EncryptionStatus string
	Manifest         models.BackupManifest
	Artifacts        []models.BackupArtifact
	StartedAt        string
	CompletedAt      string
	ExpiresAt        string
}

type RestoreJobCreate struct {
	RestoreNumber string
	BackupID      string
	Status        models.RestoreStatus
	DryRun        bool
	RequestedBy   string
	Plan          models.RestorePlan
	Result        models.RestoreResult
	StartedAt     string
	CompletedAt   string
}

type SupportBundleCreate struct {
	BundleNumber   string
	Status         models.SupportBundleStatus
	RequestedBy    string
	StoragePath    string
	ManifestPath   string
	Sanitized      bool
	SizeBytes      int64
	ChecksumSHA256 string
	Manifest       models.SupportBundleManifest
	ExpiresAt      string
}

type AcceptanceRunCreate struct {
	RunNumber    string
	Status       models.AcceptanceStatus
	StartedBy    string
	StartedAt    string
	CompletedAt  string
	Summary      map[string]any
	Checks       []models.AcceptanceCheck
	ArtifactPath string
}

type TopologySiteCreate struct {
	Name         string
	Code         string
	Location     string
	NetworkCIDRs []string
	Status       models.SiteStatus
	Production   bool
}

type TopologySiteUpdate struct {
	Name         *string
	Code         *string
	Location     *string
	NetworkCIDRs *[]string
	Status       *models.SiteStatus
	Production   *bool
}

type AuthoritativeClusterCreate struct {
	Name          string
	ZoneNames     []string
	PrimaryNodeID string
	HiddenPrimary bool
	Members       []models.AuthoritativeClusterMember
	TSIGKeyID     string
	Status        string
}

type ResolverPoolCreate struct {
	Name         string
	Site         string
	Members      []models.ResolverPoolMember
	AuthServers  []string
	TrustedCIDRs []string
	StrictAirgap bool
	Status       string
}

type EdgePoolCreate struct {
	Name           string
	Site           string
	Members        []models.EdgePoolMember
	ResolverPoolID string
	Backends       []string
	Status         string
}

type ZoneReplicationPolicySet struct {
	ZoneName      string
	SourceNodeID  string
	TargetNodeIDs []string
	TSIGKeyID     string
	Mode          string
	Status        string
}

type TSIGKeyCreate struct {
	Name             string
	Algorithm        string
	Secret           string
	Status           string
	EncryptionStatus string
	EncryptionKeyID  string
	CustodyWarning   string
	RotationDueAt    string
}

type TSIGKeyRotate struct {
	Secret           string
	Algorithm        string
	EncryptionStatus string
	EncryptionKeyID  string
	CustodyWarning   string
	RotationDueAt    string
}

type TopologyVersionCreate struct {
	Plan      models.TopologyPlan
	AppliedBy string
}

type FailoverEventCreate struct {
	SiteID     string
	EventType  string
	Result     string
	Detail     string
	Metadata   map[string]any
	RecordedBy string
}

type DeploymentProfileCreate struct {
	Name             string
	Environment      models.DeploymentEnvironment
	Inventory        models.DeploymentInventory
	ValidationResult models.DeploymentValidationResult
	CreatedBy        string
}

type DeploymentPlanCreate struct {
	Plan models.DeploymentPlan
}

type DeploymentPlanUpdate struct {
	Status           *models.DeploymentStatus
	SimulationResult *models.DeploymentSimulationResult
	AcceptanceGates  *[]models.DeploymentAcceptanceGate
}

type SeedStore struct {
	mu                           sync.RWMutex
	zones                        []models.Zone
	records                      []models.DNSRecord
	zoneDesiredStates            map[string]models.ZoneDesiredState
	zoneChangeSets               map[string]seedZoneChangeSet
	integrationSourceGenerations map[string]int64
	zoneProviderMutations        map[string]ZoneProviderMutationAttempt
	zoneProviderReconciliations  []seedZoneProviderMutationReconciliation
	acmeDNS01ChallengeIntents    []ACMEDNS01ChallengeIntent
	audits                       []audit.Event
	users                        []AuthUser
	oidcIdentityBindings         []OIDCIdentityBinding
	sessions                     []AuthSession
	mfaCredentials               []MFACredential
	apiTokens                    []APIToken
	nodes                        []models.Node
	nodeEnrollmentTokens         []models.NodeEnrollmentToken
	nodeEnrollmentHashes         map[string]string
	nodeCredentials              []NodeCredential
	nodeCertificateOverlaps      []nodeCertificateOverlap
	nodeDesiredStates            []models.NodeDesiredState
	nodeDesiredStateDeliveries   []models.NodeDesiredStateDelivery
	nodeDesiredStateTasks        []seedNodeDesiredStateDeliveryTask
	nodeDesiredStateDispositions []seedNodeDesiredStateDeliveryDisposition
	resolverCacheInvalidations   []ResolverCacheInvalidationEvent
	resolverCacheTasks           []seedResolverCacheInvalidationTask
	desiredStateGenerations      map[string]int64
	zoneDeliveryFenceSequences   map[string]seedZoneDeliveryFenceSequence
	nodeHeartbeats               []models.NodeHeartbeat
	nodePreflights               []models.NodePreflightResult
	nodeConfigApplies            []models.NodeConfigApply
	nodeServiceHealth            map[string][]models.NodeServiceHealth
	backupJobs                   []models.BackupJob
	restoreJobs                  []models.RestoreJob
	supportBundles               []models.SupportBundle
	acceptanceRuns               []models.OpsAcceptanceRun
	deploymentProfiles           []models.DeploymentProfile
	deploymentPlans              []models.DeploymentPlan
	topologySites                []models.Site
	authoritativeClusters        []models.AuthoritativeCluster
	resolverPools                []models.ResolverPool
	edgePools                    []models.EdgePool
	replicationPolicies          []models.ZoneReplicationPolicy
	replicationStatuses          []models.ZoneReplicationStatus
	zoneObservedStates           []models.ZoneObservedState
	tsigKeys                     []models.TSIGKey
	dnssecPolicies               []models.DNSSECPolicy
	dnssecStatuses               []models.DNSSECZoneStatus
	dnssecKeys                   []models.DNSSECKey
	trustAnchors                 []models.TrustAnchor
	secureDNSPolicies            []models.SecureDNSPolicy
	secureDNSListeners           []models.SecureDNSListener
	secureDNSCerts               []models.SecureDNSCertificate
	secureDNSProbes              []models.SecureDNSProbeResult
	topologyVersions             []models.TopologyPlan
	failoverEvents               []models.FailoverEvent
	changeRequests               []models.ChangeRequest
	workflowScheduleJobs         map[string]*seedWorkflowScheduleJob
	workflowExecutionOutbox      map[string]WorkflowExecutionOutbox
	workflowExecutionAttempts    map[string][]WorkflowExecutionAttempt
	decisionKeys                 map[string]string
	executionKeys                map[string]string
	rollbackKeys                 map[string]string
	idempotencyReplays           map[string]IdempotencyReplay
}

type seedZoneDeliveryFenceSequence struct {
	ZoneID           string
	AssignedNodeID   string
	ZoneEpoch        int64
	RecoveryEpoch    int64
	LastFencingToken int64
	LeaseExpiresAt   time.Time
}

type nodeCertificateOverlap struct {
	NodeID      string
	Fingerprint string
	ValidUntil  time.Time
	RevokedAt   *time.Time
}

type seedNodeDesiredStateDeliveryTask struct {
	ID             string
	NodeID         string
	DeliveryID     string
	Generation     int64
	Status         NodeDesiredStateDeliveryTaskStatus
	AvailableAt    time.Time
	AttemptCount   int
	MaxAttempts    int
	ClaimTokenHash string
	ClaimExpiresAt time.Time
	LastErrorCode  string
	DeliveredAt    time.Time
	DeadLetteredAt time.Time
	SupersededAt   time.Time
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

type seedNodeDesiredStateDeliveryDisposition struct {
	TaskID          string
	NodeID          string
	Action          NodeDesiredStateDeliveryDispositionAction
	Reason          string
	PreviousStatus  NodeDesiredStateDeliveryTaskStatus
	ResultingStatus NodeDesiredStateDeliveryTaskStatus
	ActorID         string
	ActorType       string
	IdempotencyKey  string
	CreatedAt       time.Time
}

type seedWorkflowScheduleJob struct {
	JobID           string
	ChangeRequestID string
	ZoneID          string
	ScheduledFor    time.Time
	Status          WorkflowScheduleJobStatus
	ExecutionKey    string
	AvailableAt     time.Time
	AttemptCount    int
	MaxAttempts     int
	ClaimedBy       string
	ClaimToken      string
	ClaimExpiresAt  time.Time
	LastErrorCode   string
	LastError       string
	CreatedAt       time.Time
}

type seedZoneChangeSet struct {
	ChangedKeys map[string]any
	RequestHash string
	Result      models.ZoneChangeSetResult
}

func NewSeedStore() *SeedStore {
	return &SeedStore{
		zones:                        seedZones(),
		records:                      seedRecords(),
		zoneDesiredStates:            map[string]models.ZoneDesiredState{},
		zoneChangeSets:               map[string]seedZoneChangeSet{},
		integrationSourceGenerations: map[string]int64{},
		zoneProviderMutations:        map[string]ZoneProviderMutationAttempt{},
		zoneProviderReconciliations:  []seedZoneProviderMutationReconciliation{},
		nodes:                        seedNodes(),
		topologySites:                seedTopologySites(),
		authoritativeClusters:        seedAuthoritativeClusters(),
		resolverPools:                seedResolverPools(),
		edgePools:                    seedEdgePools(),
		replicationPolicies:          seedReplicationPolicies(),
		replicationStatuses:          seedReplicationStatuses(),
		nodeEnrollmentHashes:         map[string]string{},
		nodeServiceHealth:            map[string][]models.NodeServiceHealth{},
		desiredStateGenerations:      map[string]int64{},
		zoneDeliveryFenceSequences:   map[string]seedZoneDeliveryFenceSequence{},
		workflowScheduleJobs:         map[string]*seedWorkflowScheduleJob{},
		workflowExecutionOutbox:      map[string]WorkflowExecutionOutbox{},
		workflowExecutionAttempts:    map[string][]WorkflowExecutionAttempt{},
		decisionKeys:                 map[string]string{},
		executionKeys:                map[string]string{},
		rollbackKeys:                 map[string]string{},
		idempotencyReplays:           map[string]IdempotencyReplay{},
	}
}

func (s *SeedStore) Ready(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
		return nil
	}
}

func (s *SeedStore) CountUsers(ctx context.Context) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.users), nil
}

func (s *SeedStore) CreateUser(ctx context.Context, input UserCreate, event audit.Event) (AuthUser, error) {
	if err := ctx.Err(); err != nil {
		return AuthUser{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	username := strings.ToLower(strings.TrimSpace(input.Username))
	email := strings.ToLower(strings.TrimSpace(input.Email))
	for _, user := range s.users {
		if user.Username == username || (email != "" && user.Email == email) {
			return AuthUser{}, ErrDuplicate
		}
	}
	status := strings.TrimSpace(input.Status)
	if status == "" {
		status = "active"
	}
	user := AuthUser{
		ID:                nextID("u", len(s.users)+1),
		Username:          username,
		DisplayName:       strings.TrimSpace(input.DisplayName),
		Email:             email,
		Status:            status,
		Version:           1,
		PasswordHash:      input.PasswordHash,
		PasswordAlgorithm: input.PasswordAlgorithm,
		Roles:             append([]string(nil), input.Roles...),
		PasswordChangedAt: nowString(),
	}
	if user.DisplayName == "" {
		user.DisplayName = user.Username
	}
	s.users = append(s.users, user)
	event.ObjectID = user.ID
	event.AfterValue = safeUser(user)
	s.appendAuditLocked(event)
	return user, nil
}

func (s *SeedStore) ListUsers(ctx context.Context, filter UserListFilter) ([]AuthUser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	search := strings.ToLower(strings.TrimSpace(filter.Search))
	role := strings.TrimSpace(filter.Role)
	status := strings.TrimSpace(filter.Status)
	limit := filter.Limit
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	users := make([]AuthUser, 0, len(s.users))
	for _, user := range s.users {
		if search != "" && !strings.Contains(strings.ToLower(user.Username), search) &&
			!strings.Contains(strings.ToLower(user.DisplayName), search) &&
			!strings.Contains(strings.ToLower(user.Email), search) {
			continue
		}
		if role != "" && !stringSliceContains(user.Roles, role) {
			continue
		}
		if status != "" && user.Status != status {
			continue
		}
		if filter.Enabled != nil && (*filter.Enabled != (user.Status == "active")) {
			continue
		}
		users = append(users, cloneAuthUser(user))
	}
	sort.Slice(users, func(i, j int) bool {
		return users[i].Username < users[j].Username
	})
	if offset >= len(users) {
		return []AuthUser{}, nil
	}
	end := offset + limit
	if end > len(users) {
		end = len(users)
	}
	return users[offset:end], nil
}

func (s *SeedStore) GetUserByUsername(ctx context.Context, username string) (AuthUser, error) {
	if err := ctx.Err(); err != nil {
		return AuthUser{}, err
	}
	username = strings.ToLower(strings.TrimSpace(username))
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, user := range s.users {
		if user.Username == username || user.Email == username {
			return cloneAuthUser(user), nil
		}
	}
	return AuthUser{}, ErrNotFound
}

func (s *SeedStore) GetUserByID(ctx context.Context, id string) (AuthUser, error) {
	if err := ctx.Err(); err != nil {
		return AuthUser{}, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, user := range s.users {
		if user.ID == id {
			return cloneAuthUser(user), nil
		}
	}
	return AuthUser{}, ErrNotFound
}

func (s *SeedStore) UpdateUserProfile(ctx context.Context, id string, input UserProfileUpdate, event audit.Event) (AuthUser, error) {
	if err := ctx.Err(); err != nil {
		return AuthUser{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, user := range s.users {
		if user.ID != id {
			continue
		}
		before := safeUser(user)
		if input.DisplayName != nil {
			user.DisplayName = strings.TrimSpace(*input.DisplayName)
			if user.DisplayName == "" {
				user.DisplayName = user.Username
			}
		}
		if input.Email != nil {
			email := strings.ToLower(strings.TrimSpace(*input.Email))
			for _, candidate := range s.users {
				if candidate.ID != id && email != "" && candidate.Email == email {
					return AuthUser{}, ErrDuplicate
				}
			}
			user.Email = email
		}
		if input.Status != nil {
			user.Status = strings.TrimSpace(*input.Status)
		}
		user.Version++
		s.users[i] = user
		event.ObjectID = user.ID
		event.BeforeValue = before
		event.AfterValue = safeUser(user)
		s.appendAuditLocked(event)
		return safeUser(user), nil
	}
	return AuthUser{}, ErrNotFound
}

func (s *SeedStore) ReplaceUserRoles(ctx context.Context, id string, roles []string, event audit.Event) (AuthUser, error) {
	if err := ctx.Err(); err != nil {
		return AuthUser{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, user := range s.users {
		if user.ID != id {
			continue
		}
		before := safeUser(user)
		user.Roles = append([]string(nil), roles...)
		sort.Strings(user.Roles)
		user.Version++
		s.users[i] = user
		event.ObjectID = user.ID
		event.BeforeValue = before
		event.AfterValue = safeUser(user)
		s.appendAuditLocked(event)
		return safeUser(user), nil
	}
	return AuthUser{}, ErrNotFound
}

func (s *SeedStore) SetUserStatus(ctx context.Context, id string, status string, event audit.Event) (AuthUser, error) {
	if err := ctx.Err(); err != nil {
		return AuthUser{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, user := range s.users {
		if user.ID != id {
			continue
		}
		before := safeUser(user)
		user.Status = strings.TrimSpace(status)
		user.Version++
		now := time.Now().UTC()
		if user.Status != "active" {
			for sessionIndex, session := range s.sessions {
				if session.User.ID != id || session.RevokedAt != nil {
					continue
				}
				session.RevokedAt = &now
				session.RevokeReason = "user_disabled"
				s.sessions[sessionIndex] = session
			}
		}
		s.users[i] = user
		event.ObjectID = user.ID
		event.BeforeValue = before
		event.AfterValue = safeUser(user)
		s.appendAuditLocked(event)
		return safeUser(user), nil
	}
	return AuthUser{}, ErrNotFound
}

func (s *SeedStore) UpdateUserLogin(ctx context.Context, id string, success bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, user := range s.users {
		if user.ID != id {
			continue
		}
		if success {
			user.LastLoginAt = nowString()
			user.FailedAttempts = 0
		} else {
			user.FailedAttempts++
		}
		s.users[i] = user
		return nil
	}
	return ErrNotFound
}

func (s *SeedStore) ChangeUserPassword(ctx context.Context, id string, passwordHash string, passwordAlgorithm string, event audit.Event) (AuthUser, error) {
	if err := ctx.Err(); err != nil {
		return AuthUser{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, user := range s.users {
		if user.ID != id {
			continue
		}
		before := safeUser(user)
		now := time.Now().UTC()
		user.PasswordHash = passwordHash
		user.PasswordAlgorithm = passwordAlgorithm
		user.PasswordChangedAt = now.Format(time.RFC3339Nano)
		s.users[i] = user
		for sessionIndex, session := range s.sessions {
			if session.User.ID != id || session.RevokedAt != nil {
				continue
			}
			session.RevokedAt = &now
			session.RevokeReason = "password_changed"
			s.sessions[sessionIndex] = session
		}
		event.ObjectID = user.ID
		event.BeforeValue = before
		event.AfterValue = safeUser(user)
		s.appendAuditLocked(event)
		return safeUser(user), nil
	}
	return AuthUser{}, ErrNotFound
}

func (s *SeedStore) UnlockUser(ctx context.Context, id string, event audit.Event) (AuthUser, error) {
	if err := ctx.Err(); err != nil {
		return AuthUser{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, user := range s.users {
		if user.ID != id {
			continue
		}
		before := safeUser(user)
		user.FailedAttempts = 0
		user.LockedUntil = ""
		s.users[i] = user
		event.ObjectID = user.ID
		event.BeforeValue = before
		event.AfterValue = safeUser(user)
		s.appendAuditLocked(event)
		return safeUser(user), nil
	}
	return AuthUser{}, ErrNotFound
}

func (s *SeedStore) CreateSession(ctx context.Context, input SessionCreate) (AuthSession, error) {
	if err := ctx.Err(); err != nil {
		return AuthSession{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	user, ok := s.userByIDLocked(input.UserID)
	if !ok {
		return AuthSession{}, ErrNotFound
	}
	session := AuthSession{
		ID:          nextID("sess", len(s.sessions)+1),
		TokenHash:   input.TokenHash,
		TokenPrefix: input.TokenPrefix,
		User:        cloneAuthUser(user),
		ExpiresAt:   input.ExpiresAt,
		CreatedAt:   nowString(),
	}
	s.sessions = append(s.sessions, session)
	return session, nil
}

func (s *SeedStore) GetSessionByTokenHash(ctx context.Context, tokenHash string) (AuthSession, error) {
	if err := ctx.Err(); err != nil {
		return AuthSession{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, session := range s.sessions {
		if session.TokenHash != tokenHash || session.RevokedAt != nil || time.Now().UTC().After(session.ExpiresAt) {
			continue
		}
		user, ok := s.userByIDLocked(session.User.ID)
		if !ok || user.Status != "active" {
			return AuthSession{}, ErrNotFound
		}
		session.User = cloneAuthUser(user)
		session.LastUsedAt = nowString()
		s.sessions[i] = session
		return session, nil
	}
	return AuthSession{}, ErrNotFound
}

func (s *SeedStore) RecordSessionMFAVerification(ctx context.Context, tokenHash string, verifiedAt time.Time) (AuthSession, error) {
	if err := ctx.Err(); err != nil {
		return AuthSession{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, session := range s.sessions {
		if session.TokenHash != tokenHash || session.RevokedAt != nil || time.Now().UTC().After(session.ExpiresAt) {
			continue
		}
		user, ok := s.userByIDLocked(session.User.ID)
		if !ok || user.Status != "active" {
			return AuthSession{}, ErrNotFound
		}
		session.User = cloneAuthUser(user)
		session.MFAVerifiedAt = verifiedAt.UTC().Format(time.RFC3339Nano)
		session.LastUsedAt = nowString()
		s.sessions[i] = session
		return session, nil
	}
	return AuthSession{}, ErrNotFound
}

func (s *SeedStore) RevokeSessionByTokenHash(ctx context.Context, tokenHash string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	now := time.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, session := range s.sessions {
		if session.TokenHash == tokenHash && session.RevokedAt == nil {
			session.RevokedAt = &now
			s.sessions[i] = session
			return nil
		}
	}
	return ErrNotFound
}

func (s *SeedStore) ListSessions(ctx context.Context) ([]AuthSession, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]AuthSession, 0, len(s.sessions))
	for _, session := range s.sessions {
		if user, ok := s.userByIDLocked(session.User.ID); ok {
			session.User = safeUser(user)
		} else {
			session.User = safeUser(session.User)
		}
		session.TokenHash = ""
		out = append(out, session)
	}
	return out, nil
}

func (s *SeedStore) RevokeSession(ctx context.Context, id string, reason string, event audit.Event) (AuthSession, error) {
	if err := ctx.Err(); err != nil {
		return AuthSession{}, err
	}
	now := time.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, session := range s.sessions {
		if session.ID != id {
			continue
		}
		before := session
		before.TokenHash = ""
		session.RevokedAt = &now
		session.RevokeReason = strings.TrimSpace(reason)
		s.sessions[i] = session
		event.ObjectID = session.ID
		event.BeforeValue = before
		after := session
		after.TokenHash = ""
		event.AfterValue = after
		s.appendAuditLocked(event)
		session.TokenHash = ""
		return session, nil
	}
	return AuthSession{}, ErrNotFound
}

func (s *SeedStore) CreateTOTPEnrollment(ctx context.Context, input TOTPEnrollmentCreate, event audit.Event) (MFACredential, error) {
	if err := ctx.Err(); err != nil {
		return MFACredential{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	user, ok := s.userByIDLocked(input.UserID)
	if !ok || user.Status != "active" {
		return MFACredential{}, ErrNotFound
	}
	now := nowString()
	for index, credential := range s.mfaCredentials {
		if credential.UserID == input.UserID && credential.Method == "totp" && credential.Status == "pending" {
			before := safeMFACredential(credential)
			credential.SecretCiphertext = input.SecretCiphertext
			credential.SecretKeyID = input.SecretKeyID
			credential.DisplayName = defaultMFADisplayName(input.DisplayName)
			credential.CreatedAt = now
			s.mfaCredentials[index] = credential
			event.ObjectID = credential.ID
			event.BeforeValue = before
			event.AfterValue = safeMFACredential(credential)
			s.appendAuditLocked(event)
			return safeMFACredential(credential), nil
		}
	}
	credential := MFACredential{
		ID:               nextID("mfa", len(s.mfaCredentials)+1),
		UserID:           input.UserID,
		Method:           "totp",
		DisplayName:      defaultMFADisplayName(input.DisplayName),
		Status:           "pending",
		SecretCiphertext: input.SecretCiphertext,
		SecretKeyID:      input.SecretKeyID,
		CreatedAt:        now,
	}
	s.mfaCredentials = append(s.mfaCredentials, credential)
	event.ObjectID = credential.ID
	event.AfterValue = safeMFACredential(credential)
	s.appendAuditLocked(event)
	return safeMFACredential(credential), nil
}

func (s *SeedStore) GetTOTPEnrollment(ctx context.Context, id string) (MFACredential, error) {
	if err := ctx.Err(); err != nil {
		return MFACredential{}, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, credential := range s.mfaCredentials {
		if credential.ID == id && credential.Method == "totp" {
			return credential, nil
		}
	}
	return MFACredential{}, ErrNotFound
}

func (s *SeedStore) ListUserMFACredentials(ctx context.Context, userID string) ([]MFACredential, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := []MFACredential{}
	for _, credential := range s.mfaCredentials {
		if credential.UserID == userID {
			out = append(out, safeMFACredential(credential))
		}
	}
	return out, nil
}

func (s *SeedStore) ActivateTOTPEnrollment(ctx context.Context, id string, event audit.Event) (MFACredential, error) {
	if err := ctx.Err(); err != nil {
		return MFACredential{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := nowString()
	for index, credential := range s.mfaCredentials {
		if credential.ID != id || credential.Method != "totp" {
			continue
		}
		if credential.Status == "active" {
			return safeMFACredential(credential), nil
		}
		if credential.Status != "pending" {
			return MFACredential{}, ErrConflict
		}
		before := safeMFACredential(credential)
		credential.Status = "active"
		credential.ActivatedAt = now
		credential.LastUsedAt = now
		s.mfaCredentials[index] = credential
		event.ObjectID = credential.ID
		event.BeforeValue = before
		event.AfterValue = safeMFACredential(credential)
		s.appendAuditLocked(event)
		return safeMFACredential(credential), nil
	}
	return MFACredential{}, ErrNotFound
}

func (s *SeedStore) CountActiveTOTPUsers(ctx context.Context) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	seen := map[string]struct{}{}
	for _, credential := range s.mfaCredentials {
		if credential.Method == "totp" && credential.Status == "active" {
			seen[credential.UserID] = struct{}{}
		}
	}
	return len(seen), nil
}

func (s *SeedStore) CreateAPIToken(ctx context.Context, input APITokenCreate, event audit.Event) (APIToken, error) {
	if err := ctx.Err(); err != nil {
		return APIToken{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	user, ok := s.userByIDLocked(input.OwnerUserID)
	if !ok {
		return APIToken{}, ErrNotFound
	}
	token := APIToken{
		ID:          nextID("tok", len(s.apiTokens)+1),
		TokenHash:   input.TokenHash,
		TokenPrefix: input.TokenPrefix,
		DisplayName: strings.TrimSpace(input.DisplayName),
		OwnerUserID: input.OwnerUserID,
		OwnerName:   user.DisplayName,
		Scopes:      append([]string(nil), input.Scopes...),
		CreatedAt:   nowString(),
		User:        cloneAuthUser(user),
	}
	if token.DisplayName == "" {
		token.DisplayName = "API token"
	}
	if input.ExpiresAt != nil {
		token.ExpiresAt = input.ExpiresAt.UTC().Format(time.RFC3339Nano)
	}
	s.apiTokens = append(s.apiTokens, token)
	event.ObjectID = token.ID
	event.AfterValue = safeAPIToken(token)
	s.appendAuditLocked(event)
	return token, nil
}

func (s *SeedStore) GetAPITokenByHash(ctx context.Context, tokenHash string) (APIToken, error) {
	if err := ctx.Err(); err != nil {
		return APIToken{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	for i, token := range s.apiTokens {
		if token.TokenHash != tokenHash || token.RevokedAt != "" || expiredString(token.ExpiresAt, now) {
			continue
		}
		user, ok := s.userByIDLocked(token.OwnerUserID)
		if !ok || user.Status != "active" {
			return APIToken{}, ErrNotFound
		}
		token.User = cloneAuthUser(user)
		token.LastUsedAt = now.Format(time.RFC3339Nano)
		s.apiTokens[i] = token
		return token, nil
	}
	return APIToken{}, ErrNotFound
}

func (s *SeedStore) ListAPITokens(ctx context.Context) ([]APIToken, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]APIToken, len(s.apiTokens))
	for i, token := range s.apiTokens {
		out[i] = safeAPIToken(token)
	}
	return out, nil
}

func (s *SeedStore) RevokeAPIToken(ctx context.Context, id string, event audit.Event) (APIToken, error) {
	if err := ctx.Err(); err != nil {
		return APIToken{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := nowString()
	for i, token := range s.apiTokens {
		if token.ID != id {
			continue
		}
		before := safeAPIToken(token)
		token.RevokedAt = now
		s.apiTokens[i] = token
		event.ObjectID = token.ID
		event.BeforeValue = before
		event.AfterValue = safeAPIToken(token)
		s.appendAuditLocked(event)
		return safeAPIToken(token), nil
	}
	return APIToken{}, ErrNotFound
}

func (s *SeedStore) RotateAPIToken(ctx context.Context, id string, input APITokenRotate, event audit.Event) (APIToken, error) {
	if err := ctx.Err(); err != nil {
		return APIToken{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := nowString()
	for i, token := range s.apiTokens {
		if token.ID != id {
			continue
		}
		before := safeAPIToken(token)
		token.TokenHash = input.TokenHash
		token.TokenPrefix = input.TokenPrefix
		token.RevokedAt = ""
		token.RevokeReason = ""
		token.LastUsedAt = ""
		if input.ExpiresAt != nil {
			token.ExpiresAt = input.ExpiresAt.UTC().Format(time.RFC3339Nano)
		}
		if token.CreatedAt == "" {
			token.CreatedAt = now
		}
		s.apiTokens[i] = token
		event.ObjectID = token.ID
		event.BeforeValue = before
		event.AfterValue = safeAPIToken(token)
		s.appendAuditLocked(event)
		return safeAPIToken(token), nil
	}
	return APIToken{}, ErrNotFound
}

func (s *SeedStore) ListZones(ctx context.Context) ([]models.Zone, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	zones := make([]models.Zone, len(s.zones))
	copy(zones, s.zones)
	return zones, nil
}

func (s *SeedStore) CreateZone(ctx context.Context, input ZoneCreate, event audit.Event) (models.Zone, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := ctx.Err(); err != nil {
		return models.Zone{}, err
	}
	for _, zone := range s.zones {
		if zone.Name == trimTrailingDot(input.Name) {
			return models.Zone{}, ErrDuplicate
		}
	}

	zone := models.Zone{
		ID:          nextID("z", len(s.zones)+1),
		Name:        trimTrailingDot(input.Name),
		Type:        input.Type,
		Status:      apiZoneStatus(input.Status),
		Records:     0,
		Serial:      input.SOASerial,
		Replication: "not-applied",
		Owner:       input.Owner,
		LastChanged: nowString(),
		Site:        "unassigned",
		DefaultTTL:  input.DefaultTTL,
		Warnings:    input.Warnings,
	}
	s.zones = append(s.zones, zone)
	event.ObjectID = zone.ID
	event.AfterValue = zone
	s.appendAuditLocked(event)
	return zone, nil
}

func (s *SeedStore) GetZone(ctx context.Context, id string) (models.Zone, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if err := ctx.Err(); err != nil {
		return models.Zone{}, err
	}
	for _, zone := range s.zones {
		if zone.ID == id {
			return zone, nil
		}
	}
	return models.Zone{}, ErrNotFound
}

func (s *SeedStore) UpdateZone(ctx context.Context, id string, input ZoneUpdate, event audit.Event) (models.Zone, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := ctx.Err(); err != nil {
		return models.Zone{}, err
	}
	if err := s.legacyZoneMutationAllowedLocked(id); err != nil {
		return models.Zone{}, err
	}

	for i, zone := range s.zones {
		if zone.ID != id {
			continue
		}
		before := zone
		if input.Name != nil {
			newName := trimTrailingDot(*input.Name)
			for _, existing := range s.zones {
				if existing.ID != id && existing.Name == newName {
					return models.Zone{}, ErrDuplicate
				}
			}
			zone.Name = newName
		}
		if input.Type != nil {
			zone.Type = *input.Type
		}
		if input.Status != nil {
			zone.Status = apiZoneStatus(*input.Status)
		}
		if input.DefaultTTL != nil {
			zone.DefaultTTL = *input.DefaultTTL
		}
		if input.Owner != nil {
			zone.Owner = *input.Owner
		}
		zone.Warnings = input.Warnings
		zone.LastChanged = nowString()
		s.zones[i] = zone
		event.ObjectID = zone.ID
		event.BeforeValue = before
		event.AfterValue = zone
		s.appendAuditLocked(event)
		return zone, nil
	}
	return models.Zone{}, ErrNotFound
}

func (s *SeedStore) SoftDeleteZone(ctx context.Context, id string, event audit.Event) (models.Zone, error) {
	status := models.ZoneStatusPendingDelete
	return s.UpdateZone(ctx, id, ZoneUpdate{Status: &status}, event)
}

func (s *SeedStore) ListRecords(ctx context.Context, zoneID string) ([]models.DNSRecord, error) {
	return s.SearchRecords(ctx, RecordSearchFilter{ZoneID: zoneID})
}

func (s *SeedStore) GetRecord(ctx context.Context, id string) (models.DNSRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if err := ctx.Err(); err != nil {
		return models.DNSRecord{}, err
	}
	for _, record := range s.records {
		if record.ID == id {
			return record, nil
		}
	}
	return models.DNSRecord{}, ErrNotFound
}

func (s *SeedStore) CreateRecord(ctx context.Context, zoneID string, input RecordCreate, event audit.Event) (models.DNSRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := ctx.Err(); err != nil {
		return models.DNSRecord{}, err
	}
	if !s.zoneExistsLocked(zoneID) {
		return models.DNSRecord{}, ErrNotFound
	}
	if err := s.legacyZoneMutationAllowedLocked(zoneID); err != nil {
		return models.DNSRecord{}, err
	}
	if s.cnameConflictLocked(zoneID, input.Name, input.Type, "") {
		return models.DNSRecord{}, ErrConflict
	}
	for _, record := range s.records {
		if record.ZoneID == zoneID && record.Name == input.Name && record.Type == input.Type && record.Value == input.Value && record.Status != models.RecordStatusDisabled {
			return models.DNSRecord{}, ErrDuplicate
		}
	}

	record := models.DNSRecord{
		ID:          nextID("rv", len(s.records)+1),
		ZoneID:      zoneID,
		Name:        input.Name,
		Type:        input.Type,
		TTL:         input.TTL,
		Value:       input.Value,
		Status:      input.Status,
		LastChanged: nowString(),
		Owner:       input.Owner,
	}
	if record.Status == "" {
		record.Status = models.RecordStatusActive
	}
	s.records = append(s.records, record)
	event.ObjectID = record.ID
	event.AfterValue = record
	s.appendAuditLocked(event)
	return record, nil
}

func (s *SeedStore) UpdateRecord(ctx context.Context, id string, input RecordUpdate, event audit.Event) (models.DNSRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := ctx.Err(); err != nil {
		return models.DNSRecord{}, err
	}

	for i, record := range s.records {
		if record.ID != id {
			continue
		}
		if err := s.legacyZoneMutationAllowedLocked(record.ZoneID); err != nil {
			return models.DNSRecord{}, err
		}
		before := record
		if input.Name != nil {
			record.Name = *input.Name
		}
		if input.Type != nil {
			record.Type = *input.Type
		}
		if input.TTL != nil {
			record.TTL = *input.TTL
		}
		if input.Value != nil {
			record.Value = *input.Value
		}
		if input.Status != nil {
			record.Status = *input.Status
		}
		if input.Owner != nil {
			record.Owner = *input.Owner
		}
		if s.cnameConflictLocked(record.ZoneID, record.Name, record.Type, record.ID) {
			return models.DNSRecord{}, ErrConflict
		}
		for _, existing := range s.records {
			if existing.ID != id && existing.ZoneID == record.ZoneID && existing.Name == record.Name && existing.Type == record.Type && existing.Value == record.Value && existing.Status != models.RecordStatusDisabled {
				return models.DNSRecord{}, ErrDuplicate
			}
		}
		record.LastChanged = nowString()
		s.records[i] = record
		event.ObjectID = record.ID
		event.BeforeValue = before
		event.AfterValue = record
		s.appendAuditLocked(event)
		return record, nil
	}
	return models.DNSRecord{}, ErrNotFound
}

func (s *SeedStore) SoftDeleteRecord(ctx context.Context, id string, event audit.Event) (models.DNSRecord, error) {
	status := models.RecordStatusDisabled
	return s.UpdateRecord(ctx, id, RecordUpdate{Status: &status}, event)
}

func (s *SeedStore) CreateACMEDNS01Record(ctx context.Context, zoneID string, input RecordCreate, event audit.Event) (models.DNSRecord, error) {
	if !validACMEDNS01TTL(input.TTL) {
		return models.DNSRecord{}, ErrConflict
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if err := ctx.Err(); err != nil {
		return models.DNSRecord{}, err
	}
	if !s.zoneExistsLocked(zoneID) {
		return models.DNSRecord{}, ErrNotFound
	}
	if err := s.legacyZoneMutationAllowedLocked(zoneID); err != nil {
		return models.DNSRecord{}, err
	}
	if !validACMEDNS01Create(input) {
		return models.DNSRecord{}, ErrConflict
	}
	if s.cnameConflictLocked(zoneID, input.Name, input.Type, "") {
		return models.DNSRecord{}, ErrConflict
	}
	for _, record := range s.records {
		if record.ZoneID == zoneID && record.Name == input.Name && record.Type == input.Type && record.Value == input.Value && record.Status != models.RecordStatusDisabled {
			return models.DNSRecord{}, ErrDuplicate
		}
	}

	record := models.DNSRecord{
		ID:          nextID("rv", len(s.records)+1),
		ZoneID:      zoneID,
		Name:        input.Name,
		Type:        input.Type,
		TTL:         input.TTL,
		Value:       input.Value,
		Status:      input.Status,
		LastChanged: nowString(),
		Owner:       input.Owner,
	}
	if record.Status == "" {
		record.Status = models.RecordStatusActive
	}
	s.records = append(s.records, record)
	event.ObjectID = record.ID
	event.AfterValue = redactedDNS01Record(record)
	s.appendAuditLocked(event)
	return record, nil
}

// ActivateACMEDNS01Record promotes a staged ACME DNS-01 record only after the
// authoritative provider mutation has been read back successfully.  Keeping
// this transition separate from CreateACMEDNS01Record makes an unresolved
// provider result visible as pending Manager intent instead of active serving
// intent.
func (s *SeedStore) ActivateACMEDNS01Record(ctx context.Context, id string, event audit.Event) (models.DNSRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := ctx.Err(); err != nil {
		return models.DNSRecord{}, err
	}
	for i, record := range s.records {
		if record.ID != id {
			continue
		}
		if !isACMEDNS01Record(record) {
			return models.DNSRecord{}, ErrConflict
		}
		if err := s.legacyZoneMutationAllowedLocked(record.ZoneID); err != nil {
			return models.DNSRecord{}, err
		}
		if record.Status == models.RecordStatusDisabled {
			return models.DNSRecord{}, ErrConflict
		}
		if record.Status == models.RecordStatusActive {
			return record, nil
		}
		if record.Status != models.RecordStatusPending {
			return models.DNSRecord{}, ErrConflict
		}
		before := record
		record.Status = models.RecordStatusActive
		record.LastChanged = nowString()
		s.records[i] = record
		event.ObjectID = record.ID
		event.BeforeValue = redactedDNS01Record(before)
		event.AfterValue = redactedDNS01Record(record)
		s.appendAuditLocked(event)
		return record, nil
	}
	return models.DNSRecord{}, ErrNotFound
}

func (s *SeedStore) UpdateACMEDNS01PendingRecordTTL(ctx context.Context, id string, ttl int, event audit.Event) (models.DNSRecord, error) {
	if !validACMEDNS01TTL(ttl) {
		return models.DNSRecord{}, ErrConflict
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if err := ctx.Err(); err != nil {
		return models.DNSRecord{}, err
	}
	for i, record := range s.records {
		if record.ID != id {
			continue
		}
		if !isACMEDNS01Record(record) || record.Status != models.RecordStatusPending {
			return models.DNSRecord{}, ErrConflict
		}
		if err := s.legacyZoneMutationAllowedLocked(record.ZoneID); err != nil {
			return models.DNSRecord{}, err
		}
		before := record
		record.TTL = ttl
		record.LastChanged = nowString()
		s.records[i] = record
		event.ObjectID = record.ID
		event.BeforeValue = redactedDNS01Record(before)
		event.AfterValue = redactedDNS01Record(record)
		s.appendAuditLocked(event)
		return record, nil
	}
	return models.DNSRecord{}, ErrNotFound
}

func (s *SeedStore) SoftDeleteACMEDNS01Record(ctx context.Context, id string, event audit.Event) (models.DNSRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := ctx.Err(); err != nil {
		return models.DNSRecord{}, err
	}

	for i, record := range s.records {
		if record.ID != id {
			continue
		}
		if !isACMEDNS01Record(record) {
			return models.DNSRecord{}, ErrConflict
		}
		if err := s.legacyZoneMutationAllowedLocked(record.ZoneID); err != nil {
			return models.DNSRecord{}, err
		}
		if record.Status == models.RecordStatusDisabled {
			return models.DNSRecord{}, ErrConflict
		}
		before := record
		record.Status = models.RecordStatusDisabled
		record.LastChanged = nowString()
		s.records[i] = record
		event.ObjectID = record.ID
		event.BeforeValue = redactedDNS01Record(before)
		event.AfterValue = redactedDNS01Record(record)
		s.appendAuditLocked(event)
		return record, nil
	}
	return models.DNSRecord{}, ErrNotFound
}

func validACMEDNS01TTL(ttl int) bool {
	return ttl >= acmeDNS01MinTTL && ttl <= acmeDNS01MaxTTL
}

func validACMEDNS01Create(input RecordCreate) bool {
	if input.Type != models.RecordTypeTXT {
		return false
	}
	if input.Status != models.RecordStatusPending && input.Status != models.RecordStatusActive {
		return false
	}
	if !validACMEDNS01Owner(input.Owner) {
		return false
	}
	return validACMEDNS01Name(input.Name) && validACMEDNS01Value(input.Value)
}

func validACMEDNS01Owner(owner string) bool {
	return owner == acmeDNS01RecordOwner
}

func validACMEDNS01Name(name string) bool {
	if strings.TrimSpace(name) != name || (name != "_acme-challenge" && !strings.HasPrefix(name, "_acme-challenge.")) {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if !validACMEDNS01RecordLabel(label) {
			return false
		}
	}
	return true
}

func validACMEDNS01RecordLabel(label string) bool {
	if label == "" || label == "*" || len(label) > 63 || strings.TrimSpace(label) != label || strings.ToLower(label) != label {
		return false
	}
	if label == "_acme-challenge" {
		return true
	}
	if label[0] == '_' {
		if len(label) == 1 || !asciiAlphaNumeric(label[1]) || !asciiAlphaNumeric(label[len(label)-1]) {
			return false
		}
		for index := 2; index < len(label)-1; index++ {
			if !asciiAlphaNumeric(label[index]) && label[index] != '-' {
				return false
			}
		}
		return true
	}
	if !asciiAlphaNumeric(label[0]) || !asciiAlphaNumeric(label[len(label)-1]) {
		return false
	}
	for index := 1; index < len(label)-1; index++ {
		if !asciiAlphaNumeric(label[index]) && label[index] != '-' {
			return false
		}
	}
	return true
}

func asciiAlphaNumeric(char byte) bool {
	return (char >= 'a' && char <= 'z') || (char >= '0' && char <= '9')
}

func validACMEDNS01Value(value string) bool {
	if value == "" || strings.TrimSpace(value) != value || len(value) != acmeDNS01ValueLength {
		return false
	}
	for _, character := range value {
		if (character >= 'a' && character <= 'z') ||
			(character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') ||
			character == '-' ||
			character == '_' {
			continue
		}
		return false
	}
	return true
}

func (s *SeedStore) SearchRecords(ctx context.Context, filter RecordSearchFilter) ([]models.DNSRecord, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
	}

	query := strings.ToLower(strings.TrimSpace(filter.Query))
	recordType := strings.ToUpper(strings.TrimSpace(string(filter.Type)))
	zoneID := strings.TrimSpace(filter.ZoneID)

	s.mu.RLock()
	defer s.mu.RUnlock()

	result := make([]models.DNSRecord, 0)
	for _, record := range s.records {
		if record.Status == models.RecordStatusDisabled && !filter.IncludeDisabled {
			continue
		}
		if zoneID != "" && record.ZoneID != zoneID {
			continue
		}
		if recordType != "" && string(record.Type) != recordType {
			continue
		}
		if query != "" && !recordMatches(record, query) {
			continue
		}
		result = append(result, record)
	}

	return result, nil
}

func (s *SeedStore) CreateChangeRequest(ctx context.Context, input ChangeRequestCreate, event audit.Event) (models.ChangeRequest, error) {
	if err := ctx.Err(); err != nil {
		return models.ChangeRequest{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	now := nowString()
	cr := models.ChangeRequest{
		ID:                   nextID("cr", len(s.changeRequests)+1),
		RequestNumber:        nextRequestNumber(len(s.changeRequests) + 1),
		Title:                strings.TrimSpace(input.Title),
		Description:          strings.TrimSpace(input.Description),
		Status:               models.ChangeRequestStatusDraft,
		Risk:                 models.RiskLow,
		RequesterActorID:     input.RequesterActorID,
		RequesterPrincipalID: input.RequesterPrincipalID,
		RequesterDisplayName: input.RequesterDisplayName,
		Reason:               strings.TrimSpace(input.Reason),
		TicketRef:            strings.TrimSpace(input.TicketRef),
		ZoneID:               strings.TrimSpace(input.ZoneID),
		ZoneName:             strings.TrimSpace(input.ZoneName),
		CreatedAt:            now,
		UpdatedAt:            now,
	}
	cr.Items = assignChangeItemIDs(cr.ID, cloneChangeItems(input.Items), len(s.changeRequests)*100)
	if cr.Title == "" {
		return models.ChangeRequest{}, ErrConflict
	}
	s.changeRequests = append(s.changeRequests, cr)
	event.ObjectID = cr.ID
	event.AfterValue = cr
	s.appendAuditLocked(event)
	return cloneChangeRequest(cr), nil
}

func (s *SeedStore) ListChangeRequests(ctx context.Context, filter ChangeRequestFilter) ([]models.ChangeRequest, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []models.ChangeRequest
	for _, cr := range s.changeRequests {
		if filter.Status != "" && cr.Status != filter.Status {
			continue
		}
		if filter.Risk != "" && cr.Risk != filter.Risk {
			continue
		}
		if filter.Requester != "" && cr.RequesterActorID != filter.Requester {
			continue
		}
		if filter.ZoneID != "" && cr.ZoneID != filter.ZoneID {
			continue
		}
		out = append(out, cloneChangeRequest(cr))
	}
	return out, nil
}

func (s *SeedStore) GetChangeRequest(ctx context.Context, id string) (models.ChangeRequest, error) {
	if err := ctx.Err(); err != nil {
		return models.ChangeRequest{}, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, cr := range s.changeRequests {
		if cr.ID == id {
			return cloneChangeRequest(cr), nil
		}
	}
	return models.ChangeRequest{}, ErrNotFound
}

func (s *SeedStore) UpdateChangeRequest(ctx context.Context, id string, input ChangeRequestUpdate, event audit.Event) (models.ChangeRequest, error) {
	if err := ctx.Err(); err != nil {
		return models.ChangeRequest{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, cr := range s.changeRequests {
		if cr.ID != id {
			continue
		}
		if cr.Status != models.ChangeRequestStatusDraft {
			return models.ChangeRequest{}, ErrConflict
		}
		before := cloneChangeRequest(cr)
		if input.Title != nil {
			cr.Title = strings.TrimSpace(*input.Title)
		}
		if input.Description != nil {
			cr.Description = strings.TrimSpace(*input.Description)
		}
		if input.Reason != nil {
			cr.Reason = strings.TrimSpace(*input.Reason)
		}
		if input.TicketRef != nil {
			cr.TicketRef = strings.TrimSpace(*input.TicketRef)
		}
		if input.ZoneID != nil {
			cr.ZoneID = strings.TrimSpace(*input.ZoneID)
		}
		if input.ZoneName != nil {
			cr.ZoneName = strings.TrimSpace(*input.ZoneName)
		}
		if input.Items != nil {
			cr.Items = assignChangeItemIDs(cr.ID, cloneChangeItems(*input.Items), i*100)
		}
		cr.UpdatedAt = nowString()
		s.changeRequests[i] = cr
		event.ObjectID = cr.ID
		event.BeforeValue = before
		event.AfterValue = cr
		s.appendAuditLocked(event)
		return cloneChangeRequest(cr), nil
	}
	return models.ChangeRequest{}, ErrNotFound
}

func (s *SeedStore) SubmitChangeRequest(ctx context.Context, id string, input ChangeRequestSubmit, event audit.Event) (models.ChangeRequest, error) {
	if err := ctx.Err(); err != nil {
		return models.ChangeRequest{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, cr := range s.changeRequests {
		if cr.ID != id {
			continue
		}
		if cr.Status != models.ChangeRequestStatusDraft && cr.Status != models.ChangeRequestStatusSubmitted {
			return models.ChangeRequest{}, ErrConflict
		}
		before := cloneChangeRequest(cr)
		now := nowString()
		cr.Status = input.Status
		cr.Risk = input.Risk
		cr.Diff = &input.Diff
		cr.RiskAssessment = &input.RiskAssessment
		cr.RollbackPlan = &input.RollbackPlan
		cr.ValidationResult = &input.ValidationResult
		if len(input.Items) > 0 {
			cr.Items = assignChangeItemIDs(cr.ID, cloneChangeItems(input.Items), i*100)
		}
		cr.ApprovalSummary = cloneApprovalSummary(&input.ApprovalSummary)
		cr.SubmittedAt = now
		cr.UpdatedAt = now
		if input.Status == models.ChangeRequestStatusApproved {
			cr.ApprovedAt = now
		}
		s.changeRequests[i] = cr
		event.ObjectID = cr.ID
		event.BeforeValue = before
		event.AfterValue = cr
		event.Diff = input.Diff
		s.appendAuditLocked(event)
		return cloneChangeRequest(cr), nil
	}
	return models.ChangeRequest{}, ErrNotFound
}

func (s *SeedStore) AddApproval(ctx context.Context, id string, input ApprovalCreate, event audit.Event) (models.ChangeRequest, error) {
	if err := ctx.Err(); err != nil {
		return models.ChangeRequest{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, cr := range s.changeRequests {
		if cr.ID != id {
			continue
		}
		if cr.Status != models.ChangeRequestStatusPendingApproval {
			return models.ChangeRequest{}, ErrConflict
		}
		if !s.reserveDecisionKeyLocked(id, input, event) {
			return models.ChangeRequest{}, ErrConflict
		}
		before := cloneChangeRequest(cr)
		now := nowString()
		decision := models.ApprovalDecision{
			ID:                  nextID("approval", len(cr.Approvals)+1),
			ChangeRequestID:     cr.ID,
			Decision:            "approved",
			ApproverActorID:     input.ActorID,
			ApproverPrincipalID: input.PrincipalID,
			ApproverDisplayName: input.DisplayName,
			Note:                input.Note,
			CreatedAt:           now,
		}
		cr.Approvals = append(cr.Approvals, decision)
		cr.ApprovalSummary = approvalSummaryForRequest(cr, input.RequiredApprovals)
		if cr.ApprovalSummary != nil && cr.ApprovalSummary.QuorumSatisfied {
			cr.Status = models.ChangeRequestStatusApproved
			cr.ApprovedAt = now
		}
		cr.ApproverActorID = input.ActorID
		cr.ApproverDisplayName = input.DisplayName
		cr.UpdatedAt = now
		s.changeRequests[i] = cr
		event.ObjectID = cr.ID
		event.BeforeValue = before
		event.AfterValue = cr
		s.appendAuditLocked(event)
		return cloneChangeRequest(cr), nil
	}
	return models.ChangeRequest{}, ErrNotFound
}

func (s *SeedStore) RejectChangeRequest(ctx context.Context, id string, input ApprovalCreate, event audit.Event) (models.ChangeRequest, error) {
	if err := ctx.Err(); err != nil {
		return models.ChangeRequest{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, cr := range s.changeRequests {
		if cr.ID != id {
			continue
		}
		if cr.Status != models.ChangeRequestStatusPendingApproval && cr.Status != models.ChangeRequestStatusApproved {
			return models.ChangeRequest{}, ErrConflict
		}
		if !s.reserveDecisionKeyLocked(id, input, event) {
			return models.ChangeRequest{}, ErrConflict
		}
		before := cloneChangeRequest(cr)
		now := nowString()
		decision := models.ApprovalDecision{
			ID:                  nextID("approval", len(cr.Approvals)+1),
			ChangeRequestID:     cr.ID,
			Decision:            "rejected",
			ApproverActorID:     input.ActorID,
			ApproverPrincipalID: input.PrincipalID,
			ApproverDisplayName: input.DisplayName,
			Note:                input.Note,
			CreatedAt:           now,
		}
		cr.Approvals = append(cr.Approvals, decision)
		cr.ApprovalSummary = approvalSummaryForRequest(cr, input.RequiredApprovals)
		cr.Status = models.ChangeRequestStatusRejected
		cr.ApproverActorID = input.ActorID
		cr.ApproverDisplayName = input.DisplayName
		cr.RejectedAt = now
		cr.UpdatedAt = now
		s.changeRequests[i] = cr
		event.ObjectID = cr.ID
		event.BeforeValue = before
		event.AfterValue = cr
		s.appendAuditLocked(event)
		return cloneChangeRequest(cr), nil
	}
	return models.ChangeRequest{}, ErrNotFound
}

func (s *SeedStore) reserveDecisionKeyLocked(id string, input ApprovalCreate, event audit.Event) bool {
	key := strings.TrimSpace(event.IdempotencyKey)
	if key == "" {
		return true
	}
	principalID := strings.TrimSpace(input.PrincipalID)
	if principalID == "" {
		principalID = strings.TrimSpace(input.ActorID)
	}
	compoundKey := principalID + "\x00" + key
	if s.decisionKeys == nil {
		s.decisionKeys = map[string]string{}
	}
	if _, exists := s.decisionKeys[compoundKey]; exists {
		return false
	}
	s.decisionKeys[compoundKey] = id
	return true
}

func (s *SeedStore) CancelChangeRequest(ctx context.Context, id string, event audit.Event) (models.ChangeRequest, error) {
	if err := ctx.Err(); err != nil {
		return models.ChangeRequest{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, cr := range s.changeRequests {
		if cr.ID != id {
			continue
		}
		if cr.Status == models.ChangeRequestStatusSucceeded || cr.Status == models.ChangeRequestStatusExecuting || cr.Status == models.ChangeRequestStatusRejected {
			return models.ChangeRequest{}, ErrConflict
		}
		before := cloneChangeRequest(cr)
		cr.Status = models.ChangeRequestStatusCancelled
		cr.UpdatedAt = nowString()
		s.changeRequests[i] = cr
		if job := s.workflowScheduleJobs[cr.ID]; job != nil {
			job.Status = WorkflowScheduleJobCancelled
			clearSeedWorkflowScheduleClaim(job)
		}
		event.ObjectID = cr.ID
		event.BeforeValue = before
		event.AfterValue = cr
		s.appendAuditLocked(event)
		return cloneChangeRequest(cr), nil
	}
	return models.ChangeRequest{}, ErrNotFound
}

func (s *SeedStore) ScheduleChangeRequest(ctx context.Context, id string, scheduledFor time.Time, event audit.Event) (models.ChangeRequest, error) {
	if err := ctx.Err(); err != nil {
		return models.ChangeRequest{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, cr := range s.changeRequests {
		if cr.ID != id {
			continue
		}
		if cr.Status != models.ChangeRequestStatusApproved {
			return models.ChangeRequest{}, ErrConflict
		}
		before := cloneChangeRequest(cr)
		cr.Status = models.ChangeRequestStatusScheduled
		cr.ScheduledFor = scheduledFor.UTC().Format(time.RFC3339Nano)
		cr.UpdatedAt = nowString()
		s.changeRequests[i] = cr
		now := time.Now().UTC()
		s.workflowScheduleJobs[cr.ID] = &seedWorkflowScheduleJob{
			JobID:           "schedule-job-" + cr.ID,
			ChangeRequestID: cr.ID,
			ZoneID:          cr.ZoneID,
			ScheduledFor:    scheduledFor.UTC(),
			Status:          WorkflowScheduleJobQueued,
			ExecutionKey:    "workflow-scheduler-" + cr.ID,
			AvailableAt:     scheduledFor.UTC(),
			MaxAttempts:     DefaultWorkflowSchedulerMaxAttempts,
			CreatedAt:       now,
		}
		event.ObjectID = cr.ID
		event.BeforeValue = before
		event.AfterValue = cr
		s.appendAuditLocked(event)
		return cloneChangeRequest(cr), nil
	}
	return models.ChangeRequest{}, ErrNotFound
}

func (s *SeedStore) UnscheduleChangeRequest(ctx context.Context, id string, event audit.Event) (models.ChangeRequest, error) {
	if err := ctx.Err(); err != nil {
		return models.ChangeRequest{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, cr := range s.changeRequests {
		if cr.ID != id {
			continue
		}
		if cr.Status != models.ChangeRequestStatusScheduled {
			return models.ChangeRequest{}, ErrConflict
		}
		before := cloneChangeRequest(cr)
		cr.Status = models.ChangeRequestStatusApproved
		cr.ScheduledFor = ""
		cr.UpdatedAt = nowString()
		s.changeRequests[i] = cr
		if job := s.workflowScheduleJobs[cr.ID]; job != nil {
			job.Status = WorkflowScheduleJobCancelled
			clearSeedWorkflowScheduleClaim(job)
		}
		event.ObjectID = cr.ID
		event.BeforeValue = before
		event.AfterValue = cr
		s.appendAuditLocked(event)
		return cloneChangeRequest(cr), nil
	}
	return models.ChangeRequest{}, ErrNotFound
}

func (s *SeedStore) ListScheduledChangeRequests(ctx context.Context, dueOnly bool) ([]models.ChangeRequest, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]models.ChangeRequest, 0)
	now := time.Now().UTC()
	for _, cr := range s.changeRequests {
		if cr.Status != models.ChangeRequestStatusScheduled {
			continue
		}
		if dueOnly {
			scheduled, err := time.Parse(time.RFC3339Nano, cr.ScheduledFor)
			if err != nil || scheduled.After(now) {
				continue
			}
		}
		out = append(out, cloneChangeRequest(cr))
	}
	return out, nil
}

func (s *SeedStore) ClaimDueWorkflowScheduleJobs(ctx context.Context, owner string, now time.Time, leaseDuration time.Duration, limit int, event audit.Event) ([]WorkflowScheduleClaim, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !validWorkflowScheduleClaimBounds(owner, leaseDuration, limit) || !validWorkflowScheduleOperationTime(now) || !validWorkflowScheduleClaimAudit(event, owner) {
		return nil, ErrConflict
	}
	now = now.UTC()
	s.mu.Lock()
	defer s.mu.Unlock()

	jobs := make([]*seedWorkflowScheduleJob, 0, len(s.workflowScheduleJobs))
	for _, job := range s.workflowScheduleJobs {
		jobs = append(jobs, job)
	}
	sort.Slice(jobs, func(i, j int) bool {
		if jobs[i].ScheduledFor.Equal(jobs[j].ScheduledFor) {
			if jobs[i].CreatedAt.Equal(jobs[j].CreatedAt) {
				return jobs[i].JobID < jobs[j].JobID
			}
			return jobs[i].CreatedAt.Before(jobs[j].CreatedAt)
		}
		return jobs[i].ScheduledFor.Before(jobs[j].ScheduledFor)
	})

	claims := make([]WorkflowScheduleClaim, 0, limit)
	for _, job := range jobs {
		if len(claims) >= limit {
			break
		}
		if !seedWorkflowScheduleJobDue(job, now) || seedWorkflowScheduleJobBlocked(jobs, job, now) {
			continue
		}
		cr, ok := seedChangeRequestByID(s.changeRequests, job.ChangeRequestID)
		if !ok || cr.Status != models.ChangeRequestStatusScheduled {
			continue
		}
		persistedScheduledFor, err := time.Parse(time.RFC3339Nano, cr.ScheduledFor)
		if err != nil || !persistedScheduledFor.Equal(job.ScheduledFor) {
			continue
		}
		if job.AttemptCount >= job.MaxAttempts {
			job.Status = WorkflowScheduleJobDead
			clearSeedWorkflowScheduleClaim(job)
			continue
		}
		token, err := newSeedWorkflowScheduleClaimToken()
		if err != nil {
			return nil, err
		}
		job.Status = WorkflowScheduleJobClaimed
		job.ClaimedBy = owner
		job.ClaimToken = token
		job.ClaimExpiresAt = now.Add(leaseDuration)
		job.AttemptCount++
		claim := WorkflowScheduleClaim{
			JobID:           job.JobID,
			ChangeRequestID: job.ChangeRequestID,
			ZoneID:          job.ZoneID,
			ScheduledFor:    job.ScheduledFor,
			ExecutionKey:    job.ExecutionKey,
			ClaimToken:      token,
			Attempt:         job.AttemptCount,
			MaxAttempts:     job.MaxAttempts,
		}
		s.appendAuditLocked(workflowScheduleClaimAuditEvent(event, claim, owner))
		claims = append(claims, claim)
	}
	return claims, nil
}

func (s *SeedStore) FinishWorkflowScheduleJob(ctx context.Context, claim WorkflowScheduleClaim, finish WorkflowScheduleFinish, event audit.Event) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !validWorkflowScheduleClaim(claim) || !validWorkflowScheduleFinish(finish) {
		return ErrConflict
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	job := s.workflowScheduleJobs[claim.ChangeRequestID]
	if job == nil {
		return ErrNotFound
	}
	if job.JobID != claim.JobID || job.Status != WorkflowScheduleJobClaimed || job.ClaimToken != claim.ClaimToken {
		return ErrConflict
	}
	if !workflowScheduleClaimMatches(claim, job.JobID, job.ChangeRequestID, job.ZoneID, job.ScheduledFor, job.ExecutionKey, job.AttemptCount, job.MaxAttempts) {
		return ErrConflict
	}
	status := finish.Status
	if status == WorkflowScheduleJobRetry && job.AttemptCount >= job.MaxAttempts {
		status = WorkflowScheduleJobDead
	}
	if !validWorkflowScheduleFinishAudit(status, finish, event, job.ChangeRequestID, job.ExecutionKey) {
		return ErrConflict
	}
	availableAt := workflowScheduleFinishAvailableAt(status, job.AvailableAt, finish)
	job.Status = status
	job.LastErrorCode = strings.TrimSpace(finish.ErrorCode)
	job.LastError = strings.TrimSpace(finish.ErrorMessage)
	if status == WorkflowScheduleJobRetry {
		job.AvailableAt = availableAt
	}
	clearSeedWorkflowScheduleClaim(job)
	event.ObjectID = job.ChangeRequestID
	event.AfterValue = map[string]any{
		"jobId": job.JobID, "status": job.Status, "attempt": job.AttemptCount,
		"maxAttempts": job.MaxAttempts, "availableAt": availableAt.Format(time.RFC3339Nano),
	}
	s.appendAuditLocked(event)
	return nil
}

func (s *SeedStore) RecoverWorkflowScheduleJobs(ctx context.Context, now time.Time, event audit.Event) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if !validWorkflowScheduleRecoveryTime(now) || !validWorkflowScheduleRecoveryAudit(event) {
		return 0, ErrConflict
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	recovered := 0
	for _, job := range s.workflowScheduleJobs {
		if job.Status != WorkflowScheduleJobQueued && job.Status != WorkflowScheduleJobRetry && job.Status != WorkflowScheduleJobClaimed {
			continue
		}
		cr, ok := seedChangeRequestByID(s.changeRequests, job.ChangeRequestID)
		scheduleMatches := false
		if ok && cr.Status == models.ChangeRequestStatusScheduled && cr.ScheduledFor != "" {
			persistedScheduledFor, err := time.Parse(time.RFC3339Nano, cr.ScheduledFor)
			scheduleMatches = err == nil && persistedScheduledFor.Equal(job.ScheduledFor)
		}
		if job.Status == WorkflowScheduleJobClaimed && job.ClaimExpiresAt.After(now) {
			continue
		}
		if job.Status != WorkflowScheduleJobClaimed && scheduleMatches {
			continue
		}
		reason := "state_diverged"
		job.LastErrorCode = ""
		job.LastError = ""
		if job.Status == WorkflowScheduleJobClaimed && scheduleMatches {
			reason = "claim_expired"
			job.LastErrorCode = "SCHEDULER_CLAIM_EXPIRED"
			job.LastError = "scheduler claim expired before completion"
			if job.AttemptCount < job.MaxAttempts {
				job.Status = WorkflowScheduleJobRetry
				job.AvailableAt = now.UTC()
			} else {
				job.Status = WorkflowScheduleJobDead
			}
		} else if ok && cr.Status == models.ChangeRequestStatusSucceeded {
			job.Status = WorkflowScheduleJobCompleted
		} else if ok && cr.Status == models.ChangeRequestStatusApproved {
			job.Status = WorkflowScheduleJobCancelled
		} else {
			job.Status = WorkflowScheduleJobDead
			job.LastErrorCode = "SCHEDULER_RECOVERY_REQUIRES_RECONCILIATION"
			job.LastError = "scheduled execution left the queued state before its durable job completed"
		}
		clearSeedWorkflowScheduleClaim(job)
		recovered++
		recoveryEvent := event
		recoveryEvent.ObjectID = job.ChangeRequestID
		if job.LastErrorCode != "" {
			recoveryEvent.Result = "failure"
			recoveryEvent.ErrorCode = job.LastErrorCode
			recoveryEvent.ErrorMessage = job.LastError
		}
		recoveryEvent.AfterValue = map[string]any{
			"jobId": job.JobID, "status": job.Status, "reason": reason,
			"recoveredAt": now.UTC().Format(time.RFC3339Nano),
		}
		s.appendAuditLocked(recoveryEvent)
	}
	return recovered, nil
}

func seedWorkflowScheduleJobDue(job *seedWorkflowScheduleJob, now time.Time) bool {
	switch job.Status {
	case WorkflowScheduleJobQueued, WorkflowScheduleJobRetry:
		return !job.ScheduledFor.After(now) && !job.AvailableAt.After(now)
	case WorkflowScheduleJobClaimed:
		return !job.ClaimExpiresAt.IsZero() && !job.ClaimExpiresAt.After(now)
	default:
		return false
	}
}

func seedWorkflowScheduleJobBlocked(jobs []*seedWorkflowScheduleJob, candidate *seedWorkflowScheduleJob, now time.Time) bool {
	for _, job := range jobs {
		if job == candidate || candidate.ZoneID == "" || job.ZoneID != candidate.ZoneID {
			continue
		}
		if job.Status == WorkflowScheduleJobClaimed && job.ClaimExpiresAt.After(now) {
			return true
		}
		if job.Status != WorkflowScheduleJobQueued && job.Status != WorkflowScheduleJobRetry && job.Status != WorkflowScheduleJobClaimed {
			continue
		}
		if job.ScheduledFor.Before(candidate.ScheduledFor) || (job.ScheduledFor.Equal(candidate.ScheduledFor) && job.CreatedAt.Before(candidate.CreatedAt)) {
			return true
		}
	}
	return false
}

func clearSeedWorkflowScheduleClaim(job *seedWorkflowScheduleJob) {
	job.ClaimedBy = ""
	job.ClaimToken = ""
	job.ClaimExpiresAt = time.Time{}
}

func seedChangeRequestByID(requests []models.ChangeRequest, id string) (models.ChangeRequest, bool) {
	for _, cr := range requests {
		if cr.ID == id {
			return cr, true
		}
	}
	return models.ChangeRequest{}, false
}

func newSeedWorkflowScheduleClaimToken() (string, error) {
	value := make([]byte, 16)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return hex.EncodeToString(value), nil
}

func newNodeDesiredStateClaimToken() (raw string, tokenHash string, err error) {
	value := make([]byte, 32)
	if _, err := rand.Read(value); err != nil {
		return "", "", err
	}
	raw = "ndc_" + hex.EncodeToString(value)
	return raw, hashNodeDesiredStateClaimToken(raw), nil
}

func hashNodeDesiredStateClaimToken(raw string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(raw)))
	return hex.EncodeToString(sum[:])
}

func nodeDesiredStateClaimTokenMatches(storedHash string, raw string) bool {
	want, err := hex.DecodeString(strings.TrimSpace(storedHash))
	if err != nil {
		return false
	}
	got, err := hex.DecodeString(hashNodeDesiredStateClaimToken(raw))
	if err != nil || len(want) != len(got) {
		return false
	}
	return subtle.ConstantTimeCompare(want, got) == 1
}

func nodeDesiredStateRetryBackoff(taskID string, attempt int) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	exponent := attempt - 1
	if exponent > 6 {
		exponent = 6
	}
	base := time.Second * time.Duration(1<<exponent)
	sum := sha256.Sum256([]byte(taskID + ":" + itoa(attempt)))
	jitter := time.Duration(sum[0]%26) * base / 100
	return base + jitter
}

func (s *SeedStore) MarkChangeRequestStale(ctx context.Context, id string, event audit.Event) (models.ChangeRequest, error) {
	if err := ctx.Err(); err != nil {
		return models.ChangeRequest{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, cr := range s.changeRequests {
		if cr.ID != id {
			continue
		}
		before := cloneChangeRequest(cr)
		cr.StaleDiffDetected = true
		cr.UpdatedAt = nowString()
		s.changeRequests[i] = cr
		event.ObjectID = cr.ID
		event.BeforeValue = before
		event.AfterValue = cr
		s.appendAuditLocked(event)
		return cloneChangeRequest(cr), nil
	}
	return models.ChangeRequest{}, ErrNotFound
}

func (s *SeedStore) RecordExecutionStart(ctx context.Context, id string, condition ExecutionStartCondition, result models.ExecutionResult, desiredState []DesiredStateMutation, event audit.Event) (models.ChangeRequest, error) {
	if err := ctx.Err(); err != nil {
		return models.ChangeRequest{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, cr := range s.changeRequests {
		if cr.ID != id {
			continue
		}
		if !executionStartEligible(cr, condition, time.Now().UTC()) {
			return models.ChangeRequest{}, ErrConflict
		}
		if event.IdempotencyKey != "" {
			if s.executionKeys == nil {
				s.executionKeys = map[string]string{}
			}
			if _, ok := s.executionKeys[event.IdempotencyKey]; ok {
				return models.ChangeRequest{}, ErrDuplicate
			}
		}
		before := cloneChangeRequest(cr)
		if event.IdempotencyKey != "" {
			s.executionKeys[event.IdempotencyKey] = id
		}
		zonesBefore := append([]models.Zone(nil), s.zones...)
		recordsBefore := append([]models.DNSRecord(nil), s.records...)
		resolvedDesiredState := cloneDesiredStateMutations(desiredState)
		for index := range resolvedDesiredState {
			if err := s.applyDesiredStateLocked(&resolvedDesiredState[index]); err != nil {
				s.zones = zonesBefore
				s.records = recordsBefore
				if event.IdempotencyKey != "" {
					delete(s.executionKeys, event.IdempotencyKey)
				}
				return models.ChangeRequest{}, err
			}
		}
		now := nowString()
		executionID := nextID("workflow-execution", len(s.workflowExecutionOutbox)+1)
		s.workflowExecutionOutbox[id] = WorkflowExecutionOutbox{
			ID:                  nextID("workflow-outbox", len(s.workflowExecutionOutbox)+1),
			WorkflowExecutionID: executionID,
			ChangeRequestID:     id,
			Provider:            result.Provider,
			Status:              WorkflowExecutionOutboxPending,
			IdempotencyKey:      event.IdempotencyKey,
			DesiredState:        cloneDesiredStateMutations(resolvedDesiredState),
			CreatedAt:           now,
			UpdatedAt:           now,
		}
		cr.Status = models.ChangeRequestStatusExecuting
		cr.ExecutionResult = &result
		cr.UpdatedAt = nowString()
		s.changeRequests[i] = cr
		event.ObjectID = cr.ID
		event.BeforeValue = before
		event.AfterValue = cr
		s.appendAuditLocked(event)
		return cloneChangeRequest(cr), nil
	}
	return models.ChangeRequest{}, ErrNotFound
}

func (s *SeedStore) GetWorkflowExecutionByIdempotencyKey(ctx context.Context, idempotencyKey string) (WorkflowExecutionIdempotency, error) {
	if err := ctx.Err(); err != nil {
		return WorkflowExecutionIdempotency{}, err
	}
	key := strings.TrimSpace(idempotencyKey)
	if key == "" {
		return WorkflowExecutionIdempotency{}, ErrNotFound
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for changeRequestID, outbox := range s.workflowExecutionOutbox {
		if outbox.IdempotencyKey == key {
			return WorkflowExecutionIdempotency{
				ChangeRequestID: changeRequestID,
				Status:          outbox.Status,
			}, nil
		}
	}
	return WorkflowExecutionIdempotency{}, ErrNotFound
}

func (s *SeedStore) MarkWorkflowExecutionDispatching(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	outbox, ok := s.workflowExecutionOutbox[id]
	if !ok {
		return ErrNotFound
	}
	var foundExecutingRequest bool
	for _, cr := range s.changeRequests {
		if cr.ID != id {
			continue
		}
		if cr.Status != models.ChangeRequestStatusExecuting {
			return ErrConflict
		}
		foundExecutingRequest = true
		break
	}
	if !foundExecutingRequest {
		return ErrConflict
	}
	if outbox.Status != WorkflowExecutionOutboxPending {
		return ErrConflict
	}
	now := nowString()
	outbox.Status = WorkflowExecutionOutboxDispatching
	outbox.DispatchStartedAt = now
	outbox.UpdatedAt = now
	s.workflowExecutionOutbox[id] = outbox
	attemptNumber := len(s.workflowExecutionAttempts[id]) + 1
	s.workflowExecutionAttempts[id] = append(s.workflowExecutionAttempts[id], WorkflowExecutionAttempt{
		ID:                  nextID("workflow-attempt-"+id, attemptNumber),
		WorkflowOutboxID:    outbox.ID,
		WorkflowExecutionID: outbox.WorkflowExecutionID,
		ChangeRequestID:     id,
		Provider:            outbox.Provider,
		Attempt:             attemptNumber,
		Status:              WorkflowExecutionAttemptDispatching,
		Result: models.ExecutionResult{
			ChangeRequestID: id,
			Type:            "execute",
			Status:          "started",
			Provider:        outbox.Provider,
		},
		StartedAt: now,
	})
	return nil
}

func (s *SeedStore) GetWorkflowExecutionOutbox(ctx context.Context, id string) (WorkflowExecutionOutbox, error) {
	if err := ctx.Err(); err != nil {
		return WorkflowExecutionOutbox{}, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	outbox, ok := s.workflowExecutionOutbox[id]
	if !ok {
		return WorkflowExecutionOutbox{}, ErrNotFound
	}
	outbox.DesiredState = cloneDesiredStateMutations(outbox.DesiredState)
	return outbox, nil
}

func (s *SeedStore) ListWorkflowExecutionAttempts(ctx context.Context, id string) ([]WorkflowExecutionAttempt, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if _, ok := s.workflowExecutionOutbox[id]; !ok {
		return nil, ErrNotFound
	}
	attempts := append([]WorkflowExecutionAttempt(nil), s.workflowExecutionAttempts[id]...)
	for i := range attempts {
		attempts[i].Result.ItemResults = append([]models.ExecutionItemResult(nil), attempts[i].Result.ItemResults...)
	}
	return attempts, nil
}

func (s *SeedStore) finishWorkflowExecutionAttemptLocked(id string, status WorkflowExecutionAttemptStatus, result models.ExecutionResult, errorCode string, errorMessage string, finishedAt string) error {
	attempts := s.workflowExecutionAttempts[id]
	if len(attempts) == 0 {
		return ErrNotFound
	}
	index := len(attempts) - 1
	if attempts[index].Status != WorkflowExecutionAttemptDispatching {
		return ErrConflict
	}
	attempts[index].Status = status
	attempts[index].Result = result
	attempts[index].Result.ItemResults = append([]models.ExecutionItemResult(nil), result.ItemResults...)
	attempts[index].ErrorCode = errorCode
	attempts[index].ErrorMessage = errorMessage
	attempts[index].FinishedAt = finishedAt
	s.workflowExecutionAttempts[id] = attempts
	return nil
}

func executionStartEligible(cr models.ChangeRequest, condition ExecutionStartCondition, now time.Time) bool {
	if cr.Status != condition.ExpectedStatus {
		return false
	}
	switch condition.ExpectedStatus {
	case models.ChangeRequestStatusApproved:
		return condition.ExpectedScheduledFor.IsZero()
	case models.ChangeRequestStatusScheduled:
		if condition.ExpectedScheduledFor.IsZero() || cr.ScheduledFor == "" {
			return false
		}
		scheduledFor, err := time.Parse(time.RFC3339Nano, cr.ScheduledFor)
		return err == nil && scheduledFor.Equal(condition.ExpectedScheduledFor) && !scheduledFor.After(now)
	default:
		return false
	}
}

func (s *SeedStore) RecordExecutionSuccess(ctx context.Context, id string, result models.ExecutionResult, event audit.Event) (models.ChangeRequest, error) {
	if err := ctx.Err(); err != nil {
		return models.ChangeRequest{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, cr := range s.changeRequests {
		if cr.ID != id {
			continue
		}
		if cr.Status != models.ChangeRequestStatusExecuting {
			return models.ChangeRequest{}, ErrConflict
		}
		outbox, ok := s.workflowExecutionOutbox[id]
		if !ok {
			return models.ChangeRequest{}, ErrNotFound
		}
		if outbox.Status != WorkflowExecutionOutboxDispatching {
			return models.ChangeRequest{}, ErrConflict
		}
		before := cloneChangeRequest(cr)
		now := nowString()
		if err := s.finishWorkflowExecutionAttemptLocked(id, WorkflowExecutionAttemptSucceeded, result, "", "", now); err != nil {
			return models.ChangeRequest{}, err
		}
		cr.Status = models.ChangeRequestStatusSucceeded
		cr.ExecutionResult = &result
		cr.Items = applyExecutionItemResults(cr.Items, result.ItemResults)
		cr.RollbackEligible = hasAppliedItem(result.ItemResults)
		cr.ExecutedAt = now
		cr.UpdatedAt = now
		s.changeRequests[i] = cr
		outbox.Status = WorkflowExecutionOutboxSucceeded
		outbox.CompletedAt = now
		outbox.UpdatedAt = now
		s.workflowExecutionOutbox[id] = outbox
		event.ObjectID = cr.ID
		event.BeforeValue = before
		event.AfterValue = cr
		s.appendAuditLocked(event)
		return cloneChangeRequest(cr), nil
	}
	return models.ChangeRequest{}, ErrNotFound
}

func (s *SeedStore) RecordExecutionFailure(ctx context.Context, id string, result models.ExecutionResult, event audit.Event) (models.ChangeRequest, error) {
	if err := ctx.Err(); err != nil {
		return models.ChangeRequest{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, cr := range s.changeRequests {
		if cr.ID != id {
			continue
		}
		if cr.Status != models.ChangeRequestStatusExecuting {
			return models.ChangeRequest{}, ErrConflict
		}
		outbox, ok := s.workflowExecutionOutbox[id]
		if !ok {
			return models.ChangeRequest{}, ErrNotFound
		}
		if outbox.Status != WorkflowExecutionOutboxPending && outbox.Status != WorkflowExecutionOutboxDispatching {
			return models.ChangeRequest{}, ErrConflict
		}
		before := cloneChangeRequest(cr)
		now := nowString()
		if outbox.Status == WorkflowExecutionOutboxDispatching {
			if err := s.finishWorkflowExecutionAttemptLocked(id, WorkflowExecutionAttemptFailed, result, event.ErrorCode, result.Message, now); err != nil {
				return models.ChangeRequest{}, err
			}
		}
		cr.Status = models.ChangeRequestStatusFailed
		cr.ExecutionResult = &result
		cr.Items = applyExecutionItemResults(cr.Items, result.ItemResults)
		cr.RollbackEligible = hasAppliedItem(result.ItemResults)
		cr.ExecutedAt = now
		cr.UpdatedAt = now
		s.changeRequests[i] = cr
		outbox.Status = WorkflowExecutionOutboxFailed
		outbox.LastErrorCode = event.ErrorCode
		outbox.LastErrorMessage = result.Message
		outbox.CompletedAt = now
		outbox.UpdatedAt = now
		s.workflowExecutionOutbox[id] = outbox
		event.ObjectID = cr.ID
		event.BeforeValue = before
		event.AfterValue = cr
		s.appendAuditLocked(event)
		return cloneChangeRequest(cr), nil
	}
	return models.ChangeRequest{}, ErrNotFound
}

func (s *SeedStore) RecordExecutionAmbiguous(ctx context.Context, id string, result models.ExecutionResult, event audit.Event) (models.ChangeRequest, error) {
	if err := ctx.Err(); err != nil {
		return models.ChangeRequest{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, cr := range s.changeRequests {
		if cr.ID != id {
			continue
		}
		if cr.Status != models.ChangeRequestStatusExecuting {
			return models.ChangeRequest{}, ErrConflict
		}
		outbox, ok := s.workflowExecutionOutbox[id]
		if !ok {
			return models.ChangeRequest{}, ErrNotFound
		}
		if outbox.Status != WorkflowExecutionOutboxDispatching {
			return models.ChangeRequest{}, ErrConflict
		}
		before := cloneChangeRequest(cr)
		now := nowString()
		if err := s.finishWorkflowExecutionAttemptLocked(id, WorkflowExecutionAttemptAmbiguous, result, event.ErrorCode, result.Message, now); err != nil {
			return models.ChangeRequest{}, err
		}
		cr.Status = models.ChangeRequestStatusFailed
		cr.ExecutionResult = &result
		cr.RollbackEligible = false
		cr.ExecutedAt = now
		cr.UpdatedAt = now
		s.changeRequests[i] = cr
		outbox.Status = WorkflowExecutionOutboxAmbiguous
		outbox.LastErrorCode = event.ErrorCode
		outbox.LastErrorMessage = result.Message
		outbox.CompletedAt = now
		outbox.UpdatedAt = now
		s.workflowExecutionOutbox[id] = outbox
		event.ObjectID = cr.ID
		event.BeforeValue = before
		event.AfterValue = cr
		s.appendAuditLocked(event)
		return cloneChangeRequest(cr), nil
	}
	return models.ChangeRequest{}, ErrNotFound
}

func (s *SeedStore) RecoverWorkflowExecutionOutbox(ctx context.Context, staleBefore time.Time, event audit.Event) (WorkflowExecutionRecovery, error) {
	if err := ctx.Err(); err != nil {
		return WorkflowExecutionRecovery{}, err
	}
	staleBefore = staleBefore.UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	var recovered WorkflowExecutionRecovery
	for id, outbox := range s.workflowExecutionOutbox {
		if !seedOutboxStale(outbox, staleBefore) {
			continue
		}
		for i, cr := range s.changeRequests {
			if cr.ID != id || cr.Status != models.ChangeRequestStatusExecuting {
				continue
			}
			before := cloneChangeRequest(cr)
			now := nowString()
			resultStatus := "failed"
			outboxStatus := WorkflowExecutionOutboxFailed
			errorCode := "PROVIDER_DISPATCH_NOT_STARTED"
			message := "provider dispatch did not start before the recovery deadline"
			if outbox.Status == WorkflowExecutionOutboxDispatching {
				resultStatus = "unknown"
				outboxStatus = WorkflowExecutionOutboxAmbiguous
				errorCode = "PROVIDER_OUTCOME_REQUIRES_RECONCILIATION"
				message = "provider dispatch ended without a durable result; reconciliation is required"
				recovered.Ambiguous++
			} else {
				recovered.PendingFailed++
			}
			result := models.ExecutionResult{
				ChangeRequestID: cr.ID,
				Type:            "execute",
				Status:          resultStatus,
				Provider:        outbox.Provider,
				FinishedAt:      now,
				Message:         message,
			}
			if outbox.Status == WorkflowExecutionOutboxDispatching {
				if err := s.finishWorkflowExecutionAttemptLocked(id, WorkflowExecutionAttemptAmbiguous, result, errorCode, message, now); err != nil {
					return WorkflowExecutionRecovery{}, err
				}
			}
			cr.Status = models.ChangeRequestStatusFailed
			cr.ExecutionResult = &result
			cr.RollbackEligible = false
			cr.ExecutedAt = now
			cr.UpdatedAt = now
			s.changeRequests[i] = cr
			outbox.Status = outboxStatus
			outbox.LastErrorCode = errorCode
			outbox.LastErrorMessage = message
			outbox.CompletedAt = now
			outbox.UpdatedAt = now
			s.workflowExecutionOutbox[id] = outbox
			recoveryEvent := event
			recoveryEvent.ObjectID = cr.ID
			recoveryEvent.IdempotencyKey = event.IdempotencyKey + "-" + outbox.ID
			recoveryEvent.Result = "failure"
			recoveryEvent.ErrorCode = errorCode
			recoveryEvent.ErrorMessage = message
			recoveryEvent.BeforeValue = before
			recoveryEvent.AfterValue = cr
			s.appendAuditLocked(recoveryEvent)
			break
		}
	}
	return recovered, nil
}

func seedOutboxStale(outbox WorkflowExecutionOutbox, staleBefore time.Time) bool {
	var timestamp string
	switch outbox.Status {
	case WorkflowExecutionOutboxPending:
		timestamp = outbox.CreatedAt
	case WorkflowExecutionOutboxDispatching:
		timestamp = outbox.DispatchStartedAt
	default:
		return false
	}
	parsed, err := time.Parse(time.RFC3339Nano, timestamp)
	return err == nil && !parsed.After(staleBefore)
}

func (s *SeedStore) RecordRollbackStart(ctx context.Context, id string, result models.ExecutionResult, event audit.Event) (models.ChangeRequest, error) {
	if err := ctx.Err(); err != nil {
		return models.ChangeRequest{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if event.IdempotencyKey != "" {
		if s.rollbackKeys == nil {
			s.rollbackKeys = map[string]string{}
		}
		if _, ok := s.rollbackKeys[event.IdempotencyKey]; ok {
			return models.ChangeRequest{}, ErrDuplicate
		}
	}
	for i, cr := range s.changeRequests {
		if cr.ID != id {
			continue
		}
		if cr.Status != models.ChangeRequestStatusSucceeded && cr.Status != models.ChangeRequestStatusFailed {
			return models.ChangeRequest{}, ErrConflict
		}
		if cr.RolledBackAt != "" {
			return models.ChangeRequest{}, ErrConflict
		}
		before := cloneChangeRequest(cr)
		if event.IdempotencyKey != "" {
			s.rollbackKeys[event.IdempotencyKey] = id
		}
		cr.RollbackResult = &result
		cr.UpdatedAt = nowString()
		s.changeRequests[i] = cr
		event.ObjectID = cr.ID
		event.BeforeValue = before
		event.AfterValue = cr
		s.appendAuditLocked(event)
		return cloneChangeRequest(cr), nil
	}
	return models.ChangeRequest{}, ErrNotFound
}

func (s *SeedStore) RecordRollbackSuccess(ctx context.Context, id string, result models.ExecutionResult, desiredState []DesiredStateMutation, event audit.Event) (models.ChangeRequest, error) {
	if err := ctx.Err(); err != nil {
		return models.ChangeRequest{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, cr := range s.changeRequests {
		if cr.ID != id {
			continue
		}
		if cr.Status != models.ChangeRequestStatusSucceeded && cr.Status != models.ChangeRequestStatusFailed {
			return models.ChangeRequest{}, ErrConflict
		}
		if cr.RolledBackAt != "" {
			return models.ChangeRequest{}, ErrConflict
		}
		if cr.RollbackResult == nil || cr.RollbackResult.Status != "started" {
			return models.ChangeRequest{}, ErrConflict
		}
		before := cloneChangeRequest(cr)
		for index := range desiredState {
			if err := s.applyDesiredStateLocked(&desiredState[index]); err != nil {
				return models.ChangeRequest{}, err
			}
		}
		now := nowString()
		cr.Status = models.ChangeRequestStatusRolledBack
		cr.RollbackResult = &result
		cr.Items = applyRollbackItemResults(cr.Items, result.ItemResults)
		cr.RolledBackAt = now
		cr.RollbackEligible = false
		cr.UpdatedAt = now
		s.changeRequests[i] = cr
		event.ObjectID = cr.ID
		event.BeforeValue = before
		event.AfterValue = cr
		s.appendAuditLocked(event)
		return cloneChangeRequest(cr), nil
	}
	return models.ChangeRequest{}, ErrNotFound
}

func (s *SeedStore) RecordRollbackFailure(ctx context.Context, id string, result models.ExecutionResult, desiredState []DesiredStateMutation, event audit.Event) (models.ChangeRequest, error) {
	if err := ctx.Err(); err != nil {
		return models.ChangeRequest{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, cr := range s.changeRequests {
		if cr.ID != id {
			continue
		}
		if cr.Status != models.ChangeRequestStatusSucceeded && cr.Status != models.ChangeRequestStatusFailed {
			return models.ChangeRequest{}, ErrConflict
		}
		if cr.RolledBackAt != "" {
			return models.ChangeRequest{}, ErrConflict
		}
		if cr.RollbackResult == nil || cr.RollbackResult.Status != "started" {
			return models.ChangeRequest{}, ErrConflict
		}
		before := cloneChangeRequest(cr)
		for index := range desiredState {
			if err := s.applyDesiredStateLocked(&desiredState[index]); err != nil {
				return models.ChangeRequest{}, err
			}
		}
		cr.RollbackResult = &result
		cr.Items = applyRollbackItemResults(cr.Items, result.ItemResults)
		cr.UpdatedAt = nowString()
		s.changeRequests[i] = cr
		event.ObjectID = cr.ID
		event.BeforeValue = before
		event.AfterValue = cr
		s.appendAuditLocked(event)
		return cloneChangeRequest(cr), nil
	}
	return models.ChangeRequest{}, ErrNotFound
}

func (s *SeedStore) GetRollbackPlan(ctx context.Context, id string) (models.RollbackPlan, error) {
	cr, err := s.GetChangeRequest(ctx, id)
	if err != nil {
		return models.RollbackPlan{}, err
	}
	if cr.RollbackPlan == nil {
		return models.RollbackPlan{}, ErrNotFound
	}
	return *cr.RollbackPlan, nil
}

func (s *SeedStore) AppendAudit(ctx context.Context, event audit.Event) (audit.Event, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return audit.Event{}, err
	}
	event = s.appendAuditLocked(event)
	return event, nil
}

func (s *SeedStore) ListAuditEvents(ctx context.Context, limit int) ([]audit.Event, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if limit <= 0 || limit > len(s.audits) {
		limit = len(s.audits)
	}
	start := len(s.audits) - limit
	if start < 0 {
		start = 0
	}
	out := make([]audit.Event, len(s.audits[start:]))
	copy(out, s.audits[start:])
	return out, nil
}

func (s *SeedStore) AuditEvents() []audit.Event {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]audit.Event, len(s.audits))
	copy(out, s.audits)
	return out
}

func (s *SeedStore) appendAuditLocked(event audit.Event) audit.Event {
	if event.CreatedAt.IsZero() {
		event.CreatedAt = time.Now().UTC()
	}
	event.CreatedAt = event.CreatedAt.UTC().Truncate(time.Microsecond)
	if event.Result == "" {
		event.Result = "success"
	}
	if event.HashAlgorithm == "" {
		event.HashAlgorithm = security.AuditHashAlgorithm
	}
	if len(s.audits) > 0 {
		event.PreviousHash = s.audits[len(s.audits)-1].EventHash
	}
	if event.EventHash == "" {
		if hash, err := security.EventHash(event.PreviousHash, event); err == nil {
			event.EventHash = hash
		}
	}
	s.audits = append(s.audits, event)
	return event
}

func (s *SeedStore) zoneExistsLocked(zoneID string) bool {
	for _, zone := range s.zones {
		if zone.ID == zoneID {
			return true
		}
	}
	return false
}

func (s *SeedStore) userByIDLocked(id string) (AuthUser, bool) {
	for _, user := range s.users {
		if user.ID == id {
			return user, true
		}
	}
	return AuthUser{}, false
}

func (s *SeedStore) cnameConflictLocked(zoneID string, name string, proposed models.RecordType, ignoreRecordID string) bool {
	for _, record := range s.records {
		if record.ID == ignoreRecordID || record.ZoneID != zoneID || record.Name != name || record.Status == models.RecordStatusDisabled {
			continue
		}
		if proposed == models.RecordTypeCNAME || record.Type == models.RecordTypeCNAME {
			return true
		}
	}
	return false
}

func (s *SeedStore) legacyZoneMutationAllowedLocked(zoneID string) error {
	if _, managed := s.zoneDesiredStates[zoneID]; managed {
		return ErrZoneChangeSetManaged
	}
	if s.hasUnresolvedZoneProviderMutationLocked(zoneID) {
		return ErrZoneProviderMutationUnresolved
	}
	return nil
}

func (s *SeedStore) applyDesiredStateLocked(input *DesiredStateMutation) error {
	if input.Operation != models.ChangeOperationCreateZone {
		zoneID := input.ZoneID
		if zoneID == "" && input.RecordID != "" {
			for _, record := range s.records {
				if record.ID == input.RecordID {
					zoneID = record.ZoneID
					break
				}
			}
		}
		if err := s.legacyZoneMutationAllowedLocked(zoneID); err != nil {
			return err
		}
	}
	switch input.Operation {
	case models.ChangeOperationCreateZone:
		if input.Zone == nil {
			return ErrConflict
		}
		for _, zone := range s.zones {
			if zone.Name == trimTrailingDot(input.Zone.Name) {
				return ErrDuplicate
			}
		}
		zone := models.Zone{
			ID:          nextID("z", len(s.zones)+1),
			Name:        trimTrailingDot(input.Zone.Name),
			Type:        input.Zone.Type,
			Status:      apiZoneStatus(input.Zone.Status),
			Replication: "not-applied",
			Owner:       input.Zone.Owner,
			LastChanged: nowString(),
			Site:        "unassigned",
			DefaultTTL:  input.Zone.DefaultTTL,
		}
		if zone.Type == "" {
			zone.Type = models.ZoneTypePrimary
		}
		if zone.Status == "" {
			zone.Status = models.ZoneStatusActive
		}
		if zone.DefaultTTL == 0 {
			zone.DefaultTTL = 300
		}
		s.zones = append(s.zones, zone)
		input.ZoneID = zone.ID
		return nil
	case models.ChangeOperationUpdateZone:
		if input.ZonePatch == nil || input.ZoneID == "" {
			return ErrConflict
		}
		for i, zone := range s.zones {
			if zone.ID != input.ZoneID {
				continue
			}
			if input.ZonePatch.Name != nil {
				zone.Name = trimTrailingDot(*input.ZonePatch.Name)
			}
			if input.ZonePatch.Type != nil {
				zone.Type = *input.ZonePatch.Type
			}
			if input.ZonePatch.Status != nil {
				zone.Status = apiZoneStatus(*input.ZonePatch.Status)
			}
			if input.ZonePatch.DefaultTTL != nil {
				zone.DefaultTTL = *input.ZonePatch.DefaultTTL
			}
			if input.ZonePatch.Owner != nil {
				zone.Owner = *input.ZonePatch.Owner
			}
			zone.LastChanged = nowString()
			s.zones[i] = zone
			return nil
		}
		return ErrNotFound
	case models.ChangeOperationDeleteZone:
		status := models.ZoneStatusPendingDelete
		mutation := DesiredStateMutation{
			Operation: models.ChangeOperationUpdateZone,
			ZoneID:    input.ZoneID,
			ZonePatch: &ZoneUpdate{Status: &status},
		}
		return s.applyDesiredStateLocked(&mutation)
	case models.ChangeOperationUpsertRecord:
		if input.Record == nil {
			return ErrConflict
		}
		if input.RecordID != "" {
			for i, record := range s.records {
				if record.ID != input.RecordID {
					continue
				}
				if input.Record.Name != "" {
					record.Name = input.Record.Name
				}
				if input.Record.Type != "" {
					record.Type = input.Record.Type
				}
				if input.Record.TTL != 0 {
					record.TTL = input.Record.TTL
				}
				if input.Record.Value != "" {
					record.Value = input.Record.Value
				}
				if input.Record.Status != "" {
					record.Status = input.Record.Status
				}
				if input.Record.Owner != "" {
					record.Owner = input.Record.Owner
				}
				record.LastChanged = nowString()
				s.records[i] = record
				return nil
			}
		}
		if !s.zoneExistsLocked(input.ZoneID) {
			return ErrNotFound
		}
		if s.cnameConflictLocked(input.ZoneID, input.Record.Name, input.Record.Type, "") {
			return ErrConflict
		}
		for _, record := range s.records {
			if record.ZoneID == input.ZoneID && record.Name == input.Record.Name && record.Type == input.Record.Type && record.Value == input.Record.Value && record.Status != models.RecordStatusDisabled {
				return ErrDuplicate
			}
		}
		// PostgreSQL stores TTL and status once on record_sets, so changing
		// either applies to every active value in the RRset. Keep the seed
		// store behavior equivalent before computing the complete-zone hash.
		for i, record := range s.records {
			if record.ZoneID != input.ZoneID || record.Status == models.RecordStatusDisabled ||
				dns.RecordSetKey(record.Name, record.Type) != dns.RecordSetKey(input.Record.Name, input.Record.Type) {
				continue
			}
			record.TTL = input.Record.TTL
			if input.Record.Status != "" {
				record.Status = input.Record.Status
			}
			record.LastChanged = nowString()
			s.records[i] = record
		}
		record := models.DNSRecord{
			ID:          nextID("rv", len(s.records)+1),
			ZoneID:      input.ZoneID,
			Name:        input.Record.Name,
			Type:        input.Record.Type,
			TTL:         input.Record.TTL,
			Value:       input.Record.Value,
			Status:      input.Record.Status,
			LastChanged: nowString(),
			Owner:       input.Record.Owner,
		}
		if record.Status == "" {
			record.Status = models.RecordStatusActive
		}
		s.records = append(s.records, record)
		return nil
	case models.ChangeOperationDeleteRecord:
		for i, record := range s.records {
			if record.ID == input.RecordID || (input.RecordID == "" && record.ZoneID == input.ZoneID && input.Record != nil && record.Name == input.Record.Name && record.Type == input.Record.Type) {
				record.Status = models.RecordStatusDisabled
				record.LastChanged = nowString()
				s.records[i] = record
				return nil
			}
		}
		return ErrNotFound
	default:
		return ErrConflict
	}
}

func recordMatches(record models.DNSRecord, query string) bool {
	fields := []string{
		record.ID,
		record.ZoneID,
		record.Name,
		string(record.Type),
		record.Value,
		record.Owner,
	}

	for _, field := range fields {
		if strings.Contains(strings.ToLower(field), query) {
			return true
		}
	}
	return false
}

func nextRequestNumber(n int) string {
	return "cr-" + strings.TrimPrefix(fmt.Sprintf("%04d", 1000+n), "0")
}

func cloneChangeRequest(cr models.ChangeRequest) models.ChangeRequest {
	out := cr
	out.Items = cloneChangeItems(cr.Items)
	out.Approvals = append([]models.ApprovalDecision(nil), cr.Approvals...)
	if cr.Diff != nil {
		diff := *cr.Diff
		diff.Changes = append([]models.DiffEntry(nil), cr.Diff.Changes...)
		out.Diff = &diff
	}
	if cr.RiskAssessment != nil {
		risk := *cr.RiskAssessment
		risk.Reasons = append([]models.RiskReason(nil), cr.RiskAssessment.Reasons...)
		out.RiskAssessment = &risk
	}
	if cr.RollbackPlan != nil {
		rollback := *cr.RollbackPlan
		rollback.Items = cloneChangeItems(cr.RollbackPlan.Items)
		out.RollbackPlan = &rollback
	}
	if cr.ValidationResult != nil {
		validationResult := *cr.ValidationResult
		validationResult.Warnings = append([]models.ValidationIssue(nil), cr.ValidationResult.Warnings...)
		validationResult.Errors = append([]models.ValidationIssue(nil), cr.ValidationResult.Errors...)
		out.ValidationResult = &validationResult
	}
	if cr.ExecutionResult != nil {
		execution := *cr.ExecutionResult
		execution.ItemResults = append([]models.ExecutionItemResult(nil), cr.ExecutionResult.ItemResults...)
		out.ExecutionResult = &execution
	}
	if cr.RollbackResult != nil {
		rollback := *cr.RollbackResult
		rollback.ItemResults = append([]models.ExecutionItemResult(nil), cr.RollbackResult.ItemResults...)
		out.RollbackResult = &rollback
	}
	out.ApprovalSummary = cloneApprovalSummary(cr.ApprovalSummary)
	return out
}

func cloneDesiredStateMutations(mutations []DesiredStateMutation) []DesiredStateMutation {
	out := make([]DesiredStateMutation, len(mutations))
	for i, mutation := range mutations {
		out[i] = mutation
		if mutation.Zone != nil {
			zone := *mutation.Zone
			out[i].Zone = &zone
		}
		if mutation.ZonePatch != nil {
			patch := *mutation.ZonePatch
			out[i].ZonePatch = &patch
		}
		if mutation.Record != nil {
			record := *mutation.Record
			out[i].Record = &record
		}
		if mutation.RecordPatch != nil {
			patch := *mutation.RecordPatch
			out[i].RecordPatch = &patch
		}
	}
	return out
}

func cloneChangeItems(items []models.ChangeRequestItem) []models.ChangeRequestItem {
	out := make([]models.ChangeRequestItem, len(items))
	for i, item := range items {
		out[i] = item
		if item.Record != nil {
			record := *item.Record
			out[i].Record = &record
		}
		if item.Zone != nil {
			zone := *item.Zone
			out[i].Zone = &zone
		}
		if item.Diff != nil {
			diff := *item.Diff
			diff.Changes = append([]models.DiffEntry(nil), item.Diff.Changes...)
			out[i].Diff = &diff
		}
		if item.Validation != nil {
			validationResult := *item.Validation
			validationResult.Warnings = append([]models.ValidationIssue(nil), item.Validation.Warnings...)
			validationResult.Errors = append([]models.ValidationIssue(nil), item.Validation.Errors...)
			out[i].Validation = &validationResult
		}
		if item.RiskAssessment != nil {
			risk := *item.RiskAssessment
			risk.Reasons = append([]models.RiskReason(nil), item.RiskAssessment.Reasons...)
			out[i].RiskAssessment = &risk
		}
		if item.ExecutionResult != nil {
			result := *item.ExecutionResult
			out[i].ExecutionResult = &result
		}
		if item.RollbackResult != nil {
			result := *item.RollbackResult
			out[i].RollbackResult = &result
		}
		if item.Payload != nil {
			payload := make(map[string]any, len(item.Payload))
			for key, value := range item.Payload {
				payload[key] = value
			}
			out[i].Payload = payload
		}
	}
	return out
}

func assignChangeItemIDs(changeRequestID string, items []models.ChangeRequestItem, offset int) []models.ChangeRequestItem {
	for i := range items {
		if items[i].ID == "" {
			items[i].ID = nextID("cri", offset+i+1)
		}
		items[i].ChangeRequestID = changeRequestID
	}
	return items
}

func cloneApprovalSummary(summary *models.ApprovalSummary) *models.ApprovalSummary {
	if summary == nil {
		return nil
	}
	out := *summary
	out.DistinctApprovers = append([]string(nil), summary.DistinctApprovers...)
	out.Decisions = append([]models.ApprovalDecision(nil), summary.Decisions...)
	return &out
}

func approvalSummaryForRequest(cr models.ChangeRequest, required int) *models.ApprovalSummary {
	if required <= 0 && cr.ApprovalSummary != nil {
		required = cr.ApprovalSummary.RequiredApprovals
	}
	if required <= 0 {
		required = 1
	}
	seen := map[string]struct{}{}
	distinct := []string{}
	for _, approval := range cr.Approvals {
		if approval.Decision != "approved" {
			continue
		}
		principal := strings.TrimSpace(approval.ApproverPrincipalID)
		if principal == "" {
			principal = strings.TrimSpace(approval.ApproverActorID)
		}
		if principal == "" {
			continue
		}
		if _, ok := seen[principal]; ok {
			continue
		}
		seen[principal] = struct{}{}
		distinct = append(distinct, principal)
	}
	return &models.ApprovalSummary{
		RequiredApprovals: required,
		ReceivedApprovals: len(distinct),
		QuorumSatisfied:   len(distinct) >= required,
		DistinctApprovers: distinct,
		Decisions:         append([]models.ApprovalDecision(nil), cr.Approvals...),
	}
}

func applyExecutionItemResults(items []models.ChangeRequestItem, results []models.ExecutionItemResult) []models.ChangeRequestItem {
	out := cloneChangeItems(items)
	for i := range out {
		for _, result := range results {
			if result.ItemID != "" && result.ItemID != out[i].ID {
				continue
			}
			if result.ItemID == "" && result.Operation != string(out[i].Operation) {
				continue
			}
			copy := result
			out[i].ExecutionResult = &copy
			out[i].Applied = result.Applied
			break
		}
	}
	return out
}

func applyRollbackItemResults(items []models.ChangeRequestItem, results []models.ExecutionItemResult) []models.ChangeRequestItem {
	out := cloneChangeItems(items)
	for i := range out {
		for _, result := range results {
			if result.ItemID != "" && result.ItemID != out[i].ID {
				continue
			}
			copy := result
			out[i].RollbackResult = &copy
			break
		}
	}
	return out
}

func hasAppliedItem(results []models.ExecutionItemResult) bool {
	for _, result := range results {
		if result.Applied {
			return true
		}
	}
	return false
}

func trimTrailingDot(value string) string {
	return strings.TrimSuffix(value, ".")
}

func cloneAuthUser(user AuthUser) AuthUser {
	user.Roles = append([]string(nil), user.Roles...)
	return user
}

func stringSliceContains(values []string, expected string) bool {
	for _, value := range values {
		if value == expected {
			return true
		}
	}
	return false
}

func safeUser(user AuthUser) AuthUser {
	user = cloneAuthUser(user)
	user.PasswordHash = ""
	user.PasswordAlgorithm = ""
	return user
}

func redactedDNS01Record(record models.DNSRecord) models.DNSRecord {
	record.Value = "[redacted:dns01-challenge]"
	return record
}

func isACMEDNS01Record(record models.DNSRecord) bool {
	return record.Type == models.RecordTypeTXT &&
		validACMEDNS01Owner(record.Owner) &&
		validACMEDNS01Name(record.Name) &&
		validACMEDNS01Value(record.Value)
}

func safeAPIToken(token APIToken) APIToken {
	token.TokenHash = ""
	token.User = AuthUser{}
	token.Scopes = append([]string(nil), token.Scopes...)
	return token
}

func safeMFACredential(credential MFACredential) MFACredential {
	credential.SecretCiphertext = ""
	return credential
}

func defaultMFADisplayName(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return "Authenticator app"
	}
	return value
}

func expiredString(value string, now time.Time) bool {
	if value == "" {
		return false
	}
	t, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return true
	}
	return now.After(t)
}

func nowString() string {
	return time.Now().UTC().Format(time.RFC3339Nano)
}

func apiZoneStatus(status models.ZoneStatus) models.ZoneStatus {
	switch status {
	case models.ZoneStatusDisabled, models.ZoneStatusPendingDelete:
		return models.ZoneStatusPaused
	case "":
		return models.ZoneStatusActive
	default:
		return status
	}
}

func nextID(prefix string, n int) string {
	return prefix + "-" + strings.TrimLeft(strings.Repeat("0", 6)+itoa(n), "0")
}

func itoa(n int) string {
	const digits = "0123456789"
	if n == 0 {
		return "0"
	}
	var out [20]byte
	i := len(out)
	for n > 0 {
		i--
		out[i] = digits[n%10]
		n /= 10
	}
	return string(out[i:])
}
