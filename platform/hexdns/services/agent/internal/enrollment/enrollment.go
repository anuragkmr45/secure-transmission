package enrollment

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"hexdns.local/agent/internal/dnsprobe"
)

var (
	ErrNoDesiredState                 = errors.New("no desired-state delivery is available")
	ErrNoResolverCacheInvalidation    = errors.New("no resolver cache invalidation is available")
	ErrInvalidHeartbeat               = errors.New("Agent heartbeat is invalid")
	ErrInvalidPreflight               = errors.New("Agent preflight result is invalid")
	ErrInvalidConfigApplyResult       = errors.New("Agent config apply result is invalid")
	ErrInvalidServiceHealth           = errors.New("Agent service health is invalid")
	ErrInvalidCertificateRenewRequest = errors.New("certificate renewal request is invalid")
	ErrInvalidDesiredStateRenewal     = errors.New("Manager desired-state renewal is invalid")
	ErrInvalidEnrollmentRequest       = errors.New("Agent enrollment request is invalid")
	ErrInvalidEnrollmentToken         = errors.New("enrollment token is invalid")
	ErrInvalidNodeCredential          = errors.New("node credential is invalid")
	errNoContent                      = errors.New("manager returned no content")
)

const (
	maxDesiredStateClaimLeaseWindow = 5*time.Minute + time.Second
	maxManagerResponseEnvelopeBytes = 2 << 20
	maxCredentialPrefixBytes        = 128
	maxAgentHeartbeatMessages       = 32
	maxAgentHeartbeatMessageBytes   = 4096
	maxAgentPreflightChecks         = 128
	maxAgentPreflightCheckNameBytes = 128
	maxAgentPreflightStatusBytes    = 32
	maxAgentPreflightDetailBytes    = 4096
)

const (
	DesiredStateSchemaVersion         = "hexdns-node-desired-state-v1"
	DesiredStateContractVersion       = "hexdns-agent-desired-state-v1"
	DesiredStateEnvironmentLab        = "lab"
	DesiredStateEnvironmentStaging    = "staging"
	DesiredStateEnvironmentProduction = "production"
)

type responseEnvelope struct {
	Data   json.RawMessage `json:"data"`
	Errors []struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"errors"`
}

type Request struct {
	Token        string   `json:"token"`
	Hostname     string   `json:"hostname"`
	Roles        []string `json:"roles"`
	Capabilities []string `json:"capabilities,omitempty"`
	Site         string   `json:"site"`
	ManagementIP string   `json:"managementIp,omitempty"`
	AgentVersion string   `json:"agentVersion"`
	CSRPem       string   `json:"csrPem,omitempty"`
}

type Result struct {
	Node                   Node   `json:"node"`
	NodeCredential         string `json:"nodeCredential"`
	CredentialPrefix       string `json:"credentialPrefix"`
	CredentialExpiresAt    string `json:"credentialExpiresAt,omitempty"`
	NodeCertificate        string `json:"nodeCertificate,omitempty"`
	CACertificate          string `json:"caCertificate,omitempty"`
	CertificateFingerprint string `json:"certificateFingerprint,omitempty"`
	CertificateExpiresAt   string `json:"certificateExpiresAt,omitempty"`
}

type CredentialRotateResult struct {
	Node                        Node   `json:"node"`
	NodeCredential              string `json:"nodeCredential"`
	CredentialPrefix            string `json:"credentialPrefix"`
	CredentialExpiresAt         string `json:"credentialExpiresAt,omitempty"`
	PreviousCredentialExpiresAt string `json:"previousCredentialExpiresAt"`
}

type Node struct {
	ID                   string   `json:"id"`
	Hostname             string   `json:"hostname"`
	Site                 string   `json:"site"`
	Roles                []string `json:"roles"`
	Status               string   `json:"status"`
	ConfigVersion        string   `json:"configVersion"`
	LastKnownGoodVersion string   `json:"lastKnownGoodVersion"`
	CredentialExpiresAt  string   `json:"credentialExpiresAt,omitempty"`
}

type DesiredState struct {
	NodeID                  string                        `json:"nodeId"`
	SchemaVersion           string                        `json:"schemaVersion,omitempty"`
	ContractVersion         string                        `json:"contractVersion,omitempty"`
	Environment             string                        `json:"environment,omitempty"`
	ConfigVersion           string                        `json:"configVersion"`
	Generation              int64                         `json:"generation,omitempty"`
	Roles                   []string                      `json:"roles"`
	Site                    string                        `json:"site"`
	InternalZones           []string                      `json:"internalZones"`
	TrustedCIDRs            []string                      `json:"trustedCidrs"`
	AuthServers             []string                      `json:"authServers"`
	ResolverPool            []string                      `json:"resolverPool"`
	TrustAnchors            []TrustAnchor                 `json:"trustAnchors,omitempty"`
	SecureDNSListeners      []SecureDNSListener           `json:"secureDnsListeners,omitempty"`
	ActivationProbes        []dnsprobe.Probe              `json:"activationProbes,omitempty"`
	ZoneEpochs              []DesiredStateZoneEpoch       `json:"zoneEpochs,omitempty"`
	RecoveryEpochs          []DesiredStateRecoveryEpoch   `json:"recoveryEpochs,omitempty"`
	FencingTokens           []DesiredStateFencingToken    `json:"fencingTokens,omitempty"`
	ZoneDigests             []DesiredStateZoneDigest      `json:"zoneDigests,omitempty"`
	RecordSetDigests        []DesiredStateRecordSetDigest `json:"recordSetDigests,omitempty"`
	ZoneDeliveryFences      []ZoneDeliveryFence           `json:"zoneDeliveryFences,omitempty"`
	ZoneRecordSets          []DesiredStateZone            `json:"zoneRecordSets,omitempty"`
	ServicePorts            map[string]int                `json:"servicePorts,omitempty"`
	StrictAirgap            bool                          `json:"strictAirgap"`
	RenderedConfig          map[string]string             `json:"renderedConfig,omitempty"`
	Checksum                string                        `json:"checksum,omitempty"`
	IssuedAt                string                        `json:"issuedAt,omitempty"`
	NotBefore               string                        `json:"notBefore,omitempty"`
	ExpiresAt               string                        `json:"expiresAt,omitempty"`
	Nonce                   string                        `json:"nonce,omitempty"`
	SigningKeyID            string                        `json:"signingKeyId,omitempty"`
	PayloadHash             string                        `json:"payloadHash,omitempty"`
	Signature               *SignatureMetadata            `json:"signature,omitempty"`
	DeliveryTaskID          string                        `json:"-"`
	DeliveryClaimToken      string                        `json:"-"`
	DeliveryClaimServerTime string                        `json:"-"`
	DeliveryClaimExpiresAt  string                        `json:"-"`
	DeliveryClaimDeadline   time.Time                     `json:"-"`
	DeliveryAttempt         int                           `json:"-"`
}

// DesiredStateZone is the complete Manager-approved RRset projection for one
// managed zone. It is transported separately from rendered daemon config and
// must be joined to a valid ZoneDeliveryFence before a writer can use it.
type DesiredStateZone struct {
	ZoneID          string                  `json:"zoneId"`
	ZoneName        string                  `json:"zoneName"`
	ZoneGeneration  int64                   `json:"zoneGeneration"`
	DesiredZoneHash string                  `json:"desiredZoneHash"`
	RecordSets      []DesiredStateRecordSet `json:"recordSets"`
}

type DesiredStateRecordSet struct {
	Name          string   `json:"name"`
	Type          string   `json:"type"`
	TTL           int      `json:"ttl"`
	Values        []string `json:"values"`
	RecordSetHash string   `json:"recordSetHash,omitempty"`
}

// ZoneDeliveryFence is signed Manager metadata used by the Agent inbox to
// reject per-zone replay and downgrade. It is not itself a PowerDNS writer
// lease or a grant of local mutation authority.
type ZoneDeliveryFence struct {
	ZoneID          string `json:"zoneId"`
	ZoneName        string `json:"zoneName"`
	ZoneGeneration  int64  `json:"zoneGeneration"`
	DesiredZoneHash string `json:"desiredZoneHash"`
	ZoneEpoch       int64  `json:"zoneEpoch"`
	RecoveryEpoch   int64  `json:"recoveryEpoch"`
	FencingToken    int64  `json:"fencingToken"`
	NotBefore       string `json:"notBefore"`
	ExpiresAt       string `json:"expiresAt"`
}

// DesiredStateZoneEpoch is a top-level signed envelope binding for the
// Manager-owned epoch of one fenced zone generation.
type DesiredStateZoneEpoch struct {
	ZoneID         string `json:"zoneId"`
	ZoneName       string `json:"zoneName"`
	ZoneGeneration int64  `json:"zoneGeneration"`
	ZoneEpoch      int64  `json:"zoneEpoch"`
}

// DesiredStateRecoveryEpoch is a top-level signed envelope binding for the
// Manager-owned recovery epoch of one fenced zone generation.
type DesiredStateRecoveryEpoch struct {
	ZoneID         string `json:"zoneId"`
	ZoneName       string `json:"zoneName"`
	ZoneGeneration int64  `json:"zoneGeneration"`
	RecoveryEpoch  int64  `json:"recoveryEpoch"`
}

// DesiredStateFencingToken is a top-level signed envelope binding for the
// Manager-issued writer fencing token of one fenced zone generation.
type DesiredStateFencingToken struct {
	ZoneID         string `json:"zoneId"`
	ZoneName       string `json:"zoneName"`
	ZoneGeneration int64  `json:"zoneGeneration"`
	FencingToken   int64  `json:"fencingToken"`
}

// DesiredStateZoneDigest is a top-level signed envelope binding for one
// Manager-approved complete desired zone digest.
type DesiredStateZoneDigest struct {
	ZoneID          string `json:"zoneId"`
	ZoneName        string `json:"zoneName"`
	ZoneGeneration  int64  `json:"zoneGeneration"`
	DesiredZoneHash string `json:"desiredZoneHash"`
}

// DesiredStateRecordSetDigest is a top-level signed envelope binding for one
// Manager-approved complete desired RRset digest.
type DesiredStateRecordSetDigest struct {
	ZoneID          string `json:"zoneId"`
	ZoneName        string `json:"zoneName"`
	ZoneGeneration  int64  `json:"zoneGeneration"`
	Name            string `json:"name"`
	Type            string `json:"type"`
	RecordSetHash   string `json:"recordSetHash"`
	DesiredZoneHash string `json:"desiredZoneHash"`
}

type SecureDNSListener struct {
	Name      string   `json:"name"`
	Service   string   `json:"service"`
	Protocol  string   `json:"protocol"`
	Address   string   `json:"address"`
	Port      int      `json:"port"`
	CertFile  string   `json:"certFile,omitempty"`
	KeyFile   string   `json:"keyFile,omitempty"`
	CAFile    string   `json:"caFile,omitempty"`
	Path      string   `json:"path,omitempty"`
	Enabled   bool     `json:"enabled"`
	Supported bool     `json:"supported"`
	Status    string   `json:"status,omitempty"`
	Warnings  []string `json:"warnings,omitempty"`
}

type TrustAnchor struct {
	ZoneName string `json:"zoneName"`
	Name     string `json:"name"`
	Type     string `json:"type"`
	DNSKEY   string `json:"dnskey,omitempty"`
	DS       string `json:"ds,omitempty"`
	Status   string `json:"status,omitempty"`
}

type SignatureMetadata struct {
	Algorithm   string `json:"algorithm"`
	KeyID       string `json:"keyId"`
	Signature   string `json:"signature"`
	PayloadHash string `json:"payloadHash"`
	SignedAt    string `json:"signedAt"`
	PublicKey   string `json:"publicKey,omitempty"`
}

type Heartbeat struct {
	NodeID               string          `json:"nodeId"`
	Hostname             string          `json:"hostname"`
	Roles                []string        `json:"roles"`
	Capabilities         []string        `json:"capabilities,omitempty"`
	AgentVersion         string          `json:"agentVersion"`
	ActiveConfigVersion  string          `json:"activeConfigVersion"`
	LastKnownGoodVersion string          `json:"lastKnownGoodVersion"`
	ServiceHealth        []ServiceHealth `json:"serviceHealth"`
	CurrentTime          string          `json:"currentTime"`
	Warnings             []string        `json:"warnings,omitempty"`
	Errors               []string        `json:"errors,omitempty"`
	CertFingerprint      string          `json:"certFingerprint,omitempty"`
	CertExpiresAt        string          `json:"certExpiresAt,omitempty"`
	SignatureStatus      string          `json:"signatureStatus,omitempty"`
	HealthGateStatus     string          `json:"healthGateStatus,omitempty"`
	ServiceReloadStatus  string          `json:"serviceReloadStatus,omitempty"`
	RollbackStatus       string          `json:"rollbackStatus,omitempty"`
	Metadata             map[string]any  `json:"metadata,omitempty"`
}

type ServiceHealth struct {
	Service   string `json:"service"`
	Status    string `json:"status"`
	Detail    string `json:"detail,omitempty"`
	CheckedAt string `json:"checkedAt,omitempty"`
}

type PreflightResult struct {
	NodeID string           `json:"nodeId"`
	Checks []PreflightCheck `json:"checks"`
}

type PreflightCheck struct {
	Name     string `json:"name"`
	Severity string `json:"severity"`
	Status   string `json:"status"`
	Detail   string `json:"detail,omitempty"`
}

type ConfigApplyResult struct {
	DeliveryID          string         `json:"deliveryId,omitempty"`
	DeliveryClaimToken  string         `json:"deliveryClaimToken,omitempty"`
	ConfigVersion       string         `json:"configVersion"`
	Status              string         `json:"status"`
	Result              map[string]any `json:"result"`
	SignatureStatus     string         `json:"signatureStatus,omitempty"`
	HealthGateStatus    string         `json:"healthGateStatus,omitempty"`
	ServiceReloadStatus string         `json:"serviceReloadStatus,omitempty"`
	RollbackStatus      string         `json:"rollbackStatus,omitempty"`
	ValidationStatus    string         `json:"validationStatus,omitempty"`
	DNSProbeStatus      string         `json:"dnsProbeStatus,omitempty"`
	CertFingerprint     string         `json:"certFingerprint,omitempty"`
	StartedAt           string         `json:"startedAt,omitempty"`
	FinishedAt          string         `json:"finishedAt,omitempty"`
}

type DesiredStateClaimRenewalRequest struct {
	TaskID     string `json:"taskId"`
	ClaimToken string `json:"claimToken"`
}

type DesiredStateClaimRenewal struct {
	TaskID         string    `json:"taskId"`
	ServerTime     string    `json:"serverTime"`
	ClaimExpiresAt string    `json:"claimExpiresAt"`
	LeaseDeadline  time.Time `json:"-"`
}

type ResolverCacheInvalidation struct {
	ID                  string `json:"id"`
	ZoneID              string `json:"zoneId"`
	ZoneName            string `json:"zoneName"`
	Scope               string `json:"scope"`
	Action              string `json:"action"`
	OwnerName           string `json:"ownerName,omitempty"`
	RecordType          string `json:"recordType,omitempty"`
	ExpectedStateHash   string `json:"expectedStateHash"`
	ExpectedSOASerial   int64  `json:"expectedSoaSerial"`
	ClientCacheNotAfter string `json:"clientCacheNotAfter,omitempty"`
}

type ResolverCacheInvalidationClaim struct {
	TaskID         string                    `json:"taskId"`
	ClaimToken     string                    `json:"claimToken"`
	ServerTime     string                    `json:"serverTime"`
	ClaimExpiresAt string                    `json:"claimExpiresAt"`
	Attempt        int                       `json:"attempt"`
	MaxAttempts    int                       `json:"maxAttempts"`
	Invalidation   ResolverCacheInvalidation `json:"invalidation"`
	LeaseDeadline  time.Time                 `json:"-"`
}

type ResolverCacheInvalidationRenewalRequest struct {
	TaskID     string `json:"taskId"`
	ClaimToken string `json:"claimToken"`
}

type ResolverCacheInvalidationResult struct {
	ClaimToken        string `json:"claimToken"`
	Status            string `json:"status"`
	ObservedStateHash string `json:"observedStateHash,omitempty"`
	ObservedSOASerial int64  `json:"observedSoaSerial,omitempty"`
	RCode             string `json:"rcode,omitempty"`
	ErrorCode         string `json:"errorCode,omitempty"`
	StartedAt         string `json:"startedAt,omitempty"`
	FinishedAt        string `json:"finishedAt,omitempty"`
}

type CertificateRenewRequest struct {
	CSRPem string `json:"csrPem"`
}

type CertificateRenewResult struct {
	NodeCertificate        string `json:"nodeCertificate"`
	CACertificate          string `json:"caCertificate"`
	CertificateFingerprint string `json:"certificateFingerprint"`
	CertificateExpiresAt   string `json:"certificateExpiresAt"`
}

type Client struct {
	baseURL    string
	httpClient *http.Client
}

var errManagerRedirect = errors.New("manager redirect rejected")

func NewClient(managerURL string) Client {
	return Client{
		baseURL: strings.TrimRight(managerURL, "/"),
		httpClient: managerHTTPClient(&http.Client{
			Timeout: 10 * time.Second,
		}),
	}
}

func NewClientWithHTTPClient(managerURL string, httpClient *http.Client) Client {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 10 * time.Second}
	}
	return Client{
		baseURL:    strings.TrimRight(managerURL, "/"),
		httpClient: managerHTTPClient(httpClient),
	}
}

func managerHTTPClient(httpClient *http.Client) *http.Client {
	hardened := *httpClient
	hardened.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return errManagerRedirect
	}
	return &hardened
}

func (c Client) Enroll(ctx context.Context, request Request) (Result, error) {
	if !ValidNodeCredential(request.Token) {
		return Result{}, ErrInvalidEnrollmentToken
	}
	if !validEnrollmentRequest(request) {
		return Result{}, ErrInvalidEnrollmentRequest
	}
	var result Result
	if err := c.do(ctx, http.MethodPost, "/api/v1/agent/enroll", "", request, &result); err != nil {
		return Result{}, err
	}
	if !ValidNodeIdentity(result.Node.ID) {
		return Result{}, errors.New("Manager enrollment node identity is invalid")
	}
	if !ValidNodeCredential(result.NodeCredential) {
		return Result{}, ErrInvalidNodeCredential
	}
	if !ValidCredentialPrefix(result.CredentialPrefix) {
		return Result{}, errors.New("Manager enrollment credential prefix is invalid")
	}
	if result.CredentialExpiresAt == "" {
		result.CredentialExpiresAt = result.Node.CredentialExpiresAt
	}
	if result.CredentialExpiresAt == "" {
		return Result{}, errors.New("Manager enrollment credential expiry is missing")
	}
	if _, err := parseManagerLeaseTime(result.CredentialExpiresAt); err != nil {
		return Result{}, errors.New("Manager enrollment credential expiry is invalid")
	}
	if err := validateOptionalEnrollmentCertificateMetadata(result); err != nil {
		return Result{}, err
	}
	return result, nil
}

func (c Client) RotateCredential(ctx context.Context, credential string) (CredentialRotateResult, error) {
	var result CredentialRotateResult
	if err := c.doAuthenticated(ctx, http.MethodPost, "/api/v1/agent/credentials/rotate", credential, nil, &result); err != nil {
		return CredentialRotateResult{}, err
	}
	if !ValidNodeIdentity(result.Node.ID) {
		return CredentialRotateResult{}, errors.New("Manager credential rotation node identity is invalid")
	}
	if !ValidNodeCredential(result.NodeCredential) {
		return CredentialRotateResult{}, ErrInvalidNodeCredential
	}
	if !ValidCredentialPrefix(result.CredentialPrefix) {
		return CredentialRotateResult{}, errors.New("Manager credential rotation credential prefix is invalid")
	}
	if result.CredentialPrefix == "" || result.CredentialExpiresAt == "" || result.PreviousCredentialExpiresAt == "" {
		return CredentialRotateResult{}, errors.New("Manager credential rotation response is incomplete")
	}
	nextExpiresAt, err := parseManagerLeaseTime(result.CredentialExpiresAt)
	if err != nil {
		return CredentialRotateResult{}, errors.New("Manager credential rotation expiry is invalid")
	}
	previousExpiresAt, err := parseManagerLeaseTime(result.PreviousCredentialExpiresAt)
	if err != nil {
		return CredentialRotateResult{}, errors.New("Manager previous credential rotation expiry is invalid")
	}
	if !nextExpiresAt.After(previousExpiresAt) {
		return CredentialRotateResult{}, errors.New("Manager credential rotation replacement expiry must outlive previous credential overlap")
	}
	return result, nil
}

func (c Client) DesiredState(ctx context.Context, credential string) (DesiredState, error) {
	requestStartedAt := time.Now()
	var claim struct {
		TaskID         string       `json:"taskId"`
		ClaimToken     string       `json:"claimToken"`
		ServerTime     string       `json:"serverTime"`
		ClaimExpiresAt string       `json:"claimExpiresAt"`
		Attempt        int          `json:"attempt"`
		DesiredState   DesiredState `json:"desiredState"`
	}
	if err := c.doAuthenticated(ctx, http.MethodPost, "/api/v1/agent/desired-state/claim", credential, nil, &claim); err != nil {
		if errors.Is(err, errNoContent) {
			return DesiredState{}, ErrNoDesiredState
		}
		return DesiredState{}, err
	}
	if err := validateDesiredStateClaim(claim.TaskID, claim.ClaimToken, claim.ServerTime, claim.ClaimExpiresAt, claim.Attempt, claim.DesiredState); err != nil {
		return DesiredState{}, err
	}
	leaseDeadline, err := managerLeaseDeadline(requestStartedAt, claim.ServerTime, claim.ClaimExpiresAt)
	if err != nil {
		return DesiredState{}, err
	}
	desired := claim.DesiredState
	desired.DeliveryTaskID = claim.TaskID
	desired.DeliveryClaimToken = claim.ClaimToken
	desired.DeliveryClaimServerTime = claim.ServerTime
	desired.DeliveryClaimExpiresAt = claim.ClaimExpiresAt
	desired.DeliveryClaimDeadline = leaseDeadline
	desired.DeliveryAttempt = claim.Attempt
	return desired, nil
}

func (c Client) RenewDesiredStateClaim(ctx context.Context, credential string, request DesiredStateClaimRenewalRequest) (DesiredStateClaimRenewal, error) {
	if !ValidNodeCredential(credential) {
		return DesiredStateClaimRenewal{}, ErrInvalidNodeCredential
	}
	requestStartedAt := time.Now()
	if !validDesiredStateClaimIdentity(request.TaskID) || !validDesiredStateClaimIdentity(request.ClaimToken) {
		return DesiredStateClaimRenewal{}, fmt.Errorf("%w: invalid claim identity", ErrInvalidDesiredStateRenewal)
	}
	var result DesiredStateClaimRenewal
	if err := c.doAuthenticated(ctx, http.MethodPost, "/api/v1/agent/desired-state/claim/renew", credential, request, &result); err != nil {
		return DesiredStateClaimRenewal{}, err
	}
	if result.TaskID != request.TaskID || !validDesiredStateClaimIdentity(result.TaskID) {
		return DesiredStateClaimRenewal{}, fmt.Errorf("%w: mismatched task identity", ErrInvalidDesiredStateRenewal)
	}
	leaseDeadline, err := managerLeaseDeadline(requestStartedAt, result.ServerTime, result.ClaimExpiresAt)
	if err != nil {
		return DesiredStateClaimRenewal{}, fmt.Errorf("%w: invalid lease: %v", ErrInvalidDesiredStateRenewal, err)
	}
	result.LeaseDeadline = leaseDeadline
	return result, nil
}

func (c Client) ClaimResolverCacheInvalidation(ctx context.Context, credential string) (ResolverCacheInvalidationClaim, error) {
	requestStartedAt := time.Now()
	var claim ResolverCacheInvalidationClaim
	if err := c.doAuthenticated(ctx, http.MethodPost, "/api/v1/agent/resolver-cache-invalidations/claim", credential, nil, &claim); err != nil {
		if errors.Is(err, errNoContent) {
			return ResolverCacheInvalidationClaim{}, ErrNoResolverCacheInvalidation
		}
		return ResolverCacheInvalidationClaim{}, err
	}
	if !validResolverCacheInvalidationClaim(claim) {
		return ResolverCacheInvalidationClaim{}, errors.New("Manager resolver cache invalidation claim is invalid")
	}
	leaseDeadline, err := managerLeaseDeadline(requestStartedAt, claim.ServerTime, claim.ClaimExpiresAt)
	if err != nil {
		return ResolverCacheInvalidationClaim{}, err
	}
	claim.LeaseDeadline = leaseDeadline
	return claim, nil
}

func (c Client) RenewResolverCacheInvalidationClaim(ctx context.Context, credential string, request ResolverCacheInvalidationRenewalRequest) (DesiredStateClaimRenewal, error) {
	if !validDesiredStateClaimIdentity(request.TaskID) || !validDesiredStateClaimIdentity(request.ClaimToken) {
		return DesiredStateClaimRenewal{}, ErrInvalidDesiredStateRenewal
	}
	requestStartedAt := time.Now()
	var result DesiredStateClaimRenewal
	if err := c.doAuthenticated(ctx, http.MethodPost, "/api/v1/agent/resolver-cache-invalidations/claim/renew", credential, request, &result); err != nil {
		return DesiredStateClaimRenewal{}, err
	}
	if result.TaskID != request.TaskID || !validDesiredStateClaimIdentity(result.TaskID) {
		return DesiredStateClaimRenewal{}, ErrInvalidDesiredStateRenewal
	}
	leaseDeadline, err := managerLeaseDeadline(requestStartedAt, result.ServerTime, result.ClaimExpiresAt)
	if err != nil {
		return DesiredStateClaimRenewal{}, err
	}
	result.LeaseDeadline = leaseDeadline
	return result, nil
}

func (c Client) ResolverCacheInvalidationResult(ctx context.Context, credential string, taskID string, result ResolverCacheInvalidationResult) error {
	if !validDesiredStateClaimIdentity(taskID) || !validResolverCacheInvalidationResult(result) {
		return ErrInvalidConfigApplyResult
	}
	return c.doAuthenticated(ctx, http.MethodPost, "/api/v1/agent/resolver-cache-invalidations/"+url.PathEscape(taskID)+"/result", credential, result, nil)
}

func validResolverCacheInvalidationClaim(claim ResolverCacheInvalidationClaim) bool {
	if !validDesiredStateClaimIdentity(claim.TaskID) || !validDesiredStateClaimIdentity(claim.ClaimToken) ||
		claim.Attempt < 1 || claim.MaxAttempts < claim.Attempt || claim.MaxAttempts > 100 ||
		claim.Invalidation.ID == "" || !validSHA256Lower(claim.Invalidation.ExpectedStateHash) || claim.Invalidation.ExpectedSOASerial < 0 {
		return false
	}
	if _, err := managerLeaseWindow(claim.ServerTime, claim.ClaimExpiresAt); err != nil {
		return false
	}
	zone := canonicalAgentDNSName(claim.Invalidation.ZoneName)
	if zone == "" || zone != claim.Invalidation.ZoneName {
		return false
	}
	switch claim.Invalidation.Action {
	case "flush_type":
		owner := resolverInvalidationQueryName(claim.Invalidation.OwnerName, zone)
		return claim.Invalidation.Scope == "rrset" && owner != "" && dnsNameWithinZone(owner, zone) && validAgentRecordType(claim.Invalidation.RecordType)
	case "flush_zone":
		return claim.Invalidation.Scope == "zone" && claim.Invalidation.OwnerName == "" && claim.Invalidation.RecordType == ""
	default:
		return false
	}
}

func validResolverCacheInvalidationResult(result ResolverCacheInvalidationResult) bool {
	if !validDesiredStateClaimIdentity(result.ClaimToken) || (result.Status != "succeeded" && result.Status != "failed") || result.ObservedSOASerial < 0 {
		return false
	}
	if result.Status == "succeeded" {
		if !validSHA256Lower(result.ObservedStateHash) || result.ErrorCode != "" {
			return false
		}
	} else if result.ErrorCode == "" || len(result.ErrorCode) > 128 || result.ObservedStateHash != "" && !validSHA256Lower(result.ObservedStateHash) {
		return false
	}
	return len(result.RCode) <= 32 && validOptionalAgentTimestamp(result.StartedAt) && validOptionalAgentTimestamp(result.FinishedAt)
}

func validOptionalAgentTimestamp(value string) bool {
	if value == "" {
		return true
	}
	_, err := time.Parse(time.RFC3339Nano, value)
	return err == nil
}

func validSHA256Lower(value string) bool {
	if len(value) != 64 || value != strings.ToLower(value) {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func canonicalAgentDNSName(value string) string {
	if value == "" || value != strings.TrimSpace(value) || len(value) > 254 || strings.ContainsFunc(value, unicode.IsControl) {
		return ""
	}
	value = strings.ToLower(value)
	if !strings.HasSuffix(value, ".") {
		value += "."
	}
	return value
}

func dnsNameWithinZone(name string, zone string) bool {
	return name == zone || strings.HasSuffix(name, "."+zone)
}

func resolverInvalidationQueryName(owner string, zone string) string {
	owner = strings.ToLower(strings.TrimSpace(owner))
	if owner == "@" {
		return zone
	}
	if owner == "" || strings.Contains(owner, "..") {
		return ""
	}
	if strings.HasSuffix(owner, ".") {
		canonical := canonicalAgentDNSName(owner)
		if dnsNameWithinZone(canonical, zone) {
			return canonical
		}
		return ""
	}
	return canonicalAgentDNSName(owner + "." + zone)
}

func validAgentRecordType(value string) bool {
	if value == "" || len(value) > 16 || value != strings.ToUpper(value) {
		return false
	}
	for _, char := range value {
		if char < 'A' || char > 'Z' {
			return false
		}
	}
	return true
}

func validateDesiredStateClaim(taskID string, claimToken string, serverTime string, claimExpiresAt string, attempt int, desired DesiredState) error {
	if !validDesiredStateClaimIdentity(taskID) {
		return errors.New("Manager desired-state claim has an invalid task identity")
	}
	if !validDesiredStateClaimIdentity(claimToken) {
		return errors.New("Manager desired-state claim has an invalid claim token")
	}
	if !validDesiredStateNodeIdentity(desired.NodeID) {
		return errors.New("Manager desired-state claim has an invalid node identity")
	}
	if !validDesiredStateClaimIdentity(desired.Nonce) {
		return errors.New("Manager desired-state claim has an invalid delivery identity")
	}
	if !validDesiredStateConfigVersion(desired.ConfigVersion) {
		return errors.New("Manager desired-state claim has an invalid config version")
	}
	if _, err := managerLeaseWindow(serverTime, claimExpiresAt); err != nil {
		return fmt.Errorf("Manager desired-state claim has invalid Manager time or lease expiry: %w", err)
	}
	if attempt < 1 || desired.Generation < 1 {
		return errors.New("Manager desired-state claim is incomplete")
	}
	return nil
}

func ValidDesiredStateClaimIdentity(value string) bool {
	return validDesiredStateClaimIdentity(value)
}

func ValidNodeCredential(value string) bool {
	if value == "" || len(value) > 512 || value != strings.TrimSpace(value) || !utf8.ValidString(value) || strings.ContainsRune(value, utf8.RuneError) || strings.ContainsFunc(value, unicode.IsControl) {
		return false
	}
	return true
}

func ValidNodeIdentity(value string) bool {
	return validDesiredStateNodeIdentity(value)
}

func ValidCredentialPrefix(value string) bool {
	if value == "" || len(value) > maxCredentialPrefixBytes || value != strings.TrimSpace(value) || !utf8.ValidString(value) || strings.ContainsRune(value, utf8.RuneError) || strings.ContainsFunc(value, unicode.IsControl) {
		return false
	}
	for _, char := range value {
		if (char < 'a' || char > 'z') && (char < 'A' || char > 'Z') && (char < '0' || char > '9') && char != '-' && char != '_' && char != '.' {
			return false
		}
	}
	return true
}

func ValidCertificateFingerprint(value string) bool {
	if len(value) != 64 || value != strings.TrimSpace(value) || !utf8.ValidString(value) || strings.ContainsRune(value, utf8.RuneError) || strings.ContainsFunc(value, unicode.IsControl) {
		return false
	}
	for _, char := range value {
		if (char < '0' || char > '9') && (char < 'A' || char > 'F') {
			return false
		}
	}
	return true
}

func validEnrollmentRequest(request Request) bool {
	if !validEnrollmentHostname(request.Hostname) {
		return false
	}
	if request.Site != "" && !validAgentTelemetryText(request.Site, 128) {
		return false
	}
	if len(request.Roles) > 32 {
		return false
	}
	seenRoles := map[string]struct{}{}
	for _, role := range request.Roles {
		if !validEnrollmentRole(role) {
			return false
		}
		if _, ok := seenRoles[role]; ok {
			return false
		}
		seenRoles[role] = struct{}{}
	}
	if !validAgentCapabilities(request.Capabilities) {
		return false
	}
	if request.ManagementIP != "" {
		if !validEnrollmentManagementIP(request.ManagementIP) {
			return false
		}
	}
	if request.AgentVersion != "" && !validAgentTelemetryText(request.AgentVersion, 128) {
		return false
	}
	if request.CSRPem != "" && !validCertificateRenewCSR(request.CSRPem) {
		return false
	}
	return true
}

func validAgentCapabilities(capabilities []string) bool {
	if len(capabilities) > 32 {
		return false
	}
	seen := map[string]struct{}{}
	for _, capability := range capabilities {
		if capability == "" || len(capability) > 128 || capability != strings.TrimSpace(capability) || capability != strings.ToLower(capability) {
			return false
		}
		for _, char := range capability {
			if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '-' {
				return false
			}
		}
		if _, exists := seen[capability]; exists {
			return false
		}
		seen[capability] = struct{}{}
	}
	return true
}

func validEnrollmentRole(value string) bool {
	switch value {
	case "auth-primary", "auth-secondary", "resolver", "edge":
		return true
	default:
		return false
	}
}

func validEnrollmentManagementIP(value string) bool {
	if value == "" || value != strings.TrimSpace(value) || !utf8.ValidString(value) || strings.ContainsRune(value, utf8.RuneError) || strings.ContainsFunc(value, unicode.IsControl) {
		return false
	}
	addr, err := netip.ParseAddr(value)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() || addr.IsMulticast() || addr.String() != value {
		return false
	}
	return true
}

func validEnrollmentHostname(value string) bool {
	if value == "" || value != strings.TrimSpace(value) || len(value) > 253 || !utf8.ValidString(value) || strings.ContainsRune(value, utf8.RuneError) || strings.ContainsFunc(value, unicode.IsControl) {
		return false
	}
	canonical := strings.TrimSuffix(strings.ToLower(value), ".")
	if canonical == "" || value != canonical || strings.ContainsAny(value, "* ") {
		return false
	}
	for _, label := range strings.Split(canonical, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, char := range label {
			if (char >= 'a' && char <= 'z') || (char >= '0' && char <= '9') || char == '-' {
				continue
			}
			return false
		}
	}
	return true
}

func validateOptionalEnrollmentCertificateMetadata(result Result) error {
	if result.NodeCertificate == "" && result.CACertificate == "" && result.CertificateFingerprint == "" && result.CertificateExpiresAt == "" {
		return nil
	}
	if result.NodeCertificate == "" || result.CACertificate == "" || result.CertificateFingerprint == "" || result.CertificateExpiresAt == "" {
		return errors.New("Manager enrollment certificate metadata is incomplete")
	}
	if !ValidCertificateFingerprint(result.CertificateFingerprint) {
		return errors.New("Manager enrollment certificate fingerprint is invalid")
	}
	if err := validateCertificateMaterial(result.NodeCertificate, result.CACertificate, result.CertificateFingerprint, result.CertificateExpiresAt, "enrollment certificate"); err != nil {
		return err
	}
	return nil
}

func validateCertificateMaterial(nodeCertificatePEM string, caCertificatePEM string, certificateFingerprint string, certificateExpiresAt string, label string) error {
	if !ValidCertificateFingerprint(certificateFingerprint) {
		return errors.New("Manager " + label + " fingerprint is invalid")
	}
	expiresAt, err := parseManagerLeaseTime(certificateExpiresAt)
	if err != nil {
		return errors.New("Manager " + label + " expiry is invalid")
	}
	nodeCertificate, err := parseSingleCertificatePEM(nodeCertificatePEM)
	if err != nil {
		return errors.New("Manager " + label + " node certificate is invalid")
	}
	caCertificates, err := parseCertificatePEMBundle(caCertificatePEM)
	if err != nil {
		return errors.New("Manager " + label + " CA certificate is invalid")
	}
	for _, caCertificate := range caCertificates {
		if !caCertificate.BasicConstraintsValid || !caCertificate.IsCA || caCertificate.KeyUsage&x509.KeyUsageCertSign == 0 {
			return errors.New("Manager " + label + " CA certificate is invalid")
		}
	}
	fingerprint := fingerprintCertificate(nodeCertificate)
	if certificateFingerprint != fingerprint {
		return errors.New("Manager " + label + " fingerprint does not match node certificate")
	}
	if !expiresAt.Equal(nodeCertificate.NotAfter.UTC()) || certificateExpiresAt != nodeCertificate.NotAfter.UTC().Format(time.RFC3339Nano) {
		return errors.New("Manager " + label + " expiry does not match node certificate")
	}
	return nil
}

func validateCertificateRenewResult(result CertificateRenewResult) error {
	if result.NodeCertificate == "" || result.CACertificate == "" || result.CertificateFingerprint == "" || result.CertificateExpiresAt == "" {
		return errors.New("Manager certificate renewal response is incomplete")
	}
	if err := validateCertificateMaterial(result.NodeCertificate, result.CACertificate, result.CertificateFingerprint, result.CertificateExpiresAt, "certificate renewal"); err != nil {
		return err
	}
	return nil
}

func validDesiredStateClaimIdentity(value string) bool {
	if value == "" || len(value) > 128 || value != strings.TrimSpace(value) || !utf8.ValidString(value) || strings.ContainsRune(value, utf8.RuneError) || strings.ContainsFunc(value, unicode.IsControl) {
		return false
	}
	return true
}

func validDesiredStateConfigVersion(value string) bool {
	if !validDesiredStateClaimIdentity(value) || value == "." || value == ".." || strings.ContainsAny(value, `/\`) {
		return false
	}
	return true
}

func validConfigApplyResult(result ConfigApplyResult) bool {
	if result.DeliveryID != "" && !validDesiredStateClaimIdentity(result.DeliveryID) {
		return false
	}
	if result.DeliveryClaimToken != "" && !validDesiredStateClaimIdentity(result.DeliveryClaimToken) {
		return false
	}
	if result.DeliveryClaimToken != "" && result.DeliveryID == "" {
		return false
	}
	if result.ConfigVersion != "" && !validConfigApplyVersion(result.ConfigVersion) {
		return false
	}
	if result.Status != "" && !validStatusValue(result.Status, "succeeded", "failed") {
		return false
	}
	if !validStatusValue(result.SignatureStatus, "verified", "failed", "not_required") {
		return false
	}
	if !validStatusValue(result.HealthGateStatus, "passed", "failed", "disabled", "skipped", "skipped_dry_run") {
		return false
	}
	if !validStatusValue(result.ServiceReloadStatus, "succeeded", "failed", "skipped", "not_run") {
		return false
	}
	if !validStatusValue(result.RollbackStatus, "succeeded", "failed") {
		return false
	}
	if !validStatusValue(result.ValidationStatus, "passed", "failed", "skipped") {
		return false
	}
	if !validStatusValue(result.DNSProbeStatus, "passed", "failed", "skipped", "not_run") {
		return false
	}
	if result.CertFingerprint != "" && !ValidCertificateFingerprint(result.CertFingerprint) {
		return false
	}
	startedAt, hasStartedAt := parseOptionalAgentTimestamp(result.StartedAt)
	finishedAt, hasFinishedAt := parseOptionalAgentTimestamp(result.FinishedAt)
	if result.StartedAt != "" && !hasStartedAt {
		return false
	}
	if result.FinishedAt != "" && !hasFinishedAt {
		return false
	}
	if hasStartedAt && hasFinishedAt && finishedAt.Before(startedAt) {
		return false
	}
	return validConfigApplyResultMetadata(result)
}

func validConfigApplyVersion(value string) bool {
	return utf8.ValidString(value) &&
		!strings.ContainsRune(value, utf8.RuneError) &&
		value == strings.TrimSpace(value) &&
		len(value) <= 256 &&
		value != "." &&
		value != ".." &&
		!strings.ContainsAny(value, `/\`) &&
		!strings.ContainsFunc(value, unicode.IsControl)
}

func validStatusValue(value string, allowed ...string) bool {
	if value == "" {
		return true
	}
	for _, candidate := range allowed {
		if value == candidate {
			return true
		}
	}
	return false
}

func parseOptionalAgentTimestamp(value string) (time.Time, bool) {
	if value == "" || value != strings.TrimSpace(value) {
		return time.Time{}, false
	}
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil || parsed.IsZero() || parsed.UTC().Format(time.RFC3339Nano) != value {
		return time.Time{}, false
	}
	return parsed, true
}

func validConfigApplyResultMetadata(result ConfigApplyResult) bool {
	if result.Result == nil {
		return true
	}
	for key, value := range result.Result {
		if !validConfigApplyResultKey(key) || !validConfigApplyResultValue(key, value) {
			return false
		}
	}
	rawDryRun, ok := result.Result["dryRun"]
	if !ok {
		return true
	}
	dryRun, ok := rawDryRun.(bool)
	if !ok {
		return false
	}
	if dryRun && result.Status != "" && result.Status != "succeeded" {
		return false
	}
	return true
}

func validConfigApplyResultKey(key string) bool {
	switch key {
	case "message",
		"error",
		"reason",
		"noop",
		"recovered",
		"recoveryStatus",
		"leased",
		"dryRun",
		"manifestChecksum",
		"validation",
		"serviceValidation",
		"servicePlan",
		"serviceActions",
		"rollbackServiceActions",
		"dnsProbes",
		"dnsProbeConfig",
		"serviceReload",
		"rollbackServiceReload",
		"healthGate",
		"rollback",
		"zoneWriter":
		return true
	default:
		return false
	}
}

func validConfigApplyResultValue(key string, value any) bool {
	switch key {
	case "message", "error", "reason", "recoveryStatus", "manifestChecksum", "dnsProbeConfig", "serviceReload", "rollbackServiceReload", "healthGate", "rollback":
		_, ok := value.(string)
		return ok
	case "noop", "recovered", "leased", "dryRun":
		_, ok := value.(bool)
		return ok
	case "validation", "servicePlan", "zoneWriter":
		_, ok := value.(map[string]any)
		return ok
	case "serviceValidation", "serviceActions", "rollbackServiceActions", "dnsProbes":
		return configApplyResultObjectArray(value)
	default:
		return false
	}
}

func configApplyResultObjectArray(value any) bool {
	if value == nil {
		return true
	}
	items, ok := value.([]any)
	if !ok {
		return false
	}
	for _, item := range items {
		if _, ok := item.(map[string]any); !ok {
			return false
		}
	}
	return true
}

func validPreflightResult(result PreflightResult) bool {
	if len(result.Checks) == 0 || len(result.Checks) > maxAgentPreflightChecks {
		return false
	}
	for _, check := range result.Checks {
		if !validPreflightText(check.Name, maxAgentPreflightCheckNameBytes) {
			return false
		}
		if !validPreflightStatus(check.Severity) {
			return false
		}
		if !validPreflightStatus(check.Status) {
			return false
		}
		if check.Detail != "" && !validPreflightText(check.Detail, maxAgentPreflightDetailBytes) {
			return false
		}
	}
	return true
}

func validPreflightStatus(value string) bool {
	return validPreflightText(value, maxAgentPreflightStatusBytes) && validStatusValue(value, "pass", "warn", "fail")
}

func validPreflightText(value string, maxBytes int) bool {
	return utf8.ValidString(value) &&
		!strings.ContainsRune(value, utf8.RuneError) &&
		value == strings.TrimSpace(value) &&
		strings.TrimSpace(value) != "" &&
		len(value) <= maxBytes &&
		!strings.ContainsFunc(value, unicode.IsControl)
}

func validServiceHealthEntries(services []ServiceHealth) bool {
	if len(services) > 128 {
		return false
	}
	for _, service := range services {
		if !validAgentTelemetryText(service.Service, 128) {
			return false
		}
		if service.Status == "" || !validStatusValue(service.Status, "healthy", "warning", "failed", "skipped", "not_reloaded") {
			return false
		}
		if service.Detail != "" && !validAgentTelemetryText(service.Detail, 4096) {
			return false
		}
		if service.CheckedAt != "" {
			if _, ok := parseOptionalAgentTimestamp(service.CheckedAt); !ok {
				return false
			}
		}
	}
	return true
}

func validHeartbeatTelemetry(heartbeat Heartbeat) bool {
	if heartbeat.Hostname != "" && !validAgentTelemetryText(heartbeat.Hostname, 256) {
		return false
	}
	if len(heartbeat.Roles) > 32 {
		return false
	}
	for _, role := range heartbeat.Roles {
		if !validAgentTelemetryText(role, 64) {
			return false
		}
	}
	if !validAgentCapabilities(heartbeat.Capabilities) {
		return false
	}
	if heartbeat.AgentVersion != "" && !validAgentTelemetryText(heartbeat.AgentVersion, 128) {
		return false
	}
	if heartbeat.ActiveConfigVersion != "" && !validConfigApplyVersion(heartbeat.ActiveConfigVersion) {
		return false
	}
	if heartbeat.LastKnownGoodVersion != "" && !validConfigApplyVersion(heartbeat.LastKnownGoodVersion) {
		return false
	}
	if heartbeat.CurrentTime != "" {
		if _, ok := parseOptionalAgentTimestamp(heartbeat.CurrentTime); !ok {
			return false
		}
	}
	if !validHeartbeatMessages(heartbeat.Warnings) || !validHeartbeatMessages(heartbeat.Errors) {
		return false
	}
	if heartbeat.CertFingerprint != "" && !ValidCertificateFingerprint(heartbeat.CertFingerprint) {
		return false
	}
	if heartbeat.CertExpiresAt != "" {
		if _, ok := parseOptionalAgentTimestamp(heartbeat.CertExpiresAt); !ok {
			return false
		}
	}
	if !validStatusValue(heartbeat.SignatureStatus, "verified", "failed", "not_required", "skipped") {
		return false
	}
	if !validStatusValue(heartbeat.HealthGateStatus, "passed", "failed", "disabled", "skipped", "skipped_dry_run", "blocked") {
		return false
	}
	if !validStatusValue(heartbeat.ServiceReloadStatus, "succeeded", "failed", "skipped", "not_run", "blocked", "recovered") {
		return false
	}
	if !validStatusValue(heartbeat.RollbackStatus, "succeeded", "failed", "skipped", "blocked", "recovered") {
		return false
	}
	return validHeartbeatMetadata(heartbeat.Metadata)
}

func validHeartbeatMessages(values []string) bool {
	if len(values) > maxAgentHeartbeatMessages {
		return false
	}
	for _, value := range values {
		if !validAgentTelemetryText(value, maxAgentHeartbeatMessageBytes) {
			return false
		}
	}
	return true
}

func validHeartbeatMetadata(metadata map[string]any) bool {
	if len(metadata) > 64 {
		return false
	}
	for key, value := range metadata {
		switch key {
		case "serviceController":
			if !validHeartbeatMetadataString(value, "noop", "command", "systemd", "container") {
				return false
			}
		case "runtimeProfile":
			if !validHeartbeatMetadataString(value, "lab", "production") {
				return false
			}
		case "expectedEnvironment":
			if !validHeartbeatMetadataString(value, "lab", "staging", "production") {
				return false
			}
		case "authMode":
			if !validHeartbeatMetadataString(value, "bearer", "auto", "mtls") {
				return false
			}
		case "dnsProbesEnabled",
			"validationEnabled",
			"applyEnabled",
			"serviceReloadEnabled",
			"serviceRestartEnabled",
			"healthGateEnabled",
			"autoRollbackEnabled",
			"allowRollbackEnabled",
			"requireDNSProbeSuccess",
			"healthGateFailOnProbeError",
			"requireMTLS",
			"allowInsecureHTTP",
			"verifyDesiredStateSignature",
			"desiredStateExpiryEnforced",
			"requireZoneDeliveryFences",
			"zoneWriterEnabled",
			"resolverCacheInvalidationEnabled",
			"nodeCredentialRotationEnabled",
			"certificateRenewalEnabled",
			"certificateKeyRotationEnabled",
			"nodeCredentialFileConfigured",
			"desiredStateSigningPublicKeyConfigured":
			if _, ok := value.(bool); !ok {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func validHeartbeatMetadataString(value any, allowed ...string) bool {
	text, ok := value.(string)
	if !ok || text == "" || text != strings.TrimSpace(text) {
		return false
	}
	for _, candidate := range allowed {
		if text == candidate {
			return true
		}
	}
	return false
}

func validCertificateRenewCSR(value string) bool {
	if value == "" || len(value) > 16*1024 || !utf8.ValidString(value) || strings.ContainsRune(value, utf8.RuneError) {
		return false
	}
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return false
	}
	block, rest := pem.Decode([]byte(trimmed))
	if block == nil || block.Type != "CERTIFICATE REQUEST" || len(block.Headers) != 0 || strings.TrimSpace(string(rest)) != "" {
		return false
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return false
	}
	return csr.CheckSignature() == nil
}

func parseSingleCertificatePEM(value string) (*x509.Certificate, error) {
	if value == "" || !utf8.ValidString(value) || strings.ContainsRune(value, utf8.RuneError) {
		return nil, errors.New("invalid certificate PEM")
	}
	block, rest := pem.Decode([]byte(strings.TrimSpace(value)))
	if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || strings.TrimSpace(string(rest)) != "" {
		return nil, errors.New("invalid certificate PEM")
	}
	return x509.ParseCertificate(block.Bytes)
}

func parseCertificatePEMBundle(value string) ([]*x509.Certificate, error) {
	if value == "" || !utf8.ValidString(value) || strings.ContainsRune(value, utf8.RuneError) {
		return nil, errors.New("invalid certificate PEM")
	}
	remaining := []byte(strings.TrimSpace(value))
	certificates := make([]*x509.Certificate, 0, 1)
	for len(strings.TrimSpace(string(remaining))) > 0 {
		block, rest := pem.Decode(remaining)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, errors.New("invalid certificate PEM")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		certificates = append(certificates, cert)
		remaining = []byte(strings.TrimSpace(string(rest)))
	}
	if len(certificates) == 0 {
		return nil, errors.New("invalid certificate PEM")
	}
	return certificates, nil
}

func fingerprintCertificate(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return fmt.Sprintf("%X", sum[:])
}

func validAgentTelemetryText(value string, maxBytes int) bool {
	return utf8.ValidString(value) &&
		!strings.ContainsRune(value, utf8.RuneError) &&
		value == strings.TrimSpace(value) &&
		strings.TrimSpace(value) != "" &&
		len(value) <= maxBytes &&
		!strings.ContainsFunc(value, unicode.IsControl)
}

func validDesiredStateNodeIdentity(value string) bool {
	if value == "" || len(value) > 128 || value != strings.TrimSpace(value) {
		return false
	}
	for _, char := range value {
		if (char < 'a' || char > 'z') && (char < 'A' || char > 'Z') && (char < '0' || char > '9') && char != '-' && char != '_' && char != '.' {
			return false
		}
	}
	return true
}

func managerLeaseDeadline(requestStartedAt time.Time, serverTime string, claimExpiresAt string) (time.Time, error) {
	window, err := managerLeaseWindow(serverTime, claimExpiresAt)
	if err != nil {
		return time.Time{}, err
	}
	deadline := requestStartedAt.Add(window)
	if !deadline.After(time.Now()) {
		return time.Time{}, errors.New("Manager lease elapsed before the response completed")
	}
	return deadline, nil
}

func managerLeaseWindow(serverTime string, claimExpiresAt string) (time.Duration, error) {
	managerNow, err := parseManagerLeaseTime(serverTime)
	if err != nil {
		return 0, errors.New("Manager time is missing or invalid")
	}
	expiresAt, err := parseManagerLeaseTime(claimExpiresAt)
	if err != nil {
		return 0, errors.New("lease expiry is missing or invalid")
	}
	window := expiresAt.Sub(managerNow)
	if window <= 0 || window > maxDesiredStateClaimLeaseWindow {
		return 0, fmt.Errorf("Manager lease window %s is outside the accepted bound", window)
	}
	return window, nil
}

func parseManagerLeaseTime(value string) (time.Time, error) {
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil || parsed.UTC().Format(time.RFC3339Nano) != value {
		return time.Time{}, errors.New("Manager lease timestamp is not canonical UTC")
	}
	return parsed.UTC(), nil
}

func (c Client) Heartbeat(ctx context.Context, credential string, heartbeat Heartbeat) error {
	if !ValidNodeCredential(credential) {
		return ErrInvalidNodeCredential
	}
	if !ValidNodeIdentity(heartbeat.NodeID) {
		return ErrInvalidHeartbeat
	}
	if !validHeartbeatTelemetry(heartbeat) {
		return ErrInvalidHeartbeat
	}
	if !validServiceHealthEntries(heartbeat.ServiceHealth) {
		return ErrInvalidHeartbeat
	}
	return c.doAuthenticated(ctx, http.MethodPost, "/api/v1/agent/heartbeat", credential, heartbeat, nil)
}

func (c Client) Preflight(ctx context.Context, credential string, result PreflightResult) error {
	if !ValidNodeCredential(credential) {
		return ErrInvalidNodeCredential
	}
	if !ValidNodeIdentity(result.NodeID) {
		return ErrInvalidPreflight
	}
	if !validPreflightResult(result) {
		return ErrInvalidPreflight
	}
	return c.doAuthenticated(ctx, http.MethodPost, "/api/v1/agent/preflight", credential, result, nil)
}

func (c Client) ConfigApplyResult(ctx context.Context, credential string, result ConfigApplyResult) error {
	if !ValidNodeCredential(credential) {
		return ErrInvalidNodeCredential
	}
	if !validConfigApplyResult(result) {
		return ErrInvalidConfigApplyResult
	}
	return c.doAuthenticated(ctx, http.MethodPost, "/api/v1/agent/config-apply-result", credential, result, nil)
}

func (c Client) ServiceHealth(ctx context.Context, credential string, services []ServiceHealth) error {
	if !ValidNodeCredential(credential) {
		return ErrInvalidNodeCredential
	}
	if !validServiceHealthEntries(services) {
		return ErrInvalidServiceHealth
	}
	return c.doAuthenticated(ctx, http.MethodPost, "/api/v1/agent/service-health", credential, map[string]any{"serviceHealth": services}, nil)
}

func (c Client) RenewCertificate(ctx context.Context, credential string, request CertificateRenewRequest) (CertificateRenewResult, error) {
	if !ValidNodeCredential(credential) {
		return CertificateRenewResult{}, ErrInvalidNodeCredential
	}
	if !validCertificateRenewCSR(request.CSRPem) {
		return CertificateRenewResult{}, ErrInvalidCertificateRenewRequest
	}
	var result CertificateRenewResult
	if err := c.doAuthenticated(ctx, http.MethodPost, "/api/v1/agent/certificates/renew", credential, request, &result); err != nil {
		return CertificateRenewResult{}, err
	}
	if err := validateCertificateRenewResult(result); err != nil {
		return CertificateRenewResult{}, err
	}
	return result, nil
}

func (c Client) doAuthenticated(ctx context.Context, method string, path string, credential string, body any, target any) error {
	if !ValidNodeCredential(credential) {
		return ErrInvalidNodeCredential
	}
	return c.do(ctx, method, path, credential, body, target)
}

func (c Client) do(ctx context.Context, method string, path string, credential string, body any, target any) error {
	var reader *bytes.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(data)
	} else {
		reader = bytes.NewReader(nil)
	}
	requestURL, err := c.requestURL(path)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, method, requestURL, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if credential != "" {
		if !ValidNodeCredential(credential) {
			return ErrInvalidNodeCredential
		}
		req.Header.Set("Authorization", "Bearer "+credential)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		if errors.Is(err, errManagerRedirect) {
			return errManagerRedirect
		}
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNoContent {
		if target != nil {
			return errNoContent
		}
		return nil
	}
	envelope, err := decodeResponseEnvelope(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if len(envelope.Errors) > 0 {
			return fmt.Errorf("%s: %s", envelope.Errors[0].Code, envelope.Errors[0].Message)
		}
		return fmt.Errorf("manager returned HTTP %d", resp.StatusCode)
	}
	if target != nil && len(envelope.Data) > 0 && string(envelope.Data) != "null" {
		if err := json.Unmarshal(envelope.Data, target); err != nil {
			return err
		}
	}
	return nil
}

func (c Client) requestURL(path string) (string, error) {
	base := strings.TrimSpace(c.baseURL)
	if base == "" || base != c.baseURL {
		return "", errors.New("manager URL must be an absolute trimmed http or https URL")
	}
	if !utf8.ValidString(base) || strings.ContainsRune(base, utf8.RuneError) || strings.ContainsFunc(base, unicode.IsControl) {
		return "", errors.New("manager URL is invalid")
	}
	parsed, err := url.Parse(base)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return "", errors.New("manager URL must be an absolute http or https URL")
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" {
		return "", errors.New("manager URL must not include userinfo, query, or fragment")
	}
	if escapedPath := parsed.EscapedPath(); escapedPath != "" && escapedPath != "/" {
		return "", errors.New("manager URL must not include a path")
	}
	if addr, err := netip.ParseAddr(parsed.Hostname()); err == nil {
		addr = addr.Unmap()
		if addr.IsUnspecified() || addr.IsMulticast() {
			return "", errors.New("manager URL host is unsafe")
		}
	}
	parsed.Path = path
	parsed.RawPath = ""
	return parsed.String(), nil
}

func decodeResponseEnvelope(body io.Reader) (responseEnvelope, error) {
	data, err := io.ReadAll(io.LimitReader(body, maxManagerResponseEnvelopeBytes+1))
	if err != nil {
		return responseEnvelope{}, err
	}
	if len(data) > maxManagerResponseEnvelopeBytes {
		return responseEnvelope{}, errors.New("manager response envelope exceeds size limit")
	}
	if err := rejectDuplicateManagerResponseFields(data); err != nil {
		return responseEnvelope{}, err
	}
	var envelope responseEnvelope
	if err := json.Unmarshal(data, &envelope); err != nil {
		return responseEnvelope{}, err
	}
	return envelope, nil
}

func rejectDuplicateManagerResponseFields(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := rejectDuplicateManagerResponseValue(decoder); err != nil {
		return fmt.Errorf("manager response contains duplicate or invalid JSON fields: %w", err)
	}
	return nil
}

func rejectDuplicateManagerResponseValue(decoder *json.Decoder) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delimiter {
	case '{':
		seen := map[string]struct{}{}
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok {
				return errors.New("manager response object key is invalid")
			}
			canonicalKey := strings.ToLower(key)
			if _, exists := seen[canonicalKey]; exists {
				return errors.New("manager response contains duplicate fields")
			}
			seen[canonicalKey] = struct{}{}
			if err := rejectDuplicateManagerResponseValue(decoder); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil {
			return err
		}
		if end != json.Delim('}') {
			return errors.New("manager response object is invalid")
		}
	case '[':
		for decoder.More() {
			if err := rejectDuplicateManagerResponseValue(decoder); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil {
			return err
		}
		if end != json.Delim(']') {
			return errors.New("manager response array is invalid")
		}
	default:
		return errors.New("manager response is invalid")
	}
	return nil
}
