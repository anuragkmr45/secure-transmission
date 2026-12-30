package models

type NodeRole string

const (
	NodeRoleManager       NodeRole = "manager"
	NodeRoleAuthPrimary   NodeRole = "auth-primary"
	NodeRoleAuthSecondary NodeRole = "auth-secondary"
	NodeRoleResolver      NodeRole = "resolver"
	NodeRoleEdge          NodeRole = "edge"
)

const NodeCapabilityResolverCacheInvalidation = "resolver-cache-invalidation-v1"

type NodeStatus string

const (
	NodeStatusPending   NodeStatus = "pending"
	NodeStatusEnrolling NodeStatus = "enrolling"
	NodeStatusHealthy   NodeStatus = "healthy"
	NodeStatusWarning   NodeStatus = "warning"
	NodeStatusCritical  NodeStatus = "critical"
	NodeStatusOffline   NodeStatus = "offline"
	NodeStatusDisabled  NodeStatus = "disabled"
)

const (
	NodeDesiredStateSchemaVersion         = "hexdns-node-desired-state-v1"
	NodeDesiredStateContractVersion       = "hexdns-agent-desired-state-v1"
	NodeDesiredStateEnvironmentLab        = "lab"
	NodeDesiredStateEnvironmentStaging    = "staging"
	NodeDesiredStateEnvironmentProduction = "production"
)

type Node struct {
	ID                   string     `json:"id"`
	Hostname             string     `json:"hostname"`
	Site                 string     `json:"site"`
	ManagementIP         string     `json:"managementIp,omitempty"`
	Roles                []NodeRole `json:"roles"`
	Capabilities         []string   `json:"capabilities,omitempty"`
	Status               NodeStatus `json:"status"`
	AgentVersion         string     `json:"agentVersion,omitempty"`
	ConfigVersion        string     `json:"configVersion,omitempty"`
	LastKnownGoodVersion string     `json:"lastKnownGoodVersion,omitempty"`
	LastHeartbeatAt      string     `json:"lastHeartbeatAt,omitempty"`
	CredentialExpiresAt  string     `json:"credentialExpiresAt,omitempty"`
	CertFingerprint      string     `json:"certFingerprint,omitempty"`
	CertSubject          string     `json:"certSubject,omitempty"`
	CertExpiresAt        string     `json:"certExpiresAt,omitempty"`
	CreatedAt            string     `json:"createdAt"`
	UpdatedAt            string     `json:"updatedAt"`
}

type NodeEnrollmentToken struct {
	ID           string     `json:"id"`
	TokenPrefix  string     `json:"tokenPrefix"`
	AllowedRoles []NodeRole `json:"allowedRoles"`
	AllowedSite  string     `json:"allowedSite,omitempty"`
	ExpiresAt    string     `json:"expiresAt,omitempty"`
	UsedAt       string     `json:"usedAt,omitempty"`
	RevokedAt    string     `json:"revokedAt,omitempty"`
	CreatedBy    string     `json:"createdBy,omitempty"`
	CreatedAt    string     `json:"createdAt"`
}

type NodeCredential struct {
	ID          string `json:"id"`
	NodeID      string `json:"nodeId"`
	TokenPrefix string `json:"tokenPrefix"`
	ExpiresAt   string `json:"expiresAt,omitempty"`
	RevokedAt   string `json:"revokedAt,omitempty"`
	CreatedAt   string `json:"createdAt"`
	TokenHash   string `json:"-"`
	Node        Node   `json:"-"`
}

type NodeCertificateOverlap struct {
	NodeID      string `json:"nodeId"`
	Fingerprint string `json:"fingerprint"`
	ValidUntil  string `json:"validUntil"`
}

type NodeDesiredState struct {
	ID                 string                          `json:"id,omitempty"`
	NodeID             string                          `json:"nodeId"`
	SchemaVersion      string                          `json:"schemaVersion,omitempty"`
	ContractVersion    string                          `json:"contractVersion,omitempty"`
	Environment        string                          `json:"environment,omitempty"`
	ConfigVersion      string                          `json:"configVersion"`
	Generation         int64                           `json:"generation"`
	Roles              []NodeRole                      `json:"roles"`
	Site               string                          `json:"site,omitempty"`
	InternalZones      []string                        `json:"internalZones"`
	TrustedCIDRs       []string                        `json:"trustedCidrs"`
	AuthServers        []string                        `json:"authServers"`
	ResolverPool       []string                        `json:"resolverPool"`
	TrustAnchors       []TrustAnchor                   `json:"trustAnchors,omitempty"`
	SecureDNSListeners []SecureDNSListener             `json:"secureDnsListeners,omitempty"`
	ActivationProbes   []DesiredStateActivationProbe   `json:"activationProbes,omitempty"`
	ZoneEpochs         []DesiredStateZoneEpoch         `json:"zoneEpochs,omitempty"`
	RecoveryEpochs     []DesiredStateRecoveryEpoch     `json:"recoveryEpochs,omitempty"`
	FencingTokens      []DesiredStateFencingToken      `json:"fencingTokens,omitempty"`
	ZoneDigests        []DesiredStateZoneDigest        `json:"zoneDigests,omitempty"`
	RecordSetDigests   []DesiredStateRecordSetDigest   `json:"recordSetDigests,omitempty"`
	ZoneDeliveryFences []DesiredStateZoneDeliveryFence `json:"zoneDeliveryFences,omitempty"`
	ZoneRecordSets     []NodeDesiredStateZone          `json:"zoneRecordSets,omitempty"`
	ServicePorts       map[string]int                  `json:"servicePorts,omitempty"`
	StrictAirgap       bool                            `json:"strictAirgap"`
	RenderedConfig     map[string]string               `json:"renderedConfig,omitempty"`
	Checksum           string                          `json:"checksum,omitempty"`
	IssuedAt           string                          `json:"issuedAt,omitempty"`
	NotBefore          string                          `json:"notBefore,omitempty"`
	ExpiresAt          string                          `json:"expiresAt,omitempty"`
	Nonce              string                          `json:"nonce,omitempty"`
	SigningKeyID       string                          `json:"signingKeyId,omitempty"`
	PayloadHash        string                          `json:"payloadHash,omitempty"`
	Signature          *DesiredStateSignature          `json:"signature,omitempty"`
	CreatedBy          string                          `json:"createdBy,omitempty"`
	CreatedAt          string                          `json:"createdAt,omitempty"`
	UpdatedAt          string                          `json:"updatedAt,omitempty"`
}

// NodeDesiredStateZone carries the complete intended RRsets for one managed
// zone. It is an expand-phase transport field: the Agent must bind it to the
// matching signed delivery fence before any future local writer can use it.
// It is not serving state and does not contain PowerDNS credentials.
type NodeDesiredStateZone struct {
	ZoneID          string                 `json:"zoneId"`
	ZoneName        string                 `json:"zoneName"`
	ZoneGeneration  int64                  `json:"zoneGeneration"`
	DesiredZoneHash string                 `json:"desiredZoneHash"`
	RecordSets      []ZoneDesiredRecordSet `json:"recordSets"`
}

// DesiredStateZoneDeliveryFence binds one expiring, signed Agent delivery to
// an exact Manager-owned zone generation. It provides durable delivery
// downgrade/replay rejection. It does not grant PowerDNS mutation authority or
// represent a renewable writer lease.
type DesiredStateZoneDeliveryFence struct {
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
	ZoneID          string     `json:"zoneId"`
	ZoneName        string     `json:"zoneName"`
	ZoneGeneration  int64      `json:"zoneGeneration"`
	Name            string     `json:"name"`
	Type            RecordType `json:"type"`
	RecordSetHash   string     `json:"recordSetHash"`
	DesiredZoneHash string     `json:"desiredZoneHash"`
}

type DesiredStateActivationProbe struct {
	Name            string   `json:"name"`
	Server          string   `json:"server"`
	Port            int      `json:"port"`
	Protocol        string   `json:"protocol"`
	QueryName       string   `json:"queryName"`
	QueryType       string   `json:"queryType"`
	ExpectedRCode   string   `json:"expectedRcode"`
	ExpectedAnswers []string `json:"expectedAnswers"`
	TimeoutMS       int      `json:"timeoutMs"`
	Required        bool     `json:"required"`
}

type DesiredStateSignature struct {
	Algorithm   string `json:"algorithm"`
	KeyID       string `json:"keyId"`
	Signature   string `json:"signature"`
	PayloadHash string `json:"payloadHash"`
	SignedAt    string `json:"signedAt"`
	PublicKey   string `json:"publicKey,omitempty"`
}

// NodeDesiredStateDelivery is the immutable Manager-side record of one issued
// desired-state envelope. The mutable node_desired_states row remains the
// latest projection used by polling Agents.
type NodeDesiredStateDelivery struct {
	ID            string           `json:"id"`
	NodeID        string           `json:"nodeId"`
	DeliveryID    string           `json:"deliveryId"`
	ConfigVersion string           `json:"configVersion"`
	Generation    int64            `json:"generation"`
	PayloadHash   string           `json:"payloadHash,omitempty"`
	DesiredState  NodeDesiredState `json:"desiredState"`
	IssuedAt      string           `json:"issuedAt,omitempty"`
	CreatedBy     string           `json:"createdBy,omitempty"`
	CreatedAt     string           `json:"createdAt"`
}

type NodeHeartbeat struct {
	ID                   string              `json:"id,omitempty"`
	NodeID               string              `json:"nodeId"`
	Hostname             string              `json:"hostname"`
	Roles                []NodeRole          `json:"roles"`
	Capabilities         []string            `json:"capabilities,omitempty"`
	AgentVersion         string              `json:"agentVersion"`
	ActiveConfigVersion  string              `json:"activeConfigVersion,omitempty"`
	LastKnownGoodVersion string              `json:"lastKnownGoodVersion,omitempty"`
	ServiceHealth        []NodeServiceHealth `json:"serviceHealth,omitempty"`
	DiskFreeBytes        int64               `json:"diskFreeBytes,omitempty"`
	CurrentTime          string              `json:"currentTime,omitempty"`
	Warnings             []string            `json:"warnings,omitempty"`
	Errors               []string            `json:"errors,omitempty"`
	CertFingerprint      string              `json:"certFingerprint,omitempty"`
	CertExpiresAt        string              `json:"certExpiresAt,omitempty"`
	SignatureStatus      string              `json:"signatureStatus,omitempty"`
	HealthGateStatus     string              `json:"healthGateStatus,omitempty"`
	ServiceReloadStatus  string              `json:"serviceReloadStatus,omitempty"`
	RollbackStatus       string              `json:"rollbackStatus,omitempty"`
	Metadata             map[string]any      `json:"metadata,omitempty"`
	CreatedAt            string              `json:"createdAt,omitempty"`
}

type NodeServiceHealth struct {
	Service   string `json:"service"`
	Status    string `json:"status"`
	Detail    string `json:"detail,omitempty"`
	CheckedAt string `json:"checkedAt,omitempty"`
}

type NodePreflightCheck struct {
	Name     string `json:"name"`
	Severity string `json:"severity"`
	Status   string `json:"status"`
	Detail   string `json:"detail,omitempty"`
}

type NodePreflightResult struct {
	ID        string               `json:"id,omitempty"`
	NodeID    string               `json:"nodeId"`
	Checks    []NodePreflightCheck `json:"checks"`
	CreatedAt string               `json:"createdAt,omitempty"`
}

type NodeConfigApply struct {
	ID                  string         `json:"id"`
	NodeID              string         `json:"nodeId"`
	DeliveryID          string         `json:"deliveryId,omitempty"`
	ConfigVersion       string         `json:"configVersion"`
	Status              string         `json:"status"`
	Result              map[string]any `json:"result,omitempty"`
	SignatureStatus     string         `json:"signatureStatus,omitempty"`
	HealthGateStatus    string         `json:"healthGateStatus,omitempty"`
	ServiceReloadStatus string         `json:"serviceReloadStatus,omitempty"`
	RollbackStatus      string         `json:"rollbackStatus,omitempty"`
	ValidationStatus    string         `json:"validationStatus,omitempty"`
	DNSProbeStatus      string         `json:"dnsProbeStatus,omitempty"`
	CertFingerprint     string         `json:"certFingerprint,omitempty"`
	StartedAt           string         `json:"startedAt,omitempty"`
	FinishedAt          string         `json:"finishedAt,omitempty"`
	CreatedAt           string         `json:"createdAt"`
}
