package models

type SiteStatus string

const (
	SiteStatusActive   SiteStatus = "active"
	SiteStatusWarning  SiteStatus = "warning"
	SiteStatusCritical SiteStatus = "critical"
	SiteStatusDisabled SiteStatus = "disabled"
)

type Site struct {
	ID           string     `json:"id"`
	Name         string     `json:"name"`
	Code         string     `json:"code"`
	Location     string     `json:"location,omitempty"`
	NetworkCIDRs []string   `json:"networkCidrs"`
	Status       SiteStatus `json:"status"`
	Production   bool       `json:"production"`
	CreatedAt    string     `json:"createdAt"`
	UpdatedAt    string     `json:"updatedAt"`
}

type SiteLink struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	SourceSiteID string `json:"sourceSiteId"`
	TargetSiteID string `json:"targetSiteId"`
	Status       string `json:"status"`
	LatencyMS    int    `json:"latencyMs,omitempty"`
	CreatedAt    string `json:"createdAt"`
	UpdatedAt    string `json:"updatedAt"`
}

type TopologyNode struct {
	NodeID        string     `json:"nodeId"`
	Hostname      string     `json:"hostname"`
	Site          string     `json:"site"`
	ManagementIP  string     `json:"managementIp,omitempty"`
	Roles         []NodeRole `json:"roles"`
	Status        NodeStatus `json:"status"`
	ClientFacing  bool       `json:"clientFacing"`
	HiddenPrimary bool       `json:"hiddenPrimary"`
}

type AuthoritativeCluster struct {
	ID            string                       `json:"id"`
	Name          string                       `json:"name"`
	ZoneNames     []string                     `json:"zoneNames"`
	PrimaryNodeID string                       `json:"primaryNodeId"`
	HiddenPrimary bool                         `json:"hiddenPrimary"`
	Members       []AuthoritativeClusterMember `json:"members"`
	TSIGKeyID     string                       `json:"tsigKeyId,omitempty"`
	Status        string                       `json:"status"`
	CreatedAt     string                       `json:"createdAt"`
	UpdatedAt     string                       `json:"updatedAt"`
}

type AuthoritativeClusterMember struct {
	NodeID       string `json:"nodeId"`
	Address      string `json:"address,omitempty"`
	Role         string `json:"role"`
	Site         string `json:"site,omitempty"`
	Priority     int    `json:"priority,omitempty"`
	ClientFacing bool   `json:"clientFacing"`
	Status       string `json:"status,omitempty"`
}

type ResolverPool struct {
	ID           string               `json:"id"`
	Name         string               `json:"name"`
	Site         string               `json:"site"`
	Members      []ResolverPoolMember `json:"members"`
	AuthServers  []string             `json:"authServers"`
	TrustedCIDRs []string             `json:"trustedCidrs"`
	StrictAirgap bool                 `json:"strictAirgap"`
	Status       string               `json:"status"`
	CreatedAt    string               `json:"createdAt"`
	UpdatedAt    string               `json:"updatedAt"`
}

type ResolverPoolMember struct {
	NodeID   string `json:"nodeId"`
	Address  string `json:"address,omitempty"`
	Priority int    `json:"priority,omitempty"`
	Status   string `json:"status,omitempty"`
}

type EdgePool struct {
	ID             string           `json:"id"`
	Name           string           `json:"name"`
	Site           string           `json:"site"`
	Members        []EdgePoolMember `json:"members"`
	ResolverPoolID string           `json:"resolverPoolId,omitempty"`
	Backends       []string         `json:"backends"`
	Status         string           `json:"status"`
	CreatedAt      string           `json:"createdAt"`
	UpdatedAt      string           `json:"updatedAt"`
}

type EdgePoolMember struct {
	NodeID   string `json:"nodeId"`
	Address  string `json:"address,omitempty"`
	Priority int    `json:"priority,omitempty"`
	Status   string `json:"status,omitempty"`
}

type ZoneReplicationPolicy struct {
	ID            string   `json:"id"`
	ZoneID        string   `json:"zoneId"`
	ZoneName      string   `json:"zoneName"`
	SourceNodeID  string   `json:"sourceNodeId"`
	TargetNodeIDs []string `json:"targetNodeIds"`
	TSIGKeyID     string   `json:"tsigKeyId,omitempty"`
	Mode          string   `json:"mode"`
	Status        string   `json:"status"`
	CreatedAt     string   `json:"createdAt"`
	UpdatedAt     string   `json:"updatedAt"`
}

type ZoneReplicationStatus struct {
	ID              string   `json:"id"`
	PolicyID        string   `json:"policyId"`
	ZoneID          string   `json:"zoneId"`
	SourceNodeID    string   `json:"sourceNodeId"`
	TargetNodeID    string   `json:"targetNodeId"`
	Status          string   `json:"status"`
	SOASerial       int64    `json:"soaSerial,omitempty"`
	SourceSOASerial int64    `json:"sourceSoaSerial,omitempty"`
	TargetSOASerial int64    `json:"targetSoaSerial,omitempty"`
	SerialMatch     bool     `json:"serialMatch"`
	LagSeconds      int64    `json:"lagSeconds,omitempty"`
	SLOStatus       string   `json:"sloStatus,omitempty"`
	SLOWarningSec   int64    `json:"sloWarningSeconds,omitempty"`
	SLOCriticalSec  int64    `json:"sloCriticalSeconds,omitempty"`
	LastCheckedAt   string   `json:"lastCheckedAt,omitempty"`
	LastSuccessAt   string   `json:"lastSuccessAt,omitempty"`
	LastError       string   `json:"lastError,omitempty"`
	TransferMode    string   `json:"transferMode,omitempty"`
	TSIGRequired    bool     `json:"tsigRequired"`
	TSIGValidated   bool     `json:"tsigValidated"`
	Messages        []string `json:"messages,omitempty"`
	Detail          string   `json:"detail,omitempty"`
	CreatedAt       string   `json:"createdAt"`
	UpdatedAt       string   `json:"updatedAt"`
}

type ZoneObservedStateArtifact struct {
	SchemaVersion               string                         `json:"schemaVersion"`
	ZoneID                      string                         `json:"zoneId"`
	Zone                        string                         `json:"zone"`
	FQDN                        string                         `json:"fqdn"`
	RecordType                  string                         `json:"recordType"`
	ExpectedRRSet               []string                       `json:"expectedRRset,omitempty"`
	ExpectedTTL                 int                            `json:"expectedTTL,omitempty"`
	ObservedTTL                 map[string]int                 `json:"observedTTL,omitempty"`
	RRSetDigest                 string                         `json:"rrsetDigest"`
	ZoneDigest                  string                         `json:"zoneDigest"`
	SOASerial                   string                         `json:"soaSerial"`
	DesiredGeneration           string                         `json:"desiredGeneration,omitempty"`
	BestKnownObservedGeneration string                         `json:"bestKnownObservedGeneration,omitempty"`
	ObservationTimestamp        string                         `json:"observationTimestamp"`
	ConvergenceState            string                         `json:"convergenceState"`
	DriftState                  string                         `json:"driftState"`
	DNSSECState                 string                         `json:"dnssecState"`
	SecondaryTransferState      string                         `json:"secondaryTransferState"`
	DNSDistVIPResult            string                         `json:"dnsdistVipResult"`
	ResolverResult              string                         `json:"resolverResult"`
	Observations                []ZoneObservedStateObservation `json:"observations"`
	FailedObservations          []ZoneObservedStateFailure     `json:"failedObservations,omitempty"`
}

type ZoneObservedStateObservation struct {
	ObservationSource           string   `json:"observationSource"`
	Role                        string   `json:"role"`
	Server                      string   `json:"server"`
	Port                        int      `json:"port"`
	Protocol                    string   `json:"protocol"`
	ZoneID                      string   `json:"zoneId"`
	Zone                        string   `json:"zone"`
	FQDN                        string   `json:"fqdn"`
	RecordType                  string   `json:"recordType"`
	RCode                       string   `json:"rcode"`
	CompleteObservedRRSet       []string `json:"completeObservedRRset"`
	ObservedTTL                 int      `json:"observedTTL"`
	RRSetDigest                 string   `json:"rrsetDigest"`
	ZoneDigest                  string   `json:"zoneDigest"`
	SOASerial                   string   `json:"soaSerial"`
	RRSetState                  string   `json:"rrsetState"`
	DesiredGeneration           string   `json:"desiredGeneration,omitempty"`
	BestKnownObservedGeneration string   `json:"bestKnownObservedGeneration,omitempty"`
	ObservationTimestamp        string   `json:"observationTimestamp"`
	ConvergenceState            string   `json:"convergenceState"`
	DriftState                  string   `json:"driftState"`
	SOASerialState              string   `json:"soaSerialState"`
	DNSSECState                 string   `json:"dnssecState"`
	SecondaryTransferState      string   `json:"secondaryTransferState"`
	DNSDistVIPResult            string   `json:"dnsdistVipResult"`
	ResolverResult              string   `json:"resolverResult"`
}

type ZoneObservedStateFailure struct {
	ObservationSource    string `json:"observationSource"`
	Role                 string `json:"role"`
	Server               string `json:"server"`
	Port                 int    `json:"port"`
	Protocol             string `json:"protocol"`
	ZoneID               string `json:"zoneId"`
	Zone                 string `json:"zone"`
	FQDN                 string `json:"fqdn"`
	RecordType           string `json:"recordType"`
	RCode                string `json:"rcode,omitempty"`
	Message              string `json:"message"`
	ObservationTimestamp string `json:"observationTimestamp"`
}

type ZoneObservedState struct {
	IntegrationSourceGeneration int64                     `json:"-"`
	ID                          string                    `json:"id"`
	ZoneID                      string                    `json:"zoneId"`
	ZoneName                    string                    `json:"zoneName"`
	FQDN                        string                    `json:"fqdn"`
	RecordType                  string                    `json:"recordType"`
	RRSetDigest                 string                    `json:"rrsetDigest"`
	ZoneDigest                  string                    `json:"zoneDigest"`
	SOASerial                   string                    `json:"soaSerial"`
	DesiredGeneration           string                    `json:"desiredGeneration,omitempty"`
	BestKnownObservedGeneration string                    `json:"bestKnownObservedGeneration,omitempty"`
	ConvergenceState            string                    `json:"convergenceState"`
	DriftState                  string                    `json:"driftState"`
	DNSSECState                 string                    `json:"dnssecState"`
	SecondaryTransferState      string                    `json:"secondaryTransferState"`
	DNSDistVIPResult            string                    `json:"dnsdistVipResult"`
	ResolverResult              string                    `json:"resolverResult"`
	ObservationTimestamp        string                    `json:"observationTimestamp"`
	Artifact                    ZoneObservedStateArtifact `json:"artifact"`
	CreatedAt                   string                    `json:"createdAt"`
}

type TSIGKey struct {
	ID               string `json:"id"`
	Name             string `json:"name"`
	Algorithm        string `json:"algorithm"`
	Status           string `json:"status"`
	SecretPreview    string `json:"secretPreview,omitempty"`
	SecretRedacted   bool   `json:"secretRedacted"`
	EncryptionStatus string `json:"encryptionStatus,omitempty"`
	EncryptionKeyID  string `json:"encryptionKeyId,omitempty"`
	CustodyWarning   string `json:"custodyWarning,omitempty"`
	CreatedAt        string `json:"createdAt"`
	UpdatedAt        string `json:"updatedAt"`
	RotatedAt        string `json:"rotatedAt,omitempty"`
	DeprecatedAt     string `json:"deprecatedAt,omitempty"`
	RevokedAt        string `json:"revokedAt,omitempty"`
	RotationDueAt    string `json:"rotationDueAt,omitempty"`
	PreviousKeyID    string `json:"previousKeyId,omitempty"`
	Secret           string `json:"-"`
}

type TSIGCustodyStatus struct {
	Mode                         string   `json:"mode"`
	Enabled                      bool     `json:"enabled"`
	RequireEncryptionForTSIG     bool     `json:"requireEncryptionForTsig"`
	EncryptionKeyID              string   `json:"encryptionKeyId,omitempty"`
	EncryptedKeys                int      `json:"encryptedKeys"`
	UnencryptedKeys              int      `json:"unencryptedKeys"`
	DeprecatedKeys               int      `json:"deprecatedKeys"`
	RevokedKeys                  int      `json:"revokedKeys"`
	Warnings                     []string `json:"warnings,omitempty"`
	ProductionReadyForTSIGSecret bool     `json:"productionReadyForTsigSecret"`
}

type TSIGRotationPlan struct {
	KeyID               string   `json:"keyId"`
	KeyName             string   `json:"keyName"`
	CurrentStatus       string   `json:"currentStatus"`
	RecommendedAfter    string   `json:"recommendedAfter,omitempty"`
	RotationDue         bool     `json:"rotationDue"`
	OverlapHours        int      `json:"overlapHours"`
	AutoRotationEnabled bool     `json:"autoRotationEnabled"`
	Steps               []string `json:"steps"`
	CreatedAt           string   `json:"createdAt"`
}

type FailoverPlan struct {
	ID        string         `json:"id"`
	SiteID    string         `json:"siteId,omitempty"`
	Scenario  string         `json:"scenario"`
	Steps     []string       `json:"steps"`
	Risk      Risk           `json:"risk"`
	Metadata  map[string]any `json:"metadata,omitempty"`
	CreatedAt string         `json:"createdAt"`
}

type FailoverEvent struct {
	ID         string         `json:"id"`
	SiteID     string         `json:"siteId,omitempty"`
	EventType  string         `json:"eventType"`
	Result     string         `json:"result"`
	Detail     string         `json:"detail,omitempty"`
	Metadata   map[string]any `json:"metadata,omitempty"`
	RecordedBy string         `json:"recordedBy,omitempty"`
	RecordedAt string         `json:"recordedAt"`
	CreatedAt  string         `json:"createdAt"`
}

type HAUpgradePlan struct {
	ID        string         `json:"id"`
	Name      string         `json:"name"`
	Risk      Risk           `json:"risk"`
	Mode      string         `json:"mode"`
	Steps     []string       `json:"steps"`
	Warnings  []string       `json:"warnings,omitempty"`
	Metadata  map[string]any `json:"metadata,omitempty"`
	CreatedAt string         `json:"createdAt"`
}

type SiteHealthSummary struct {
	SiteID              string `json:"siteId"`
	SiteCode            string `json:"siteCode"`
	Status              string `json:"status"`
	HealthyNodes        int    `json:"healthyNodes"`
	WarningNodes        int    `json:"warningNodes"`
	CriticalNodes       int    `json:"criticalNodes"`
	OfflineNodes        int    `json:"offlineNodes"`
	ResolverPools       int    `json:"resolverPools"`
	EdgePools           int    `json:"edgePools"`
	AuthoritativeNodes  int    `json:"authoritativeNodes"`
	LastHeartbeatAgeSec int64  `json:"lastHeartbeatAgeSeconds,omitempty"`
}

type TopologyValidationStatus string

const (
	TopologyValidationPass    TopologyValidationStatus = "pass"
	TopologyValidationWarning TopologyValidationStatus = "warning"
	TopologyValidationFail    TopologyValidationStatus = "fail"
)

type TopologyValidationFinding struct {
	RuleID           string `json:"ruleId"`
	Severity         string `json:"severity"`
	Message          string `json:"message"`
	AffectedResource string `json:"affectedResource,omitempty"`
	Remediation      string `json:"remediation,omitempty"`
}

type TopologyValidationResult struct {
	Status   TopologyValidationStatus    `json:"status"`
	Findings []TopologyValidationFinding `json:"findings"`
	Metadata map[string]any              `json:"metadata,omitempty"`
}

type TopologyImpact struct {
	NodeID           string            `json:"nodeId"`
	Hostname         string            `json:"hostname,omitempty"`
	Site             string            `json:"site,omitempty"`
	Roles            []NodeRole        `json:"roles"`
	ImpactedServices []string          `json:"impactedServices"`
	DesiredState     *NodeDesiredState `json:"desiredState,omitempty"`
}

type TopologyPlan struct {
	ID         string                   `json:"id"`
	Version    string                   `json:"version"`
	Risk       Risk                     `json:"risk"`
	Validation TopologyValidationResult `json:"validation"`
	Impacts    []TopologyImpact         `json:"impacts"`
	Diff       []string                 `json:"diff"`
	CreatedAt  string                   `json:"createdAt"`
}

type TopologyApplyResult struct {
	Version       string                   `json:"version"`
	Status        string                   `json:"status"`
	DesiredStates []NodeDesiredState       `json:"desiredStates"`
	Validation    TopologyValidationResult `json:"validation"`
	CreatedAt     string                   `json:"createdAt"`
}

type TopologySnapshot struct {
	Sites                   []Site                  `json:"sites"`
	Nodes                   []TopologyNode          `json:"nodes"`
	AuthoritativeClusters   []AuthoritativeCluster  `json:"authoritativeClusters"`
	ResolverPools           []ResolverPool          `json:"resolverPools"`
	EdgePools               []EdgePool              `json:"edgePools"`
	ZoneReplicationPolicies []ZoneReplicationPolicy `json:"zoneReplicationPolicies"`
	ZoneReplicationStatus   []ZoneReplicationStatus `json:"zoneReplicationStatus"`
	TSIGKeys                []TSIGKey               `json:"tsigKeys"`
	FailoverEvents          []FailoverEvent         `json:"failoverEvents,omitempty"`
	Health                  []SiteHealthSummary     `json:"health,omitempty"`
}
