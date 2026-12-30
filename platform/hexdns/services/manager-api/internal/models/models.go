package models

type RecordType string

const (
	RecordTypeA     RecordType = "A"
	RecordTypeAAAA  RecordType = "AAAA"
	RecordTypeCNAME RecordType = "CNAME"
	RecordTypeTXT   RecordType = "TXT"
	RecordTypeMX    RecordType = "MX"
	RecordTypeSRV   RecordType = "SRV"
	RecordTypePTR   RecordType = "PTR"
	RecordTypeCAA   RecordType = "CAA"
	RecordTypeNS    RecordType = "NS"
	RecordTypeSOA   RecordType = "SOA"
)

type ZoneType string

const (
	ZoneTypePrimary   ZoneType = "primary"
	ZoneTypeSecondary ZoneType = "secondary"
	ZoneTypeReverse   ZoneType = "reverse"
	ZoneTypeStub      ZoneType = "stub"
)

type ZoneStatus string

const (
	ZoneStatusActive        ZoneStatus = "active"
	ZoneStatusSyncing       ZoneStatus = "syncing"
	ZoneStatusError         ZoneStatus = "error"
	ZoneStatusPaused        ZoneStatus = "paused"
	ZoneStatusDisabled      ZoneStatus = "disabled"
	ZoneStatusLocked        ZoneStatus = "locked"
	ZoneStatusPendingDelete ZoneStatus = "pending_delete"
)

type RecordStatus string

const (
	RecordStatusActive   RecordStatus = "active"
	RecordStatusPending  RecordStatus = "pending"
	RecordStatusDisabled RecordStatus = "disabled"
)

type Risk string

const (
	RiskLow      Risk = "low"
	RiskMedium   Risk = "medium"
	RiskHigh     Risk = "high"
	RiskCritical Risk = "critical"
)

type Zone struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Type        ZoneType   `json:"type"`
	Status      ZoneStatus `json:"status"`
	Records     int        `json:"records"`
	Serial      int64      `json:"serial"`
	Replication string     `json:"replication"`
	Owner       string     `json:"owner"`
	LastChanged string     `json:"lastChanged"`
	Site        string     `json:"site"`
	DefaultTTL  int        `json:"defaultTtl,omitempty"`
	Warnings    []string   `json:"warnings,omitempty"`
}

type DNSRecord struct {
	ID          string       `json:"id"`
	ZoneID      string       `json:"zoneId"`
	Name        string       `json:"name"`
	Type        RecordType   `json:"type"`
	TTL         int          `json:"ttl"`
	Value       string       `json:"value"`
	Status      RecordStatus `json:"status"`
	LastChanged string       `json:"lastChanged"`
	Owner       string       `json:"owner"`
}

type ResolverCacheConvergence struct {
	EventID             string `json:"eventId,omitempty"`
	AggregateState      string `json:"aggregateState"`
	TargetCount         int    `json:"targetCount"`
	SucceededCount      int    `json:"succeededCount"`
	FailedCount         int    `json:"failedCount"`
	ClientCacheNotAfter string `json:"clientCacheNotAfter,omitempty"`
}

type ZoneCreateRequest struct {
	Name          string   `json:"name"`
	Type          ZoneType `json:"type"`
	Kind          ZoneType `json:"kind"`
	DefaultTTL    int      `json:"defaultTtl"`
	Owner         string   `json:"owner"`
	SOAMName      string   `json:"soaMname"`
	SOARName      string   `json:"soaRname"`
	SOASerial     int64    `json:"soaSerial"`
	SOARefresh    int      `json:"soaRefresh"`
	SOARetry      int      `json:"soaRetry"`
	SOAExpire     int      `json:"soaExpire"`
	SOAMinimum    int      `json:"soaMinimum"`
	DNSSECEnabled bool     `json:"dnssecEnabled"`
}

type ZonePatchRequest struct {
	Name       *string     `json:"name,omitempty"`
	Type       *ZoneType   `json:"type,omitempty"`
	Kind       *ZoneType   `json:"kind,omitempty"`
	Status     *ZoneStatus `json:"status,omitempty"`
	DefaultTTL *int        `json:"defaultTtl,omitempty"`
	Owner      *string     `json:"owner,omitempty"`
}

type RecordCreateRequest struct {
	Name   string       `json:"name"`
	Type   RecordType   `json:"type"`
	TTL    int          `json:"ttl"`
	Value  string       `json:"value"`
	Status RecordStatus `json:"status"`
	Owner  string       `json:"owner"`
}

type RecordPatchRequest struct {
	Name   *string       `json:"name,omitempty"`
	Type   *RecordType   `json:"type,omitempty"`
	TTL    *int          `json:"ttl,omitempty"`
	Value  *string       `json:"value,omitempty"`
	Status *RecordStatus `json:"status,omitempty"`
	Owner  *string       `json:"owner,omitempty"`
}

type VersionInfo struct {
	Product    string `json:"product"`
	Service    string `json:"service"`
	APIVersion string `json:"apiVersion"`
	Version    string `json:"version"`
}
