package models

const (
	ZoneChangeSetSchemaVersion = "hexdns-zone-change-set-v1"
	ZoneChangeSetMaxOperations = 10
	ZoneChangeSetMaxValues     = 100
)

type ZoneDesiredRecordSet struct {
	Name          string     `json:"name"`
	Type          RecordType `json:"type"`
	TTL           int        `json:"ttl"`
	Values        []string   `json:"values"`
	RecordSetHash string     `json:"recordSetHash"`
}

type ZoneDesiredState struct {
	ZoneID               string                 `json:"zoneId"`
	ZoneName             string                 `json:"zoneName"`
	SchemaVersion        string                 `json:"schemaVersion"`
	CanonicalizerVersion string                 `json:"canonicalizerVersion"`
	ZoneGeneration       int64                  `json:"zoneGeneration"`
	DesiredZoneHash      string                 `json:"desiredZoneHash"`
	RecordSets           []ZoneDesiredRecordSet `json:"recordSets"`
	Managed              bool                   `json:"managed"`
}

type ZoneChangeSetAction string

const (
	ZoneChangeSetReplace ZoneChangeSetAction = "replace"
	ZoneChangeSetDelete  ZoneChangeSetAction = "delete"
)

type ZoneChangeSetOperation struct {
	Action ZoneChangeSetAction `json:"action"`
	Name   string              `json:"name"`
	Type   RecordType          `json:"type"`
	TTL    int                 `json:"ttl,omitempty"`
	Values []string            `json:"values,omitempty"`
}

type ZoneChangeSetRequest struct {
	SchemaVersion           string                   `json:"schemaVersion"`
	CanonicalizerVersion    string                   `json:"canonicalizerVersion"`
	ExpectedZoneGeneration  *int64                   `json:"expectedZoneGeneration"`
	ExpectedDesiredZoneHash string                   `json:"expectedDesiredZoneHash"`
	Operations              []ZoneChangeSetOperation `json:"operations"`
}

type ZoneChangeSetResult struct {
	ZoneDesiredState
	ChangeSetID                 string         `json:"changeSetId"`
	NoOp                        bool           `json:"noOp"`
	Replayed                    bool           `json:"replayed"`
	CreatedAt                   string         `json:"createdAt"`
	IntegrationKind             string         `json:"integrationKind,omitempty"`
	IntegrationMetadata         map[string]any `json:"integrationMetadata,omitempty"`
	IntegrationSourceGeneration int64          `json:"integrationSourceGeneration,omitempty"`
}
