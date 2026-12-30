package models

type OpsStatus struct {
	Manager        map[string]any    `json:"manager"`
	Database       map[string]any    `json:"database"`
	DNSProvider    map[string]any    `json:"dnsProvider"`
	Workflows      map[string]int    `json:"workflows"`
	Nodes          map[string]int    `json:"nodes"`
	AgentDelivery  map[string]any    `json:"agentDelivery,omitempty"`
	ObservedState  map[string]any    `json:"observedState,omitempty"`
	Backups        map[string]any    `json:"backups"`
	Features       map[string]bool   `json:"features"`
	Warnings       []string          `json:"warnings,omitempty"`
	GeneratedAt    string            `json:"generatedAt"`
	ActiveAlerts   []OpsAlert        `json:"activeAlerts,omitempty"`
	MetricsSummary OpsMetricsSummary `json:"metricsSummary,omitempty"`
}

type OpsDiagnostics struct {
	Version       map[string]any  `json:"version"`
	ConfigSummary map[string]any  `json:"configSummary"`
	Enabled       map[string]bool `json:"enabled"`
	Summaries     map[string]any  `json:"summaries"`
	Redaction     map[string]any  `json:"redaction"`
	Warnings      []string        `json:"warnings,omitempty"`
	GeneratedAt   string          `json:"generatedAt"`
}

type OpsMetricsSummary struct {
	HTTPRequests       int64            `json:"httpRequests"`
	AuthFailures       int64            `json:"authFailures"`
	RBACDenials        int64            `json:"rbacDenials"`
	DNSOperations      int64            `json:"dnsOperations"`
	WorkflowExecutions int64            `json:"workflowExecutions"`
	NodeApplyFailures  int64            `json:"nodeApplyFailures"`
	BackupFailures     int64            `json:"backupFailures"`
	Labels             map[string]int64 `json:"labels,omitempty"`
}

type OpsAlert struct {
	Name        string            `json:"name"`
	Severity    string            `json:"severity"`
	Message     string            `json:"message"`
	Labels      map[string]string `json:"labels,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty"`
	ActiveAt    string            `json:"activeAt"`
}

type AcceptanceStatus string

const (
	AcceptanceStatusRunning   AcceptanceStatus = "running"
	AcceptanceStatusSucceeded AcceptanceStatus = "succeeded"
	AcceptanceStatusFailed    AcceptanceStatus = "failed"
)

type OpsAcceptanceRun struct {
	ID           string            `json:"id"`
	RunNumber    string            `json:"runNumber"`
	Status       AcceptanceStatus  `json:"status"`
	StartedBy    string            `json:"startedBy,omitempty"`
	StartedAt    string            `json:"startedAt"`
	CompletedAt  string            `json:"completedAt,omitempty"`
	Summary      map[string]any    `json:"summary,omitempty"`
	Checks       []AcceptanceCheck `json:"checks"`
	ArtifactPath string            `json:"artifactPath,omitempty"`
	CreatedAt    string            `json:"createdAt"`
	UpdatedAt    string            `json:"updatedAt"`
}

type AcceptanceCheck struct {
	Name      string         `json:"name"`
	Status    string         `json:"status"`
	Message   string         `json:"message,omitempty"`
	Metadata  map[string]any `json:"metadata,omitempty"`
	StartedAt string         `json:"startedAt,omitempty"`
	EndedAt   string         `json:"endedAt,omitempty"`
}
