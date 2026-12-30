package models

type ChangeOperation string

const (
	ChangeOperationCreateZone   ChangeOperation = "create_zone"
	ChangeOperationUpdateZone   ChangeOperation = "update_zone"
	ChangeOperationDeleteZone   ChangeOperation = "delete_zone"
	ChangeOperationUpsertRecord ChangeOperation = "upsert_record"
	ChangeOperationDeleteRecord ChangeOperation = "delete_record"
	ChangeOperationMultiItem    ChangeOperation = "multi_item"
)

type ChangeRequestStatus string

const (
	ChangeRequestStatusDraft           ChangeRequestStatus = "draft"
	ChangeRequestStatusSubmitted       ChangeRequestStatus = "submitted"
	ChangeRequestStatusPendingApproval ChangeRequestStatus = "pending_approval"
	ChangeRequestStatusApproved        ChangeRequestStatus = "approved"
	ChangeRequestStatusRejected        ChangeRequestStatus = "rejected"
	ChangeRequestStatusCancelled       ChangeRequestStatus = "cancelled"
	ChangeRequestStatusScheduled       ChangeRequestStatus = "scheduled"
	ChangeRequestStatusExecuting       ChangeRequestStatus = "executing"
	ChangeRequestStatusSucceeded       ChangeRequestStatus = "succeeded"
	ChangeRequestStatusFailed          ChangeRequestStatus = "failed"
	ChangeRequestStatusRollbackReady   ChangeRequestStatus = "rollback_ready"
	ChangeRequestStatusRolledBack      ChangeRequestStatus = "rolled_back"
)

type ChangeRequest struct {
	ID                   string              `json:"id"`
	RequestNumber        string              `json:"requestNumber"`
	Title                string              `json:"title"`
	Description          string              `json:"description,omitempty"`
	Status               ChangeRequestStatus `json:"status"`
	Risk                 Risk                `json:"risk"`
	RequesterActorID     string              `json:"requesterActorId"`
	RequesterPrincipalID string              `json:"requesterPrincipalId,omitempty"`
	RequesterDisplayName string              `json:"requesterDisplayName"`
	ApproverActorID      string              `json:"approverActorId,omitempty"`
	ApproverDisplayName  string              `json:"approverDisplayName,omitempty"`
	Reason               string              `json:"reason,omitempty"`
	TicketRef            string              `json:"ticketRef,omitempty"`
	ZoneID               string              `json:"zoneId,omitempty"`
	ZoneName             string              `json:"zoneName,omitempty"`
	Items                []ChangeRequestItem `json:"items"`
	Diff                 *DNSDiff            `json:"diff,omitempty"`
	RiskAssessment       *RiskAssessment     `json:"riskAssessment,omitempty"`
	RollbackPlan         *RollbackPlan       `json:"rollbackPlan,omitempty"`
	ValidationResult     *ValidationResult   `json:"validationResult,omitempty"`
	ExecutionResult      *ExecutionResult    `json:"executionResult,omitempty"`
	RollbackResult       *ExecutionResult    `json:"rollbackResult,omitempty"`
	ApprovalSummary      *ApprovalSummary    `json:"approvalSummary,omitempty"`
	Approvals            []ApprovalDecision  `json:"approvals,omitempty"`
	ScheduledFor         string              `json:"scheduledFor,omitempty"`
	RolledBackAt         string              `json:"rolledBackAt,omitempty"`
	RollbackEligible     bool                `json:"rollbackEligible"`
	StaleDiffDetected    bool                `json:"staleDiffDetected"`
	CreatedAt            string              `json:"createdAt"`
	UpdatedAt            string              `json:"updatedAt"`
	SubmittedAt          string              `json:"submittedAt,omitempty"`
	ApprovedAt           string              `json:"approvedAt,omitempty"`
	RejectedAt           string              `json:"rejectedAt,omitempty"`
	ExecutedAt           string              `json:"executedAt,omitempty"`
}

type ChangeRequestItem struct {
	ID              string               `json:"id,omitempty"`
	ChangeRequestID string               `json:"changeRequestId,omitempty"`
	Operation       ChangeOperation      `json:"operation"`
	ZoneID          string               `json:"zoneId,omitempty"`
	ZoneName        string               `json:"zoneName,omitempty"`
	RecordID        string               `json:"recordId,omitempty"`
	Record          *RecordChangePayload `json:"record,omitempty"`
	Zone            *ZoneChangePayload   `json:"zone,omitempty"`
	Payload         map[string]any       `json:"payload,omitempty"`
	Diff            *DNSDiff             `json:"diff,omitempty"`
	Validation      *ValidationResult    `json:"validation,omitempty"`
	RiskAssessment  *RiskAssessment      `json:"riskAssessment,omitempty"`
	ExecutionResult *ExecutionItemResult `json:"executionResult,omitempty"`
	RollbackResult  *ExecutionItemResult `json:"rollbackResult,omitempty"`
	Applied         bool                 `json:"applied"`
	CreatedAt       string               `json:"createdAt,omitempty"`
}

type RecordChangePayload struct {
	Name   string       `json:"name"`
	Type   RecordType   `json:"type"`
	TTL    int          `json:"ttl"`
	Value  string       `json:"value"`
	Status RecordStatus `json:"status,omitempty"`
	Owner  string       `json:"owner,omitempty"`
}

type ZoneChangePayload struct {
	Name       string     `json:"name"`
	Type       ZoneType   `json:"type,omitempty"`
	Status     ZoneStatus `json:"status,omitempty"`
	DefaultTTL int        `json:"defaultTtl,omitempty"`
	Owner      string     `json:"owner,omitempty"`
}

type DNSDiff struct {
	Operation ChangeOperation `json:"operation"`
	ZoneID    string          `json:"zoneId,omitempty"`
	ZoneName  string          `json:"zoneName,omitempty"`
	RecordID  string          `json:"recordId,omitempty"`
	Before    any             `json:"before,omitempty"`
	After     any             `json:"after,omitempty"`
	Changes   []DiffEntry     `json:"changes"`
}

type DiffEntry struct {
	Path   string `json:"path"`
	Before any    `json:"before,omitempty"`
	After  any    `json:"after,omitempty"`
}

type ValidationResult struct {
	Valid    bool              `json:"valid"`
	Warnings []ValidationIssue `json:"warnings,omitempty"`
	Errors   []ValidationIssue `json:"errors,omitempty"`
}

type ValidationIssue struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Field   string `json:"field,omitempty"`
}

type RiskAssessment struct {
	Level                    Risk         `json:"level"`
	Reasons                  []RiskReason `json:"reasons"`
	RecommendedApprovalCount int          `json:"recommendedApprovalCount"`
	RequiresExplicitApproval bool         `json:"requiresExplicitApproval"`
	RequiresRollbackPlan     bool         `json:"requiresRollbackPlan"`
}

type RiskReason struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Level   Risk   `json:"level"`
}

type ApprovalDecision struct {
	ID                  string `json:"id,omitempty"`
	ChangeRequestID     string `json:"changeRequestId,omitempty"`
	Decision            string `json:"decision"`
	ApproverActorID     string `json:"approverActorId"`
	ApproverPrincipalID string `json:"approverPrincipalId,omitempty"`
	ApproverDisplayName string `json:"approverDisplayName"`
	Note                string `json:"note,omitempty"`
	CreatedAt           string `json:"createdAt,omitempty"`
}

type ApprovalSummary struct {
	RequiredApprovals int                `json:"requiredApprovals"`
	ReceivedApprovals int                `json:"receivedApprovals"`
	QuorumSatisfied   bool               `json:"quorumSatisfied"`
	DistinctApprovers []string           `json:"distinctApprovers,omitempty"`
	Decisions         []ApprovalDecision `json:"decisions,omitempty"`
}

type ExecutionPlan struct {
	ChangeRequestID string              `json:"changeRequestId"`
	Provider        string              `json:"provider"`
	Items           []ChangeRequestItem `json:"items"`
	Diff            *DNSDiff            `json:"diff,omitempty"`
	RollbackPlan    *RollbackPlan       `json:"rollbackPlan,omitempty"`
}

type ExecutionResult struct {
	ID              string                `json:"id,omitempty"`
	ChangeRequestID string                `json:"changeRequestId,omitempty"`
	Type            string                `json:"type,omitempty"`
	Status          string                `json:"status"`
	Provider        string                `json:"provider"`
	StartedAt       string                `json:"startedAt,omitempty"`
	FinishedAt      string                `json:"finishedAt,omitempty"`
	Message         string                `json:"message,omitempty"`
	ItemResults     []ExecutionItemResult `json:"itemResults,omitempty"`
}

type ExecutionItemResult struct {
	ItemID    string                    `json:"itemId,omitempty"`
	Operation string                    `json:"operation"`
	Status    string                    `json:"status"`
	Applied   bool                      `json:"applied"`
	Message   string                    `json:"message,omitempty"`
	Readback  *ProviderReadbackEvidence `json:"readback,omitempty"`
}

type ProviderReadbackEvidence struct {
	Status         string     `json:"status"`
	Scope          string     `json:"scope"`
	ZoneName       string     `json:"zoneName"`
	RecordName     string     `json:"recordName,omitempty"`
	RecordType     RecordType `json:"recordType,omitempty"`
	ExpectedHash   string     `json:"expectedHash"`
	ObservedHash   string     `json:"observedHash,omitempty"`
	ObservedSerial int64      `json:"observedSerial"`
	ObservedAt     string     `json:"observedAt,omitempty"`
}

type RollbackPlan struct {
	ID              string              `json:"id,omitempty"`
	ChangeRequestID string              `json:"changeRequestId,omitempty"`
	Required        bool                `json:"required"`
	Supported       bool                `json:"supported"`
	Reason          string              `json:"reason,omitempty"`
	Items           []ChangeRequestItem `json:"items,omitempty"`
	CreatedAt       string              `json:"createdAt,omitempty"`
}

type WorkflowEvent struct {
	ID               string `json:"id,omitempty"`
	ChangeRequestID  string `json:"changeRequestId"`
	ActorID          string `json:"actorId,omitempty"`
	ActorType        string `json:"actorType,omitempty"`
	ActorDisplayName string `json:"actorDisplayName,omitempty"`
	Action           string `json:"action"`
	Message          string `json:"message,omitempty"`
	Result           string `json:"result"`
	CreatedAt        string `json:"createdAt,omitempty"`
}
