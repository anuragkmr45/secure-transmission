package store

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"hexdns.local/manager-api/internal/models"
)

const (
	ResolverCacheInvalidationCapability         = models.NodeCapabilityResolverCacheInvalidation
	DefaultResolverCacheInvalidationMaxAttempts = 5
)

type ResolverCacheInvalidationScope string

const (
	ResolverCacheInvalidationScopeRRSet ResolverCacheInvalidationScope = "rrset"
	ResolverCacheInvalidationScopeZone  ResolverCacheInvalidationScope = "zone"
)

type ResolverCacheInvalidationAction string

const (
	ResolverCacheInvalidationFlushType ResolverCacheInvalidationAction = "flush_type"
	ResolverCacheInvalidationFlushZone ResolverCacheInvalidationAction = "flush_zone"
)

type ResolverCacheInvalidationAggregateState string

const (
	ResolverCacheInvalidationPending           ResolverCacheInvalidationAggregateState = "pending"
	ResolverCacheInvalidationConverged         ResolverCacheInvalidationAggregateState = "converged"
	ResolverCacheInvalidationPublishedDegraded ResolverCacheInvalidationAggregateState = "published_degraded"
	ResolverCacheInvalidationUnmanaged         ResolverCacheInvalidationAggregateState = "unmanaged"
	ResolverCacheInvalidationUnsupported       ResolverCacheInvalidationAggregateState = "unsupported"
)

type ResolverCacheInvalidationTaskStatus string

const (
	ResolverCacheInvalidationWaitingAuthoritative ResolverCacheInvalidationTaskStatus = "waiting_authoritative"
	ResolverCacheInvalidationTaskPending          ResolverCacheInvalidationTaskStatus = "pending"
	ResolverCacheInvalidationTaskClaimed          ResolverCacheInvalidationTaskStatus = "claimed"
	ResolverCacheInvalidationTaskRetryWait        ResolverCacheInvalidationTaskStatus = "retry_wait"
	ResolverCacheInvalidationTaskSucceeded        ResolverCacheInvalidationTaskStatus = "succeeded"
	ResolverCacheInvalidationTaskDeadLetter       ResolverCacheInvalidationTaskStatus = "dead_letter"
	ResolverCacheInvalidationTaskUnsupported      ResolverCacheInvalidationTaskStatus = "unsupported"
)

type ResolverCacheInvalidationCreate struct {
	ZoneID                    string
	ZoneName                  string
	Scope                     ResolverCacheInvalidationScope
	Action                    ResolverCacheInvalidationAction
	OwnerName                 string
	RecordType                string
	ExpectedStateHash         string
	ExpectedSOASerial         int64
	ClientCacheNotAfter       *time.Time
	ProviderMutationAttemptID string
	SourceDeliveryID          string
	WaitForAuthoritative      bool
}

type ResolverCacheInvalidationEvent struct {
	ID                        string                                  `json:"id"`
	ZoneID                    string                                  `json:"zoneId"`
	ZoneName                  string                                  `json:"zoneName"`
	Scope                     ResolverCacheInvalidationScope          `json:"scope"`
	Action                    ResolverCacheInvalidationAction         `json:"action"`
	OwnerName                 string                                  `json:"ownerName,omitempty"`
	RecordType                string                                  `json:"recordType,omitempty"`
	ExpectedStateHash         string                                  `json:"expectedStateHash"`
	ExpectedSOASerial         int64                                   `json:"expectedSoaSerial"`
	ClientCacheNotAfter       string                                  `json:"clientCacheNotAfter,omitempty"`
	AggregateState            ResolverCacheInvalidationAggregateState `json:"aggregateState"`
	ProviderMutationAttemptID string                                  `json:"providerMutationAttemptId,omitempty"`
	SourceDeliveryID          string                                  `json:"-"`
	TargetCount               int                                     `json:"targetCount"`
	SucceededCount            int                                     `json:"succeededCount"`
	FailedCount               int                                     `json:"failedCount"`
	UnsupportedCount          int                                     `json:"unsupportedCount"`
	Tasks                     []ResolverCacheInvalidationTask         `json:"tasks,omitempty"`
	CreatedAt                 string                                  `json:"createdAt"`
	UpdatedAt                 string                                  `json:"updatedAt"`
}

type ResolverCacheInvalidationTask struct {
	ID                string                              `json:"id"`
	EventID           string                              `json:"eventId"`
	NodeID            string                              `json:"nodeId"`
	NodeHostname      string                              `json:"nodeHostname,omitempty"`
	Status            ResolverCacheInvalidationTaskStatus `json:"status"`
	AvailableAt       string                              `json:"availableAt"`
	AttemptCount      int                                 `json:"attemptCount"`
	MaxAttempts       int                                 `json:"maxAttempts"`
	ClaimExpiresAt    string                              `json:"claimExpiresAt,omitempty"`
	LastErrorCode     string                              `json:"lastErrorCode,omitempty"`
	ObservedStateHash string                              `json:"observedStateHash,omitempty"`
	ObservedSOASerial int64                               `json:"observedSoaSerial,omitempty"`
	RCode             string                              `json:"rcode,omitempty"`
	StartedAt         string                              `json:"startedAt,omitempty"`
	FinishedAt        string                              `json:"finishedAt,omitempty"`
	DeadLetteredAt    string                              `json:"deadLetteredAt,omitempty"`
	CreatedAt         string                              `json:"createdAt"`
	UpdatedAt         string                              `json:"updatedAt"`
}

type ResolverCacheInvalidationClaim struct {
	TaskID         string                         `json:"taskId"`
	ClaimToken     string                         `json:"claimToken"`
	ServerTime     string                         `json:"serverTime"`
	ClaimExpiresAt string                         `json:"claimExpiresAt"`
	Attempt        int                            `json:"attempt"`
	MaxAttempts    int                            `json:"maxAttempts"`
	Event          ResolverCacheInvalidationEvent `json:"invalidation"`
}

type ResolverCacheInvalidationClaimRenewal struct {
	TaskID         string `json:"taskId"`
	ServerTime     string `json:"serverTime"`
	ClaimExpiresAt string `json:"claimExpiresAt"`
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

type seedResolverCacheInvalidationTask struct {
	ResolverCacheInvalidationTask
	ClaimTokenHash string
	ResultHash     string
	AvailableTime  time.Time
	ClaimExpiry    time.Time
}

func ValidateResolverCacheInvalidationCreate(input ResolverCacheInvalidationCreate) error {
	if strings.TrimSpace(input.ZoneID) == "" || canonicalDNSName(input.ZoneName) == "" || !validSHA256Hex(input.ExpectedStateHash) || input.ExpectedSOASerial < 0 {
		return ErrConflict
	}
	if input.ProviderMutationAttemptID != "" && input.SourceDeliveryID != "" || len(input.SourceDeliveryID) > 128 || input.SourceDeliveryID != strings.TrimSpace(input.SourceDeliveryID) {
		return ErrConflict
	}
	switch input.Scope {
	case ResolverCacheInvalidationScopeRRSet:
		if input.Action != ResolverCacheInvalidationFlushType || canonicalRecordOwner(input.OwnerName, input.ZoneName) == "" || strings.TrimSpace(input.RecordType) == "" {
			return ErrConflict
		}
	case ResolverCacheInvalidationScopeZone:
		if input.Action != ResolverCacheInvalidationFlushZone || strings.TrimSpace(input.OwnerName) != "" || strings.TrimSpace(input.RecordType) != "" {
			return ErrConflict
		}
	default:
		return ErrConflict
	}
	return nil
}

func ValidateResolverCacheInvalidationResult(input ResolverCacheInvalidationResult) error {
	if !validResolverCacheClaimIdentity(input.ClaimToken) || (input.Status != "succeeded" && input.Status != "failed") {
		return ErrDeliveryClaim
	}
	if input.Status == "succeeded" {
		if !validSHA256Hex(input.ObservedStateHash) || strings.TrimSpace(input.ErrorCode) != "" {
			return ErrConflict
		}
	} else if strings.TrimSpace(input.ErrorCode) == "" || input.ObservedStateHash != "" && !validSHA256Hex(input.ObservedStateHash) {
		return ErrConflict
	}
	if input.ObservedSOASerial < 0 || len(input.RCode) > 32 || len(input.ErrorCode) > 128 {
		return ErrConflict
	}
	return nil
}

func resolverCacheAggregate(tasks []ResolverCacheInvalidationTask) ResolverCacheInvalidationAggregateState {
	if len(tasks) == 0 {
		return ResolverCacheInvalidationUnmanaged
	}
	var supported, succeeded, pending, failed, unsupported int
	for _, task := range tasks {
		switch task.Status {
		case ResolverCacheInvalidationTaskUnsupported:
			unsupported++
		case ResolverCacheInvalidationTaskSucceeded:
			supported++
			succeeded++
		case ResolverCacheInvalidationTaskDeadLetter:
			supported++
			failed++
		case ResolverCacheInvalidationTaskRetryWait:
			supported++
			pending++
			failed++
		default:
			supported++
			pending++
		}
	}
	if supported == 0 && unsupported > 0 {
		return ResolverCacheInvalidationUnsupported
	}
	if failed > 0 || unsupported > 0 {
		return ResolverCacheInvalidationPublishedDegraded
	}
	if pending > 0 {
		return ResolverCacheInvalidationPending
	}
	if succeeded == supported {
		return ResolverCacheInvalidationConverged
	}
	return ResolverCacheInvalidationPending
}

func populateResolverCacheCounts(event *ResolverCacheInvalidationEvent) {
	event.TargetCount = 0
	event.SucceededCount = 0
	event.FailedCount = 0
	event.UnsupportedCount = 0
	event.TargetCount = len(event.Tasks)
	for _, task := range event.Tasks {
		switch task.Status {
		case ResolverCacheInvalidationTaskSucceeded:
			event.SucceededCount++
		case ResolverCacheInvalidationTaskRetryWait, ResolverCacheInvalidationTaskDeadLetter:
			event.FailedCount++
		case ResolverCacheInvalidationTaskUnsupported:
			event.UnsupportedCount++
		}
	}
	event.AggregateState = resolverCacheAggregate(event.Tasks)
}

func nodeSupportsResolverCacheInvalidation(node models.Node) bool {
	if node.Status == models.NodeStatusDisabled || !hasNodeRole(node.Roles, models.NodeRoleResolver) {
		return false
	}
	for _, capability := range node.Capabilities {
		if capability == ResolverCacheInvalidationCapability {
			return true
		}
	}
	return false
}

func canonicalDNSName(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		return ""
	}
	if !strings.HasSuffix(value, ".") {
		value += "."
	}
	return value
}

func canonicalRecordOwner(value string, zoneName string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		return ""
	}
	if value == "@" {
		return value
	}
	absolute := strings.HasSuffix(value, ".")
	value = strings.TrimSuffix(value, ".")
	if value == "" || strings.Contains(value, "..") {
		return ""
	}
	if absolute {
		zone := strings.TrimSuffix(canonicalDNSName(zoneName), ".")
		if value != zone && !strings.HasSuffix(value, "."+zone) {
			return ""
		}
	}
	return value
}

func newResolverCacheClaimToken() (string, string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", "", err
	}
	token := "hexdns_rci_" + hex.EncodeToString(raw)
	return token, hashResolverCacheClaimToken(token), nil
}

func hashResolverCacheClaimToken(token string) string {
	digest := sha256.Sum256([]byte(token))
	return hex.EncodeToString(digest[:])
}

func hashResolverCacheResult(input ResolverCacheInvalidationResult) string {
	payload, _ := json.Marshal(struct {
		ClaimToken        string `json:"claimToken"`
		Status            string `json:"status"`
		ObservedStateHash string `json:"observedStateHash,omitempty"`
		ObservedSOASerial int64  `json:"observedSoaSerial,omitempty"`
		RCode             string `json:"rcode,omitempty"`
		ErrorCode         string `json:"errorCode,omitempty"`
		StartedAt         string `json:"startedAt,omitempty"`
		FinishedAt        string `json:"finishedAt,omitempty"`
	}{
		ClaimToken: input.ClaimToken, Status: input.Status,
		ObservedStateHash: input.ObservedStateHash, ObservedSOASerial: input.ObservedSOASerial,
		RCode: strings.ToUpper(strings.TrimSpace(input.RCode)), ErrorCode: strings.TrimSpace(input.ErrorCode),
		StartedAt: input.StartedAt, FinishedAt: input.FinishedAt,
	})
	digest := sha256.Sum256(payload)
	return hex.EncodeToString(digest[:])
}

func resolverCacheClaimTokenMatches(hash, token string) bool {
	want := hashResolverCacheClaimToken(token)
	return len(hash) == len(want) && subtle.ConstantTimeCompare([]byte(hash), []byte(want)) == 1
}

func validResolverCacheClaimIdentity(value string) bool {
	return strings.HasPrefix(value, "hexdns_rci_") && len(value) == len("hexdns_rci_")+64
}

func resolverCacheRetryBackoff(taskID string, attempt int) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	if attempt > 5 {
		attempt = 5
	}
	base := 2 * time.Second * time.Duration(1<<(attempt-1))
	digest := sha256.Sum256([]byte(fmt.Sprintf("%s:%d", taskID, attempt)))
	jitter := time.Duration(int(digest[0])%1000) * time.Millisecond
	return base + jitter
}

func sortResolverCacheTasks(tasks []ResolverCacheInvalidationTask) {
	sort.Slice(tasks, func(i, j int) bool {
		if tasks[i].CreatedAt != tasks[j].CreatedAt {
			return tasks[i].CreatedAt < tasks[j].CreatedAt
		}
		return tasks[i].ID < tasks[j].ID
	})
}

func parseOptionalTimestamp(value string) (*time.Time, error) {
	if strings.TrimSpace(value) == "" {
		return nil, nil
	}
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return nil, errors.New("invalid timestamp")
	}
	parsed = parsed.UTC()
	return &parsed, nil
}
