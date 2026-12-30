package store

import (
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	defaultNodeDesiredStateDeliveryListLimit  = 100
	maxNodeDesiredStateDeliveryListLimit      = 500
	minNodeDesiredStateDispositionReasonRunes = 10
	maxNodeDesiredStateDispositionReasonRunes = 512
)

func (status NodeDesiredStateDeliveryTaskStatus) Valid() bool {
	switch status {
	case NodeDesiredStateTaskPending,
		NodeDesiredStateTaskClaimed,
		NodeDesiredStateTaskRetryWait,
		NodeDesiredStateTaskDelivered,
		NodeDesiredStateTaskDeadLetter,
		NodeDesiredStateTaskSuperseded:
		return true
	default:
		return false
	}
}

func normalizeNodeDesiredStateDeliveryTaskFilter(filter NodeDesiredStateDeliveryTaskFilter) (NodeDesiredStateDeliveryTaskFilter, error) {
	if filter.Status != "" && !filter.Status.Valid() {
		return NodeDesiredStateDeliveryTaskFilter{}, fmt.Errorf("invalid desired-state delivery status")
	}
	if filter.Limit == 0 {
		filter.Limit = defaultNodeDesiredStateDeliveryListLimit
	}
	if filter.Limit < 1 || filter.Limit > maxNodeDesiredStateDeliveryListLimit {
		return NodeDesiredStateDeliveryTaskFilter{}, fmt.Errorf("desired-state delivery limit must be between 1 and %d", maxNodeDesiredStateDeliveryListLimit)
	}
	return filter, nil
}

// ValidateNodeDesiredStateDeliveryDisposition applies the same strict input
// rules at the HTTP and storage boundaries. Reasons are retained in immutable
// operational evidence, so invisible control characters are rejected.
func ValidateNodeDesiredStateDeliveryDisposition(input NodeDesiredStateDeliveryDisposition) error {
	if input.Action != NodeDesiredStateDispositionRetry && input.Action != NodeDesiredStateDispositionSupersede {
		return fmt.Errorf("action must be retry or supersede")
	}
	if !utf8.ValidString(input.Reason) || strings.ContainsRune(input.Reason, utf8.RuneError) {
		return fmt.Errorf("reason must be valid UTF-8")
	}
	if input.Reason != strings.TrimSpace(input.Reason) {
		return fmt.Errorf("reason must not contain leading or trailing whitespace")
	}
	length := utf8.RuneCountInString(input.Reason)
	if length < minNodeDesiredStateDispositionReasonRunes || length > maxNodeDesiredStateDispositionReasonRunes {
		return fmt.Errorf("reason must contain between %d and %d characters", minNodeDesiredStateDispositionReasonRunes, maxNodeDesiredStateDispositionReasonRunes)
	}
	for _, value := range input.Reason {
		if unicode.IsControl(value) {
			return fmt.Errorf("reason must not contain control characters")
		}
	}
	return nil
}

func validNodeDesiredStateClaimIdentity(value string) bool {
	if !utf8.ValidString(value) || strings.ContainsRune(value, utf8.RuneError) || value == "" || value != strings.TrimSpace(value) || utf8.RuneCountInString(value) > 128 {
		return false
	}
	for _, character := range value {
		if unicode.IsControl(character) {
			return false
		}
	}
	return true
}

func nodeDesiredStateDeliveryTaskTime(value time.Time) string {
	if value.IsZero() {
		return ""
	}
	return value.UTC().Format(time.RFC3339Nano)
}

func seedNodeDesiredStateDeliveryTaskProjection(task seedNodeDesiredStateDeliveryTask) NodeDesiredStateDeliveryTask {
	return NodeDesiredStateDeliveryTask{
		ID:             task.ID,
		NodeID:         task.NodeID,
		DeliveryID:     task.DeliveryID,
		Generation:     task.Generation,
		Status:         task.Status,
		AvailableAt:    nodeDesiredStateDeliveryTaskTime(task.AvailableAt),
		AttemptCount:   task.AttemptCount,
		MaxAttempts:    task.MaxAttempts,
		ClaimExpiresAt: nodeDesiredStateDeliveryTaskTime(task.ClaimExpiresAt),
		LastErrorCode:  task.LastErrorCode,
		DeliveredAt:    nodeDesiredStateDeliveryTaskTime(task.DeliveredAt),
		DeadLetteredAt: nodeDesiredStateDeliveryTaskTime(task.DeadLetteredAt),
		SupersededAt:   nodeDesiredStateDeliveryTaskTime(task.SupersededAt),
		CreatedAt:      nodeDesiredStateDeliveryTaskTime(task.CreatedAt),
		UpdatedAt:      nodeDesiredStateDeliveryTaskTime(task.UpdatedAt),
	}
}
