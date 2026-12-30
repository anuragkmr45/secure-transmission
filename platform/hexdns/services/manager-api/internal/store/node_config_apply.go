package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"hexdns.local/manager-api/internal/models"
)

func normalizeNodeConfigApplyInput(input NodeConfigApplyResult) NodeConfigApplyResult {
	input.DeliveryID = strings.TrimSpace(input.DeliveryID)
	input.DeliveryClaimToken = strings.TrimSpace(input.DeliveryClaimToken)
	input.ConfigVersion = strings.TrimSpace(input.ConfigVersion)
	input.CertFingerprint = strings.TrimSpace(input.CertFingerprint)
	if input.Status == "" {
		input.Status = "succeeded"
	}
	return input
}

func validateNodeConfigApplyStatusFields(input NodeConfigApplyResult) error {
	if input.Status != "succeeded" && input.Status != "failed" {
		return ErrDeliveryResultInvalid
	}
	if !validNodeConfigApplyStatusValue(input.SignatureStatus, "verified", "failed", "not_required") {
		return ErrDeliveryResultInvalid
	}
	if !validNodeConfigApplyStatusValue(input.HealthGateStatus, "passed", "failed", "disabled", "skipped", "skipped_dry_run") {
		return ErrDeliveryResultInvalid
	}
	if !validNodeConfigApplyStatusValue(input.ServiceReloadStatus, "succeeded", "failed", "skipped", "not_run") {
		return ErrDeliveryResultInvalid
	}
	if !validNodeConfigApplyStatusValue(input.RollbackStatus, "succeeded", "failed") {
		return ErrDeliveryResultInvalid
	}
	if !validNodeConfigApplyStatusValue(input.ValidationStatus, "passed", "failed", "skipped") {
		return ErrDeliveryResultInvalid
	}
	if !validNodeConfigApplyStatusValue(input.DNSProbeStatus, "passed", "failed", "skipped", "not_run") {
		return ErrDeliveryResultInvalid
	}
	return nil
}

func validateNodeConfigApplyIdentities(input NodeConfigApplyResult) error {
	if input.DeliveryID != "" && !validNodeConfigApplyIdentity(input.DeliveryID, 128) {
		return ErrDeliveryResultInvalid
	}
	if input.DeliveryClaimToken != "" && !validNodeConfigApplyIdentity(input.DeliveryClaimToken, 128) {
		return ErrDeliveryResultInvalid
	}
	if input.ConfigVersion != "" && !validNodeConfigVersion(input.ConfigVersion) {
		return ErrDeliveryResultInvalid
	}
	return nil
}

func validNodeConfigApplyIdentity(value string, maxRunes int) bool {
	if !utf8.ValidString(value) || strings.ContainsRune(value, utf8.RuneError) || value == "" || value != strings.TrimSpace(value) || utf8.RuneCountInString(value) > maxRunes {
		return false
	}
	for _, character := range value {
		if unicode.IsControl(character) {
			return false
		}
	}
	return true
}

func validNodeConfigVersion(value string) bool {
	return utf8.ValidString(value) &&
		!strings.ContainsRune(value, utf8.RuneError) &&
		value == strings.TrimSpace(value) &&
		len(value) <= 256 &&
		value != "." &&
		value != ".." &&
		!strings.ContainsAny(value, `/\`) &&
		!strings.ContainsFunc(value, unicode.IsControl)
}

func validateNodeConfigApplyCertFingerprint(input NodeConfigApplyResult) error {
	if input.CertFingerprint == "" {
		return nil
	}
	if len(input.CertFingerprint) != sha256.Size*2 || input.CertFingerprint != strings.TrimSpace(input.CertFingerprint) || strings.ToUpper(input.CertFingerprint) != input.CertFingerprint {
		return ErrDeliveryResultInvalid
	}
	if _, err := hex.DecodeString(input.CertFingerprint); err != nil {
		return ErrDeliveryResultInvalid
	}
	return nil
}

func validateNodeConfigApplyTimestamps(input NodeConfigApplyResult) error {
	start, hasStart := parseNodeConfigApplyTimestamp(input.StartedAt)
	finish, hasFinish := parseNodeConfigApplyTimestamp(input.FinishedAt)
	if input.StartedAt != "" && !hasStart {
		return ErrDeliveryResultInvalid
	}
	if input.FinishedAt != "" && !hasFinish {
		return ErrDeliveryResultInvalid
	}
	if hasStart && hasFinish && finish.Before(start) {
		return ErrDeliveryResultInvalid
	}
	return nil
}

func validateNodeConfigApplyResultMetadata(input NodeConfigApplyResult) error {
	if input.Result == nil {
		return nil
	}
	for key := range input.Result {
		if !validNodeConfigApplyResultKey(key) {
			return ErrDeliveryResultInvalid
		}
		if !validNodeConfigApplyResultValue(key, input.Result[key]) {
			return ErrDeliveryResultInvalid
		}
	}
	rawDryRun, ok := input.Result["dryRun"]
	if !ok {
		return nil
	}
	dryRun, ok := rawDryRun.(bool)
	if !ok {
		return ErrDeliveryResultInvalid
	}
	if dryRun && input.Status != "succeeded" {
		return ErrDeliveryResultInvalid
	}
	return nil
}

func validNodeConfigApplyResultKey(key string) bool {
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

func validNodeConfigApplyResultValue(key string, value any) bool {
	switch key {
	case "message", "error", "reason", "recoveryStatus", "manifestChecksum", "dnsProbeConfig", "serviceReload", "rollbackServiceReload", "healthGate", "rollback":
		_, ok := value.(string)
		return ok
	case "noop", "recovered", "leased", "dryRun":
		_, ok := value.(bool)
		return ok
	case "validation", "servicePlan":
		_, ok := value.(map[string]any)
		return ok
	case "serviceValidation", "serviceActions", "rollbackServiceActions", "dnsProbes":
		return nodeConfigApplyResultObjectArray(value)
	case "zoneWriter":
		_, ok := value.(map[string]any)
		return ok
	default:
		return false
	}
}

func nodeConfigApplyResultObjectArray(value any) bool {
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

func validateNodeConfigApplyUnboundEvidence(input NodeConfigApplyResult) error {
	if input.DeliveryID != "" {
		return nil
	}
	_, hasZoneWriter, validZoneWriter := nodeConfigApplyZoneWriterResult(input.Result)
	if !validZoneWriter || hasZoneWriter {
		return ErrDeliveryResultInvalid
	}
	return nil
}

func parseNodeConfigApplyTimestamp(value string) (time.Time, bool) {
	if value == "" || value != strings.TrimSpace(value) {
		return time.Time{}, false
	}
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil || parsed.IsZero() || parsed.UTC().Format(time.RFC3339Nano) != value {
		return time.Time{}, false
	}
	return parsed, true
}

func validNodeConfigApplyStatusValue(value string, allowed ...string) bool {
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

func nodeConfigApplyMatchesInput(apply models.NodeConfigApply, input NodeConfigApplyResult) bool {
	input = normalizeNodeConfigApplyInput(input)
	return apply.DeliveryID == input.DeliveryID &&
		apply.ConfigVersion == input.ConfigVersion &&
		apply.Status == input.Status &&
		nodeConfigApplyResultJSONEqual(apply.Result, input.Result) &&
		apply.SignatureStatus == input.SignatureStatus &&
		apply.HealthGateStatus == input.HealthGateStatus &&
		apply.ServiceReloadStatus == input.ServiceReloadStatus &&
		apply.RollbackStatus == input.RollbackStatus &&
		apply.ValidationStatus == input.ValidationStatus &&
		apply.DNSProbeStatus == input.DNSProbeStatus &&
		apply.CertFingerprint == input.CertFingerprint &&
		apply.StartedAt == input.StartedAt &&
		apply.FinishedAt == input.FinishedAt
}

func nodeConfigApplyResultJSONEqual(left map[string]any, right map[string]any) bool {
	leftJSON, leftErr := json.Marshal(left)
	rightJSON, rightErr := json.Marshal(right)
	return leftErr == nil && rightErr == nil && string(leftJSON) == string(rightJSON)
}

func validateNodeConfigApplyDeliveryResult(input NodeConfigApplyResult, delivery models.NodeDesiredStateDelivery) error {
	if err := validateNodeConfigApplyStatusFields(input); err != nil {
		return err
	}
	zoneWriter, hasZoneWriter, validZoneWriter := nodeConfigApplyZoneWriterResult(input.Result)
	if !validZoneWriter {
		return ErrDeliveryResultInvalid
	}
	deliveryHasZoneRecordSets := len(delivery.DesiredState.ZoneRecordSets) > 0
	if !hasZoneWriter {
		if deliveryHasZoneRecordSets && input.Status == "succeeded" {
			return ErrDeliveryResultInvalid
		}
		return nil
	}
	status, _ := zoneWriter["status"].(string)
	results := nodeConfigApplyZoneWriterResults(zoneWriter)
	if !nodeConfigApplyZoneWriterReportConsistent(input.Status, status, zoneWriter, len(results)) {
		return ErrDeliveryResultInvalid
	}
	if deliveryHasZoneRecordSets {
		if len(results) > len(delivery.DesiredState.ZoneRecordSets) {
			return ErrDeliveryResultInvalid
		}
		if status == "succeeded" && len(results) != len(delivery.DesiredState.ZoneRecordSets) {
			return ErrDeliveryResultInvalid
		}
		if input.Status == "succeeded" && status != "succeeded" {
			return ErrDeliveryResultInvalid
		}
		if !nodeConfigApplyZoneWriterResultsMatchDelivery(results, delivery.DesiredState) {
			return ErrDeliveryResultInvalid
		}
		return nil
	}
	if status == "succeeded" {
		return ErrDeliveryResultInvalid
	}
	if status != "skipped" {
		return ErrDeliveryResultInvalid
	}
	return nil
}

func nodeConfigApplyZoneWriterReportConsistent(applyStatus string, writerStatus string, zoneWriter map[string]any, resultCount int) bool {
	for key := range zoneWriter {
		switch key {
		case "status", "results", "partial", "error":
		default:
			return false
		}
	}
	switch writerStatus {
	case "skipped", "succeeded", "failed":
	default:
		return false
	}
	if resultsValue, hasResults := zoneWriter["results"]; hasResults {
		if _, ok := resultsValue.([]any); !ok {
			return false
		}
	}
	if writerStatus == "skipped" && resultCount != 0 {
		return false
	}
	if writerStatus == "succeeded" && resultCount == 0 {
		return false
	}
	if applyStatus == "succeeded" && writerStatus == "failed" {
		return false
	}
	partialValue, hasPartialValue := zoneWriter["partial"]
	partial, hasPartial := partialValue.(bool)
	if hasPartialValue && !hasPartial {
		return false
	}
	if hasPartial && writerStatus != "failed" {
		return false
	}
	if partial && resultCount == 0 {
		return false
	}
	if !partial && writerStatus == "failed" && resultCount > 0 {
		return false
	}
	errorValue, hasErrorValue := zoneWriter["error"]
	errorSummary, hasError := errorValue.(string)
	if hasErrorValue && !hasError {
		return false
	}
	if writerStatus != "failed" && hasError {
		return false
	}
	if writerStatus == "failed" && (!hasError || strings.TrimSpace(errorSummary) == "" || errorSummary != strings.TrimSpace(errorSummary) || len(errorSummary) > 512 || strings.ContainsFunc(errorSummary, unicode.IsControl)) {
		return false
	}
	return true
}

func nodeConfigApplyZoneWriterResult(result map[string]any) (map[string]any, bool, bool) {
	if result == nil {
		return nil, false, true
	}
	value, ok := result["zoneWriter"]
	if !ok {
		return nil, false, true
	}
	zoneWriter, ok := value.(map[string]any)
	if !ok {
		return nil, true, false
	}
	return zoneWriter, true, true
}

func nodeConfigApplyZoneWriterResults(zoneWriter map[string]any) []any {
	results, ok := zoneWriter["results"].([]any)
	if !ok {
		return nil
	}
	return results
}

func nodeConfigApplyZoneWriterResultsMatchDelivery(results []any, desired models.NodeDesiredState) bool {
	if err := validateNodeDesiredStateZoneRecordSetsForStorage(NodeDesiredStateSet{
		ZoneRecordSets:   desired.ZoneRecordSets,
		ZoneDigests:      desired.ZoneDigests,
		RecordSetDigests: desired.RecordSetDigests,
	}); err != nil {
		return false
	}
	zonesByID := make(map[string]models.NodeDesiredStateZone, len(desired.ZoneRecordSets))
	for _, zone := range desired.ZoneRecordSets {
		zonesByID[zone.ZoneID] = zone
	}
	seenResults := make(map[string]struct{}, len(results))
	for _, value := range results {
		result, ok := value.(map[string]any)
		if !ok {
			return false
		}
		for key := range result {
			switch key {
			case "zoneId", "zoneName", "applied", "idempotent", "desiredStateHash", "observedStateHash", "observedSoaSerial":
			default:
				return false
			}
		}
		zoneID, ok := result["zoneId"].(string)
		if !ok {
			return false
		}
		expectedZone, ok := zonesByID[zoneID]
		if !ok {
			return false
		}
		if _, exists := seenResults[zoneID]; exists {
			return false
		}
		seenResults[zoneID] = struct{}{}
		zoneName, ok := result["zoneName"].(string)
		if !ok || zoneName != expectedZone.ZoneName {
			return false
		}
		applied, ok := result["applied"].(bool)
		if !ok || !applied {
			return false
		}
		if idempotent, ok := result["idempotent"]; ok {
			if _, ok := idempotent.(bool); !ok {
				return false
			}
		}
		expectedHash := expectedZone.DesiredZoneHash
		desiredHash, ok := result["desiredStateHash"].(string)
		if !ok || desiredHash != expectedHash {
			return false
		}
		observedHash, ok := result["observedStateHash"].(string)
		if !ok || observedHash != expectedHash {
			return false
		}
		expectedSOASerial, ok := nodeDesiredStateZoneSOASerial(expectedZone)
		if !ok || !nodeConfigApplyObservedSOASerialMatches(result["observedSoaSerial"], expectedSOASerial) {
			return false
		}
	}
	return true
}

func nodeConfigApplyObservedSOASerialMatches(value any, expected uint32) bool {
	switch serial := value.(type) {
	case json.Number:
		parsed, ok := parseNodeConfigApplyPositiveUint32Decimal(serial.String())
		return ok && parsed == expected
	case int:
		return serial >= 0 && uint64(serial) <= uint64(^uint32(0)) && uint32(serial) == expected
	case int64:
		return serial >= 0 && uint64(serial) <= uint64(^uint32(0)) && uint32(serial) == expected
	case uint32:
		return serial == expected
	case uint64:
		return serial <= uint64(^uint32(0)) && uint32(serial) == expected
	default:
		return false
	}
}

func parseNodeConfigApplyPositiveUint32Decimal(value string) (uint32, bool) {
	if value == "" {
		return 0, false
	}
	for _, character := range value {
		if character < '0' || character > '9' {
			return 0, false
		}
	}
	parsed, err := strconv.ParseUint(value, 10, 32)
	if err != nil || parsed == 0 {
		return 0, false
	}
	return uint32(parsed), true
}

func cloneNodeConfigApply(input models.NodeConfigApply) models.NodeConfigApply {
	input.Result = cloneAnyMap(input.Result)
	return input
}
