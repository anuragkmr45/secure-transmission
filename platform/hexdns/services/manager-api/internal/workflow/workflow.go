package workflow

import (
	"fmt"
	"net"
	"sort"
	"strings"

	"hexdns.local/manager-api/internal/auth"
	"hexdns.local/manager-api/internal/models"
	"hexdns.local/manager-api/internal/rbac"
	"hexdns.local/manager-api/internal/validation"
)

type Policy struct {
	AutoApproveLowRisk bool
}

type ApprovalPolicy struct {
	Low      int
	Medium   int
	High     int
	Critical int
}

type PlanInput struct {
	Item            models.ChangeRequestItem
	Zone            *models.Zone
	Record          *models.DNSRecord
	ExistingRecords []models.DNSRecord
}

type AggregatePlanInput struct {
	Plans                     []PlanOutput
	MaxItems                  int
	ApprovalPolicy            ApprovalPolicy
	AutoApproveLowRisk        bool
	ExistingApprovalDecisions []models.ApprovalDecision
}

type PlanOutput struct {
	Item             models.ChangeRequestItem
	Diff             models.DNSDiff
	ValidationResult models.ValidationResult
	RiskAssessment   models.RiskAssessment
	RollbackPlan     models.RollbackPlan
}

type AggregatePlanOutput struct {
	Items            []models.ChangeRequestItem
	Diff             models.DNSDiff
	ValidationResult models.ValidationResult
	RiskAssessment   models.RiskAssessment
	RollbackPlan     models.RollbackPlan
	ApprovalSummary  models.ApprovalSummary
}

func BuildPlan(input PlanInput) PlanOutput {
	item := normalizeItem(input.Item, input.Zone)
	diff := buildDiff(item, input.Zone, input.Record)
	validationResult := validatePlan(item, input.Zone, input.Record, input.ExistingRecords)
	risk := AssessRisk(item, input.Zone, input.Record, validationResult)
	rollback := BuildRollbackPlan(item, input.Zone, input.Record, risk)

	item.Diff = &diff
	item.Validation = &validationResult
	return PlanOutput{
		Item:             item,
		Diff:             diff,
		ValidationResult: validationResult,
		RiskAssessment:   risk,
		RollbackPlan:     rollback,
	}
}

func BuildAggregatePlan(input AggregatePlanInput) AggregatePlanOutput {
	maxItems := input.MaxItems
	if maxItems <= 0 {
		maxItems = 10
	}
	policy := NormalizeApprovalPolicy(input.ApprovalPolicy)
	out := AggregatePlanOutput{
		Items:            []models.ChangeRequestItem{},
		Diff:             models.DNSDiff{Operation: models.ChangeOperationMultiItem, Changes: []models.DiffEntry{}},
		ValidationResult: models.ValidationResult{Valid: true},
		RiskAssessment: models.RiskAssessment{
			Level:                    models.RiskLow,
			Reasons:                  []models.RiskReason{},
			RecommendedApprovalCount: policy.Low,
			RequiresRollbackPlan:     true,
		},
		RollbackPlan: models.RollbackPlan{
			Required:  false,
			Supported: true,
			Items:     []models.ChangeRequestItem{},
		},
	}
	if len(input.Plans) == 0 {
		out.ValidationResult.Valid = false
		out.ValidationResult.Errors = append(out.ValidationResult.Errors, models.ValidationIssue{
			Code:    "CHANGE_REQUEST_ITEMS_REQUIRED",
			Message: "at least one change item is required",
			Field:   "items",
		})
	}
	if len(input.Plans) > maxItems {
		out.ValidationResult.Valid = false
		out.ValidationResult.Errors = append(out.ValidationResult.Errors, models.ValidationIssue{
			Code:    "MAX_CHANGE_ITEMS_EXCEEDED",
			Message: fmt.Sprintf("change request contains more than %d items", maxItems),
			Field:   "items",
		})
	}

	highest := models.RiskLow
	allLowDevCreates := len(input.Plans) > 0
	zoneName := ""
	for index, plan := range input.Plans {
		item := plan.Item
		item.Diff = &plan.Diff
		item.Validation = &plan.ValidationResult
		item.RiskAssessment = &plan.RiskAssessment
		out.Items = append(out.Items, item)
		if zoneName == "" {
			zoneName = plan.Diff.ZoneName
		}
		if !plan.ValidationResult.Valid {
			out.ValidationResult.Valid = false
		}
		out.ValidationResult.Errors = append(out.ValidationResult.Errors, prefixIssues(plan.ValidationResult.Errors, index)...)
		out.ValidationResult.Warnings = append(out.ValidationResult.Warnings, prefixIssues(plan.ValidationResult.Warnings, index)...)
		out.Diff.Changes = append(out.Diff.Changes, models.DiffEntry{
			Path:   fmt.Sprintf("items[%d]", index),
			Before: plan.Diff.Before,
			After:  plan.Diff.After,
		})
		if riskRank(plan.RiskAssessment.Level) > riskRank(highest) {
			highest = plan.RiskAssessment.Level
		}
		out.RiskAssessment.Reasons = append(out.RiskAssessment.Reasons, plan.RiskAssessment.Reasons...)
		out.RollbackPlan.Required = out.RollbackPlan.Required || plan.RollbackPlan.Required
		out.RollbackPlan.Items = append(out.RollbackPlan.Items, plan.RollbackPlan.Items...)
		if !plan.RollbackPlan.Supported {
			out.RollbackPlan.Supported = false
			if out.RollbackPlan.Reason == "" {
				out.RollbackPlan.Reason = plan.RollbackPlan.Reason
			}
		}
		if !isLowRiskDevCreate(plan) {
			allLowDevCreates = false
		}
	}
	out.Diff.ZoneName = zoneName
	if len(input.Plans) == 1 {
		out.Diff = input.Plans[0].Diff
	} else if len(input.Plans) > 1 && !allLowDevCreates && riskRank(highest) < riskRank(models.RiskHigh) {
		highest = models.RiskHigh
		out.RiskAssessment.Reasons = append(out.RiskAssessment.Reasons, models.RiskReason{
			Level:   models.RiskHigh,
			Code:    "bulk_change",
			Message: "multi-item change request requires high-risk handling unless all items are low-risk development creates",
		})
	}
	if len(input.Plans) > 1 {
		out.RollbackPlan.Required = true
	}
	if len(out.RollbackPlan.Items) == 0 {
		out.RollbackPlan.Supported = false
		out.RollbackPlan.Reason = "rollback cannot be generated without planned reverse operations"
	}
	sort.SliceStable(out.RiskAssessment.Reasons, func(i, j int) bool {
		return riskRank(out.RiskAssessment.Reasons[i].Level) > riskRank(out.RiskAssessment.Reasons[j].Level)
	})
	out.RiskAssessment.Level = highest
	out.RiskAssessment.RecommendedApprovalCount = RequiredApprovalsForRisk(highest, policy)
	out.RiskAssessment.RequiresExplicitApproval = highest != models.RiskLow || !input.AutoApproveLowRisk
	out.RiskAssessment.RequiresRollbackPlan = out.RollbackPlan.Required || highest != models.RiskLow
	out.ApprovalSummary = BuildApprovalSummary(highest, policy, input.ExistingApprovalDecisions)
	return out
}

func SubmissionStatus(risk models.RiskAssessment, policy Policy) models.ChangeRequestStatus {
	if policy.AutoApproveLowRisk && risk.Level == models.RiskLow {
		return models.ChangeRequestStatusApproved
	}
	return models.ChangeRequestStatusPendingApproval
}

func CanApprove(requesterPrincipalID string, approver auth.Actor) error {
	if strings.TrimSpace(requesterPrincipalID) != "" && strings.TrimSpace(requesterPrincipalID) == strings.TrimSpace(PrincipalID(approver)) {
		return fmt.Errorf("requester cannot approve their own change request")
	}
	if !rbac.HasAnyRolePermission(approver.Roles, approver.Scopes, rbac.PermissionApprovalsApprove) {
		return fmt.Errorf("actor is not authorized to approve change requests")
	}
	return nil
}

func CanReject(requesterPrincipalID string, rejector auth.Actor) error {
	if strings.TrimSpace(requesterPrincipalID) != "" && strings.TrimSpace(requesterPrincipalID) == strings.TrimSpace(PrincipalID(rejector)) {
		return fmt.Errorf("requester cannot reject their own change request")
	}
	if !rbac.HasAnyRolePermission(rejector.Roles, rejector.Scopes, rbac.PermissionApprovalsApprove) {
		return fmt.Errorf("actor is not authorized to reject change requests")
	}
	return nil
}

func CanExecute(status models.ChangeRequestStatus) error {
	switch status {
	case models.ChangeRequestStatusApproved, models.ChangeRequestStatusScheduled:
		return nil
	case models.ChangeRequestStatusRejected, models.ChangeRequestStatusCancelled, models.ChangeRequestStatusSucceeded:
		return fmt.Errorf("change request in status %q cannot be executed", status)
	default:
		return fmt.Errorf("change request must be approved before execution")
	}
}

func NormalizeApprovalPolicy(policy ApprovalPolicy) ApprovalPolicy {
	if policy.Low <= 0 {
		policy.Low = 1
	}
	if policy.Medium <= 0 {
		policy.Medium = 1
	}
	if policy.High <= 0 {
		policy.High = 1
	}
	if policy.Critical <= 0 {
		policy.Critical = 2
	}
	return policy
}

func RequiredApprovalsForRisk(risk models.Risk, policy ApprovalPolicy) int {
	policy = NormalizeApprovalPolicy(policy)
	switch risk {
	case models.RiskCritical:
		return policy.Critical
	case models.RiskHigh:
		return policy.High
	case models.RiskMedium:
		return policy.Medium
	default:
		return policy.Low
	}
}

func BuildApprovalSummary(risk models.Risk, policy ApprovalPolicy, decisions []models.ApprovalDecision) models.ApprovalSummary {
	required := RequiredApprovalsForRisk(risk, policy)
	seen := map[string]struct{}{}
	distinct := []string{}
	outDecisions := make([]models.ApprovalDecision, 0, len(decisions))
	for _, decision := range decisions {
		if decision.Decision != "approved" {
			outDecisions = append(outDecisions, decision)
			continue
		}
		principal := strings.TrimSpace(decision.ApproverPrincipalID)
		if principal == "" {
			principal = strings.TrimSpace(decision.ApproverActorID)
		}
		if principal == "" {
			outDecisions = append(outDecisions, decision)
			continue
		}
		if _, ok := seen[principal]; !ok {
			seen[principal] = struct{}{}
			distinct = append(distinct, principal)
		}
		outDecisions = append(outDecisions, decision)
	}
	sort.Strings(distinct)
	return models.ApprovalSummary{
		RequiredApprovals: required,
		ReceivedApprovals: len(distinct),
		QuorumSatisfied:   len(distinct) >= required,
		DistinctApprovers: distinct,
		Decisions:         outDecisions,
	}
}

func PrincipalID(actor auth.Actor) string {
	if strings.TrimSpace(actor.PrincipalID) != "" {
		return strings.TrimSpace(actor.PrincipalID)
	}
	return strings.TrimSpace(actor.ID)
}

func prefixIssues(issues []models.ValidationIssue, index int) []models.ValidationIssue {
	out := make([]models.ValidationIssue, len(issues))
	for i, issue := range issues {
		out[i] = issue
		if out[i].Field != "" {
			out[i].Field = fmt.Sprintf("items[%d].%s", index, out[i].Field)
		} else {
			out[i].Field = fmt.Sprintf("items[%d]", index)
		}
	}
	return out
}

func isLowRiskDevCreate(plan PlanOutput) bool {
	if plan.RiskAssessment.Level != models.RiskLow {
		return false
	}
	if plan.Item.Operation != models.ChangeOperationUpsertRecord || plan.Item.RecordID != "" {
		return false
	}
	zoneName := strings.ToLower(plan.Item.ZoneName)
	return strings.Contains(zoneName, "dev.")
}

func normalizeItem(item models.ChangeRequestItem, zone *models.Zone) models.ChangeRequestItem {
	item.Operation = models.ChangeOperation(strings.ToLower(strings.TrimSpace(string(item.Operation))))
	item.ZoneID = strings.TrimSpace(item.ZoneID)
	item.ZoneName = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(item.ZoneName)), ".")
	item.RecordID = strings.TrimSpace(item.RecordID)
	if zone != nil {
		if item.ZoneID == "" {
			item.ZoneID = zone.ID
		}
		if item.ZoneName == "" {
			item.ZoneName = zone.Name
		}
	}
	if item.Record != nil {
		record := *item.Record
		record.Type = models.RecordType(strings.ToUpper(strings.TrimSpace(string(record.Type))))
		record.Value = strings.TrimSpace(record.Value)
		record.Owner = strings.TrimSpace(record.Owner)
		if record.Status == "" {
			record.Status = models.RecordStatusActive
		}
		if zone != nil {
			if normalized, err := validation.NormalizeRecordName(record.Name, zone.Name); err == nil {
				record.Name = normalized
			} else {
				record.Name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(record.Name), "."))
			}
		} else {
			record.Name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(record.Name), "."))
		}
		item.Record = &record
	}
	if item.Zone != nil {
		zonePayload := *item.Zone
		if zonePayload.Name != "" {
			if normalized, err := validation.NormalizeZoneName(zonePayload.Name); err == nil {
				zonePayload.Name = strings.TrimSuffix(normalized.Name, ".")
			} else {
				zonePayload.Name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(zonePayload.Name)), ".")
			}
		}
		if zonePayload.Type == "" {
			zonePayload.Type = models.ZoneTypePrimary
		}
		item.Zone = &zonePayload
	}
	return item
}

func buildDiff(item models.ChangeRequestItem, zone *models.Zone, record *models.DNSRecord) models.DNSDiff {
	diff := models.DNSDiff{
		Operation: item.Operation,
		ZoneID:    item.ZoneID,
		ZoneName:  item.ZoneName,
		RecordID:  item.RecordID,
		Changes:   []models.DiffEntry{},
	}
	switch item.Operation {
	case models.ChangeOperationCreateZone:
		after := item.Zone
		diff.After = after
		diff.Changes = append(diff.Changes, models.DiffEntry{Path: "zone", After: after})
	case models.ChangeOperationUpdateZone:
		before := any(nil)
		if zone != nil {
			before = *zone
		}
		after := mergeZone(zone, item.Zone)
		diff.Before = before
		diff.After = after
		diff.Changes = append(diff.Changes, models.DiffEntry{Path: "zone", Before: before, After: after})
	case models.ChangeOperationDeleteZone:
		if zone != nil {
			diff.Before = *zone
			diff.Changes = append(diff.Changes, models.DiffEntry{Path: "zone", Before: *zone})
		}
	case models.ChangeOperationUpsertRecord:
		after := recordPayloadToRecord(item, zone, record)
		if record != nil {
			before := *record
			diff.Before = before
			diff.Changes = append(diff.Changes, changedRecordEntries(before, after)...)
		} else {
			diff.Changes = append(diff.Changes, models.DiffEntry{Path: "record", After: after})
		}
		diff.After = after
	case models.ChangeOperationDeleteRecord:
		if record != nil {
			before := *record
			diff.Before = before
			diff.Changes = append(diff.Changes, models.DiffEntry{Path: "record", Before: before})
		}
	}
	if len(diff.Changes) == 0 {
		diff.Changes = append(diff.Changes, models.DiffEntry{Path: "noop"})
	}
	return diff
}

func validatePlan(item models.ChangeRequestItem, zone *models.Zone, record *models.DNSRecord, existing []models.DNSRecord) models.ValidationResult {
	result := models.ValidationResult{Valid: true}
	addError := func(code, message, field string) {
		result.Valid = false
		result.Errors = append(result.Errors, models.ValidationIssue{Code: code, Message: message, Field: field})
	}
	addWarning := func(code, message, field string) {
		result.Warnings = append(result.Warnings, models.ValidationIssue{Code: code, Message: message, Field: field})
	}
	if zone != nil && item.ZoneName != "" {
		actualZoneName := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(zone.Name)), ".")
		requestedZoneName := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(item.ZoneName)), ".")
		if requestedZoneName != "" && requestedZoneName != actualZoneName {
			addError("ZONE_ID_NAME_MISMATCH", "zoneName must match the zone resolved by zoneId", "zoneName")
		}
	}
	switch item.Operation {
	case models.ChangeOperationCreateZone:
		if item.Zone == nil {
			addError("ZONE_REQUIRED", "zone payload is required", "zone")
			break
		}
		normalized, err := validation.NormalizeZoneName(item.Zone.Name)
		if err != nil {
			addError("ZONE_NAME_INVALID", err.Error(), "zone.name")
		} else {
			for _, warning := range normalized.Warnings {
				addWarning(warning.Code, warning.Message, "zone.name")
			}
		}
		if item.Zone.DefaultTTL != 0 {
			if err := validation.ValidateTTL(item.Zone.DefaultTTL); err != nil {
				addError("TTL_INVALID", err.Error(), "zone.defaultTtl")
			}
		}
	case models.ChangeOperationUpdateZone, models.ChangeOperationDeleteZone:
		if zone == nil {
			addError("ZONE_NOT_FOUND", "zone is required for this operation", "zoneId")
		}
	case models.ChangeOperationUpsertRecord:
		if zone == nil {
			addError("ZONE_NOT_FOUND", "zone is required for record changes", "zoneId")
		}
		if item.Record == nil {
			addError("RECORD_REQUIRED", "record payload is required", "record")
			break
		}
		if item.Record.Type == "" {
			addError("RECORD_TYPE_INVALID", "record type is required", "record.type")
		}
		if item.Record.TTL == 0 && zone != nil {
			item.Record.TTL = zone.DefaultTTL
		}
		if item.Record.TTL != 0 {
			if err := validation.ValidateTTL(item.Record.TTL); err != nil {
				addError("TTL_INVALID", err.Error(), "record.ttl")
			}
		}
		if err := validation.ValidateRecordValue(item.Record.Type, item.Record.Value); err != nil {
			addError("RECORD_VALUE_INVALID", err.Error(), "record.value")
		}
		if zone != nil {
			if _, err := validation.NormalizeRecordName(item.Record.Name, zone.Name); err != nil {
				addError("RECORD_NAME_INVALID", err.Error(), "record.name")
			}
			for _, existingRecord := range existing {
				if record != nil && existingRecord.ID == record.ID {
					continue
				}
				if existingRecord.Status == models.RecordStatusDisabled {
					continue
				}
				if existingRecord.Name == item.Record.Name && (existingRecord.Type == models.RecordTypeCNAME || item.Record.Type == models.RecordTypeCNAME) {
					addError("CNAME_CONFLICT", "CNAME records cannot coexist with other records at the same owner name", "record.name")
					break
				}
				if existingRecord.Name == item.Record.Name && existingRecord.Type == item.Record.Type && existingRecord.Value == item.Record.Value {
					addError("DUPLICATE_RECORD", "record value already exists", "record.value")
					break
				}
			}
		}
	case models.ChangeOperationDeleteRecord:
		if record == nil {
			addError("RECORD_NOT_FOUND", "record is required for delete", "recordId")
		}
	default:
		addError("OPERATION_UNSUPPORTED", "change operation is not supported", "operation")
	}
	return result
}

func BuildRollbackPlan(item models.ChangeRequestItem, zone *models.Zone, record *models.DNSRecord, risk models.RiskAssessment) models.RollbackPlan {
	plan := models.RollbackPlan{
		Required:  risk.RequiresRollbackPlan,
		Supported: true,
		Items:     []models.ChangeRequestItem{},
	}
	switch item.Operation {
	case models.ChangeOperationCreateZone:
		if item.Zone != nil {
			plan.Items = append(plan.Items, models.ChangeRequestItem{
				Operation: models.ChangeOperationDeleteZone,
				ZoneName:  item.Zone.Name,
			})
			plan.Supported = false
			plan.Reason = "zone create rollback requires zone delete approval before execution"
		}
	case models.ChangeOperationUpdateZone:
		if zone != nil {
			plan.Items = append(plan.Items, models.ChangeRequestItem{
				Operation: models.ChangeOperationUpdateZone,
				ZoneID:    zone.ID,
				ZoneName:  zone.Name,
				Zone: &models.ZoneChangePayload{
					Name:       zone.Name,
					Type:       zone.Type,
					Status:     zone.Status,
					DefaultTTL: zone.DefaultTTL,
					Owner:      zone.Owner,
				},
			})
		}
	case models.ChangeOperationDeleteZone:
		if zone != nil {
			plan.Items = append(plan.Items, models.ChangeRequestItem{
				Operation: models.ChangeOperationCreateZone,
				ZoneName:  zone.Name,
				Zone: &models.ZoneChangePayload{
					Name:       zone.Name,
					Type:       zone.Type,
					Status:     zone.Status,
					DefaultTTL: zone.DefaultTTL,
					Owner:      zone.Owner,
				},
			})
			plan.Supported = false
			plan.Reason = "zone delete rollback requires full zone export/import support"
		}
	case models.ChangeOperationUpsertRecord:
		if record != nil {
			plan.Items = append(plan.Items, models.ChangeRequestItem{
				Operation: models.ChangeOperationUpsertRecord,
				ZoneID:    record.ZoneID,
				ZoneName:  item.ZoneName,
				RecordID:  record.ID,
				Record: &models.RecordChangePayload{
					Name:   record.Name,
					Type:   record.Type,
					TTL:    record.TTL,
					Value:  record.Value,
					Status: record.Status,
					Owner:  record.Owner,
				},
			})
		} else {
			plan.Items = append(plan.Items, models.ChangeRequestItem{
				Operation: models.ChangeOperationDeleteRecord,
				ZoneID:    item.ZoneID,
				ZoneName:  item.ZoneName,
				Record:    item.Record,
			})
		}
	case models.ChangeOperationDeleteRecord:
		if record != nil {
			plan.Items = append(plan.Items, models.ChangeRequestItem{
				Operation: models.ChangeOperationUpsertRecord,
				ZoneID:    record.ZoneID,
				ZoneName:  item.ZoneName,
				Record: &models.RecordChangePayload{
					Name:   record.Name,
					Type:   record.Type,
					TTL:    record.TTL,
					Value:  record.Value,
					Status: models.RecordStatusActive,
					Owner:  record.Owner,
				},
			})
		}
	}
	if len(plan.Items) == 0 {
		plan.Supported = false
		plan.Reason = "rollback cannot be generated without current state"
	}
	return plan
}

func AssessRisk(item models.ChangeRequestItem, zone *models.Zone, record *models.DNSRecord, validationResult models.ValidationResult) models.RiskAssessment {
	reasons := []models.RiskReason{}
	add := func(level models.Risk, code, message string) {
		reasons = append(reasons, models.RiskReason{Level: level, Code: code, Message: message})
	}
	if !validationResult.Valid {
		add(models.RiskHigh, "validation_errors", "request has validation errors")
	}
	zoneName := item.ZoneName
	if zone != nil {
		zoneName = zone.Name
	}
	recordName := ""
	recordType := models.RecordType("")
	ttl := 0
	value := ""
	if item.Record != nil {
		recordName = item.Record.Name
		recordType = item.Record.Type
		ttl = item.Record.TTL
		value = item.Record.Value
	} else if record != nil {
		recordName = record.Name
		recordType = record.Type
		ttl = record.TTL
		value = record.Value
	}

	switch item.Operation {
	case models.ChangeOperationCreateZone:
		add(models.RiskMedium, "zone_create", "zone creation affects authoritative namespace")
	case models.ChangeOperationDeleteZone:
		add(models.RiskCritical, "zone_delete", "zone delete is destructive across an entire zone")
	case models.ChangeOperationUpdateZone:
		add(models.RiskHigh, "zone_update", "zone metadata change affects DNS management scope")
	case models.ChangeOperationDeleteRecord:
		add(models.RiskHigh, "record_delete", "record delete can interrupt dependent services")
	case models.ChangeOperationUpsertRecord:
		if record != nil {
			add(models.RiskMedium, "record_update", "record update changes an existing DNS answer")
		}
	}
	if recordType == models.RecordTypeNS || recordType == models.RecordTypeSOA {
		add(models.RiskCritical, "authority_record_change", "NS/SOA changes affect delegation or authority")
	}
	if recordType == models.RecordTypeCNAME || recordType == models.RecordTypeTXT || recordType == models.RecordTypeMX || recordType == models.RecordTypeSRV || recordType == models.RecordTypePTR || recordType == models.RecordTypeCAA {
		add(models.RiskMedium, "sensitive_record_type", fmt.Sprintf("%s changes require operator review", recordType))
	}
	if ttl > 0 && (ttl < 300 || ttl > 86400) {
		add(models.RiskMedium, "ttl_outside_normal_range", "TTL is outside the normal 300-86400 second range")
	}
	if strings.Contains(zoneName, "prod.") && item.Operation == models.ChangeOperationUpsertRecord && (recordType == models.RecordTypeA || recordType == models.RecordTypeAAAA) && record != nil {
		add(models.RiskHigh, "production_address_update", "production A/AAAA update can impact production traffic")
	}
	if strings.Contains(zoneName, "prod.") && item.Operation == models.ChangeOperationDeleteRecord && recordName == "*" {
		add(models.RiskCritical, "production_wildcard_delete", "wildcard delete in production is critical")
	}
	if strings.Contains(zoneName, "infra.") || strings.Contains(zoneName, "0.10.in-addr.arpa") {
		add(models.RiskCritical, "protected_infra_zone", "protected infrastructure or reverse zone changes require explicit approval")
	}
	if recordName == "*" || strings.HasPrefix(recordName, "*.") {
		add(models.RiskHigh, "wildcard_record", "wildcard DNS record changes have broad blast radius")
	}
	if isProtectedName(recordName) {
		add(models.RiskHigh, "protected_service_name", "record touches a protected infrastructure service name")
	}
	if item.Operation == models.ChangeOperationDeleteRecord && strings.Contains(zoneName, "in-addr.arpa") {
		add(models.RiskHigh, "reverse_dns_delete", "reverse DNS delete can break operational lookups")
	}
	if item.Operation == models.ChangeOperationUpsertRecord && (recordType == models.RecordTypeA || recordType == models.RecordTypeAAAA) && strings.Contains(zoneName, "dev.") && isPrivateAddress(value) && record == nil && ttl >= 300 && ttl <= 86400 && !isProtectedName(recordName) {
		add(models.RiskLow, "dev_private_address_create", "A/AAAA create in development zone with private address")
	}
	if len(reasons) == 0 {
		add(models.RiskLow, "default_low", "change matches low-risk default policy")
	}
	sort.SliceStable(reasons, func(i, j int) bool {
		return riskRank(reasons[i].Level) > riskRank(reasons[j].Level)
	})
	level := models.RiskLow
	for _, reason := range reasons {
		if riskRank(reason.Level) > riskRank(level) {
			level = reason.Level
		}
	}
	approvals := 1
	if level == models.RiskCritical {
		approvals = 2
	}
	return models.RiskAssessment{
		Level:                    level,
		Reasons:                  reasons,
		RecommendedApprovalCount: approvals,
		RequiresExplicitApproval: level != models.RiskLow,
		RequiresRollbackPlan:     level != models.RiskLow || item.Operation != models.ChangeOperationCreateZone,
	}
}

func mergeZone(existing *models.Zone, payload *models.ZoneChangePayload) any {
	if existing == nil && payload == nil {
		return nil
	}
	if existing == nil {
		return payload
	}
	zone := *existing
	if payload == nil {
		return zone
	}
	if payload.Name != "" {
		zone.Name = payload.Name
	}
	if payload.Type != "" {
		zone.Type = payload.Type
	}
	if payload.Status != "" {
		zone.Status = payload.Status
	}
	if payload.DefaultTTL != 0 {
		zone.DefaultTTL = payload.DefaultTTL
	}
	if payload.Owner != "" {
		zone.Owner = payload.Owner
	}
	return zone
}

func recordPayloadToRecord(item models.ChangeRequestItem, zone *models.Zone, existing *models.DNSRecord) models.DNSRecord {
	record := models.DNSRecord{}
	if existing != nil {
		record = *existing
	}
	if zone != nil {
		record.ZoneID = zone.ID
	}
	if item.RecordID != "" {
		record.ID = item.RecordID
	}
	if item.Record != nil {
		record.Name = item.Record.Name
		record.Type = item.Record.Type
		record.TTL = item.Record.TTL
		record.Value = item.Record.Value
		record.Status = item.Record.Status
		record.Owner = item.Record.Owner
	}
	if record.Status == "" {
		record.Status = models.RecordStatusActive
	}
	if record.TTL == 0 && zone != nil {
		record.TTL = zone.DefaultTTL
	}
	return record
}

func changedRecordEntries(before models.DNSRecord, after models.DNSRecord) []models.DiffEntry {
	entries := []models.DiffEntry{}
	add := func(path string, b any, a any) {
		if fmt.Sprint(b) != fmt.Sprint(a) {
			entries = append(entries, models.DiffEntry{Path: path, Before: b, After: a})
		}
	}
	add("record.name", before.Name, after.Name)
	add("record.type", before.Type, after.Type)
	add("record.ttl", before.TTL, after.TTL)
	add("record.value", before.Value, after.Value)
	add("record.status", before.Status, after.Status)
	add("record.owner", before.Owner, after.Owner)
	if len(entries) == 0 {
		entries = append(entries, models.DiffEntry{Path: "record", Before: before, After: after})
	}
	return entries
}

func isProtectedName(name string) bool {
	name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
	if idx := strings.Index(name, "."); idx >= 0 {
		name = name[:idx]
	}
	switch name {
	case "repo", "git", "registry", "ntp", "ldap", "ca", "k8s-api":
		return true
	default:
		return false
	}
}

func isPrivateAddress(value string) bool {
	ip := net.ParseIP(strings.TrimSpace(value))
	if ip == nil {
		return false
	}
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()
}

func riskRank(risk models.Risk) int {
	switch risk {
	case models.RiskCritical:
		return 4
	case models.RiskHigh:
		return 3
	case models.RiskMedium:
		return 2
	default:
		return 1
	}
}
