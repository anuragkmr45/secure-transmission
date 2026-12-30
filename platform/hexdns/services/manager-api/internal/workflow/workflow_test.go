package workflow

import (
	"testing"

	"hexdns.local/manager-api/internal/auth"
	"hexdns.local/manager-api/internal/models"
	"hexdns.local/manager-api/internal/rbac"
)

func TestRiskLowDevPrivateAddressCreate(t *testing.T) {
	zone := models.Zone{ID: "z-dev", Name: "dev.corp.internal", DefaultTTL: 300}
	item := models.ChangeRequestItem{
		Operation: models.ChangeOperationUpsertRecord,
		ZoneID:    zone.ID,
		ZoneName:  zone.Name,
		Record: &models.RecordChangePayload{
			Name:  "api",
			Type:  models.RecordTypeA,
			TTL:   300,
			Value: "10.20.4.55",
		},
	}

	plan := BuildPlan(PlanInput{Item: item, Zone: &zone})

	if !plan.ValidationResult.Valid {
		t.Fatalf("expected valid plan: %#v", plan.ValidationResult)
	}
	if plan.RiskAssessment.Level != models.RiskLow {
		t.Fatalf("expected low risk, got %#v", plan.RiskAssessment)
	}
}

func TestRiskMediumRecordTypesAndTTL(t *testing.T) {
	zone := models.Zone{ID: "z1", Name: "corp.internal", DefaultTTL: 300}
	item := models.ChangeRequestItem{
		Operation: models.ChangeOperationUpsertRecord,
		ZoneID:    zone.ID,
		ZoneName:  zone.Name,
		Record: &models.RecordChangePayload{
			Name:  "mail",
			Type:  models.RecordTypeMX,
			TTL:   120,
			Value: "10 mail.corp.internal.",
		},
	}

	plan := BuildPlan(PlanInput{Item: item, Zone: &zone})

	if plan.RiskAssessment.Level != models.RiskMedium {
		t.Fatalf("expected medium risk, got %#v", plan.RiskAssessment)
	}
}

func TestRiskHighProtectedName(t *testing.T) {
	zone := models.Zone{ID: "z1", Name: "corp.internal", DefaultTTL: 300}
	item := models.ChangeRequestItem{
		Operation: models.ChangeOperationUpsertRecord,
		ZoneID:    zone.ID,
		ZoneName:  zone.Name,
		Record: &models.RecordChangePayload{
			Name:  "repo",
			Type:  models.RecordTypeA,
			TTL:   300,
			Value: "10.20.4.56",
		},
	}

	plan := BuildPlan(PlanInput{Item: item, Zone: &zone})

	if plan.RiskAssessment.Level != models.RiskHigh {
		t.Fatalf("expected high risk, got %#v", plan.RiskAssessment)
	}
}

func TestRiskHighProdAddressUpdate(t *testing.T) {
	zone := models.Zone{ID: "z-prod", Name: "prod.corp.internal", DefaultTTL: 300}
	record := models.DNSRecord{ID: "r1", ZoneID: zone.ID, Name: "api", Type: models.RecordTypeA, TTL: 300, Value: "10.30.10.22", Status: models.RecordStatusActive}
	item := models.ChangeRequestItem{
		Operation: models.ChangeOperationUpsertRecord,
		ZoneID:    zone.ID,
		ZoneName:  zone.Name,
		RecordID:  record.ID,
		Record: &models.RecordChangePayload{
			Name:  "api",
			Type:  models.RecordTypeA,
			TTL:   300,
			Value: "10.30.10.23",
		},
	}

	plan := BuildPlan(PlanInput{Item: item, Zone: &zone, Record: &record})

	if plan.RiskAssessment.Level != models.RiskHigh {
		t.Fatalf("expected high risk, got %#v", plan.RiskAssessment)
	}
}

func TestRiskCriticalZoneDeleteAndAuthorityRecord(t *testing.T) {
	zone := models.Zone{ID: "z1", Name: "corp.internal", DefaultTTL: 300}
	deletePlan := BuildPlan(PlanInput{Item: models.ChangeRequestItem{Operation: models.ChangeOperationDeleteZone, ZoneID: zone.ID}, Zone: &zone})
	if deletePlan.RiskAssessment.Level != models.RiskCritical {
		t.Fatalf("expected critical zone delete, got %#v", deletePlan.RiskAssessment)
	}

	nsPlan := BuildPlan(PlanInput{Item: models.ChangeRequestItem{
		Operation: models.ChangeOperationUpsertRecord,
		ZoneID:    zone.ID,
		Record: &models.RecordChangePayload{
			Name:  "@",
			Type:  models.RecordTypeNS,
			TTL:   300,
			Value: "ns1.corp.internal.",
		},
	}, Zone: &zone})
	if nsPlan.RiskAssessment.Level != models.RiskCritical {
		t.Fatalf("expected critical authority record change, got %#v", nsPlan.RiskAssessment)
	}
}

func TestDiffCreateUpdateDeleteRecord(t *testing.T) {
	zone := models.Zone{ID: "z1", Name: "corp.internal", DefaultTTL: 300}
	create := BuildPlan(PlanInput{Item: models.ChangeRequestItem{
		Operation: models.ChangeOperationUpsertRecord,
		ZoneID:    zone.ID,
		Record: &models.RecordChangePayload{
			Name:  "new",
			Type:  models.RecordTypeA,
			TTL:   300,
			Value: "10.20.4.57",
		},
	}, Zone: &zone})
	if create.Diff.Before != nil || create.Diff.After == nil {
		t.Fatalf("expected create diff before nil/after set: %#v", create.Diff)
	}

	record := models.DNSRecord{ID: "r1", ZoneID: zone.ID, Name: "api", Type: models.RecordTypeA, TTL: 300, Value: "10.20.4.58", Status: models.RecordStatusActive}
	update := BuildPlan(PlanInput{Item: models.ChangeRequestItem{
		Operation: models.ChangeOperationUpsertRecord,
		ZoneID:    zone.ID,
		RecordID:  record.ID,
		Record: &models.RecordChangePayload{
			Name:  "api",
			Type:  models.RecordTypeA,
			TTL:   600,
			Value: "10.20.4.59",
		},
	}, Zone: &zone, Record: &record})
	if update.Diff.Before == nil || update.Diff.After == nil {
		t.Fatalf("expected update diff before/after: %#v", update.Diff)
	}

	deletePlan := BuildPlan(PlanInput{Item: models.ChangeRequestItem{Operation: models.ChangeOperationDeleteRecord, ZoneID: zone.ID, RecordID: record.ID}, Zone: &zone, Record: &record})
	if deletePlan.Diff.Before == nil || deletePlan.Diff.After != nil {
		t.Fatalf("expected delete diff before set/after nil: %#v", deletePlan.Diff)
	}
}

func TestPlanRejectsContradictoryZoneIdentity(t *testing.T) {
	zone := models.Zone{ID: "z1", Name: "corp.internal", DefaultTTL: 300}
	plan := BuildPlan(PlanInput{Item: models.ChangeRequestItem{
		Operation: models.ChangeOperationUpsertRecord,
		ZoneID:    zone.ID,
		ZoneName:  "other.internal",
		Record: &models.RecordChangePayload{
			Name:  "api",
			Type:  models.RecordTypeA,
			TTL:   300,
			Value: "10.20.4.58",
		},
	}, Zone: &zone})

	if plan.ValidationResult.Valid {
		t.Fatalf("expected contradictory zone identity to fail validation: %#v", plan.ValidationResult)
	}
	if !hasValidationError(plan.ValidationResult, "ZONE_ID_NAME_MISMATCH") {
		t.Fatalf("expected zone identity mismatch error, got %#v", plan.ValidationResult)
	}
}

func TestApprovalSummaryRequiresDistinctApprovers(t *testing.T) {
	decisions := []models.ApprovalDecision{
		{Decision: "approved", ApproverActorID: "token-1", ApproverPrincipalID: "user-1"},
		{Decision: "approved", ApproverActorID: "token-2", ApproverPrincipalID: "user-1"},
		{Decision: "approved", ApproverActorID: "user-2", ApproverPrincipalID: "user-2"},
	}
	summary := BuildApprovalSummary(models.RiskCritical, ApprovalPolicy{Critical: 2}, decisions)

	if !summary.QuorumSatisfied {
		t.Fatalf("expected critical quorum satisfied by two principals: %#v", summary)
	}
	if summary.ReceivedApprovals != 2 {
		t.Fatalf("expected duplicate principal to count once, got %#v", summary)
	}
}

func TestCanApproveBlocksAPITokenOwnerSelfApproval(t *testing.T) {
	actor := auth.Actor{
		ID:          "token-1",
		Type:        auth.ActorTypeAPIToken,
		PrincipalID: "user-1",
		DisplayName: "token",
		Roles:       []string{rbac.RoleDNSAdmin},
		Scopes:      []string{string(rbac.PermissionApprovalsApprove)},
	}

	if err := CanApprove("user-1", actor); err == nil {
		t.Fatal("expected API token owner self-approval to be blocked")
	}
}

func TestAggregatePlanMultiItemRiskAndMaxItems(t *testing.T) {
	zone := models.Zone{ID: "z1", Name: "corp.internal", DefaultTTL: 300}
	first := BuildPlan(PlanInput{Item: models.ChangeRequestItem{
		Operation: models.ChangeOperationUpsertRecord,
		ZoneID:    zone.ID,
		Record: &models.RecordChangePayload{
			Name:  "api-a",
			Type:  models.RecordTypeA,
			TTL:   300,
			Value: "10.20.4.80",
		},
	}, Zone: &zone})
	second := BuildPlan(PlanInput{Item: models.ChangeRequestItem{
		Operation: models.ChangeOperationUpsertRecord,
		ZoneID:    zone.ID,
		Record: &models.RecordChangePayload{
			Name:  "api-b",
			Type:  models.RecordTypeTXT,
			TTL:   300,
			Value: `"hello"`,
		},
	}, Zone: &zone})

	aggregate := BuildAggregatePlan(AggregatePlanInput{
		Plans:          []PlanOutput{first, second},
		MaxItems:       10,
		ApprovalPolicy: ApprovalPolicy{Low: 1, Medium: 1, High: 1, Critical: 2},
	})
	if aggregate.RiskAssessment.Level != models.RiskHigh {
		t.Fatalf("expected non-dev multi-item request to be high risk, got %#v", aggregate.RiskAssessment)
	}
	if len(aggregate.Items) != 2 || aggregate.Items[0].RiskAssessment == nil || aggregate.Items[1].Diff == nil {
		t.Fatalf("expected per-item plan metadata, got %#v", aggregate.Items)
	}

	limited := BuildAggregatePlan(AggregatePlanInput{
		Plans:    []PlanOutput{first, second},
		MaxItems: 1,
	})
	if limited.ValidationResult.Valid {
		t.Fatalf("expected max item validation failure, got %#v", limited.ValidationResult)
	}
}

func hasValidationError(result models.ValidationResult, code string) bool {
	for _, issue := range result.Errors {
		if issue.Code == code {
			return true
		}
	}
	return false
}
