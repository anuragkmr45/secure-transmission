package topology

import (
	"testing"
	"time"

	"hexdns.local/manager-api/internal/models"
)

func TestPlanTSIGRotationDue(t *testing.T) {
	key := models.TSIGKey{
		ID:        "tsig-1",
		Name:      "corp-transfer",
		Status:    "active",
		CreatedAt: time.Now().UTC().Add(-100 * 24 * time.Hour).Format(time.RFC3339Nano),
	}
	plan := PlanTSIGRotation(key, 90, 24, false)
	if !plan.RotationDue {
		t.Fatalf("expected rotation due: %#v", plan)
	}
	if len(plan.Steps) != 6 {
		t.Fatalf("expected staged rotation steps, got %#v", plan.Steps)
	}
}

func TestRotationDueSkipsFreshKey(t *testing.T) {
	keys := []models.TSIGKey{{
		ID:        "tsig-1",
		Name:      "corp-transfer",
		Status:    "active",
		CreatedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}}
	if plans := RotationDue(keys, 90, 24, false); len(plans) != 0 {
		t.Fatalf("fresh key should not be due: %#v", plans)
	}
}
