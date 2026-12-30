package dns

import (
	"context"
	"testing"

	"hexdns.local/manager-api/internal/models"
)

func TestMockProviderDryRunDoesNotMutate(t *testing.T) {
	provider := NewMockProvider(nil)
	zone := Zone{Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300}

	result, err := provider.CreateZone(context.Background(), zone, ApplyOptions{DryRun: true})
	if err != nil {
		t.Fatalf("CreateZone dry-run returned error: %v", err)
	}
	if result.Applied {
		t.Fatal("dry-run should not be marked applied")
	}

	zones, err := provider.ListZones(context.Background())
	if err != nil {
		t.Fatalf("ListZones returned error: %v", err)
	}
	if len(zones) != 0 {
		t.Fatalf("dry-run mutated mock provider: %#v", zones)
	}
}

func TestMockProviderCreateAndUpsertRecordSet(t *testing.T) {
	provider := NewMockProvider(nil)
	zone := Zone{Name: "corp.internal.", Kind: models.ZoneTypePrimary, DefaultTTL: 300}

	if _, err := provider.CreateZone(context.Background(), zone, ApplyOptions{}); err != nil {
		t.Fatalf("CreateZone returned error: %v", err)
	}
	created, err := provider.ReadZone(context.Background(), "corp.internal.")
	if err != nil {
		t.Fatalf("ReadZone after create returned error: %v", err)
	}
	if created.Serial <= 0 {
		t.Fatalf("mock provider create serial = %d, want positive readback evidence", created.Serial)
	}

	recordSet := RecordSet{Name: "repo", Type: models.RecordTypeA, TTL: 300, Values: []string{"10.20.4.11"}}
	result, err := provider.UpsertRecordSet(context.Background(), "corp.internal.", recordSet, ApplyOptions{})
	if err != nil {
		t.Fatalf("UpsertRecordSet returned error: %v", err)
	}
	if !result.Applied {
		t.Fatal("expected upsert to apply")
	}
	updated, err := provider.ReadZone(context.Background(), "corp.internal.")
	if err != nil {
		t.Fatalf("ReadZone after upsert returned error: %v", err)
	}
	if updated.Serial <= 0 {
		t.Fatalf("mock provider upsert serial = %d, want positive readback evidence", updated.Serial)
	}

	export, err := provider.ExportZone(context.Background(), "corp.internal.")
	if err != nil {
		t.Fatalf("ExportZone returned error: %v", err)
	}
	if export.Content == "" {
		t.Fatal("expected export content")
	}
}

func TestMockProviderDeleteRecordSet(t *testing.T) {
	provider := NewMockProvider([]Zone{{
		Name:    "corp.internal.",
		Kind:    models.ZoneTypePrimary,
		Records: []RecordSet{{Name: "repo", Type: models.RecordTypeA, TTL: 300, Values: []string{"10.20.4.11"}}},
	}})

	result, err := provider.DeleteRecordSet(context.Background(), "corp.internal.", "repo", models.RecordTypeA, ApplyOptions{})
	if err != nil {
		t.Fatalf("DeleteRecordSet returned error: %v", err)
	}
	if !result.Applied {
		t.Fatal("expected delete to apply")
	}
	updated, err := provider.ReadZone(context.Background(), "corp.internal.")
	if err != nil {
		t.Fatalf("ReadZone after delete returned error: %v", err)
	}
	if updated.Serial <= 0 {
		t.Fatalf("mock provider delete serial = %d, want positive readback evidence", updated.Serial)
	}
	export, err := provider.ExportZone(context.Background(), "corp.internal.")
	if err != nil {
		t.Fatalf("ExportZone returned error: %v", err)
	}
	if export.Content == "" {
		t.Fatal("expected zone export header even with no records")
	}
}
