package store

import (
	"context"
	"errors"
	"testing"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/dns"
	"hexdns.local/manager-api/internal/models"
)

func TestManagedZoneRejectsAllLegacyControlPlaneMutationPaths(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	baseline, err := st.GetZoneDesiredState(ctx, "z2")
	if err != nil {
		t.Fatalf("GetZoneDesiredState returned error: %v", err)
	}
	result, err := st.ApplyZoneChangeSet(ctx, "z2", ZoneChangeSetApply{
		SchemaVersion:           models.ZoneChangeSetSchemaVersion,
		CanonicalizerVersion:    dns.CanonicalizerVersion,
		ExpectedZoneGeneration:  baseline.ZoneGeneration,
		ExpectedDesiredZoneHash: baseline.DesiredZoneHash,
		Operations: []models.ZoneChangeSetOperation{{
			Action: models.ZoneChangeSetReplace, Name: "api", Type: models.RecordTypeA, TTL: 300, Values: []string{"10.20.30.40"},
		}},
		IdempotencyKey: "store-managed-zone-1",
		RequestHash:    "41d8b97f591aee0c5d246f2c1fcfcf05f9ad49883b73526c1adfdc1d3f37b688",
	}, audit.Event{Action: "zone.change_set.apply", Result: "success"})
	if err != nil || result.ZoneGeneration != 1 {
		t.Fatalf("ApplyZoneChangeSet result/error=%#v/%v", result, err)
	}

	zoneName := "renamed.prod.corp.internal."
	if _, err := st.UpdateZone(ctx, "z2", ZoneUpdate{Name: &zoneName}, audit.Event{}); !errors.Is(err, ErrZoneChangeSetManaged) {
		t.Fatalf("legacy zone update error=%v, want ErrZoneChangeSetManaged", err)
	}
	if _, err := st.CreateRecord(ctx, "z2", RecordCreate{Name: "legacy", Type: models.RecordTypeA, TTL: 300, Value: "10.20.30.41"}, audit.Event{}); !errors.Is(err, ErrZoneChangeSetManaged) {
		t.Fatalf("legacy record create error=%v, want ErrZoneChangeSetManaged", err)
	}
	if _, err := st.CreateACMEDNS01Record(ctx, "z2", RecordCreate{Name: "_acme-challenge", Type: models.RecordTypeTXT, TTL: 60, Value: "challenge"}, audit.Event{}); !errors.Is(err, ErrZoneChangeSetManaged) {
		t.Fatalf("ACME record create error=%v, want ErrZoneChangeSetManaged", err)
	}
	mutation := DesiredStateMutation{
		Operation: models.ChangeOperationUpsertRecord,
		ZoneID:    "z2",
		Record:    &RecordCreate{Name: "workflow", Type: models.RecordTypeA, TTL: 300, Value: "10.20.30.42"},
	}
	if err := st.applyDesiredStateLocked(&mutation); !errors.Is(err, ErrZoneChangeSetManaged) {
		t.Fatalf("workflow mutation error=%v, want ErrZoneChangeSetManaged", err)
	}
}

func TestZoneChangeSetStoreRejectsDuplicateRRsetOperations(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	baseline, err := st.GetZoneDesiredState(ctx, "z2")
	if err != nil {
		t.Fatalf("GetZoneDesiredState returned error: %v", err)
	}
	_, err = st.ApplyZoneChangeSet(ctx, "z2", ZoneChangeSetApply{
		SchemaVersion: models.ZoneChangeSetSchemaVersion, CanonicalizerVersion: dns.CanonicalizerVersion,
		ExpectedZoneGeneration: baseline.ZoneGeneration, ExpectedDesiredZoneHash: baseline.DesiredZoneHash,
		Operations: []models.ZoneChangeSetOperation{
			{Action: models.ZoneChangeSetReplace, Name: "api", Type: models.RecordTypeA, TTL: 300, Values: []string{"10.20.30.40"}},
			{Action: models.ZoneChangeSetDelete, Name: "api", Type: models.RecordTypeA},
		},
		IdempotencyKey: "store-duplicate-operation", RequestHash: "41d8b97f591aee0c5d246f2c1fcfcf05f9ad49883b73526c1adfdc1d3f37b688",
	}, audit.Event{})
	var invalid *ZoneChangeSetValidationError
	if !errors.As(err, &invalid) {
		t.Fatalf("ApplyZoneChangeSet error=%v, want ZoneChangeSetValidationError", err)
	}
	after, err := st.GetZoneDesiredState(ctx, "z2")
	if err != nil {
		t.Fatalf("GetZoneDesiredState after rejection: %v", err)
	}
	if after.ZoneGeneration != baseline.ZoneGeneration || after.DesiredZoneHash != baseline.DesiredZoneHash {
		t.Fatalf("duplicate operation mutated desired state: before=%#v after=%#v", baseline, after)
	}
}

func TestZoneChangeSetStorePersistsIntegrationMetadataAcrossReplayAndRead(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	baseline, err := st.GetZoneDesiredState(ctx, "z2")
	if err != nil {
		t.Fatalf("GetZoneDesiredState returned error: %v", err)
	}
	input := ZoneChangeSetApply{
		SchemaVersion:           models.ZoneChangeSetSchemaVersion,
		CanonicalizerVersion:    dns.CanonicalizerVersion,
		ExpectedZoneGeneration:  baseline.ZoneGeneration,
		ExpectedDesiredZoneHash: baseline.DesiredZoneHash,
		Operations: []models.ZoneChangeSetOperation{{
			Action: models.ZoneChangeSetReplace, Name: "metadata", Type: models.RecordTypeA, TTL: 300, Values: []string{"10.20.30.44"},
		}},
		IdempotencyKey:      "store-integration-metadata",
		RequestHash:         "59d8b97f591aee0c5d246f2c1fcfcf05f9ad49883b73526c1adfdc1d3f37b688",
		IntegrationKind:     "hexshield_application_record",
		IntegrationMetadata: map[string]any{"requestId": "store-integration-metadata", "values": []string{"10.20.30.44"}},
	}
	result, err := st.ApplyZoneChangeSet(ctx, "z2", input, audit.Event{Action: "zone.change_set.apply", Result: "success"})
	if err != nil {
		t.Fatalf("ApplyZoneChangeSet returned error: %v", err)
	}
	if result.IntegrationKind != "hexshield_application_record" || result.IntegrationMetadata["requestId"] != "store-integration-metadata" {
		t.Fatalf("integration metadata result = %#v", result)
	}
	replayed, err := st.ApplyZoneChangeSet(ctx, "z2", input, audit.Event{Action: "zone.change_set.apply", Result: "success"})
	if err != nil || !replayed.Replayed || replayed.IntegrationMetadata["requestId"] != "store-integration-metadata" {
		t.Fatalf("integration metadata replay = %#v err=%v", replayed, err)
	}
	read, err := st.GetZoneChangeSet(ctx, result.ChangeSetID)
	if err != nil || read.IntegrationKind != "hexshield_application_record" || read.IntegrationMetadata["requestId"] != "store-integration-metadata" {
		t.Fatalf("integration metadata read = %#v err=%v", read, err)
	}
}
