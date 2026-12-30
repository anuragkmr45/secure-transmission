package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/dns"
	"hexdns.local/manager-api/internal/models"
	"hexdns.local/manager-api/internal/rbac"
	"hexdns.local/manager-api/internal/store"
)

func TestHexShieldApplicationRecordRemovalRequiresObservedAbsenceBeforeTombstone(t *testing.T) {
	seed := store.NewSeedStore()
	srv := newTestServerWithSlice7Config(seed, dns.NewMockProvider(nil), ServerConfig{EnableZoneChangeSets: true})
	token := addScopedHexShieldToken(t, seed, []string{
		string(rbac.PermissionHexShieldRead), string(rbac.PermissionHexShieldApplicationRecordsWrite),
		string(rbac.PermissionSecureTransmissionSnapshotRead),
		"hexshield:zone:prod.corp.internal.", "hexshield:environment:prod", "hexshield:site:dc1",
		"hexshield:application:checkout", "hexshield:fqdn:retire.prod.corp.internal.", "hexshield:record-type:A",
		"hexshield:gateway:gw-prod-edge-1", "hexshield:gateway-value:A:10.20.4.11", "hexshield:max-ttl:300",
	})

	create := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/hexshield/application-records", bytes.NewBufferString(
		hexShieldApplicationRecordTestBody("retire.prod.corp.internal.", "A", []string{"10.20.4.11"}, []string{"10.20.4.11"}, false, 30),
	))
	create.Header.Set("Idempotency-Key", "retirement-create")
	authorize(create, token)
	createRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createRec, create)
	if createRec.Code != http.StatusAccepted {
		t.Fatalf("create status=%d body=%s", createRec.Code, createRec.Body.String())
	}

	payload := hexShieldApplicationRecordTestPayload("retire.prod.corp.internal.", "A", []string{"10.20.4.11"}, []string{"10.20.4.11"}, false, 30)
	delete(payload, "values")
	delete(payload, "ttl")
	payload["expectedValues"] = []string{"10.20.4.11"}
	payload["expectedTtl"] = 30
	encoded, _ := json.Marshal(payload)
	remove := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/hexshield/application-record-removals", bytes.NewReader(encoded))
	remove.Header.Set("Idempotency-Key", "retirement-remove")
	authorize(remove, token)
	removeRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(removeRec, remove)
	if removeRec.Code != http.StatusAccepted {
		t.Fatalf("remove status=%d body=%s", removeRec.Code, removeRec.Body.String())
	}
	var removalEnvelope struct {
		Data struct {
			ChangeID         string `json:"changeId"`
			SourceGeneration int64  `json:"sourceGeneration"`
		} `json:"data"`
	}
	if err := json.Unmarshal(removeRec.Body.Bytes(), &removalEnvelope); err != nil {
		t.Fatalf("decode removal: %v", err)
	}
	if removalEnvelope.Data.ChangeID == "" || removalEnvelope.Data.SourceGeneration != 2 {
		t.Fatalf("unexpected removal response: %s", removeRec.Body.String())
	}

	replay := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/hexshield/application-record-removals", bytes.NewReader(encoded))
	replay.Header.Set("Idempotency-Key", "retirement-remove")
	authorize(replay, token)
	replayRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(replayRec, replay)
	if replayRec.Code != http.StatusOK {
		t.Fatalf("replay status=%d body=%s", replayRec.Code, replayRec.Body.String())
	}
	if generation, _ := seed.GetIntegrationSourceGeneration(context.Background(), "hexdns"); generation != 2 {
		t.Fatalf("removal replay advanced generation to %d", generation)
	}

	tombstonePath := "/api/v1/integrations/hexshield/application-records/" + removalEnvelope.Data.ChangeID + "/tombstone"
	pending := httptest.NewRequest(http.MethodGet, tombstonePath, nil)
	authorize(pending, token)
	pendingRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(pendingRec, pending)
	if pendingRec.Code != http.StatusOK || !bytes.Contains(pendingRec.Body.Bytes(), []byte(`"status":"pending_observation"`)) {
		t.Fatalf("pending tombstone status=%d body=%s", pendingRec.Code, pendingRec.Body.String())
	}

	change, err := seed.GetZoneChangeSet(context.Background(), removalEnvelope.Data.ChangeID)
	if err != nil {
		t.Fatalf("GetZoneChangeSet: %v", err)
	}
	artifact := removedApplicationRecordArtifact(change, time.Now().UTC().Add(31*time.Second))
	if _, err := seed.RecordZoneObservedState(context.Background(), change.ZoneID, artifact, audit.Event{EventType: "test", Action: "test.removal.observed", ObjectType: "zone", Result: "success"}); err != nil {
		t.Fatalf("RecordZoneObservedState: %v", err)
	}

	verified := httptest.NewRequest(http.MethodGet, tombstonePath, nil)
	authorize(verified, token)
	verifiedRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(verifiedRec, verified)
	if verifiedRec.Code != http.StatusOK || !bytes.Contains(verifiedRec.Body.Bytes(), []byte(`"status":"authoritatively_removed"`)) || !bytes.Contains(verifiedRec.Body.Bytes(), []byte(`"removed":true`)) {
		t.Fatalf("verified tombstone status=%d body=%s", verifiedRec.Code, verifiedRec.Body.String())
	}

	snapshot := newSecureTransmissionSnapshotRequest("/api/v1/integrations/secure-transmission/snapshot?after_generation=2&schema_version=1", "2")
	authorize(snapshot, token)
	snapshotRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(snapshotRec, snapshot)
	if snapshotRec.Code != http.StatusOK || !bytes.Contains(snapshotRec.Body.Bytes(), []byte(`"state":"authoritatively_removed"`)) || !bytes.Contains(snapshotRec.Body.Bytes(), []byte(`"removed":true`)) {
		t.Fatalf("snapshot removal status=%d body=%s", snapshotRec.Code, snapshotRec.Body.String())
	}
}

func removedApplicationRecordArtifact(change models.ZoneChangeSetResult, observedAt time.Time) models.ZoneObservedStateArtifact {
	metadata := change.IntegrationMetadata
	fqdn := hexShieldMetadataString(metadata, "fqdn")
	recordType := hexShieldMetadataString(metadata, "recordType")
	generation := strconv.FormatInt(change.ZoneGeneration, 10)
	timestamp := observedAt.UTC().Format(time.RFC3339Nano)
	observations := []models.ZoneObservedStateObservation{}
	for _, role := range []string{"hidden-primary", "secondary", "authoritative-vip", "resolver"} {
		observations = append(observations, models.ZoneObservedStateObservation{
			ObservationSource: role, Role: role, Server: role + ".internal", Port: 53, Protocol: "udp",
			ZoneID: change.ZoneID, Zone: change.ZoneName, FQDN: fqdn, RecordType: recordType,
			RCode: "NOERROR", CompleteObservedRRSet: []string{}, ObservedTTL: 0,
			RRSetDigest: "0a1b2c3d", ZoneDigest: "0a1b2c3d", SOASerial: "2026080901", RRSetState: "MATCH",
			DesiredGeneration: generation, BestKnownObservedGeneration: generation, ObservationTimestamp: timestamp,
			ConvergenceState: "RRSET_CONVERGED", DriftState: "NO_DRIFT", SOASerialState: "MATCH",
			SecondaryTransferState: "SECONDARIES_CONVERGED", DNSDistVIPResult: "DNSDIST_VIP_OK", ResolverResult: "RESOLVERS_CONVERGED",
		})
	}
	return models.ZoneObservedStateArtifact{
		SchemaVersion: "hexdns-observed-state-v1", ZoneID: change.ZoneID, Zone: change.ZoneName,
		FQDN: fqdn, RecordType: recordType, ExpectedRRSet: []string{}, ExpectedTTL: hexShieldMetadataInt(metadata, "expectedTtl"),
		ObservedTTL: map[string]int{"resolver": 0}, RRSetDigest: "0a1b2c3d", ZoneDigest: "0a1b2c3d", SOASerial: "2026080901",
		DesiredGeneration: generation, BestKnownObservedGeneration: generation, ObservationTimestamp: timestamp,
		ConvergenceState: "RRSET_CONVERGED", DriftState: "NO_DRIFT", DNSSECState: "DNSSEC_UNSIGNED_EXPECTED",
		SecondaryTransferState: "SECONDARIES_CONVERGED", DNSDistVIPResult: "DNSDIST_VIP_OK", ResolverResult: "RESOLVERS_CONVERGED",
		Observations: observations,
	}
}
