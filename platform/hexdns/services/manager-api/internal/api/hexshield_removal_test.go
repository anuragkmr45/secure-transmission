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
	// Exercise TTL expiry without sleeping or recording a future observation.
	srv.snapshotClock = func() time.Time { return time.Now().UTC().Add(-time.Minute) }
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
	for field, invalid := range map[string]any{"applicationOwner": "other-team", "applicationGeneration": "41", "expectedTtl": 60} {
		rejected := make(map[string]any)
		for k, v := range payload {
			rejected[k] = v
		}
		rejected[field] = invalid
		body, _ := json.Marshal(rejected)
		request := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/hexshield/application-record-removals", bytes.NewReader(body))
		request.Header.Set("Idempotency-Key", "retirement-conflict-"+field)
		authorize(request, token)
		response := httptest.NewRecorder()
		srv.Handler().ServeHTTP(response, request)
		if response.Code != http.StatusConflict {
			t.Fatalf("removal with changed %s: got %d, want conflict", field, response.Code)
		}
	}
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

	// Lost response: an otherwise identical retry renews only its transport deadline.
	payload["requestExpiresAt"] = time.Now().UTC().Add(10 * time.Minute).Format(time.RFC3339Nano)
	encoded, _ = json.Marshal(payload)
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
	srv.snapshotClock = time.Now
	artifact := removedApplicationRecordArtifact(change, time.Now().UTC().Add(-time.Second))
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

	candidate, err := seed.GetZoneObservedState(context.Background(), change.ZoneID)
	if err != nil || !store.IntegrationRemovalObservationEligible(change, candidate) {
		t.Fatalf("expected verified absence: %v", err)
	}
	t.Run("future absence at receipt", func(t *testing.T) {
		ahead := candidate
		ahead.CreatedAt = time.Now().UTC().Add(-time.Minute).Format(time.RFC3339Nano)
		if _, verified := secureTransmissionRemovalTombstone(change, &ahead); verified {
			t.Fatal("accepted future proof")
		}
	})
	for name, edit := range map[string]func(*models.ZoneObservedStateObservation){
		"before TTL":       func(s *models.ZoneObservedStateObservation) { s.ObservationTimestamp = "2000-01-01T00:00:00Z" },
		"other name":       func(s *models.ZoneObservedStateObservation) { s.FQDN = "different.prod.corp.internal." },
		"wrong serial":     func(s *models.ZoneObservedStateObservation) { s.SOASerial = "0" },
		"missing primary":  func(s *models.ZoneObservedStateObservation) { s.Role = "resolver" },
		"remaining data":   func(s *models.ZoneObservedStateObservation) { s.CompleteObservedRRSet = []string{"10.20.4.11"} },
		"stale generation": func(s *models.ZoneObservedStateObservation) { s.BestKnownObservedGeneration = "0" },
	} {
		t.Run(name, func(t *testing.T) {
			invalid := candidate
			invalid.Artifact.Observations = append([]models.ZoneObservedStateObservation(nil), candidate.Artifact.Observations...)
			edit(&invalid.Artifact.Observations[0])
			if _, verified := secureTransmissionRemovalTombstone(change, &invalid); verified {
				t.Fatal("ambiguous absence accepted")
			}
		})
	}

	t.Run("unrelated observation does not erase withdrawal", func(t *testing.T) {
		sibling := removedApplicationRecordArtifact(change, time.Now().UTC())
		sibling.FQDN = "other.prod.corp.internal."
		for i := range sibling.Observations {
			sibling.Observations[i].FQDN = sibling.FQDN
		}
		if _, err := seed.RecordZoneObservedState(context.Background(), change.ZoneID, sibling, audit.Event{EventType: "test", Action: "test.sibling.observed", ObjectType: "zone", Result: "success"}); err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodGet, tombstonePath, nil)
		authorize(req, token)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || !bytes.Contains(rec.Body.Bytes(), []byte(`"removed":true`)) {
			t.Fatal("lost matching observation after sibling update")
		}
	})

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
	serial := hexShieldDesiredSOAGeneration(change.RecordSets)[4:]
	timestamp := observedAt.UTC().Format(time.RFC3339Nano)
	observations := []models.ZoneObservedStateObservation{}
	for _, role := range []string{"hidden-primary", "secondary", "authoritative-vip", "resolver"} {
		observations = append(observations, models.ZoneObservedStateObservation{
			ObservationSource: role, Role: role, Server: role + ".internal", Port: 53, Protocol: "udp",
			ZoneID: change.ZoneID, Zone: change.ZoneName, FQDN: fqdn, RecordType: recordType,
			RCode: "NOERROR", CompleteObservedRRSet: []string{}, ObservedTTL: 0,
			RRSetDigest: "0a1b2c3d", ZoneDigest: "0a1b2c3d", SOASerial: serial, RRSetState: "MATCH",
			DesiredGeneration: generation, BestKnownObservedGeneration: generation, ObservationTimestamp: timestamp,
			ConvergenceState: "RRSET_CONVERGED", DriftState: "NO_DRIFT", SOASerialState: "MATCH",
			SecondaryTransferState: "SECONDARIES_CONVERGED", DNSDistVIPResult: "DNSDIST_VIP_OK", ResolverResult: "RESOLVERS_CONVERGED",
		})
	}
	return models.ZoneObservedStateArtifact{
		SchemaVersion: "hexdns-observed-state-v1", ZoneID: change.ZoneID, Zone: change.ZoneName,
		FQDN: fqdn, RecordType: recordType, ExpectedRRSet: []string{}, ExpectedTTL: hexShieldMetadataInt(metadata, "expectedTtl"),
		ObservedTTL: map[string]int{"resolver": 0}, RRSetDigest: "0a1b2c3d", ZoneDigest: "0a1b2c3d", SOASerial: serial,
		DesiredGeneration: generation, BestKnownObservedGeneration: generation, ObservationTimestamp: timestamp,
		ConvergenceState: "RRSET_CONVERGED", DriftState: "NO_DRIFT", DNSSECState: "DNSSEC_UNSIGNED_EXPECTED",
		SecondaryTransferState: "SECONDARIES_CONVERGED", DNSDistVIPResult: "DNSDIST_VIP_OK", ResolverResult: "RESOLVERS_CONVERGED",
		Observations: observations,
	}
}
